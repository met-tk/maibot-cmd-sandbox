# -*- coding: utf-8 -*-
"""沙盒工具间（Toolsmith）：管理沙盒自建工具注册表、独立 .venv 环境与安全执行。"""

from __future__ import annotations

import ast
import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .file_ops import is_path_in_sandbox


TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
PACKAGE_SPEC_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
    r"(?:\[[A-Za-z0-9,._-]+\])?"
    r"(?:(?:==|>=|<=|>|<|~=)[A-Za-z0-9.*+-]+(?:,(?:==|>=|<=|>|<|~=)[A-Za-z0-9.*+-]+)*)?$"
)

_BLOCKED_CODE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bwinreg\b|\b_winreg\b", re.IGNORECASE), "禁止访问或修改 Windows 注册表 (winreg)"),
    (re.compile(r"\bSendInput\b|\bmouse_event\b|\bkeybd_event\b", re.IGNORECASE), "禁止在后台工具中模拟全局键鼠输入"),
    (re.compile(r"\bSetWindowsHookEx[AW]?\b"), "禁止安装全局系统钩子"),
    (
        re.compile(r"\b(?:shutdown(?:\.exe)?|Stop-Computer|Restart-Computer)\b", re.IGNORECASE),
        "禁止在沙盒工具中执行系统关机或重启",
    ),
    (
        re.compile(r"\b(?:format\.com|diskpart|Clear-Disk|Format-Volume|bcdedit|vssadmin|cipher\s+/w)\b", re.IGNORECASE),
        "禁止在沙盒工具中执行磁盘擦除或引导破坏指令",
    ),
    (
        re.compile(
            r"\b(?:reg(?:\.exe)?\s+(?:add|delete|import)|schtasks(?:\.exe)?\s+/(?:create|delete|change)|sc(?:\.exe)?\s+(?:create|delete|config|stop))\b",
            re.IGNORECASE,
        ),
        "禁止在沙盒工具中修改系统服务、计划任务或注册表",
    ),
    (
        re.compile(
            r"\b(?:Set-ItemProperty|New-ItemProperty|Remove-ItemProperty)\b[^\r\n]*(?:HKLM:|HKCU:|HKCR:|Registry::)",
            re.IGNORECASE,
        ),
        "禁止在沙盒工具中通过 PowerShell 修改注册表",
    ),
    (
        re.compile(r"\btaskkill\b|\bStop-Process\b", re.IGNORECASE),
        "禁止在沙盒工具中调用进程强杀命令",
    ),
    (
        re.compile(
            r"\brm\s+-[a-z]*r[a-z]*f|\bRemove-Item\b(?=.*(?:-Recurse|-Force))|\b(?:del|erase)\s+[^\r\n]*\s/(?:s|q)(?=\s|$|[\"'])|\b(?:rd|rmdir)\s+[^\r\n]*\s/s(?=\s|$|[\"'])",
            re.IGNORECASE | re.DOTALL,
        ),
        "禁止在沙盒工具中执行递归强制删除命令",
    ),
    (
        re.compile(
            r"(?:^|\s)-(?:e|en|enc|ec|encodedcommand)(?:\s+|:)|\bFromBase64String\b|\b(?:iex|Invoke-Expression)\b",
            re.IGNORECASE,
        ),
        "禁止在沙盒工具中使用编码混淆或动态执行载荷",
    ),
)

_HIGH_RISK_IMPORTS: frozenset[str] = frozenset({"winreg", "_winreg"})
_ABS_DRIVE_LITERAL_RE = re.compile(r"^[A-Za-z]:[\\/]")
_FILE_WRITE_OR_DELETE_FUNCS: frozenset[str] = frozenset(
    {
        "open",
        "write_text",
        "write_bytes",
        "unlink",
        "rmdir",
        "rmtree",
        "remove",
        "rename",
        "replace",
        "copy",
        "copy2",
        "copyfile",
        "move",
    }
)
_SAFE_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "HOME",
    "LOCALAPPDATA",
    "APPDATA",
    "PROGRAMDATA",
    "SYSTEMDRIVE",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "LANG",
    "LC_ALL",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)


_ENTRYPOINT_CONTRACT_HINT = (
    "工具脚本在运行时作为独立 Python 子进程执行，不会自动 import 调用 def run()。"
    "请补充可执行入口（例如 if __name__ == \"__main__\":），调用核心逻辑并通过 "
    "print(json.dumps(result, ensure_ascii=False)) 将结果输出到 stdout。\n"
    "标准模板示例：\n"
    "import argparse, json, sys\n"
    "def main():\n"
    "    ...\n"
    "    print(json.dumps({'ok': True}, ensure_ascii=False))\n"
    "if __name__ == '__main__':\n"
    "    main()"
)


def _block_has_executable_work(stmts: list[ast.stmt]) -> bool:
    """判断语句块中是否包含除 pass 与纯常量/docstring 外的有效执行语句。"""
    for stmt in stmts:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        if isinstance(stmt, ast.If):
            if _block_has_executable_work(stmt.body) or _block_has_executable_work(stmt.orelse):
                return True
            continue
        return True
    return False


def check_tool_entrypoint(code: str) -> tuple[bool, str]:
    """静态检查工具源码是否包含顶层可执行入口，避免只写函数定义导致空运行。"""
    src = str(code or "")
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return False, f"Python 语法错误 (第 {exc.lineno} 行): {exc.msg}"

    match_cls = getattr(ast, "Match", None)
    trystar_cls = getattr(ast, "TryStar", None)
    exec_stmt_types: tuple[type[ast.AST], ...] = tuple(
        cls
        for cls in (
            ast.For,
            ast.AsyncFor,
            ast.While,
            ast.With,
            ast.AsyncWith,
            ast.Try,
            ast.Raise,
            ast.Assert,
            ast.Delete,
            match_cls,
            trystar_cls,
        )
        if cls is not None
    )

    for node in tree.body:
        if isinstance(node, ast.If):
            if _block_has_executable_work(node.body) or _block_has_executable_work(node.orelse):
                return True, ""
        elif isinstance(node, exec_stmt_types):
            return True, ""
        elif isinstance(node, ast.Expr) and not isinstance(node.value, ast.Constant):
            return True, ""
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            val = getattr(node, "value", None)
            if val is not None and any(isinstance(sub, ast.Call) for sub in ast.walk(val)):
                return True, ""

    return False, f"静态入口检查未通过：当前脚本仅包含函数/类定义或常量声明，缺少顶层执行入口。\n{_ENTRYPOINT_CONTRACT_HINT}"


def validate_tool_name(name: str) -> tuple[bool, str]:
    """校验沙盒自建工具名称（仅允许小写字母开头，由 a-z、0-9、_ 组成，长度 2-48）。"""
    clean = str(name or "").strip()
    if not clean:
        return False, "工具名称不能为空。"
    if not TOOL_NAME_RE.match(clean):
        return False, f"工具名称 [{clean}] 不合法：仅允许小写字母开头，由 a-z、0-9、_ 组成，长度 2-48。"
    return True, clean


def validate_package_spec(spec: str) -> tuple[bool, str]:
    """严格校验 pip 包声明格式，阻断 URL、本地路径和命令行选项注入。"""
    clean = str(spec or "").strip()
    if not clean:
        return False, "依赖包名不能为空。"
    if clean.startswith("-"):
        return False, f"禁止传递 pip 选项参数: {clean}"
    if "://" in clean or "/" in clean or "\\" in clean or "@" in clean or ".." in clean:
        return False, f"仅允许标准 PyPI 包名及版本约束，禁止 URL 或路径安装: {clean}"
    if not PACKAGE_SPEC_RE.match(clean):
        return False, f"非法包名或版本格式: {clean}"
    return True, clean


def _extract_path_candidates(node: ast.AST) -> list[str]:
    """从 AST 表达式中提取路径字面量（支持 Constant、Path(...) 构造与 BinOp '/' 左操作数）。"""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.Call):
        found: list[str] = []
        for a in node.args[:2]:
            found.extend(_extract_path_candidates(a))
        for kw in node.keywords:
            if kw.arg in ("file", "path", "dst", "src"):
                found.extend(_extract_path_candidates(kw.value))
        return found
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _extract_path_candidates(node.left) + _extract_path_candidates(node.right)
    return []


def _is_potential_outside_path_literal(raw_lit: str, workspace_dir: Path) -> bool:
    """判断路径字面量是否疑似指向沙盒工作区外部或穿越上级目录。"""
    norm = raw_lit.strip()
    if not norm:
        return False
    if ".." in Path(norm.replace("\\", "/")).parts:
        return True
    if norm.startswith(("/", "\\", "~")) or _ABS_DRIVE_LITERAL_RE.match(norm):
        return not is_path_in_sandbox(Path(norm), workspace_dir)
    return False


def audit_python_code(code: str, workspace_dir: Path) -> tuple[str, list[str]]:
    """对沙盒内生成的 Python 代码执行静态安全审计，返回 ('low'|'blocked', reasons)。"""
    src = str(code or "")
    if not src.strip():
        return "blocked", ["Python 代码内容不能为空"]

    reasons: list[str] = []
    for pat, desc in _BLOCKED_CODE_PATTERNS:
        if pat.search(src):
            reasons.append(desc)

    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return "blocked", [f"Python 语法错误 (第 {exc.lineno} 行): {exc.msg}"]

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0].lower()
                if root_mod in _HIGH_RISK_IMPORTS:
                    reasons.append(f"禁止导入高危系统模块: {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".")[0].lower()
            if root_mod in _HIGH_RISK_IMPORTS:
                reasons.append(f"禁止导入高危系统模块: {node.module}")
        elif isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr

            # 拦截动态导入高危模块
            if func_name in ("__import__", "import_module") and node.args:
                for mod_lit in _extract_path_candidates(node.args[0]):
                    if mod_lit.split(".")[0].lower() in _HIGH_RISK_IMPORTS:
                        reasons.append(f"禁止动态导入高危系统模块: {mod_lit}")

            # 对文件写/删/复制/移动操作执行位置参数与关键字参数路径审计
            if func_name in _FILE_WRITE_OR_DELETE_FUNCS:
                is_write_or_mutating = func_name != "open"
                if func_name == "open":
                    mode_lits: list[str] = []
                    if isinstance(node.func, ast.Attribute) and node.args:
                        mode_lits.extend(_extract_path_candidates(node.args[0]))
                    elif len(node.args) > 1:
                        mode_lits.extend(_extract_path_candidates(node.args[1]))
                    for kw in node.keywords:
                        if kw.arg == "mode":
                            mode_lits.extend(_extract_path_candidates(kw.value))
                    is_write_or_mutating = any(any(m in ml for m in ("w", "a", "x", "+")) for ml in mode_lits)

                if is_write_or_mutating:
                    cand_nodes: list[ast.AST] = []
                    if isinstance(node.func, ast.Attribute):
                        cand_nodes.append(node.func.value)
                    cand_nodes.extend(node.args[:2])
                    for kw in node.keywords:
                        if kw.arg in ("file", "path", "dst", "src"):
                            cand_nodes.append(kw.value)

                    for arg_node in cand_nodes:
                        for path_lit in _extract_path_candidates(arg_node):
                            if _is_potential_outside_path_literal(path_lit, workspace_dir):
                                reasons.append(f"检测到潜在向沙盒工作区外部写入或删除的路径: {path_lit}")

    dedup = list(dict.fromkeys(reasons))
    return ("blocked", dedup) if dedup else ("low", [])


def _decode_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("gbk", errors="replace")


def _kill_pid_tree_sync(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                check=False,
                timeout=10,
            )
        except Exception:
            pass
    else:
        try:
            os.kill(pid, 9)
        except Exception:
            pass


def _build_safe_env(workspace: Path, extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """构建最小沙盒进程环境变量，剥离宿主可能携带的敏感凭据/API Key。"""
    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env["SANDBOX_WORKSPACE"] = str(workspace)
    if extra_env:
        env.update(extra_env)
    return env


class SandboxToolsmith:
    """管理沙盒工具箱（<workspace>/tools/）与沙盒独立 Python 虚拟环境（<workspace>/.venv/）。"""

    def __init__(self, workspace_provider: Callable[[], Path]) -> None:
        self._workspace_provider = workspace_provider
        self._venv_lock = asyncio.Lock()
        self._reg_lock = threading.RLock()

    def _workspace(self) -> Path:
        ws = self._workspace_provider()
        ws.mkdir(parents=True, exist_ok=True)
        return ws

    def tools_root(self) -> Path:
        root = self._workspace() / "tools"
        root.mkdir(parents=True, exist_ok=True)
        return root

    def registry_path(self) -> Path:
        return self.tools_root() / "registry.json"

    def venv_dir(self) -> Path:
        return self._workspace() / ".venv"

    def venv_python_path(self) -> Path:
        if os.name == "nt":
            return self.venv_dir() / "Scripts" / "python.exe"
        return self.venv_dir() / "bin" / "python"

    def get_python_executable(self) -> tuple[str, bool]:
        """返回 (可用 Python 路径, 是否为独立沙盒 .venv)。"""
        vpy = self.venv_python_path()
        if vpy.is_file():
            return str(vpy), True
        return sys.executable, False

    def get_venv_status(self) -> dict[str, Any]:
        vpy = self.venv_python_path()
        exists = vpy.is_file()
        return {
            "venv_dir": str(self.venv_dir()),
            "python_path": str(vpy if exists else sys.executable),
            "venv_ready": exists,
            "host_fallback": not exists,
        }

    def _load_registry_locked(self) -> dict[str, dict[str, Any]]:
        reg_file = self.registry_path()
        if reg_file.is_file():
            try:
                data = json.loads(reg_file.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("tools"), dict):
                    return dict(data["tools"])
            except Exception:
                pass
        rebuilt: dict[str, dict[str, Any]] = {}
        for sub in self.tools_root().iterdir():
            if not sub.is_dir():
                continue
            meta_file = sub / "tool.json"
            if meta_file.is_file():
                try:
                    meta = json.loads(meta_file.read_text(encoding="utf-8"))
                    if isinstance(meta, dict) and meta.get("name"):
                        rebuilt[str(meta["name"])] = meta
                except Exception:
                    continue
        return rebuilt

    def _save_registry_locked(self, tools_map: dict[str, dict[str, Any]]) -> None:
        reg_file = self.registry_path()
        reg_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": "1.0",
            "updated_at": datetime.now().isoformat(timespec="seconds"),
            "tools": tools_map,
        }
        tmp_fd, tmp_name = tempfile.mkstemp(prefix="registry_", suffix=".json.tmp", dir=str(reg_file.parent))
        os.close(tmp_fd)
        tmp_path = Path(tmp_name)
        try:
            tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp_path, reg_file)
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass

    async def _run_subprocess(
        self,
        cmd: list[str],
        cwd: Path,
        timeout_seconds: int,
        stdin_bytes: bytes | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[int, str, str, bool]:
        env = _build_safe_env(self._workspace(), extra_env=extra_env)

        popen_kwargs: dict[str, Any] = {}
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(cwd),
            stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            **popen_kwargs,
        )
        timed_out = False
        try:
            stdout_raw, stderr_raw = await asyncio.wait_for(
                proc.communicate(input=stdin_bytes),
                timeout=max(5, int(timeout_seconds)),
            )
            rc = proc.returncode if proc.returncode is not None else 0
        except asyncio.TimeoutError:
            timed_out = True
            if proc.pid:
                await asyncio.to_thread(_kill_pid_tree_sync, proc.pid)
            try:
                await asyncio.wait_for(proc.wait(), timeout=3)
            except Exception:
                pass
            return -1, "", f"执行超时（超过 {timeout_seconds} 秒），已强制终止进程树。", True
        except asyncio.CancelledError:
            if proc.pid and proc.returncode is None:
                try:
                    await asyncio.shield(asyncio.to_thread(_kill_pid_tree_sync, proc.pid))
                except Exception:
                    _kill_pid_tree_sync(proc.pid)
            try:
                await asyncio.wait_for(proc.wait(), timeout=2)
            except Exception:
                pass
            raise

        return rc, _decode_bytes(stdout_raw), _decode_bytes(stderr_raw), timed_out

    async def _ensure_venv_locked(self, timeout_seconds: int = 120) -> tuple[bool, str]:
        vpy = self.venv_python_path()
        if vpy.is_file():
            return True, str(vpy)
        ws = self._workspace()
        vdir = self.venv_dir()
        if not is_path_in_sandbox(vdir, ws):
            return False, "安全拦截：虚拟环境路径越界。"
        rc, out, err, timed_out = await self._run_subprocess(
            [sys.executable, "-m", "venv", str(vdir)],
            cwd=ws,
            timeout_seconds=timeout_seconds,
        )
        if timed_out or rc != 0 or not vpy.is_file():
            detail = (err or out or f"rc={rc}").strip()
            return False, f"初始化沙盒 .venv 失败: {detail[:600]}"
        return True, str(vpy)

    async def ensure_venv(self, timeout_seconds: int = 120) -> tuple[bool, str]:
        """确保沙盒独立 Python 虚拟环境存在（如未创建则自动初始化）。"""
        vpy = self.venv_python_path()
        if vpy.is_file():
            return True, str(vpy)
        async with self._venv_lock:
            return await self._ensure_venv_locked(timeout_seconds=timeout_seconds)

    async def install_packages(
        self,
        packages: list[str],
        timeout_seconds: int = 180,
    ) -> tuple[bool, str]:
        """在沙盒独立 .venv 中安装第三方 PyPI 包（全流程持锁防并发损坏）。"""
        clean_pkgs: list[str] = []
        for raw in packages:
            ok, msg = validate_package_spec(raw)
            if not ok:
                return False, msg
            if msg not in clean_pkgs:
                clean_pkgs.append(msg)
        if not clean_pkgs:
            return False, "未提供任何有效的包名。"

        async with self._venv_lock:
            ok_venv, vpy_or_err = await self._ensure_venv_locked()
            if not ok_venv:
                return False, vpy_or_err

            cmd = [
                vpy_or_err,
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                *clean_pkgs,
            ]
            rc, out, err, timed_out = await self._run_subprocess(
                cmd,
                cwd=self._workspace(),
                timeout_seconds=timeout_seconds,
            )
            combined = "\n".join(part for part in (out.strip(), err.strip()) if part).strip()
            if len(combined) > 2000:
                combined = "...[已截断]\n" + combined[-2000:]
            if timed_out or rc != 0:
                return False, f"沙盒依赖安装失败 (rc={rc}):\n{combined}"
            return True, f"已在沙盒 .venv 中安装依赖 {', '.join(clean_pkgs)}:\n{combined}"

    def list_tools(self, query: str = "", tag: str = "") -> list[dict[str, Any]]:
        """列出已注册的沙盒自建工具摘要。"""
        with self._reg_lock:
            reg = self._load_registry_locked()
        q = str(query or "").strip().lower()
        t = str(tag or "").strip().lower()
        items: list[dict[str, Any]] = []
        for name, meta in reg.items():
            if not isinstance(meta, dict):
                continue
            desc = str(meta.get("description") or "")
            tags = [str(x).lower() for x in (meta.get("tags") or [])]
            if q and q not in name.lower() and q not in desc.lower():
                continue
            if t and t not in tags:
                continue
            items.append(dict(meta))
        items.sort(key=lambda item: str(item.get("updated_at") or ""), reverse=True)
        return items

    def format_tools_brief(self, max_items: int = 25) -> str:
        """生成适合注入 Agent 系统提示词的沙盒工具简表。"""
        tools = self.list_tools()[:max_items]
        if not tools:
            return "（当前沙盒工具箱为空，尚无已注册的自建工具）"
        lines: list[str] = []
        for item in tools:
            name = item.get("name", "")
            desc = str(item.get("description") or "").replace("\n", " ")[:120]
            deps = ",".join(item.get("dependencies") or []) or "无"
            status = item.get("last_status") or "untested"
            lines.append(f"- {name} [状态:{status} | 依赖:{deps}]: {desc}")
        return "\n".join(lines)

    def get_tool(self, name: str, include_code: bool = False) -> dict[str, Any] | None:
        ok, clean = validate_tool_name(name)
        if not ok:
            return None
        with self._reg_lock:
            reg = self._load_registry_locked()
            meta = reg.get(clean)
        tool_dir = self.tools_root() / clean
        meta_file = tool_dir / "tool.json"
        if meta is None and meta_file.is_file():
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
            except Exception:
                meta = None
        if not isinstance(meta, dict):
            return None
        result = dict(meta)
        main_py = tool_dir / "main.py"
        result["entrypoint"] = str(main_py)
        result["exists"] = main_py.is_file()
        if include_code and main_py.is_file():
            result["code"] = main_py.read_text(encoding="utf-8", errors="replace")
        return result

    async def save_tool(
        self,
        name: str,
        description: str,
        code: str,
        args_schema: dict[str, Any] | None = None,
        dependencies: list[str] | None = None,
        tags: list[str] | None = None,
        auto_install_deps: bool = False,
        allow_overwrite: bool = True,
        verify: bool = False,
        test_args: dict[str, Any] | None = None,
        verify_timeout_seconds: int = 30,
        require_non_empty_output: bool = True,
        verify_cwd: Path | None = None,
    ) -> tuple[bool, dict[str, Any] | str]:
        """保存或更新沙盒工具：名称校验 + 代码安全审计 + 语法/入口校验 + 可选试跑验证 + 锁内原子落盘。"""
        ok_name, clean_name = validate_tool_name(name)
        if not ok_name:
            return False, clean_name

        desc_clean = str(description or "").strip()
        if not desc_clean:
            return False, "工具功能描述 description 不能为空。"

        ws = self._workspace()
        tool_dir = self.tools_root() / clean_name
        if not is_path_in_sandbox(tool_dir, ws):
            return False, "安全拦截：工具路径超出沙盒目录。"

        if not allow_overwrite:
            with self._reg_lock:
                reg_check = self._load_registry_locked()
                if clean_name in reg_check or tool_dir.exists():
                    return False, f"工具 [{clean_name}] 已存在且禁止覆盖。"

        clean_deps: list[str] = []
        for dep in dependencies or []:
            ok_dep, norm_dep = validate_package_spec(dep)
            if not ok_dep:
                return False, norm_dep
            if norm_dep not in clean_deps:
                clean_deps.append(norm_dep)

        risk, reasons = audit_python_code(code, ws)
        if risk == "blocked":
            return False, "代码安全审计未通过：\n- " + "\n- ".join(reasons)

        try:
            compile(code, f"tools/{clean_name}/main.py", "exec")
        except SyntaxError as exc:
            return False, f"代码语法错误 (第 {exc.lineno} 行): {exc.msg}"

        ok_entry, entry_err = check_tool_entrypoint(code)
        if not ok_entry:
            return False, entry_err

        dep_install_msg = ""
        if auto_install_deps and clean_deps:
            ok_pip, pip_msg = await self.install_packages(clean_deps)
            if not ok_pip:
                return False, pip_msg
            dep_install_msg = pip_msg

        normalized_schema = (
            args_schema
            if isinstance(args_schema, dict)
            else {"type": "object", "properties": {}, "required": []}
        )

        verification: dict[str, Any] = {"verified": False, "skipped": True}
        if verify:
            run_cwd = (
                verify_cwd
                if (verify_cwd and is_path_in_sandbox(verify_cwd, ws) and verify_cwd.is_dir())
                else ws
            )
            args_payload = test_args if isinstance(test_args, dict) else {}
            args_json = json.dumps(args_payload, ensure_ascii=False)
            py_exe, using_venv = self.get_python_executable()
            uid = uuid.uuid4().hex[:8]
            tools_root_dir = self.tools_root()
            verify_script = tools_root_dir / f"_verify_{clean_name}_{uid}.py"
            verify_args_file = tools_root_dir / f"_verify_args_{clean_name}_{uid}.json"
            try:
                verify_script.write_text(code, encoding="utf-8")
                verify_args_file.write_text(args_json, encoding="utf-8")
                rc, v_stdout, v_stderr, timed_out = await self._run_subprocess(
                    [py_exe, str(verify_script), "--args-file", str(verify_args_file)],
                    cwd=run_cwd,
                    timeout_seconds=max(5, int(verify_timeout_seconds)),
                    stdin_bytes=args_json.encode("utf-8"),
                    extra_env={"SANDBOX_TOOL_NAME": clean_name, "SANDBOX_TOOL_VERIFY": "1"},
                )
            finally:
                try:
                    verify_script.unlink(missing_ok=True)
                except Exception:
                    pass
                try:
                    verify_args_file.unlink(missing_ok=True)
                except Exception:
                    pass

            v_stdout_clean = v_stdout.strip()
            v_stderr_clean = v_stderr.strip()
            if timed_out or rc != 0:
                diag_parts = [
                    f"工具自动试跑验证失败 (returncode={rc}, timed_out={timed_out})，本次未覆盖落盘。"
                ]
                if v_stderr_clean:
                    diag_parts.append(f"stderr:\n{v_stderr_clean[:1500]}")
                if v_stdout_clean:
                    diag_parts.append(f"stdout:\n{v_stdout_clean[:800]}")
                if "ModuleNotFoundError" in v_stderr_clean or "ImportError" in v_stderr_clean:
                    diag_parts.append(
                        "提示：检测到缺少第三方 Python 依赖，请在保存工具时通过 dependencies 参数声明所需 PyPI 包名。"
                    )
                req_fields = normalized_schema.get("required") if isinstance(normalized_schema, dict) else None
                if isinstance(req_fields, list) and req_fields and not args_payload:
                    diag_parts.append(
                        f"提示：该工具声明了必填参数 {req_fields}，试跑时未传 test_args，请在保存时补充 test_args 进行验证。"
                    )
                return False, "\n".join(diag_parts)

            if require_non_empty_output and not v_stdout_clean:
                msg = (
                    "工具自动试跑验证未通过：脚本退出码为 0，但 stdout 无任何输出。"
                    "请确保入口已调用核心逻辑并通过 print(json.dumps(..., ensure_ascii=False)) 将结果输出到 stdout。"
                )
                if v_stderr_clean:
                    msg += f"\nstderr:\n{v_stderr_clean[:800]}"
                return False, msg

            parsed_output: Any = None
            if v_stdout_clean:
                try:
                    parsed_output = json.loads(v_stdout_clean)
                except Exception:
                    parsed_output = None
            verification = {
                "verified": True,
                "returncode": 0,
                "using_venv": using_venv,
                "stdout_preview": v_stdout_clean[:800],
                "parsed_output": parsed_output,
            }

        now_iso = datetime.now().isoformat(timespec="seconds")
        clean_tags = [str(t).strip() for t in (tags or []) if str(t).strip()][:10]

        with self._reg_lock:
            reg = self._load_registry_locked()
            existed = clean_name in reg or tool_dir.exists()
            if existed and not allow_overwrite:
                return False, f"工具 [{clean_name}] 已存在且禁止覆盖。"
            prev = reg.get(clean_name) if isinstance(reg.get(clean_name), dict) else {}

            meta: dict[str, Any] = {
                "name": clean_name,
                "description": desc_clean,
                "args_schema": normalized_schema,
                "dependencies": clean_deps,
                "tags": clean_tags,
                "created_at": prev.get("created_at", now_iso),
                "updated_at": now_iso,
                "run_count": int(prev.get("run_count", 0)),
                "last_status": "verified" if verify else "saved",
                "verified": bool(verify),
                "verified_at": now_iso if verify else "",
                "last_error": "",
            }

            tool_dir.mkdir(parents=True, exist_ok=True)
            (tool_dir / "main.py").write_text(code, encoding="utf-8")
            (tool_dir / "tool.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

            reg[clean_name] = meta
            self._save_registry_locked(reg)

        out = dict(meta)
        out["entrypoint"] = str(tool_dir / "main.py")
        out["verification"] = verification
        if dep_install_msg:
            out["dep_install_log"] = dep_install_msg
        return True, out

    async def run_tool(
        self,
        name: str,
        args: dict[str, Any] | None = None,
        timeout_seconds: int = 60,
        max_output_chars: int = 8000,
        cwd_override: Path | None = None,
    ) -> dict[str, Any]:
        """在沙盒环境中运行指定自建工具，通过 stdin 与 --args-file 传入 JSON 参数并记录运行状态。"""
        ok_name, clean_name = validate_tool_name(name)
        if not ok_name:
            return {"success": False, "error": clean_name}

        tool_dir = self.tools_root() / clean_name
        main_py = tool_dir / "main.py"
        if not main_py.is_file():
            return {"success": False, "error": f"未找到沙盒工具 [{clean_name}] 或缺少 main.py。"}

        ws = self._workspace()
        run_cwd = cwd_override if (cwd_override and is_path_in_sandbox(cwd_override, ws) and cwd_override.is_dir()) else ws

        code_text = main_py.read_text(encoding="utf-8", errors="replace")
        risk, reasons = audit_python_code(code_text, ws)
        if risk == "blocked":
            return {"success": False, "error": "工具运行前安全复核失败: " + "；".join(reasons)}

        args_payload = args if isinstance(args, dict) else {}
        args_json = json.dumps(args_payload, ensure_ascii=False)
        py_exe, using_venv = self.get_python_executable()

        tmp_fd, tmp_path_str = tempfile.mkstemp(prefix=f"args_{clean_name}_", suffix=".json", dir=str(tool_dir))
        os.close(tmp_fd)
        tmp_args_path = Path(tmp_path_str)
        try:
            tmp_args_path.write_text(args_json, encoding="utf-8")
            rc, stdout, stderr, timed_out = await self._run_subprocess(
                [py_exe, str(main_py), "--args-file", str(tmp_args_path)],
                cwd=run_cwd,
                timeout_seconds=timeout_seconds,
                stdin_bytes=args_json.encode("utf-8"),
                extra_env={"SANDBOX_TOOL_NAME": clean_name},
            )
        finally:
            try:
                tmp_args_path.unlink(missing_ok=True)
            except Exception:
                pass

        success = (not timed_out) and rc == 0
        stdout_clean = stdout.strip()
        stderr_clean = stderr.strip()

        parsed_output: Any = None
        if stdout_clean:
            try:
                parsed_output = json.loads(stdout_clean)
            except Exception:
                parsed_output = None

        if len(stdout_clean) > max_output_chars:
            stdout_clean = stdout_clean[:max_output_chars] + f"\n...[stdout 已截断，超过 {max_output_chars} 字符]"
        if len(stderr_clean) > max_output_chars:
            stderr_clean = stderr_clean[:max_output_chars] + f"\n...[stderr 已截断，超过 {max_output_chars} 字符]"

        with self._reg_lock:
            reg = self._load_registry_locked()
            meta = reg.get(clean_name)
            if isinstance(meta, dict):
                meta["run_count"] = int(meta.get("run_count", 0)) + 1
                meta["last_run_at"] = datetime.now().isoformat(timespec="seconds")
                meta["last_status"] = "success" if success else ("timeout" if timed_out else "failed")
                meta["last_error"] = "" if success else (stderr_clean or f"returncode={rc}")[:500]
                reg[clean_name] = meta
                self._save_registry_locked(reg)
                meta_file = tool_dir / "tool.json"
                if meta_file.is_file():
                    try:
                        meta_file.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
                    except Exception:
                        pass

        return {
            "success": success,
            "tool_name": clean_name,
            "returncode": rc,
            "timed_out": timed_out,
            "using_venv": using_venv,
            "stdout": stdout_clean,
            "stderr": stderr_clean,
            "parsed_output": parsed_output,
            "error": "" if success else (stderr_clean or f"工具退出码异常: {rc}"),
        }

    async def run_ephemeral_python(
        self,
        code: str,
        work_dir: Path | None = None,
        timeout_seconds: int = 60,
        max_output_chars: int = 8000,
    ) -> dict[str, Any]:
        """在沙盒工作目录内安全执行一次性 Python 探索/验证脚本并自动清理临时文件。"""
        ws = self._workspace()
        target_dir = work_dir if (work_dir and is_path_in_sandbox(work_dir, ws)) else ws
        target_dir.mkdir(parents=True, exist_ok=True)

        risk, reasons = audit_python_code(code, ws)
        if risk == "blocked":
            return {"success": False, "error": "Python 代码安全审计拦截：\n- " + "\n- ".join(reasons)}

        try:
            compile(code, "<sandbox_python>", "exec")
        except SyntaxError as exc:
            return {"success": False, "error": f"Python 语法错误 (第 {exc.lineno} 行): {exc.msg}"}

        py_exe, using_venv = self.get_python_executable()
        script_path = target_dir / f"_tmp_run_{uuid.uuid4().hex[:8]}.py"
        try:
            script_path.write_text(code, encoding="utf-8")
            rc, stdout, stderr, timed_out = await self._run_subprocess(
                [py_exe, str(script_path)],
                cwd=target_dir,
                timeout_seconds=timeout_seconds,
            )
        finally:
            try:
                script_path.unlink(missing_ok=True)
            except Exception:
                pass

        stdout_clean = stdout.strip()
        stderr_clean = stderr.strip()
        if len(stdout_clean) > max_output_chars:
            stdout_clean = stdout_clean[:max_output_chars] + f"\n...[stdout 已截断，超过 {max_output_chars} 字符]"
        if len(stderr_clean) > max_output_chars:
            stderr_clean = stderr_clean[:max_output_chars] + f"\n...[stderr 已截断，超过 {max_output_chars} 字符]"

        success = (not timed_out) and rc == 0
        return {
            "success": success,
            "returncode": rc,
            "timed_out": timed_out,
            "using_venv": using_venv,
            "stdout": stdout_clean,
            "stderr": stderr_clean,
            "error": "" if success else (stderr_clean or f"脚本退出码异常: {rc}"),
        }

    def delete_tool(self, name: str) -> tuple[bool, str]:
        ok_name, clean_name = validate_tool_name(name)
        if not ok_name:
            return False, clean_name
        ws = self._workspace()
        tool_dir = self.tools_root() / clean_name
        if not is_path_in_sandbox(tool_dir, ws):
            return False, "安全拦截：目标工具路径越界。"

        with self._reg_lock:
            reg = self._load_registry_locked()
            existed = clean_name in reg or tool_dir.exists()
            if not existed:
                return False, f"未找到沙盒工具 [{clean_name}]。"
            reg.pop(clean_name, None)
            self._save_registry_locked(reg)
            if tool_dir.exists():
                shutil.rmtree(tool_dir, ignore_errors=True)
        return True, f"已删除沙盒自建工具 [{clean_name}]。"
