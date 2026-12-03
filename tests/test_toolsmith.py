# -*- coding: utf-8 -*-
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from core.toolsmith import (
    SandboxToolsmith,
    audit_python_code,
    check_tool_entrypoint,
    validate_package_spec,
    validate_tool_name,
)


class TestToolsmith(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        self.toolsmith = SandboxToolsmith(workspace_provider=lambda: self.ws)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_validation_and_code_audit(self) -> None:
        self.assertTrue(validate_tool_name("web_scraper_v1")[0])
        self.assertFalse(validate_tool_name("123bad")[0])
        self.assertFalse(validate_tool_name("../escape")[0])

        self.assertTrue(validate_package_spec("beautifulsoup4>=4.12.0")[0])
        self.assertFalse(validate_package_spec("--index-url=http://evil")[0])
        self.assertFalse(validate_package_spec("git+https://evil.com/repo.git")[0])

        risk_ok, _ = audit_python_code("import json\nprint(json.dumps({'ok': True}))", self.ws)
        self.assertEqual(risk_ok, "low")

        risk_reg, _ = audit_python_code("import winreg\nprint(1)", self.ws)
        self.assertEqual(risk_reg, "blocked")

        risk_shutdown, _ = audit_python_code("import os\nos.system('shutdown /s /t 0')", self.ws)
        self.assertEqual(risk_shutdown, "blocked")

        risk_outside, _ = audit_python_code("with open('C:\\\\Windows\\\\System32\\\\evil.txt', 'w') as f:\n    f.write('x')", self.ws)
        self.assertEqual(risk_outside, "blocked")

        risk_kw, _ = audit_python_code("open(file='../../evil.txt', mode='w')", self.ws)
        self.assertEqual(risk_kw, "blocked")

        risk_pathlib, _ = audit_python_code("from pathlib import Path\nPath('C:/evil.txt').write_text('x')", self.ws)
        self.assertEqual(risk_pathlib, "blocked")

        risk_hook, _ = audit_python_code("import ctypes\nctypes.windll.user32.SetWindowsHookExW(1, 0, 0, 0)", self.ws)
        self.assertEqual(risk_hook, "blocked")

        risk_dyn, _ = audit_python_code("__import__('winreg')", self.ws)
        self.assertEqual(risk_dyn, "blocked")

        # 合法 Python del 字典键包含 '/search' 时不应误报成 Windows del /s
        risk_del_dict, reasons_del = audit_python_code(
            'data = {"https://example.com/search": 1}\ndel data["https://example.com/search"]\nprint(data)\n',
            self.ws,
        )
        self.assertEqual(risk_del_dict, "low", reasons_del)

    def test_check_tool_entrypoint(self) -> None:
        ok_dead, msg_dead = check_tool_entrypoint("def run():\n    return {'ok': True}\n")
        self.assertFalse(ok_dead)
        self.assertIn("if __name__", msg_dead)

        ok_pass, _ = check_tool_entrypoint("def run():\n    return 1\nif __name__ == '__main__':\n    pass\n")
        self.assertFalse(ok_pass)

        ok_good, _ = check_tool_entrypoint(
            "import json\ndef run():\n    return {'ok': True}\nif __name__ == '__main__':\n    print(json.dumps(run()))\n"
        )
        self.assertTrue(ok_good)

    async def test_save_with_verify_and_rollback_protection(self) -> None:
        # 1. 空输出脚本应被试跑验证拒绝且不落盘
        ok_empty, msg_empty = await self.toolsmith.save_tool(
            name="silent_tool",
            description="空输出测试",
            code="x = 1 + 1\nif x > 0:\n    y = x\n",
            verify=True,
        )
        self.assertFalse(ok_empty)
        self.assertIn("stdout", str(msg_empty))
        self.assertIsNone(self.toolsmith.get_tool("silent_tool"))

        # 2. 先保存一个带参数且可正常验证通过的工具
        good_code = (
            "import argparse, json, sys\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('--args-file', default='')\n"
            "ns, _ = p.parse_known_args()\n"
            "raw = open(ns.args_file, encoding='utf-8').read() if ns.args_file else sys.stdin.read()\n"
            "data = json.loads(raw or '{}')\n"
            "if 'keyword' not in data:\n"
            "    raise ValueError('missing keyword')\n"
            "print(json.dumps({'echo': data['keyword']}, ensure_ascii=False))\n"
        )
        ok_good, res_good = await self.toolsmith.save_tool(
            name="echo_kw",
            description="需要 keyword 参数的工具",
            code=good_code,
            args_schema={"type": "object", "properties": {"keyword": {"type": "string"}}, "required": ["keyword"]},
            verify=True,
            test_args={"keyword": "zenless"},
        )
        self.assertTrue(ok_good, res_good)
        assert isinstance(res_good, dict)
        self.assertEqual(res_good["last_status"], "verified")
        self.assertTrue(res_good["verified"])
        self.assertEqual(res_good["verification"]["parsed_output"], {"echo": "zenless"})

        # 3. 覆盖更新时若新代码运行崩溃，必须拒绝并保留原健康版本
        bad_code = "raise RuntimeError('boom')\n"
        ok_bad, msg_bad = await self.toolsmith.save_tool(
            name="echo_kw",
            description="破坏版本",
            code=bad_code,
            verify=True,
        )
        self.assertFalse(ok_bad)
        self.assertIn("boom", str(msg_bad))
        preserved = self.toolsmith.get_tool("echo_kw", include_code=True)
        self.assertIsNotNone(preserved)
        self.assertEqual(preserved["last_status"], "verified")
        self.assertIn("zenless" if False else "missing keyword", preserved["code"])

    async def test_save_list_run_and_delete_tool(self) -> None:
        code = (
            "import json, sys\n"
            "args = json.loads(sys.stdin.read() or '{}')\n"
            "x = int(args.get('x', 2))\n"
            "print(json.dumps({'double': x * 2, 'ok': True}))\n"
        )
        ok, meta = await self.toolsmith.save_tool(
            name="double_calc",
            description="把输入 x 乘以 2 返回",
            code=code,
            tags=["math"],
        )
        self.assertTrue(ok, meta)
        self.assertEqual(len(self.toolsmith.list_tools(query="double")), 1)

        run_res = await self.toolsmith.run_tool("double_calc", args={"x": 21})
        self.assertTrue(run_res["success"], run_res)
        self.assertEqual(run_res["parsed_output"], {"double": 42, "ok": True})

        detail = self.toolsmith.get_tool("double_calc", include_code=True)
        self.assertIsNotNone(detail)
        self.assertEqual(detail["run_count"], 1)
        self.assertEqual(detail["last_status"], "success")

        ephemeral = await self.toolsmith.run_ephemeral_python("print('hello_sandbox')", work_dir=self.ws)
        self.assertTrue(ephemeral["success"])
        self.assertEqual(ephemeral["stdout"], "hello_sandbox")

        ok_del, _ = self.toolsmith.delete_tool("double_calc")
        self.assertTrue(ok_del)
        self.assertEqual(self.toolsmith.list_tools(), [])


if __name__ == "__main__":
    unittest.main()
