# -*- coding: utf-8 -*-
import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from core.task_agent import AgentTaskEngine, _assert_public_url, split_report_to_forward_items
from core.task_store import TaskStore
from core.toolsmith import SandboxToolsmith


class TestTaskAgent(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        self.toolsmith = SandboxToolsmith(workspace_provider=lambda: self.ws)
        self.store = TaskStore(workspace_provider=lambda: self.ws)
        self.sent_messages: list[tuple[str, str]] = []

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_ssrf_guard(self) -> None:
        with self.assertRaises(ValueError):
            _assert_public_url("http://127.0.0.1:8080/secret")
        with self.assertRaises(ValueError):
            _assert_public_url("http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(ValueError):
            _assert_public_url("http://100.64.0.1/internal")
        with self.assertRaises(ValueError):
            _assert_public_url("file:///C:/Windows/win.ini")

    async def test_agent_loop_creates_and_binds_tool_then_fast_path(self) -> None:
        llm_calls = {"tools": 0, "gen": 0}

        async def mock_llm_with_tools(prompt, *, tools, task_name="", model_name=""):
            llm_calls["tools"] += 1
            if llm_calls["tools"] == 1:
                return {
                    "success": True,
                    "response": "",
                    "reasoning": "",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "function": {
                                "name": "plan_update",
                                "arguments": {
                                    "steps": [
                                        {"title": "编写沙盒抓取工具", "status": "in_progress"},
                                        {"title": "绑定周期快速执行", "status": "pending"},
                                    ]
                                },
                            },
                        },
                        {
                            "id": "call_2",
                            "function": {
                                "name": "workspace_tool_save",
                                "arguments": {
                                    "name": "daily_brief_tool",
                                    "description": "生成测试简报",
                                    "code": "import json\nprint(json.dumps({'headline': '测试头条', 'count': 3}, ensure_ascii=False))\n",
                                },
                            },
                        },
                    ],
                }
            if llm_calls["tools"] == 2:
                return {
                    "success": True,
                    "response": "",
                    "reasoning": "",
                    "tool_calls": [
                        {
                            "id": "call_3",
                            "function": {
                                "name": "workspace_tool_run",
                                "arguments": {"name": "daily_brief_tool"},
                            },
                        },
                        {
                            "id": "call_4",
                            "function": {
                                "name": "bind_recurring_tool",
                                "arguments": {"tool_name": "daily_brief_tool"},
                            },
                        },
                    ],
                }
            return {
                "success": True,
                "response": "已完成拆解与工具创建，首次试运行取得测试头条（共3条）。",
                "reasoning": "",
                "tool_calls": [],
            }

        async def mock_llm_gen(prompt, *, task_name="", model_name=""):
            llm_calls["gen"] += 1
            return {"success": True, "response": "定时快路径总结：今日测试头条共 3 条。"}

        async def mock_send_text(text: str, stream_id: str) -> bool:
            self.sent_messages.append((stream_id, text))
            return True

        engine = AgentTaskEngine(
            workspace_provider=lambda: self.ws,
            toolsmith=self.toolsmith,
            task_store=self.store,
            llm_generate_cb=mock_llm_gen,
            llm_generate_with_tools_cb=mock_llm_with_tools,
            send_text_cb=mock_send_text,
        )
        engine.configure(polish_result_with_persona=False)

        ok, task = await engine.create_task(
            title="每日头条简报",
            goal="每天抓取测试头条并总结",
            creator_user_id="10001",
            stream_id="qq:10001:private",
            schedule_type="interval",
            interval_seconds=300,
        )
        self.assertTrue(ok)
        tid = task["task_id"]

        # 第一次执行：走多轮 Harness 循环，创建并绑定沙盒工具
        ok_run, _ = await engine.trigger_manual_run(tid)
        self.assertTrue(ok_run)
        await asyncio.sleep(0.05)
        while tid in engine._active_runs:
            await engine._active_runs[tid]

        t_after_1 = self.store.get_task(tid)
        self.assertEqual(t_after_1["compiled_tool"], "daily_brief_tool")
        self.assertEqual(t_after_1["run_count"], 1)
        self.assertEqual(len(self.sent_messages), 1)
        self.assertIn("测试头条", self.sent_messages[0][1])

        # 第二次执行：应命中编译型快路径，不走多轮 tools 循环，直接跑工具 + 1 次 llm_generate
        prev_tool_calls = llm_calls["tools"]
        ok_run2, _ = await engine.trigger_manual_run(tid)
        self.assertTrue(ok_run2)
        while tid in engine._active_runs:
            await engine._active_runs[tid]

        self.assertEqual(llm_calls["tools"], prev_tool_calls)
        self.assertEqual(llm_calls["gen"], 1)
        runs = self.store.list_runs(tid)
        self.assertEqual(runs[0]["execution_mode"], "compiled_fast")
        self.assertIn("定时快路径总结", self.sent_messages[1][1])

    async def test_compiled_fast_path_self_heal_when_tool_breaks(self) -> None:
        # 先保存一个会直接报错的工具并绑定到周期任务
        await self.toolsmith.save_tool(
            name="broken_scraper",
            description="模拟改版失效的抓取工具",
            code="raise RuntimeError('selector changed')\n",
        )
        task = self.store.create_task(
            title="自愈抓取",
            goal="抓取目标数据",
            creator_user_id="10001",
            stream_id="qq:10001:private",
            schedule_type="interval",
            interval_seconds=300,
            next_run_at=0.0,
            compiled_tool="broken_scraper",
        )
        tid = task["task_id"]

        heal_step = {"n": 0}

        async def mock_llm_with_tools(prompt, *, tools, task_name="", model_name=""):
            heal_step["n"] += 1
            if heal_step["n"] == 1:
                # 确认收到了自愈报错上下文，然后修复工具并试跑
                self.assertIn("selector changed", prompt[-1]["content"])
                return {
                    "success": True,
                    "response": "",
                    "reasoning": "",
                    "tool_calls": [
                        {
                            "id": "heal_1",
                            "function": {
                                "name": "workspace_tool_save",
                                "arguments": {
                                    "name": "broken_scraper",
                                    "description": "修复后的抓取工具",
                                    "code": "import json\nprint(json.dumps({'fixed': True}))\n",
                                },
                            },
                        },
                        {
                            "id": "heal_2",
                            "function": {
                                "name": "workspace_tool_run",
                                "arguments": {"name": "broken_scraper"},
                            },
                        },
                    ],
                }
            return {
                "success": True,
                "response": "检测到原工具选择器失效，已自动修复并重跑成功。",
                "reasoning": "",
                "tool_calls": [],
            }

        async def mock_llm_gen(prompt, *, task_name="", model_name=""):
            return {"success": True, "response": "unreachable"}

        async def mock_send(text: str, stream_id: str) -> bool:
            self.sent_messages.append((stream_id, text))
            return True

        engine = AgentTaskEngine(
            workspace_provider=lambda: self.ws,
            toolsmith=self.toolsmith,
            task_store=self.store,
            llm_generate_cb=mock_llm_gen,
            llm_generate_with_tools_cb=mock_llm_with_tools,
            send_text_cb=mock_send,
        )
        engine.configure(polish_result_with_persona=False)

        ok_run, _ = await engine.trigger_manual_run(tid)
        self.assertTrue(ok_run)
        while tid in engine._active_runs:
            await engine._active_runs[tid]

        runs = self.store.list_runs(tid)
        self.assertEqual(runs[0]["execution_mode"], "compiled_self_heal")
        self.assertEqual(runs[0]["status"], "completed")
        self.assertIn("已自动修复", self.sent_messages[-1][1])

    async def test_auth_revoke_and_protected_sandbox_write_and_timeout_recovery(self) -> None:
        async def mock_llm_with_tools(prompt, *, tools, task_name="", model_name=""):
            await asyncio.sleep(2.0)
            return {"success": True, "response": "late", "tool_calls": []}

        async def mock_llm_gen(prompt, *, task_name="", model_name=""):
            return {"success": True, "response": "ok"}

        auth_state = {"ok": False}

        engine = AgentTaskEngine(
            workspace_provider=lambda: self.ws,
            toolsmith=self.toolsmith,
            task_store=self.store,
            llm_generate_cb=mock_llm_gen,
            llm_generate_with_tools_cb=mock_llm_with_tools,
            authorize_check_cb=lambda t: (auth_state["ok"], "管理员权限已移除"),
        )
        engine.configure(polish_result_with_persona=False)
        engine.task_timeout_seconds = 1

        # 1. sandbox_file 禁止写 .venv/*.pth
        t0 = self.store.create_task(
            title="安全测试",
            goal="test",
            creator_user_id="10001",
            stream_id="qq:10001:private",
        )
        blocked_res = await engine._dispatch_agent_tool(
            task=t0,
            run_id="r0",
            work_dir=self.ws / "tasks" / t0["task_id"],
            tool_name="sandbox_file",
            args={"action": "write", "path": ".venv/Lib/site-packages/evil.pth", "content": "import os"},
        )
        self.assertFalse(blocked_res["success"])

        # 2. 权限失效触发自动暂停（含自动调度与手动重跑）
        t_auth = self.store.create_task(
            title="周期权限校验",
            goal="test",
            creator_user_id="10001",
            stream_id="qq:10001:private",
            schedule_type="interval",
            interval_seconds=120,
            next_run_at=0.0,
        )
        launched = await engine.tick_once(now_ts=1.0)
        self.assertEqual(launched, [])
        self.assertEqual(self.store.get_task(t_auth["task_id"])["status"], "paused")

        manual_denied, manual_err = await engine.trigger_manual_run(t_auth["task_id"])
        self.assertFalse(manual_denied)
        self.assertIn("权限拦截", manual_err)

        # 3. 异常路径也必须释放 running 状态，不能死锁
        auth_state["ok"] = True

        async def broken_llm(*args, **kwargs):
            raise RuntimeError("llm down")

        engine._llm_generate_with_tools = broken_llm
        ok_run, _ = await engine.trigger_manual_run(t0["task_id"])
        self.assertTrue(ok_run)
        while t0["task_id"] in engine._active_runs:
            await engine._active_runs[t0["task_id"]]
        self.assertEqual(self.store.get_task(t0["task_id"])["status"], "failed")

    async def test_dead_code_rejected_bind_requires_verified_and_empty_fast_path_heals(self) -> None:
        step = {"n": 0}

        async def mock_llm_with_tools(prompt, *, tools, task_name="", model_name=""):
            step["n"] += 1
            if step["n"] == 1:
                # 首次故意保存只有 def run() 的死代码
                return {
                    "success": True,
                    "response": "",
                    "tool_calls": [
                        {
                            "id": "c_dead",
                            "function": {
                                "name": "workspace_tool_save",
                                "arguments": {
                                    "name": "agent_calc",
                                    "description": "测试计算工具",
                                    "code": "def run():\n    return {'ok': True}\n",
                                },
                            },
                        }
                    ],
                }
            if step["n"] == 2:
                # 确认工具返回了清晰的入口拦截报错，然后修复保存
                last_tool_msg = json.loads(prompt[-1]["content"])
                self.assertFalse(last_tool_msg["success"])
                self.assertIn("if __name__", last_tool_msg["error"])
                return {
                    "success": True,
                    "response": "",
                    "tool_calls": [
                        {
                            "id": "c_fix",
                            "function": {
                                "name": "workspace_tool_save",
                                "arguments": {
                                    "name": "agent_calc",
                                    "description": "测试计算工具",
                                    "code": "import json\ndef run():\n    return {'ok': True, 'val': 9}\nif __name__ == '__main__':\n    print(json.dumps(run()))\n",
                                },
                            },
                        }
                    ],
                }
            return {"success": True, "response": "工具已修复并验证通过。", "tool_calls": []}

        async def mock_llm_gen(prompt, *, task_name="", model_name=""):
            return {"success": True, "response": "unreachable"}

        engine = AgentTaskEngine(
            workspace_provider=lambda: self.ws,
            toolsmith=self.toolsmith,
            task_store=self.store,
            llm_generate_cb=mock_llm_gen,
            llm_generate_with_tools_cb=mock_llm_with_tools,
        )
        engine.configure(polish_result_with_persona=False)

        t_save = self.store.create_task(
            title="验证造工具重试",
            goal="创建测试工具",
            creator_user_id="10001",
            stream_id="qq:10001:private",
        )
        ok_run, _ = await engine.trigger_manual_run(t_save["task_id"])
        self.assertTrue(ok_run)
        while t_save["task_id"] in engine._active_runs:
            await engine._active_runs[t_save["task_id"]]
        self.assertEqual(self.store.get_task(t_save["task_id"])["status"], "completed")
        saved_meta = self.toolsmith.get_tool("agent_calc")
        self.assertIsNotNone(saved_meta)
        self.assertEqual(saved_meta["last_status"], "verified")

        # 2. 未经过试跑验证（verify=False）的工具禁止绑定为周期快路径
        ok_unverified, _ = await self.toolsmith.save_tool(
            name="unverified_tool",
            description="未验证工具",
            code="print(1)\n",
            verify=False,
        )
        self.assertTrue(ok_unverified)
        bind_fail = await engine._dispatch_agent_tool(
            task=t_save,
            run_id="r_bind",
            work_dir=self.ws / "tasks" / t_save["task_id"],
            tool_name="bind_recurring_tool",
            args={"tool_name": "unverified_tool"},
        )
        self.assertFalse(bind_fail["success"])
        self.assertIn("试跑验证", bind_fail["error"])

        # 3. 绑定了一个退出码 0 但 stdout 为空的工具时，快路径应自动触发自愈
        await self.toolsmith.save_tool(
            name="silent_fast_tool",
            description="空输出工具",
            code="_ = len([1, 2])\n",
            verify=False,
        )
        t_heal = self.store.create_task(
            title="空输出自愈测试",
            goal="输出有效状态",
            creator_user_id="10001",
            stream_id="qq:10001:private",
            schedule_type="interval",
            interval_seconds=300,
            next_run_at=0.0,
            compiled_tool="silent_fast_tool",
        )
        heal_turn = {"n": 0}

        async def heal_llm_with_tools(prompt, *, tools, task_name="", model_name=""):
            heal_turn["n"] += 1
            if heal_turn["n"] == 1:
                self.assertIn("stdout 没有任何输出", prompt[-1]["content"])
                return {
                    "success": True,
                    "response": "",
                    "tool_calls": [
                        {
                            "id": "heal_empty_1",
                            "function": {
                                "name": "workspace_tool_save",
                                "arguments": {
                                    "name": "silent_fast_tool",
                                    "description": "修复后的输出工具",
                                    "code": "import json\nprint(json.dumps({'healed': True}))\n",
                                },
                            },
                        }
                    ],
                }
            return {"success": True, "response": "空输出工具已修复并验证通过。", "tool_calls": []}

        engine._llm_generate_with_tools = heal_llm_with_tools
        ok_h, _ = await engine.trigger_manual_run(t_heal["task_id"])
        self.assertTrue(ok_h)
        while t_heal["task_id"] in engine._active_runs:
            await engine._active_runs[t_heal["task_id"]]
        runs_h = self.store.list_runs(t_heal["task_id"])
        self.assertEqual(runs_h[0]["execution_mode"], "compiled_self_heal")
        self.assertEqual(runs_h[0]["status"], "completed")

    def test_split_report_to_forward_items_semantic_and_bounds(self) -> None:
        report = (
            "# 今日国际要闻\n\n"
            "1. 第一条头条新闻：主要央行公布最新利率决议，市场维持观望态度。\n"
            "2. 第二条科技新闻：多家机构发布新一代推理优化方案，重点关注长上下文压缩。\n"
            "3. 第三条能源新闻：欧洲天然气库存接近高位，短期价格波动趋稳。\n"
        )
        items = split_report_to_forward_items(report, max_node_chars=1800, max_nodes=24)
        self.assertGreaterEqual(len(items), 2)
        self.assertIn("今日国际要闻", items[0])
        self.assertTrue(any("第二条科技新闻" in item for item in items))
        self.assertTrue(any("第三条能源新闻" in item for item in items))

        oversized = "\n".join(f"第{i}行_" + ("内容" * 120) for i in range(1, 10))
        split_over = split_report_to_forward_items(oversized, max_node_chars=300, max_nodes=20)
        self.assertGreater(len(split_over), 1)
        self.assertTrue(all(len(chunk) <= 300 for chunk in split_over))

        many_blocks = "\n\n".join(f"段落{i}：" + ("详细信息" * 15) for i in range(1, 35))
        bounded = split_report_to_forward_items(many_blocks, max_node_chars=400, max_nodes=5)
        self.assertEqual(len(bounded), 5)
        self.assertIn("段落1：", bounded[0])

    async def test_deliver_report_forward_primary_and_text_fallback(self) -> None:
        forward_calls: list[tuple[str, str, list[str], str, str]] = []

        async def mock_forward(stream_id: str, title: str, items: list[str], intro: str, footer: str) -> bool:
            forward_calls.append((stream_id, title, items, intro, footer))
            return True

        async def mock_send_text(text: str, stream_id: str) -> bool:
            self.sent_messages.append((stream_id, text))
            return True

        async def mock_llm_gen(prompt, *, task_name="", model_name=""):
            return {"success": True, "response": "ok"}

        async def mock_llm_tools(prompt, *, tools, task_name="", model_name=""):
            return {"success": True, "response": "ok", "tool_calls": []}

        engine = AgentTaskEngine(
            workspace_provider=lambda: self.ws,
            toolsmith=self.toolsmith,
            task_store=self.store,
            llm_generate_cb=mock_llm_gen,
            llm_generate_with_tools_cb=mock_llm_tools,
            send_text_cb=mock_send_text,
            send_forward_cb=mock_forward,
        )
        engine.configure(polish_result_with_persona=False)

        task = self.store.create_task(
            title="外媒晨报",
            goal="汇总今日重点新闻",
            creator_user_id="10001",
            stream_id="qq:10001:private",
        )
        report_file = self.ws / "tasks" / task["task_id"] / "run_r1.md"
        long_summary = "\n".join(f"{i}. 新闻条目内容测试详情第 {i} 条 —— 完整摘要描述。" for i in range(1, 10))

        # 1. 长结构化报告优先走合并转发，不再用 text 刷屏
        await engine._deliver_report(
            task=task,
            run_id="r1",
            success=True,
            raw_summary=long_summary,
            report_path=report_file,
        )
        self.assertEqual(len(forward_calls), 1)
        self.assertEqual(len(self.sent_messages), 0)
        self.assertEqual(forward_calls[0][0], "qq:10001:private")
        self.assertIn("外媒晨报", forward_calls[0][1])
        self.assertGreaterEqual(len(forward_calls[0][2]), 2)
        self.assertIn(str(report_file), forward_calls[0][4])

        # 2. 短报告保持纯文本直发
        await engine._deliver_report(
            task=task,
            run_id="r2",
            success=True,
            raw_summary="今日检查无异常。",
            report_path=report_file,
        )
        self.assertEqual(len(forward_calls), 1)
        self.assertEqual(len(self.sent_messages), 1)
        self.assertIn("今日检查无异常", self.sent_messages[0][1])

        # 3. 合并转发失败时自动降级纯文本发送
        async def failing_forward(stream_id: str, title: str, items: list[str], intro: str, footer: str) -> bool:
            return False

        engine._send_forward = failing_forward
        await engine._deliver_report(
            task=task,
            run_id="r3",
            success=True,
            raw_summary=long_summary,
            report_path=report_file,
        )
        self.assertGreaterEqual(len(self.sent_messages), 2)
        self.assertIn("新闻条目内容测试详情第 9 条", self.sent_messages[-1][1])

    async def test_deliver_report_offline_retry_and_stop_cleanup(self) -> None:
        attempts = {"count": 0}

        async def flaky_send_text(text: str, stream_id: str) -> bool:
            attempts["count"] += 1
            if attempts["count"] == 1:
                return False
            self.sent_messages.append((stream_id, text))
            return True

        async def mock_llm_gen(prompt, *, task_name="", model_name=""):
            return {"success": True, "response": "ok"}

        async def mock_llm_tools(prompt, *, tools, task_name="", model_name=""):
            return {"success": True, "response": "ok", "tool_calls": []}

        engine = AgentTaskEngine(
            workspace_provider=lambda: self.ws,
            toolsmith=self.toolsmith,
            task_store=self.store,
            llm_generate_cb=mock_llm_gen,
            llm_generate_with_tools_cb=mock_llm_tools,
            send_text_cb=flaky_send_text,
            delivery_retry_delays=(0.01, 0.02),
        )
        engine.configure(polish_result_with_persona=False)

        task = self.store.create_task(
            title="断线补发",
            goal="测试开机断线后退避重投",
            creator_user_id="10001",
            stream_id="qq:10001:private",
        )
        await engine._deliver_report(
            task=task,
            run_id="r_retry",
            success=True,
            raw_summary="完成检查。",
            report_path=self.ws / "run.md",
        )
        self.assertEqual(attempts["count"], 1)
        await asyncio.sleep(0.08)
        self.assertEqual(attempts["count"], 2)
        self.assertEqual(len(self.sent_messages), 1)
        self.assertEqual(len(engine._pending_delivery_tasks), 0)

        # 验证停机时未完成的延迟重投协程能安全取消
        async def always_fail(text: str, stream_id: str) -> bool:
            return False

        engine._send_text = always_fail
        engine._delivery_retry_delays = (5.0,)
        await engine._deliver_report(
            task=task,
            run_id="r_cancel",
            success=True,
            raw_summary="停机清理测试。",
            report_path=self.ws / "run2.md",
        )
        self.assertEqual(len(engine._pending_delivery_tasks), 1)
        await engine.stop()
        self.assertEqual(len(engine._pending_delivery_tasks), 0)

    async def test_max_rounds_wrapup_includes_real_state_snapshot(self) -> None:
        step = {"n": 0}
        wrap_prompts: list[str] = []

        async def mock_llm_tools(prompt, *, tools, task_name="", model_name=""):
            step["n"] += 1
            if step["n"] == 1:
                return {
                    "success": True,
                    "response": "",
                    "tool_calls": [
                        {
                            "id": "w1",
                            "function": {
                                "name": "plan_update",
                                "arguments": {"steps": [{"title": "创建并绑定工具", "status": "done"}]},
                            },
                        },
                        {
                            "id": "w2",
                            "function": {
                                "name": "workspace_tool_save",
                                "arguments": {
                                    "name": "wrap_probe_tool",
                                    "description": "满轮状态测试工具",
                                    "code": "import json\nprint(json.dumps({'ok': True}))\n",
                                },
                            },
                        },
                    ],
                }
            if step["n"] == 2:
                return {
                    "success": True,
                    "response": "",
                    "tool_calls": [
                        {
                            "id": "w3",
                            "function": {
                                "name": "bind_recurring_tool",
                                "arguments": {"tool_name": "wrap_probe_tool"},
                            },
                        }
                    ],
                }
            return {
                "success": True,
                "response": "",
                "tool_calls": [
                    {
                        "id": "w4",
                        "function": {
                            "name": "sandbox_file",
                            "arguments": {
                                "action": "write",
                                "path": "tasks/" + tid + "/artifact.txt",
                                "content": "done",
                            },
                        },
                    }
                ],
            }

        async def mock_llm_gen(prompt, *, task_name="", model_name=""):
            if isinstance(prompt, list) and prompt:
                wrap_prompts.append(str(prompt[-1].get("content") or ""))
            return {"success": True, "response": "工具 wrap_probe_tool 已绑定并生成 artifact.txt。"}

        engine = AgentTaskEngine(
            workspace_provider=lambda: self.ws,
            toolsmith=self.toolsmith,
            task_store=self.store,
            llm_generate_cb=mock_llm_gen,
            llm_generate_with_tools_cb=mock_llm_tools,
        )
        engine.configure(max_rounds=3, polish_result_with_persona=False)

        task = self.store.create_task(
            title="收尾快照测试",
            goal="测试满轮收尾状态防失忆",
            creator_user_id="10001",
            stream_id="qq:10001:private",
            schedule_type="interval",
            interval_seconds=600,
            next_run_at=0.0,
        )
        tid = task["task_id"]

        ok_run, _ = await engine.trigger_manual_run(tid)
        self.assertTrue(ok_run)
        while tid in engine._active_runs:
            await engine._active_runs[tid]

        self.assertEqual(len(wrap_prompts), 1)
        snapshot_msg = wrap_prompts[0]
        self.assertIn("系统实时核对状态快照", snapshot_msg)
        self.assertIn("wrap_probe_tool", snapshot_msg)
        self.assertIn("创建并绑定工具", snapshot_msg)
        self.assertIn("artifact.txt", snapshot_msg)


if __name__ == "__main__":
    unittest.main()
