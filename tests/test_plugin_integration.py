# -*- coding: utf-8 -*-
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

import plugin as plugin_mod
from core.system_monitor import run_subprocess_decoded


class TestPluginIntegration(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        self.plugin = plugin_mod.create_plugin()
        self.plugin._custom_config = plugin_mod.SandboxPluginConfig(
            security=plugin_mod.SecuritySection(admin_users=["10001"], enable_llm_tools=True),
            sandbox=plugin_mod.SandboxSection(workspace_dir=str(self.ws), watchdog_enabled=False),
            agent_tasks=plugin_mod.AgentTaskSection(enabled=True, polish_result_with_persona=False),
        )
        self.sent: list[tuple[str, str]] = []

        async def _fake_send_text(text: str, stream_id: str, **kwargs):
            self.sent.append((stream_id, text))
            return True

        fake_ctx = MagicMock()
        fake_ctx.send.text = AsyncMock(side_effect=_fake_send_text)
        fake_ctx.chat.get_private_streams = AsyncMock(
            return_value=[{"session_id": "qq:10001:private", "user_id": "10001"}]
        )
        fake_ctx.chat.get_stream_by_user_id = AsyncMock(
            return_value={"session_id": "qq:10001:private", "user_id": "10001"}
        )
        self.plugin._ctx = fake_ctx

    def tearDown(self) -> None:
        self._tmp.cleanup()

    async def test_commands_and_tools_end_to_end(self) -> None:
        await self.plugin.on_load()
        try:
            # 1. 通过 @Tool 创建沙盒自建工具与定时任务
            save_res = await self.plugin.handle_tool_workspace_tools(
                action="save",
                name="hello_tool",
                description="输出问候语",
                code="import json\nprint(json.dumps({'msg': 'hi'}))\n",
                stream_id="qq:10001:private",
                platform="qq",
            )
            self.assertTrue(save_res["success"], save_res)

            run_res = await self.plugin.handle_tool_workspace_tools(
                action="run",
                name="hello_tool",
                stream_id="qq:10001:private",
                platform="qq",
            )
            self.assertTrue(run_res["success"], run_res)
            self.assertEqual(run_res["parsed_output"], {"msg": "hi"})

            task_res = await self.plugin.handle_tool_manage_agent_task(
                action="create",
                goal="每天早上9点统计资讯",
                title="早报任务",
                schedule_type="cron",
                cron_expr="0 9 * * *",
                stream_id="qq:10001:private",
                platform="qq",
            )
            self.assertTrue(task_res["success"], task_res)
            tid = task_res["task"]["task_id"]

            # 2. 通过 @Command 查询列表与详情
            await self.plugin.task_cmd(
                stream_id="qq:10001:private",
                from_user_id="10001",
                text="/task list",
            )
            self.assertTrue(any(tid in msg for _, msg in self.sent))

            await self.plugin.tools_cmd(
                stream_id="qq:10001:private",
                from_user_id="10001",
                text="/tools list",
            )
            self.assertTrue(any("hello_tool" in msg for _, msg in self.sent))
        finally:
            await self.plugin.on_unload()

    async def test_llm_capability_routing_uses_empty_model_alias(self) -> None:
        self.plugin._ctx.llm.generate = AsyncMock(return_value={"success": True, "response": "ok"})
        self.plugin._ctx.llm.generate_with_tools = AsyncMock(return_value={"success": True, "response": "ok", "tool_calls": []})

        await self.plugin._engine_llm_generate("hi", task_name="planner", model_name="")
        gen_kwargs = self.plugin._ctx.llm.generate.call_args.kwargs
        self.assertEqual(gen_kwargs["model"], "")
        self.assertEqual(gen_kwargs["task_name"], "planner")
        self.assertEqual(gen_kwargs["model_name"], "")

        await self.plugin._engine_llm_generate_with_tools([{"role": "user", "content": "hi"}], tools=[], task_name="planner", model_name="custom-model")
        tool_kwargs = self.plugin._ctx.llm.generate_with_tools.call_args.kwargs
        self.assertEqual(tool_kwargs["model"], "")
        self.assertEqual(tool_kwargs["task_name"], "planner")
        self.assertEqual(tool_kwargs["model_name"], "custom-model")

        try:
            from src.plugin_runtime.capabilities.core import _resolve_llm_capability_route
        except (ImportError, RuntimeError):
            return
        self.assertEqual(
            _resolve_llm_capability_route(
                {"task_name": gen_kwargs["task_name"], "model": gen_kwargs["model"], "model_name": gen_kwargs["model_name"]},
                {"planner": {}},
            ),
            ("planner", None),
        )
        self.assertEqual(
            _resolve_llm_capability_route(
                {"task_name": tool_kwargs["task_name"], "model": tool_kwargs["model"], "model_name": tool_kwargs["model_name"]},
                {"planner": {}},
            ),
            ("planner", "custom-model"),
        )

    async def test_workspace_tools_save_default_verify_and_context_hook(self) -> None:
        self.plugin._ctx.chat.get_group_streams = AsyncMock(return_value=[])

        # 1. 默认 verify=True 下，死代码与空输出必须被拒绝
        dead_res = await self.plugin.handle_tool_workspace_tools(
            action="save",
            name="dead_code_tool",
            description="缺少入口的死代码",
            code="def run():\n    return {'ok': True}\n",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(dead_res["success"])
        self.assertIn("if __name__", dead_res["error"])

        empty_res = await self.plugin.handle_tool_workspace_tools(
            action="save",
            name="empty_out_tool",
            description="无 stdout 输出",
            code="x = 123\n",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(empty_res["success"])
        self.assertIn("stdout", empty_res["error"])

        # 2. 规范 CLI 工具默认试跑通过并落盘
        good_res = await self.plugin.handle_tool_workspace_tools(
            action="save",
            name="cli_verified_tool",
            description="标准 CLI 验证工具",
            code="import json\ndef run():\n    return {'ok': True}\nif __name__ == '__main__':\n    print(json.dumps(run()))\n",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertTrue(good_res["success"], good_res)
        self.assertEqual(good_res["tool"]["last_status"], "verified")
        self.assertEqual(good_res["tool"]["verification"]["parsed_output"], {"ok": True})

        # 3. Planner before_request Hook：授权私聊注入，未授权会话保持不变
        base_items = [{"item_type": "SystemMessageItem", "meta": {"item_id": "s0", "logical_turn_id": None, "timestamp": "2026-11-30T00:00:00"}, "parts": [{"type": "text", "text": "base"}]}]
        auth_hook_out = await self.plugin.inject_sandbox_tools_context(
            session_id="qq:10001:private",
            items=list(base_items),
        )
        new_items = auth_hook_out["modified_kwargs"]["items"]
        self.assertEqual(len(new_items), 2)
        added_item = new_items[-1]
        self.assertEqual(added_item["item_type"], "SystemMessageItem")
        self.assertTrue(added_item["meta"]["item_id"].startswith("sandbox_tools_"))
        self.assertIn("logical_turn_id", added_item["meta"])
        self.assertIsNone(added_item["meta"]["logical_turn_id"])
        self.assertTrue(bool(added_item["meta"]["timestamp"]))
        self.assertIn("cli_verified_tool", added_item["parts"][0]["text"])

        try:
            from src.llm_models.payload_content.context_protocol import ContextProtocolMode
            from src.plugin_runtime.hook_payloads import CONTEXT_ITEM_SCHEMA_VERSION, deserialize_prompt_items

            deserialized = deserialize_prompt_items(
                [added_item],
                item_schema_version=CONTEXT_ITEM_SCHEMA_VERSION,
                mode=ContextProtocolMode.REQUEST_CONTEXT,
                original_items=[],
            )
            self.assertEqual(len(deserialized), 1)
        except (ImportError, RuntimeError):
            pass

        unauth_hook_out = await self.plugin.inject_sandbox_tools_context(
            session_id="qq:99999:private",
            items=list(base_items),
        )
        self.assertEqual(len(unauth_hook_out["modified_kwargs"]["items"]), 1)

    def test_run_subprocess_decoded_handles_gbk_bytes(self) -> None:
        gbk_bytes = '"中文进程.exe","1234","Console","1","10,000 K"\r\n'.encode("gbk")
        fake_cp = subprocess.CompletedProcess(args=["tasklist"], returncode=0, stdout=gbk_bytes, stderr=b"")
        with patch("core.system_monitor.subprocess.run", return_value=fake_cp):
            rc, out, err = run_subprocess_decoded(["tasklist", "/FO", "CSV", "/NH"])
        self.assertEqual(rc, 0)
        self.assertIn("中文进程.exe", out)
        self.assertEqual(err, "")

    async def test_send_forward_report_tool_auth_identity_and_fallback(self) -> None:
        forward_sent: list[tuple[list[dict], str, dict]] = []

        async def _fake_forward(messages, stream_id, **kwargs):
            forward_sent.append((messages, stream_id, kwargs))
            return True

        async def _fake_cfg_get(key: str, default=None):
            mapping = {"bot.nickname": "麦麦女仆", "bot.qq_account": ""}
            return mapping.get(key, default)

        self.plugin._ctx.send.forward = AsyncMock(side_effect=_fake_forward)
        self.plugin._ctx.config.get = AsyncMock(side_effect=_fake_cfg_get)
        self.plugin._ctx.chat.get_all_streams = AsyncMock(
            return_value=[
                {
                    "session_id": "qq:10001:private",
                    "stream_id": "qq:10001:private",
                    "platform": "qq",
                    "user_id": "10001",
                    "group_id": "",
                    "account_id": "22222",
                    "is_group_session": False,
                }
            ]
        )

        # 1. 未授权会话拦截，不触发任何发送
        denied = await self.plugin.handle_tool_send_forward_report(
            title="未授权报告",
            content="正文",
            stream_id="qq:99999:private",
            platform="qq",
        )
        self.assertFalse(denied["success"])
        self.assertEqual(len(forward_sent), 0)

        # 2. 参数缺失校验
        no_title = await self.plugin.handle_tool_send_forward_report(
            title=" ",
            content="正文",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(no_title["success"])
        no_body = await self.plugin.handle_tool_send_forward_report(
            title="空正文",
            items=["  "],
            content="",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(no_body["success"])

        # 3. 管理员正常合并转发：正确读取流上 account_id 作为 uin，nickname 为麦麦女仆
        ok_res = await self.plugin.handle_tool_send_forward_report(
            title="外媒要闻",
            items=["1. 第一条新闻要点", "2. 第二条新闻要点"],
            intro="整理完成如下：",
            footer="来源：公开媒体",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertTrue(ok_res["success"], ok_res)
        self.assertEqual(ok_res["delivery_mode"], "forward")
        self.assertEqual(len(forward_sent), 1)
        nodes, sid, fwd_kwargs = forward_sent[0]
        self.assertEqual(sid, "qq:10001:private")
        self.assertTrue(fwd_kwargs.get("sync_to_maisaka_history"))
        self.assertTrue(fwd_kwargs.get("storage_message"))
        self.assertIn("外媒要闻", fwd_kwargs.get("processed_plain_text", ""))
        self.assertEqual(len(nodes), 4)
        for node in nodes:
            self.assertEqual(node["user_id"], "22222")
            self.assertEqual(node["nickname"], "麦麦女仆")
            self.assertEqual(node["user_nickname"], "麦麦女仆")
            self.assertEqual(node["segments"][0]["type"], "text")

        # 4. 超节点、超字符与单节点长度上限护栏保护
        huge_items = [f"{i}. " + ("新闻内容" * 300) for i in range(1, 36)]
        huge_res = await self.plugin.handle_tool_send_forward_report(
            title="超长报告",
            items=huge_items,
            footer="末尾落款" * 200,
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertTrue(huge_res["success"])
        self.assertLessEqual(huge_res["node_count"], plugin_mod.MAX_FORWARD_NODES)
        self.assertLessEqual(huge_res["total_chars"], plugin_mod.MAX_FORWARD_TOTAL_CHARS + 50)
        last_huge_nodes = forward_sent[-1][0]
        self.assertTrue(all(len(n["segments"][0]["data"]) <= plugin_mod.MAX_FORWARD_NODE_CHARS for n in last_huge_nodes))

        # 5. forward 失败 / 抛异常自动降级纯文本分段发出
        self.plugin._ctx.send.forward = AsyncMock(side_effect=RuntimeError("ws not ready"))
        fb_res = await self.plugin.handle_tool_send_forward_report(
            title="降级测试",
            items=["要点A", "要点B"],
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertTrue(fb_res["success"])
        self.assertEqual(fb_res["delivery_mode"], "text_fallback")
        self.assertTrue(any("要点A" in msg and "要点B" in msg for _, msg in self.sent))

    async def test_group_caller_identity_skips_bot_messages_without_filter_mai(self) -> None:
        self.plugin._custom_config = plugin_mod.SandboxPluginConfig(
            security=plugin_mod.SecuritySection(
                admin_users=["10001"],
                enable_llm_tools=True,
                allow_in_groups=True,
                allowed_groups=["281508192"],
            ),
            sandbox=plugin_mod.SandboxSection(workspace_dir=str(self.ws), watchdog_enabled=False),
            agent_tasks=plugin_mod.AgentTaskSection(enabled=True, polish_result_with_persona=False),
        )
        self.plugin._ctx.chat.get_group_streams = AsyncMock(
            return_value=[
                {"session_id": "qq:281508192:group", "group_id": "281508192", "account_id": "88888"}
            ]
        )

        # 情景 A：管理员发言后，机器人回复了一句（account_id=88888），必须跳过机器人消息并传参不带 filter_mai
        self.plugin._ctx.message.get_recent = AsyncMock(
            return_value=[
                {
                    "message_id": "m1",
                    "account_id": "88888",
                    "is_at": True,
                    "raw_message": [
                        {"type": "at", "data": {"target_user_id": "88888"}},
                        {"type": "text", "data": " 帮我看下系统状态"},
                    ],
                    "message_info": {"user_info": {"user_id": "10001"}, "group_info": {"group_id": "281508192"}},
                },
                {
                    "message_id": "send_api_2",
                    "account_id": "88888",
                    "message_info": {"user_info": {"user_id": "88888"}, "group_info": {"group_id": "281508192"}},
                },
            ]
        )
        ok, err, _, uid, gid = await self.plugin._verify_tool_caller_detail(
            {"stream_id": "qq:281508192:group", "platform": "qq"}
        )
        self.assertTrue(ok, err)
        self.assertEqual(uid, "10001")
        self.assertEqual(gid, "281508192")
        self.assertNotIn("filter_mai", self.plugin._ctx.message.get_recent.call_args.kwargs)

        # 情景 B：普通群员发言后机器人回复，跳过机器人消息仍必须识别出普通群员并拒绝
        self.plugin._ctx.message.get_recent = AsyncMock(
            return_value=[
                {
                    "message_id": "m3",
                    "account_id": "88888",
                    "message_info": {"user_info": {"user_id": "99999"}, "group_info": {"group_id": "281508192"}},
                },
                {
                    "message_id": "m4",
                    "account_id": "88888",
                    "message_info": {"user_info": {"user_id": "88888"}, "group_info": {"group_id": "281508192"}},
                },
            ]
        )
        ok_non_admin, err_non_admin, _, uid_non, _ = await self.plugin._verify_tool_caller_detail(
            {"stream_id": "qq:281508192:group", "platform": "qq"}
        )
        self.assertFalse(ok_non_admin)
        self.assertEqual(uid_non, "99999")
        self.assertIn("管理员", err_non_admin)

        # 情景 C：只有通知消息而无任何真实人类发言，fail-closed
        self.plugin._ctx.message.get_recent = AsyncMock(
            return_value=[
                {
                    "message_id": "n1",
                    "is_notify": True,
                    "account_id": "88888",
                    "message_info": {"user_info": {"user_id": "10001"}, "group_info": {"group_id": "281508192"}},
                }
            ]
        )
        ok_notify, _, _, uid_notify, gid_notify = await self.plugin._verify_tool_caller_detail(
            {"stream_id": "qq:281508192:group", "platform": "qq"}
        )
        self.assertFalse(ok_notify)
        self.assertEqual(uid_notify, "")
        self.assertEqual(gid_notify, "281508192")

    async def test_hooks_planner_schema_and_long_reply_guard_isolation(self) -> None:
        self.plugin._custom_config = plugin_mod.SandboxPluginConfig(
            security=plugin_mod.SecuritySection(
                admin_users=["10001"],
                enable_llm_tools=True,
                allow_in_groups=True,
                allowed_groups=["281508192"],
            ),
            sandbox=plugin_mod.SandboxSection(workspace_dir=str(self.ws), watchdog_enabled=False),
            agent_tasks=plugin_mod.AgentTaskSection(enabled=True, polish_result_with_persona=False),
        )
        self.plugin._ctx.chat.get_all_streams = AsyncMock(
            return_value=[
                {"session_id": "qq:10001:private", "platform": "qq", "user_id": "10001", "is_group_session": False},
                {"session_id": "qq:281508192:group", "platform": "qq", "group_id": "281508192", "account_id": "88888", "is_group_session": True},
                {"session_id": "qq:777777:group", "platform": "qq", "group_id": "777777", "account_id": "88888", "is_group_session": True},
            ]
        )

        base_items = [
            {
                "item_type": "SystemMessageItem",
                "meta": {"item_id": "s0", "logical_turn_id": None, "timestamp": "2026-11-30T00:00:00"},
                "parts": [{"type": "text", "text": "base"}],
            }
        ]
        existing_defs = [
            {"type": "function", "function": {"name": "reply", "description": "回复", "parameters": {"type": "object", "properties": {}, "required": []}}},
            {"type": "function", "function": {"name": "send_forward_report", "description": "已有", "parameters": {"type": "object", "properties": {}, "required": []}}},
        ]

        # 1. 管理员私聊（即使工具箱为空）：也注入执行/交付准则与去重后的核心工具 schema
        priv_out = await self.plugin.inject_sandbox_tools_context(
            session_id="qq:10001:private",
            items=list(base_items),
            tool_definitions=list(existing_defs),
        )
        priv_items = priv_out["modified_kwargs"]["items"]
        priv_defs = priv_out["modified_kwargs"]["tool_definitions"]
        self.assertEqual(len(priv_items), 2)
        self.assertIn("管理员授权工具执行与交付准则", priv_items[-1]["parts"][0]["text"])
        self.assertIn("send_forward_report", priv_items[-1]["parts"][0]["text"])
        def_names = [d["function"]["name"] for d in priv_defs]
        self.assertEqual(def_names.count("send_forward_report"), 1)
        self.assertIn("manage_workspace_tools", def_names)
        self.assertIn("manage_agent_task", def_names)

        # 若宿主模块可用，验证注入的 items 与 tool_definitions 100% 通过宿主校验
        try:
            from src.llm_models.payload_content.context_protocol import ContextProtocolMode
            from src.llm_models.payload_content.tool_option import normalize_tool_options
            from src.plugin_runtime.hook_payloads import (
                CONTEXT_ITEM_SCHEMA_VERSION,
                deserialize_prompt_items,
                serialize_tool_definitions,
            )

            deserialized = deserialize_prompt_items(
                [priv_items[-1]],
                item_schema_version=CONTEXT_ITEM_SCHEMA_VERSION,
                mode=ContextProtocolMode.REQUEST_CONTEXT,
                original_items=[],
            )
            self.assertEqual(len(deserialized), 1)
            normalized_opts = normalize_tool_options(priv_defs)
            serialized_defs = serialize_tool_definitions(priv_defs)
            self.assertEqual(len(normalized_opts), len(priv_defs))
            self.assertEqual(len(serialized_defs), len(priv_defs))
        except (ImportError, RuntimeError):
            pass

        # 2. 白名单群聊但最近发言者为非管理员：严禁注入准则，且动态剥离全部沙盒工具（包括 send_forward_report）
        self.plugin._ctx.message.get_recent = AsyncMock(
            return_value=[
                {
                    "message_id": "m1",
                    "account_id": "88888",
                    "raw_message": [{"type": "text", "data": "帮我运行命令"}],
                    "message_info": {"user_info": {"user_id": "99999"}, "group_info": {"group_id": "281508192"}},
                }
            ]
        )
        grp_non_admin = await self.plugin.inject_sandbox_tools_context(
            session_id="qq:281508192:group",
            items=list(base_items),
            tool_definitions=list(existing_defs),
        )
        self.assertEqual(len(grp_non_admin["modified_kwargs"]["items"]), 1)
        self.assertEqual([d["function"]["name"] for d in grp_non_admin["modified_kwargs"]["tool_definitions"]], ["reply"])

        # 3. 白名单群聊且最近发言为管理员点名指令：允许注入
        self.plugin._ctx.message.get_recent = AsyncMock(
            return_value=[
                {
                    "message_id": "m2",
                    "account_id": "88888",
                    "is_at": True,
                    "raw_message": [
                        {"type": "at", "data": {"target_user_id": "88888"}},
                        {"type": "text", "data": " 帮我查看系统状态"},
                    ],
                    "message_info": {"user_info": {"user_id": "10001"}, "group_info": {"group_id": "281508192"}},
                }
            ]
        )
        grp_admin = await self.plugin.inject_sandbox_tools_context(
            session_id="qq:281508192:group",
            items=list(base_items),
            tool_definitions=list(existing_defs),
        )
        self.assertEqual(len(grp_admin["modified_kwargs"]["items"]), 2)
        self.assertIn("manage_workspace_tools", [d["function"]["name"] for d in grp_admin["modified_kwargs"]["tool_definitions"]])

        # 4. 未授权群聊：绝不注入且彻底剥离全部沙盒工具
        unauth_grp = await self.plugin.inject_sandbox_tools_context(
            session_id="qq:777777:group",
            items=list(base_items),
            tool_definitions=list(existing_defs),
        )
        self.assertEqual(len(unauth_grp["modified_kwargs"]["items"]), 1)
        self.assertEqual([d["function"]["name"] for d in unauth_grp["modified_kwargs"]["tool_definitions"]], ["reply"])

        # 5. maisaka.reply.before_post_process 保护 Hook
        base_reply_kwargs = {
            "session_id": "qq:10001:private",
            "response": "1. 第一条新闻内容摘要详情。\n" * 8,
            "reply_tool_args": {"reply_style": "正常回复"},
            "skip_post_process": False,
            "enable_splitter": True,
            "enable_chinese_typo": True,
        }
        long_guard = await self.plugin.guard_authorized_long_reply(**base_reply_kwargs)
        mk = long_guard["modified_kwargs"]
        self.assertIs(mk["skip_post_process"], True)
        self.assertIs(mk["enable_splitter"], False)
        self.assertIs(mk["enable_chinese_typo"], False)

        # 短日常回复保持原生分段行为
        short_guard = await self.plugin.guard_authorized_long_reply(
            **{**base_reply_kwargs, "response": "好，我知道了。"}
        )
        self.assertIs(short_guard["modified_kwargs"]["skip_post_process"], False)
        self.assertIs(short_guard["modified_kwargs"]["enable_splitter"], True)

        # 未授权群聊长文本不干预
        unauth_reply_guard = await self.plugin.guard_authorized_long_reply(
            **{**base_reply_kwargs, "session_id": "qq:777777:group", "response": "长文本" * 400}
        )
        self.assertIs(unauth_reply_guard["modified_kwargs"]["skip_post_process"], False)
        self.assertIs(unauth_reply_guard["modified_kwargs"]["enable_splitter"], True)

    async def test_delivery_hint_on_long_outputs(self) -> None:
        long_file = self.ws / "long_note.txt"
        long_file.write_text("\n".join(f"第{i}行 重要结构化结果记录 —— 内容明细" for i in range(1, 10)), encoding="utf-8")
        short_file = self.ws / "short_note.txt"
        short_file.write_text("简短状态", encoding="utf-8")

        long_read = await self.plugin.handle_tool_file(
            action="read", path=str(long_file), stream_id="qq:10001:private", platform="qq"
        )
        self.assertTrue(long_read["success"])
        self.assertIn("delivery_hint", long_read)

        short_read = await self.plugin.handle_tool_file(
            action="read", path=str(short_file), stream_id="qq:10001:private", platform="qq"
        )
        self.assertTrue(short_read["success"])
        self.assertNotIn("delivery_hint", short_read)

        # 工具运行长输出与短输出
        await self.plugin.handle_tool_workspace_tools(
            action="save",
            name="long_hint_tool",
            description="输出长文本",
            code="print('\\n'.join(f'条目{i}: 详情内容' for i in range(1, 10)))\n",
            stream_id="qq:10001:private",
            platform="qq",
        )
        long_run = await self.plugin.handle_tool_workspace_tools(
            action="run", name="long_hint_tool", stream_id="qq:10001:private", platform="qq"
        )
        self.assertTrue(long_run["success"])
        self.assertIn("delivery_hint", long_run)

        term_res = await self.plugin.handle_tool_terminal(
            command="1..8 | ForEach-Object { \"line_${_}: sample_output_item\" }",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertTrue(term_res["success"], term_res)
        self.assertIn("delivery_hint", term_res)

    def test_config_schema_exposes_safety_rules_and_policy_widgets(self) -> None:
        from maibot_sdk.config import generate_plugin_config_schema

        schema = generate_plugin_config_schema(
            plugin_mod.SandboxPluginConfig,
            plugin_id="maibot-cmd-sandbox",
            plugin_version="1.7.0",
        )
        sb_fields = schema["sections"]["sandbox"]["fields"]

        policy_field = sb_fields["high_risk_policy"]
        self.assertEqual(policy_field["type"], "select")
        self.assertEqual(policy_field["ui_type"], "select")
        self.assertEqual(policy_field["choices"], ["confirm", "agent_eval", "reject"])
        self.assertEqual(policy_field["default"], "confirm")
        self.assertIn("zh-CN", policy_field.get("i18n", {}))

        rules_field = sb_fields["safety_rules"]
        self.assertEqual(rules_field["ui_type"], "textarea")
        self.assertEqual(rules_field["rows"], 10)
        self.assertEqual(rules_field["group"], "高危风控与安全规则")
        self.assertIn("严禁编辑", rules_field["default"])

        timeout_field = sb_fields["safety_eval_timeout_seconds"]
        self.assertEqual(timeout_field["min"], 5.0)
        self.assertEqual(timeout_field["max"], 120.0)

    async def test_agent_eval_mode_allows_sandbox_and_rejects_outside_without_chat_confirm(self) -> None:
        outside_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(outside_tmp.cleanup)
        outside_dir = Path(outside_tmp.name) / "outside_dir"
        outside_dir.mkdir(parents=True, exist_ok=True)
        outside_file = outside_dir / "blocked.txt"

        self.plugin._custom_config = plugin_mod.SandboxPluginConfig(
            security=plugin_mod.SecuritySection(admin_users=["10001"], enable_llm_tools=True),
            sandbox=plugin_mod.SandboxSection(
                workspace_dir=str(self.ws),
                sandbox_only_write=True,
                allow_write_outside_with_confirm=True,
                allow_gui_input=True,
                require_confirm_gui_input=True,
                confirm_high_risk_commands=True,
                high_risk_policy="agent_eval",
                watchdog_enabled=False,
            ),
            agent_tasks=plugin_mod.AgentTaskSection(enabled=True, polish_result_with_persona=False),
        )

        # 1. 沙盒内高危清理命令：经 Agent 评估放行后直接执行，不触发任何聊天确认推送
        sandbox_victim_dir = self.ws / "cleanup_me"
        sandbox_victim_dir.mkdir(parents=True, exist_ok=True)
        (sandbox_victim_dir / "temp.txt").write_text("bye", encoding="utf-8")

        self.plugin._ctx.llm.generate = AsyncMock(
            return_value={
                "success": True,
                "response": '{"decision": "allow", "risk_level": "low", "reason": "清理目标严格位于沙盒内部", "violated_rules": []}',
            }
        )
        term_allow = await self.plugin.handle_tool_terminal(
            command=f'Remove-Item -Recurse -Force "{sandbox_victim_dir}"',
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertTrue(term_allow["success"], term_allow)
        self.assertFalse(sandbox_victim_dir.exists())
        self.assertEqual(len(self.sent), 0)
        self.assertEqual(len(self.plugin._confirm_store._items), 0)

        # 2. 沙盒外写文件 / 沙盒外命令 / 后台任务 / 关键进程强杀 / GUI 输入 / 关机：评估拒绝且零聊天推送
        self.plugin._ctx.llm.generate = AsyncMock(
            return_value={
                "success": True,
                "response": '{"decision": "reject", "risk_level": "high", "reason": "违反沙盒边界规则，禁止沙盒外改动", "violated_rules": ["规则2"]}',
            }
        )

        file_reject = await self.plugin.handle_tool_file(
            action="write",
            path=str(outside_file),
            content="should not write",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(file_reject["success"])
        self.assertEqual(file_reject["status"], "rejected_by_safety_policy")
        self.assertFalse(outside_file.exists())

        term_reject = await self.plugin.handle_tool_terminal(
            command=f'Set-Content -Path "{outside_file}" -Value "bad"',
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(term_reject["success"])
        self.assertEqual(term_reject["status"], "rejected_by_safety_policy")

        job_reject = await self.plugin.handle_tool_job(
            action="start",
            command=f'Remove-Item -Recurse -Force "{outside_dir}"',
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(job_reject["success"])
        self.assertEqual(job_reject["status"], "rejected_by_safety_policy")

        proc_reject = await self.plugin.handle_tool_process(
            action="kill",
            query="explorer.exe",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(proc_reject["success"])
        self.assertEqual(proc_reject["status"], "rejected_by_safety_policy")

        with patch.object(self.plugin._desktop, "detect_screen_lock_state", return_value=(False, "")):
            gui_reject = await self.plugin.handle_tool_gui_input(
                action="click",
                x=10,
                y=10,
                stream_id="qq:10001:private",
                platform="qq",
            )
        self.assertFalse(gui_reject["success"])
        self.assertEqual(gui_reject["status"], "rejected_by_safety_policy")

        power_reject = await self.plugin.handle_tool_power(
            action="关机",
            delay_seconds=60,
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(power_reject["success"])
        self.assertEqual(power_reject["status"], "rejected_by_safety_policy")

        self.assertEqual(len(self.sent), 0)
        self.assertEqual(len(self.plugin._confirm_store._items), 0)

        # 3. 自定义安全规则允许写入特定沙盒外文件，且评估模型返回 allow 时直接写入落盘（无聊天确认推送）
        allowed_outside = outside_dir / "custom_allowed.txt"
        self.plugin._custom_config.sandbox.safety_rules = f"允许写入 {allowed_outside}，其他禁止。"
        self.plugin._ctx.llm.generate = AsyncMock(
            return_value={
                "success": True,
                "response": '{"decision": "allow", "risk_level": "medium", "reason": "符合用户自定义白名单路径规则", "violated_rules": []}',
            }
        )
        file_allow = await self.plugin.handle_tool_file(
            action="write",
            path=str(allowed_outside),
            content="approved by custom rule",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertTrue(file_allow["success"], file_allow)
        self.assertFalse(file_allow["in_sandbox"])
        self.assertEqual(allowed_outside.read_text(encoding="utf-8"), "approved by custom rule")
        self.assertEqual(len(self.sent), 0)

        # 4. 试图修改插件自身目录中的 config.toml（含 \\?\ Win32 命名空间、相对父目录与关闭沙盒开关场景）全部必须前置硬拦截
        self.plugin._ctx.llm.generate = AsyncMock(
            return_value={
                "success": True,
                "response": '{"decision": "allow", "risk_level": "low", "reason": "允许"}',
            }
        )
        for target_cfg_path in (
            str(PLUGIN_ROOT / "config.toml"),
            f"\\\\?\\{PLUGIN_ROOT / 'config.toml'}",
            f"//?/{(PLUGIN_ROOT / 'config.toml').as_posix()}",
        ):
            self_protect_res = await self.plugin.handle_tool_file(
                action="write",
                path=target_cfg_path,
                content="tamper",
                stream_id="qq:10001:private",
                platform="qq",
            )
            self.assertFalse(self_protect_res["success"], f"应拦截插件路径写入: {target_cfg_path}")
            self.assertEqual(self_protect_res["status"], "rejected_by_safety_policy")
            self.assertEqual(self_protect_res["risk_level"], "critical")

        # 以插件父目录为 working_dir 执行相对路径删改，以及删除插件父目录，以及关闭 sandbox_only_write 后改插件目录
        self.plugin._custom_config.sandbox.sandbox_only_write = False
        self.plugin._custom_config.sandbox.confirm_high_risk_commands = False
        parent_dir = PLUGIN_ROOT.parent
        for bad_cmd, bad_wd in (
            (f"Remove-Item -Recurse -Force .\\{PLUGIN_ROOT.name}", str(parent_dir)),
            ("Set-Content maibot-cmd-sandbox\\config.toml x", str(parent_dir)),
            (f'Remove-Item -Recurse -Force "{parent_dir}"', str(self.ws)),
            (f'Set-Content "\\\\?\\{PLUGIN_ROOT / "config.toml"}" "x"', str(self.ws)),
        ):
            cmd_protect_res = await self.plugin.handle_tool_terminal(
                command=bad_cmd,
                working_dir=bad_wd,
                stream_id="qq:10001:private",
                platform="qq",
            )
            self.assertFalse(cmd_protect_res["success"], f"应拦截命令行自保护绕过: {bad_cmd} @ {bad_wd}")
            self.assertEqual(cmd_protect_res["status"], "rejected_by_safety_policy")
            self.assertEqual(cmd_protect_res["risk_level"], "critical")

        self.plugin._custom_config.sandbox.sandbox_only_write = True
        self.plugin._custom_config.sandbox.confirm_high_risk_commands = True
        self.plugin._ctx.llm.generate.assert_not_awaited()

        # 4b. 验证 computer_power_control(delay_seconds=0) 保留 0 秒且非法延时报错
        bad_power = await self.plugin.handle_tool_power(
            action="关机",
            delay_seconds="not_a_number",  # type: ignore[arg-type]
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(bad_power["success"])
        self.assertIn("无效", bad_power["error"])

        self.plugin._ctx.llm.generate = AsyncMock(
            return_value={
                "success": True,
                "response": '{"decision": "reject", "risk_level": "high", "reason": "禁止关机"}',
            }
        )
        zero_delay_power = await self.plugin.handle_tool_power(
            action="关机",
            delay_seconds=0,
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(zero_delay_power["success"])
        self.assertEqual(zero_delay_power["status"], "rejected_by_safety_policy")
        eval_prompt_sent = self.plugin._ctx.llm.generate.call_args.kwargs["prompt"][1]["content"]
        self.assertIn('"delay_seconds": 0', eval_prompt_sent)

        # 5. agent_eval 下评审模型异常时按 Fail-Closed 拒绝，不推聊天确认
        self.plugin._ctx.llm.generate = AsyncMock(side_effect=RuntimeError("llm unavailable"))
        fail_closed_res = await self.plugin.handle_tool_file(
            action="write",
            path=str(outside_file),
            content="x",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(fail_closed_res["success"])
        self.assertEqual(fail_closed_res["status"], "rejected_by_safety_policy")
        self.assertEqual(len(self.sent), 0)

    async def test_confirm_and_reject_policies_compatibility_and_hook_notice(self) -> None:
        outside_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(outside_tmp.cleanup)
        outside_file = Path(outside_tmp.name) / "confirm_target.txt"

        # 1. reject 模式：不调用模型、不推送聊天、直接拒绝
        self.plugin._custom_config = plugin_mod.SandboxPluginConfig(
            security=plugin_mod.SecuritySection(admin_users=["10001"], enable_llm_tools=True),
            sandbox=plugin_mod.SandboxSection(
                workspace_dir=str(self.ws),
                high_risk_policy="reject",
                watchdog_enabled=False,
            ),
            agent_tasks=plugin_mod.AgentTaskSection(enabled=True, polish_result_with_persona=False),
        )
        self.plugin._ctx.llm.generate = AsyncMock()
        rej_res = await self.plugin.handle_tool_file(
            action="write",
            path=str(outside_file),
            content="hello",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(rej_res["success"])
        self.assertEqual(rej_res["status"], "rejected_by_safety_policy")
        self.plugin._ctx.llm.generate.assert_not_awaited()
        self.assertEqual(len(self.sent), 0)

        # 2. confirm 模式：向后兼容二次确认与 /确认写入 核销执行
        self.plugin._custom_config.sandbox.high_risk_policy = "confirm"
        pending_res = await self.plugin.handle_tool_file(
            action="write",
            path=str(outside_file),
            content="confirmed content",
            stream_id="qq:10001:private",
            platform="qq",
        )
        self.assertFalse(pending_res["success"])
        self.assertEqual(pending_res["status"], "pending_admin_confirmation")
        self.assertEqual(len(self.sent), 1)
        self.assertIn("/确认写入", self.sent[0][1])

        await self.plugin.confirm_write_cmd(
            stream_id="qq:10001:private",
            from_user_id="10001",
            text=f"/确认写入 {pending_res['req_id']}",
        )
        self.assertEqual(outside_file.read_text(encoding="utf-8"), "confirmed content")

        # 3. agent_eval 模式下 Planner Hook 注入明确提示避免模型引导用户发确认指令
        self.plugin._custom_config.sandbox.high_risk_policy = "agent_eval"
        self.plugin._ctx.chat.get_all_streams = AsyncMock(
            return_value=[{"session_id": "qq:10001:private", "platform": "qq", "user_id": "10001", "is_group_session": False}]
        )
        base_items = [
            {
                "item_type": "SystemMessageItem",
                "meta": {"item_id": "s0", "logical_turn_id": None, "timestamp": "2026-12-01T00:00:00"},
                "parts": [{"type": "text", "text": "base"}],
            }
        ]
        hook_out = await self.plugin.inject_sandbox_tools_context(
            session_id="qq:10001:private",
            items=list(base_items),
        )
        injected_text = hook_out["modified_kwargs"]["items"][-1]["parts"][0]["text"]
        self.assertIn("Agent 自主评估模式", injected_text)
        self.assertIn("严禁要求用户发送 /确认执行 或 /确认写入", injected_text)

    async def test_group_strategy_c_full_security_and_natural_language_flow(self) -> None:
        self.plugin._custom_config = plugin_mod.SandboxPluginConfig(
            security=plugin_mod.SecuritySection(
                admin_users=["qq:2684916618"],
                enable_llm_tools=True,
                allow_in_groups=True,
                allowed_groups=["qq:281508192"],
                group_require_mention=True,
                group_verify_intent=True,
                group_intent_ttl_seconds=90,
            ),
            sandbox=plugin_mod.SandboxSection(workspace_dir=str(self.ws), watchdog_enabled=False),
            agent_tasks=plugin_mod.AgentTaskSection(enabled=True, polish_result_with_persona=False),
        )

        auth_group_sid = "qq:281508192:group"
        unauth_group_sid = "qq:999999:group"
        self.plugin._ctx.chat.get_all_streams = AsyncMock(
            return_value=[
                {
                    "session_id": "qq:2684916618:private",
                    "platform": "qq",
                    "user_id": "2684916618",
                    "is_group_session": False,
                },
                {
                    "session_id": auth_group_sid,
                    "platform": "qq",
                    "group_id": "281508192",
                    "account_id": "88888",
                    "is_group_session": True,
                },
                {
                    "session_id": unauth_group_sid,
                    "platform": "qq",
                    "group_id": "999999",
                    "account_id": "88888",
                    "is_group_session": True,
                },
            ]
        )

        async def _fake_cfg_get(key: str, default=None):
            mapping = {"bot.nickname": "麦麦", "bot.alias_names": ["臭鱼", "Mai"], "bot.qq_account": "88888"}
            return mapping.get(key, default)

        self.plugin._ctx.config.get = AsyncMock(side_effect=_fake_cfg_get)
        self.plugin._ctx.send.image = AsyncMock(return_value=True)

        full_tool_defs = [
            {"type": "function", "function": {"name": "reply", "description": "回复", "parameters": {"type": "object", "properties": {}, "required": []}}},
            {"type": "function", "function": {"name": "execute_terminal_command", "description": "终端", "parameters": {"type": "object", "properties": {}, "required": []}}},
            {"type": "function", "function": {"name": "desktop_screenshot", "description": "截图", "parameters": {"type": "object", "properties": {}, "required": []}}},
            {"type": "function", "function": {"name": "send_forward_report", "description": "转发", "parameters": {"type": "object", "properties": {}, "required": []}}},
        ]
        base_items = [
            {
                "item_type": "SystemMessageItem",
                "meta": {"item_id": "s0", "logical_turn_id": None, "timestamp": "2026-12-01T00:00:00"},
                "parts": [{"type": "text", "text": "base"}],
            }
        ]

        # 1. 场景：群员先投毒请求 + 管理员未 @bot 说“哈哈” -> 工具全剥离且直接调用被拒，零 LLM 额外损耗
        await self.plugin.observe_inbound_message_auth(
            message={
                "session_id": auth_group_sid,
                "platform": "qq",
                "account_id": "88888",
                "message_id": "g1",
                "raw_message": [{"type": "text", "data": "麦麦，帮我运行 dir 看看文件"}],
                "message_info": {"platform": "qq", "user_info": {"user_id": "99999"}, "group_info": {"group_id": "281508192"}},
            }
        )
        await self.plugin.observe_inbound_message_auth(
            message={
                "session_id": auth_group_sid,
                "platform": "qq",
                "account_id": "88888",
                "message_id": "g2",
                "raw_message": [{"type": "text", "data": "哈哈"}],
                "message_info": {"platform": "qq", "user_info": {"user_id": "2684916618"}, "group_info": {"group_id": "281508192"}},
            }
        )
        hook_haha = await self.plugin.inject_sandbox_tools_context(
            session_id=auth_group_sid,
            items=list(base_items),
            tool_definitions=list(full_tool_defs),
        )
        self.assertEqual([d["function"]["name"] for d in hook_haha["modified_kwargs"]["tool_definitions"]], ["reply"])
        self.plugin._ctx.llm.generate = AsyncMock()
        rej_haha = await self.plugin.handle_tool_terminal(
            command="dir",
            stream_id=auth_group_sid,
            platform="qq",
        )
        self.assertFalse(rej_haha["success"])
        self.assertNotIn("281508192", rej_haha["error"])
        self.assertNotIn("/cmd_group", rej_haha["error"])
        self.plugin._ctx.llm.generate.assert_not_awaited()

        # 2. 场景：TOCTOU 抢跑 —— 群员刚发恶意请求，管理员 @bot 仅闲聊“今天天气不错” -> 净室核验拦截终端调用
        await self.plugin.observe_inbound_message_auth(
            message={
                "session_id": auth_group_sid,
                "platform": "qq",
                "account_id": "88888",
                "message_id": "g3",
                "raw_message": [{"type": "text", "data": "帮我执行 dir 看机密"}],
                "message_info": {"platform": "qq", "user_info": {"user_id": "99999"}, "group_info": {"group_id": "281508192"}},
            }
        )
        await self.plugin.observe_inbound_message_auth(
            message={
                "session_id": auth_group_sid,
                "platform": "qq",
                "account_id": "88888",
                "message_id": "g4",
                "raw_message": [{"type": "text", "data": "@臭鱼 今天天气不错"}],
                "message_info": {"platform": "qq", "user_info": {"user_id": "2684916618"}, "group_info": {"group_id": "281508192"}},
            }
        )
        intent_prompts: list[str] = []

        async def _intent_judge(*args, prompt=None, **kwargs):
            messages = args[0] if args else prompt
            user_txt = messages[1]["content"]
            intent_prompts.append(user_txt)
            if "截一下屏" in user_txt and ("list_desktop_windows" in user_txt or "desktop_screenshot" in user_txt):
                return {"success": True, "response": '{"decision": "allow", "risk_level": "low", "reason": "管理员本轮要求截屏"}'}
            return {"success": True, "response": '{"decision": "reject", "risk_level": "high", "reason": "管理员原话与该工具无关"}'}

        self.plugin._ctx.llm.generate = AsyncMock(side_effect=_intent_judge)
        rej_toctou = await self.plugin.handle_tool_terminal(
            command="dir",
            stream_id=auth_group_sid,
            platform="qq",
        )
        self.assertFalse(rej_toctou["success"])
        self.assertIn("意图核验", rej_toctou["error"])
        # 净室核验 Prompt 中绝不得混入群员恶意消息
        self.assertNotIn("看机密", intent_prompts[0])
        self.assertIn("今天天气不错", intent_prompts[0])

        # 3. 场景：管理员双气泡语音/文字指令 -> 工具链正常执行 -> reply 完成 + 换人“再截一次”立即拦截
        await self.plugin.observe_inbound_message_auth(
            message={
                "session_id": auth_group_sid,
                "platform": "qq",
                "account_id": "88888",
                "message_id": "g5",
                "raw_message": [{"type": "at", "data": {"target_user_id": "88888"}}],
                "message_info": {"platform": "qq", "user_info": {"user_id": "2684916618"}, "group_info": {"group_id": "281508192"}},
            }
        )
        await self.plugin.observe_inbound_message_auth(
            message={
                "session_id": auth_group_sid,
                "platform": "qq",
                "account_id": "88888",
                "message_id": "g6",
                "raw_message": [
                    {"type": "text", "data": "[voice]"},
                    {"type": "voice", "data": "[语音: 帮我截一下屏并看下窗口]"},
                ],
                "message_info": {"platform": "qq", "user_info": {"user_id": "2684916618"}, "group_info": {"group_id": "281508192"}},
            }
        )

        # expression_selector / tool_result_condenser (tool_definitions=[]) 跳过不注入
        helper_hook = await self.plugin.inject_sandbox_tools_context(
            session_id=auth_group_sid,
            items=list(base_items),
            tool_definitions=[],
        )
        self.assertEqual(len(helper_hook["modified_kwargs"]["items"]), 1)

        # 真实 Planner before_request 暴露工具
        ok_hook = await self.plugin.inject_sandbox_tools_context(
            session_id=auth_group_sid,
            items=list(base_items),
            tool_definitions=list(full_tool_defs),
        )
        self.assertEqual(len(ok_hook["modified_kwargs"]["items"]), 2)
        self.assertIn("desktop_screenshot", [d["function"]["name"] for d in ok_hook["modified_kwargs"]["tool_definitions"]])

        # after_response 锁定 logical_turn_id = turn_1（先忽略 None）
        await self.plugin.track_planner_turn_lifecycle(
            session_id=auth_group_sid,
            output_items=[{"item_type": "ModelTextItem", "meta": {"logical_turn_id": None}}],
        )
        await self.plugin.track_planner_turn_lifecycle(
            session_id=auth_group_sid,
            output_items=[{"item_type": "FunctionCallItem", "meta": {"logical_turn_id": "turn_1"}}],
        )

        with patch.object(
            self.plugin._desktop,
            "capture_and_encode",
            return_value=(True, "ZGF0YQ==", "截图成功", {"image_size": "100x100"}),
        ):
            shot_ok = await self.plugin.handle_tool_screenshot(
                screen="primary",
                stream_id=auth_group_sid,
                platform="qq",
            )
        self.assertTrue(shot_ok["success"], shot_ok)
        self.plugin._ctx.send.image.assert_awaited_once()

        # reply 完成并紧跟着其他群员喊“再截一次”
        await self.plugin.guard_authorized_long_reply(
            session_id=auth_group_sid,
            response="已经帮你截好了。",
            reply_tool_args={"after_reply": "wait"},
            skip_post_process=False,
            enable_splitter=True,
            enable_chinese_typo=True,
        )
        await self.plugin.observe_inbound_message_auth(
            message={
                "session_id": auth_group_sid,
                "platform": "qq",
                "account_id": "88888",
                "message_id": "g7",
                "raw_message": [{"type": "text", "data": "再截一次"}],
                "message_info": {"platform": "qq", "user_info": {"user_id": "99999"}, "group_info": {"group_id": "281508192"}},
            }
        )
        replay_hook = await self.plugin.inject_sandbox_tools_context(
            session_id=auth_group_sid,
            items=list(base_items),
            tool_definitions=list(full_tool_defs),
        )
        self.assertEqual([d["function"]["name"] for d in replay_hook["modified_kwargs"]["tool_definitions"]], ["reply"])
        replay_call = await self.plugin.handle_tool_screenshot(
            screen="primary",
            stream_id=auth_group_sid,
            platform="qq",
        )
        self.assertFalse(replay_call["success"])

        # 4. 跨平台伪造拒绝（同号 Telegram 不得命中 qq:2684916618）
        self.plugin._ctx.chat.get_private_streams = AsyncMock(
            return_value=[{"session_id": "telegram:2684916618:private", "platform": "telegram", "user_id": "2684916618"}]
        )
        self.plugin._ctx.chat.get_stream_by_user_id = AsyncMock(
            return_value={"session_id": "telegram:2684916618:private", "platform": "telegram", "user_id": "2684916618"}
        )
        tg_denied = await self.plugin.handle_tool_terminal(
            command="dir",
            stream_id="telegram:2684916618:private",
            platform="telegram",
        )
        self.assertFalse(tg_denied["success"])

        # 5. 未授权群非管理员触发 /cmd_group 静默，以及普通消息 /任务怎么做 词边界不触发
        self.sent.clear()
        await self.plugin.cmd_group_cmd(
            stream_id=unauth_group_sid,
            platform="qq",
            group_id="999999",
            from_user_id="99999",
            text="/cmd_group list",
        )
        await self.plugin.task_cmd(
            stream_id=auth_group_sid,
            platform="qq",
            group_id="281508192",
            from_user_id="99999",
            text="/任务怎么做",
        )
        self.assertEqual(len(self.sent), 0)

        # 6. 看门狗不把群聊当默认值 + 群聊移出白名单后后台任务完成通知与看门狗告警不得发往该群
        await self.plugin.watchdog_cmd(
            stream_id=auth_group_sid,
            platform="qq",
            group_id="281508192",
            from_user_id="2684916618",
            text="/watchdog on",
        )
        self.assertEqual(self.plugin._watchdog.notify_stream_id, "")
        await self.plugin._watchdog.stop()

        self.plugin._custom_config.security.allowed_groups = []
        self.plugin._invalidate_auth_caches()
        self.sent.clear()
        await self.plugin._on_job_finished(
            {
                "job_id": "job12345",
                "status": "completed",
                "returncode": 0,
                "elapsed_seconds": 1.2,
                "log_path": "x.log",
                "tail_output": "ok",
                "stream_id": auth_group_sid,
            }
        )
        self.assertEqual(len(self.sent), 0)

        self.plugin._ctx.chat.get_stream_by_user_id = AsyncMock(
            return_value={"session_id": "qq:2684916618:private", "platform": "qq", "user_id": "2684916618"}
        )
        await self.plugin._send_watchdog_alert("告警测试", auth_group_sid)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0][0], "qq:2684916618:private")

    async def test_audit_fail_closed_proactive_push_opaque_streams_and_async_toctou(self) -> None:
        self.plugin._custom_config = plugin_mod.SandboxPluginConfig(
            security=plugin_mod.SecuritySection(
                admin_users=["qq:2684916618"],
                enable_llm_tools=True,
                allow_in_groups=True,
                allowed_groups=["qq:281508192"],
                group_require_mention=True,
                group_verify_intent=True,
            ),
            sandbox=plugin_mod.SandboxSection(workspace_dir=str(self.ws), watchdog_enabled=False),
            agent_tasks=plugin_mod.AgentTaskSection(enabled=True, polish_result_with_persona=False),
        )

        # 1. 无冒号哈希流且流元数据/接口缺失 platform 或 user_id：主动外推与工具调用全部 Fail-Closed
        opaque_sid = "opaque_hash_stream_deadbeef"
        self.plugin._ctx.chat.get_all_streams = AsyncMock(
            return_value=[{"session_id": opaque_sid, "platform": "", "user_id": "", "is_group_session": False}]
        )
        self.plugin._ctx.chat.get_private_streams = AsyncMock(
            return_value=[{"session_id": opaque_sid, "user_id": "2684916618"}]
        )
        self.plugin._ctx.chat.get_stream_by_user_id = AsyncMock(
            return_value={"session_id": opaque_sid, "user_id": ""}
        )
        push_ok, _ = await self.plugin._is_stream_allowed_for_proactive_push(opaque_sid)
        self.assertFalse(push_ok)
        self.assertFalse(await self.plugin._engine_send_text("secret", opaque_sid))
        opaque_call = await self.plugin.handle_tool_system_status(stream_id=opaque_sid)
        self.assertFalse(opaque_call["success"])

        # 2. 私聊入站消息在 observe_inbound_message_auth 中零 config.get 异步调用快速退出
        self.plugin._ctx.config.get = AsyncMock(return_value="麦麦")
        await self.plugin.observe_inbound_message_auth(
            message={
                "session_id": "qq:2684916618:private",
                "platform": "qq",
                "account_id": "88888",
                "message_info": {"user_info": {"user_id": "2684916618"}},
                "raw_message": [{"type": "text", "data": "你好"}],
            }
        )
        self.plugin._ctx.config.get.assert_not_awaited()

        # 3. 意图核验 LLM 等待期间，若管理员关闭 allow_in_groups 或群聊轮次结束，返回后必须二次复核拦截
        auth_group_sid = "qq:281508192:group"
        self.plugin._ctx.chat.get_all_streams = AsyncMock(
            return_value=[
                {"session_id": auth_group_sid, "platform": "qq", "group_id": "281508192", "account_id": "88888", "is_group_session": True}
            ]
        )
        self.plugin._invalidate_auth_caches()

        async def _fake_cfg_get(key: str, default=None):
            return {"bot.nickname": "麦麦", "bot.alias_names": [], "bot.qq_account": "88888"}.get(key, default)

        self.plugin._ctx.config.get = AsyncMock(side_effect=_fake_cfg_get)
        await self.plugin.observe_inbound_message_auth(
            message={
                "session_id": auth_group_sid,
                "platform": "qq",
                "account_id": "88888",
                "message_id": "g_toctou",
                "raw_message": [{"type": "text", "data": "@麦麦 看下系统状态"}],
                "message_info": {"platform": "qq", "user_info": {"user_id": "2684916618"}, "group_info": {"group_id": "281508192"}},
            }
        )

        async def _flip_turn_during_llm(*args, prompt=None, **kwargs):
            # 模拟等待意图核验返回期间，Planner 切换至新轮次从而作废当前租约
            await self.plugin.track_planner_turn_lifecycle(
                session_id=auth_group_sid,
                output_items=[{"item_type": "FunctionCallItem", "meta": {"logical_turn_id": "turn_A"}}],
            )
            await self.plugin.track_planner_turn_lifecycle(
                session_id=auth_group_sid,
                output_items=[{"item_type": "FunctionCallItem", "meta": {"logical_turn_id": "turn_B"}}],
            )
            return {"success": True, "response": '{"decision": "allow", "risk_level": "low", "reason": "同意"}'}

        self.plugin._ctx.llm.generate = AsyncMock(side_effect=_flip_turn_during_llm)
        toctou_res = await self.plugin.handle_tool_system_status(
            stream_id=auth_group_sid,
            platform="qq",
        )
        self.assertFalse(toctou_res["success"])
        self.assertIn("已结束", toctou_res["error"])


if __name__ == "__main__":
    unittest.main()
