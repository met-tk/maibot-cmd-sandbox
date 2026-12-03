# -*- coding: utf-8 -*-
import sys
import tempfile
import time
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from core.task_store import TaskStore


class TestTaskStore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)
        self.store = TaskStore(workspace_provider=lambda: self.ws)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_create_claim_and_recurring_finish(self) -> None:
        now = time.time()
        task = self.store.create_task(
            title="每分钟测试",
            goal="测试周期调度",
            creator_user_id="10001",
            stream_id="qq:10001:private",
            schedule_type="interval",
            interval_seconds=60,
            next_run_at=now - 1,
        )
        tid = task["task_id"]
        claimed = self.store.claim_due_tasks(now_ts=now, limit=5)
        self.assertEqual([t["task_id"] for t in claimed], [tid])
        # 原子认领后第二次不能重复认领
        self.assertEqual(self.store.claim_due_tasks(now_ts=now, limit=5), [])

        self.store.update_plan(tid, [{"title": "第一步", "status": "done"}])
        self.store.bind_compiled_tool(tid, "my_tool", {"a": 1}, "关注增量变化")

        run_id = self.store.create_run(tid, "schedule", "agent_loop")
        res = self.store.finish_run(
            task_id=tid,
            run_id=run_id,
            success=True,
            execution_mode="agent_loop",
            rounds_used=3,
            summary="完成测试",
            max_consecutive_failures=2,
        )
        self.assertFalse(res["auto_paused"])
        updated = self.store.get_task(tid)
        self.assertIsNotNone(updated)
        self.assertEqual(updated["status"], "scheduled")
        self.assertEqual(updated["run_count"], 1)
        self.assertEqual(updated["compiled_tool"], "my_tool")
        self.assertGreater(updated["next_run_at"], now)

    def test_consecutive_failures_auto_pause_and_recovery(self) -> None:
        now = time.time()
        task = self.store.create_task(
            title="失败熔断测试",
            goal="测试失败暂停",
            creator_user_id="10001",
            stream_id="qq:10001:private",
            schedule_type="interval",
            interval_seconds=60,
            next_run_at=now - 1,
        )
        tid = task["task_id"]
        for _ in range(2):
            self.store.try_claim_task(tid)
            rid = self.store.create_run(tid, "manual", "agent_loop")
            fin = self.store.finish_run(
                task_id=tid,
                run_id=rid,
                success=False,
                execution_mode="agent_loop",
                rounds_used=1,
                error="boom",
                max_consecutive_failures=2,
            )
        self.assertTrue(fin["auto_paused"])
        self.assertEqual(self.store.get_task(tid)["status"], "paused")

        # 模拟重启中断恢复
        one_shot = self.store.create_task(
            title="中断恢复",
            goal="test",
            creator_user_id="10001",
            stream_id="qq:10001:private",
            schedule_type="immediate",
            next_run_at=now,
        )
        self.store.try_claim_task(one_shot["task_id"])
        self.store.create_run(one_shot["task_id"], "immediate", "agent_loop")
        recovered = self.store.recover_interrupted_runs()
        self.assertEqual(recovered, 1)
        self.assertEqual(self.store.get_task(one_shot["task_id"])["status"], "failed")


if __name__ == "__main__":
    unittest.main()
