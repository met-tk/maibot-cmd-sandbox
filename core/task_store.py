# -*- coding: utf-8 -*-
"""基于 SQLite 的自主任务与定时调度状态持久化存储模块。"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator

from .cron_expr import next_cron_time


class TaskStore:
    """线程安全的任务与运行记录 SQLite 存储。"""

    def __init__(self, workspace_provider: Callable[[], Path]) -> None:
        self._workspace_provider = workspace_provider
        self._lock = threading.RLock()
        self._initialized_db_path: str = ""

    def db_path(self) -> Path:
        tasks_dir = self._workspace_provider() / "tasks"
        tasks_dir.mkdir(parents=True, exist_ok=True)
        return tasks_dir / "tasks.sqlite3"

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        """获取加锁的 SQLite 连接，退出时提交或回滚并立即关闭连接句柄。"""
        with self._lock:
            path = self.db_path()
            conn = sqlite3.connect(str(path), timeout=15.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA foreign_keys=ON;")
                if str(path) != self._initialized_db_path:
                    self._init_schema(conn)
                    self._initialized_db_path = str(path)
                yield conn
                if conn.in_transaction:
                    conn.commit()
            except Exception:
                if conn.in_transaction:
                    conn.rollback()
                raise
            finally:
                conn.close()

    @staticmethod
    def _init_schema(conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS agent_tasks (
                task_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                goal TEXT NOT NULL,
                creator_user_id TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                group_id TEXT NOT NULL DEFAULT '',
                schedule_type TEXT NOT NULL,
                cron_expr TEXT NOT NULL DEFAULT '',
                interval_seconds INTEGER NOT NULL DEFAULT 0,
                run_at REAL,
                next_run_at REAL,
                status TEXT NOT NULL,
                plan_json TEXT NOT NULL DEFAULT '[]',
                compiled_tool TEXT NOT NULL DEFAULT '',
                compiled_tool_args_json TEXT NOT NULL DEFAULT '{}',
                compiled_report_instruction TEXT NOT NULL DEFAULT '',
                last_run_at REAL,
                last_status TEXT NOT NULL DEFAULT '',
                last_summary TEXT NOT NULL DEFAULT '',
                last_error TEXT NOT NULL DEFAULT '',
                run_count INTEGER NOT NULL DEFAULT 0,
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_agent_tasks_due
                ON agent_tasks (status, next_run_at);

            CREATE TABLE IF NOT EXISTS task_runs (
                run_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                trigger_source TEXT NOT NULL,
                execution_mode TEXT NOT NULL,
                status TEXT NOT NULL,
                rounds_used INTEGER NOT NULL DEFAULT 0,
                summary TEXT NOT NULL DEFAULT '',
                report_path TEXT NOT NULL DEFAULT '',
                error TEXT NOT NULL DEFAULT '',
                started_at REAL NOT NULL,
                finished_at REAL,
                FOREIGN KEY (task_id) REFERENCES agent_tasks(task_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_task_runs_task
                ON task_runs (task_id, started_at DESC);
            """
        )
        conn.commit()

    @staticmethod
    def _row_to_task(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        try:
            item["plan"] = json.loads(item.get("plan_json") or "[]")
        except Exception:
            item["plan"] = []
        try:
            item["compiled_tool_args"] = json.loads(item.get("compiled_tool_args_json") or "{}")
        except Exception:
            item["compiled_tool_args"] = {}
        return item

    def create_task(
        self,
        *,
        title: str,
        goal: str,
        creator_user_id: str,
        stream_id: str,
        group_id: str = "",
        schedule_type: str = "immediate",
        cron_expr: str = "",
        interval_seconds: int = 0,
        run_at: float | None = None,
        next_run_at: float | None = None,
        compiled_tool: str = "",
        compiled_tool_args: dict[str, Any] | None = None,
        compiled_report_instruction: str = "",
    ) -> dict[str, Any]:
        now = time.time()
        task_id = uuid.uuid4().hex[:8]
        clean_title = str(title or "").strip()[:120] or str(goal or "").strip()[:40] or f"任务-{task_id}"
        clean_goal = str(goal or "").strip()
        status = "scheduled"
        effective_next = next_run_at if next_run_at is not None else now

        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO agent_tasks (
                    task_id, title, goal, creator_user_id, stream_id, group_id,
                    schedule_type, cron_expr, interval_seconds, run_at, next_run_at,
                    status, plan_json, compiled_tool, compiled_tool_args_json,
                    compiled_report_instruction, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?)
                """,
                (
                    task_id,
                    clean_title,
                    clean_goal,
                    str(creator_user_id or ""),
                    str(stream_id or ""),
                    str(group_id or ""),
                    str(schedule_type),
                    str(cron_expr or ""),
                    int(interval_seconds or 0),
                    run_at,
                    effective_next,
                    status,
                    str(compiled_tool or ""),
                    json.dumps(compiled_tool_args or {}, ensure_ascii=False),
                    str(compiled_report_instruction or ""),
                    now,
                    now,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM agent_tasks WHERE task_id = ?", (task_id,)).fetchone()
            assert row is not None
            return self._row_to_task(row)

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        clean_id = str(task_id or "").strip()
        if not clean_id:
            return None
        with self._session() as conn:
            row = conn.execute("SELECT * FROM agent_tasks WHERE task_id = ?", (clean_id,)).fetchone()
            return self._row_to_task(row) if row else None

    def list_tasks(
        self,
        *,
        status: str = "",
        stream_id: str = "",
        limit: int = 30,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status and status.strip().lower() != "all":
            clauses.append("status = ?")
            params.append(status.strip().lower())
        if stream_id:
            clauses.append("stream_id = ?")
            params.append(stream_id.strip())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        cap = max(1, min(int(limit), 100))

        with self._session() as conn:
            rows = conn.execute(
                f"SELECT * FROM agent_tasks {where_sql} ORDER BY updated_at DESC LIMIT ?",
                (*params, cap),
            ).fetchall()
            return [self._row_to_task(r) for r in rows]

    def update_task(self, task_id: str, **fields: Any) -> dict[str, Any] | None:
        clean_id = str(task_id or "").strip()
        allowed = {
            "title",
            "goal",
            "stream_id",
            "schedule_type",
            "cron_expr",
            "interval_seconds",
            "run_at",
            "next_run_at",
            "status",
            "plan_json",
            "compiled_tool",
            "compiled_tool_args_json",
            "compiled_report_instruction",
            "consecutive_failures",
            "last_error",
        }
        updates: list[str] = []
        params: list[Any] = []
        for k, v in fields.items():
            if k in allowed:
                updates.append(f"{k} = ?")
                params.append(v)
        if not updates:
            return self.get_task(clean_id)
        updates.append("updated_at = ?")
        params.append(time.time())
        params.append(clean_id)

        with self._session() as conn:
            conn.execute(f"UPDATE agent_tasks SET {', '.join(updates)} WHERE task_id = ?", params)
            conn.commit()
            row = conn.execute("SELECT * FROM agent_tasks WHERE task_id = ?", (clean_id,)).fetchone()
            return self._row_to_task(row) if row else None

    def update_plan(self, task_id: str, steps: list[dict[str, Any]]) -> dict[str, Any] | None:
        return self.update_task(task_id, plan_json=json.dumps(steps, ensure_ascii=False))

    def bind_compiled_tool(
        self,
        task_id: str,
        tool_name: str,
        tool_args: dict[str, Any] | None = None,
        report_instruction: str = "",
    ) -> dict[str, Any] | None:
        return self.update_task(
            task_id,
            compiled_tool=str(tool_name or "").strip(),
            compiled_tool_args_json=json.dumps(tool_args or {}, ensure_ascii=False),
            compiled_report_instruction=str(report_instruction or "").strip(),
        )

    def delete_task(self, task_id: str) -> bool:
        clean_id = str(task_id or "").strip()
        with self._session() as conn:
            cur = conn.execute("DELETE FROM agent_tasks WHERE task_id = ?", (clean_id,))
            conn.commit()
            return cur.rowcount > 0

    def claim_due_tasks(self, now_ts: float | None = None, limit: int = 5) -> list[dict[str, Any]]:
        """原子认领到期可执行的任务并将其状态转为 running。"""
        now = float(now_ts) if now_ts is not None else time.time()
        cap = max(1, int(limit))
        claimed: list[dict[str, Any]] = []
        with self._session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                """
                SELECT * FROM agent_tasks
                WHERE status = 'scheduled' AND next_run_at IS NOT NULL AND next_run_at <= ?
                ORDER BY next_run_at ASC
                LIMIT ?
                """,
                (now, cap),
            ).fetchall()
            for row in rows:
                tid = row["task_id"]
                cur = conn.execute(
                    "UPDATE agent_tasks SET status = 'running', updated_at = ? WHERE task_id = ? AND status = 'scheduled'",
                    (now, tid),
                )
                if cur.rowcount > 0:
                    updated = conn.execute("SELECT * FROM agent_tasks WHERE task_id = ?", (tid,)).fetchone()
                    if updated:
                        claimed.append(self._row_to_task(updated))
            conn.commit()
        return claimed

    def try_claim_task(self, task_id: str) -> tuple[bool, dict[str, Any] | str]:
        """手动立即触发指定任务：若未处于 running 且未被取消，则认领为 running。"""
        clean_id = str(task_id or "").strip()
        now = time.time()
        with self._session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM agent_tasks WHERE task_id = ?", (clean_id,)).fetchone()
            if row is None:
                conn.rollback()
                return False, f"未找到任务 ID: {clean_id}"
            if row["status"] == "running":
                conn.rollback()
                return False, f"任务 [{clean_id}] 当前正在执行中，请勿重复触发。"
            if row["status"] == "cancelled":
                conn.rollback()
                return False, f"任务 [{clean_id}] 已被取消，请先恢复或重新创建。"
            conn.execute(
                "UPDATE agent_tasks SET status = 'running', updated_at = ? WHERE task_id = ?",
                (now, clean_id),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM agent_tasks WHERE task_id = ?", (clean_id,)).fetchone()
            assert updated is not None
            return True, self._row_to_task(updated)

    def create_run(self, task_id: str, trigger_source: str, execution_mode: str) -> str:
        run_id = uuid.uuid4().hex[:10]
        now = time.time()
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO task_runs (run_id, task_id, trigger_source, execution_mode, status, started_at)
                VALUES (?, ?, ?, ?, 'running', ?)
                """,
                (run_id, task_id, trigger_source, execution_mode, now),
            )
            conn.commit()
        return run_id

    def finish_run(
        self,
        *,
        task_id: str,
        run_id: str,
        success: bool,
        execution_mode: str,
        rounds_used: int,
        summary: str = "",
        report_path: str = "",
        error: str = "",
        max_consecutive_failures: int = 5,
    ) -> dict[str, Any]:
        """结束一次运行，落库运行日志并根据调度类型更新任务的下一次状态。"""
        now = time.time()
        now_dt = datetime.fromtimestamp(now).astimezone()
        auto_paused = False

        with self._session() as conn:
            conn.execute(
                """
                UPDATE task_runs
                SET status = ?, execution_mode = ?, rounds_used = ?, summary = ?, report_path = ?, error = ?, finished_at = ?
                WHERE run_id = ?
                """,
                (
                    "completed" if success else "failed",
                    execution_mode,
                    int(rounds_used),
                    str(summary or "")[:4000],
                    str(report_path or ""),
                    str(error or "")[:2000],
                    now,
                    run_id,
                ),
            )

            row = conn.execute("SELECT * FROM agent_tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                conn.commit()
                return {"auto_paused": False, "task": None}

            task = self._row_to_task(row)
            current_status = task["status"]
            stype = task["schedule_type"]
            run_count = int(task.get("run_count", 0)) + 1
            consec_fail = 0 if success else int(task.get("consecutive_failures", 0)) + 1

            # 若任务在执行期间已被用户手工 pause/cancel，保持其外部控制状态
            if current_status in ("paused", "cancelled"):
                new_status = current_status
                next_run_at = None if current_status == "cancelled" else task.get("next_run_at")
            elif stype in ("cron", "interval"):
                if consec_fail >= max(1, int(max_consecutive_failures)):
                    new_status = "paused"
                    next_run_at = None
                    auto_paused = True
                else:
                    new_status = "scheduled"
                    if stype == "cron":
                        try:
                            next_run_at = next_cron_time(task["cron_expr"], after_dt=now_dt).timestamp()
                        except Exception as exc:
                            new_status = "paused"
                            next_run_at = None
                            auto_paused = True
                            error = f"{error}; 计算下次 Cron 失败: {exc}".strip("; ")
                    else:
                        next_run_at = now + max(60, int(task.get("interval_seconds") or 60))
            else:
                new_status = "completed" if success else "failed"
                next_run_at = None

            conn.execute(
                """
                UPDATE agent_tasks
                SET status = ?, next_run_at = ?, last_run_at = ?, last_status = ?,
                    last_summary = ?, last_error = ?, run_count = ?, consecutive_failures = ?, updated_at = ?
                WHERE task_id = ?
                """,
                (
                    new_status,
                    next_run_at,
                    now,
                    "completed" if success else "failed",
                    str(summary or "")[:2000],
                    str(error or "")[:1000],
                    run_count,
                    consec_fail,
                    now,
                    task_id,
                ),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM agent_tasks WHERE task_id = ?", (task_id,)).fetchone()
            return {
                "auto_paused": auto_paused,
                "task": self._row_to_task(updated) if updated else None,
            }

    def list_runs(self, task_id: str, limit: int = 10) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit), 50))
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM task_runs WHERE task_id = ? ORDER BY started_at DESC LIMIT ?",
                (str(task_id or "").strip(), cap),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_run_aborted(
        self,
        task_id: str,
        run_id: str,
        reason: str = "任务被暂停或取消",
        keep_scheduled: bool = False,
    ) -> None:
        """在任务协程被取消时同步收敛运行记录与任务状态，避免数据库卡死在 running。"""
        now = time.time()
        with self._session() as conn:
            if run_id:
                conn.execute(
                    """
                    UPDATE task_runs
                    SET status = 'cancelled', error = ?, finished_at = ?
                    WHERE run_id = ? AND status = 'running'
                    """,
                    (str(reason or "")[:1000], now, run_id),
                )
            row = conn.execute(
                "SELECT status, schedule_type, cron_expr, interval_seconds FROM agent_tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if row and row["status"] == "running":
                if keep_scheduled and row["schedule_type"] in ("cron", "interval"):
                    next_ts = now + max(60, int(row["interval_seconds"] or 60))
                    if row["schedule_type"] == "cron":
                        try:
                            next_ts = next_cron_time(
                                row["cron_expr"],
                                after_dt=datetime.fromtimestamp(now).astimezone(),
                            ).timestamp()
                        except Exception:
                            next_ts = now + 60
                    conn.execute(
                        "UPDATE agent_tasks SET status = 'scheduled', next_run_at = ?, last_error = ?, updated_at = ? WHERE task_id = ?",
                        (next_ts, str(reason or "")[:500], now, task_id),
                    )
                else:
                    new_status = "paused" if row["schedule_type"] in ("cron", "interval") else "cancelled"
                    conn.execute(
                        "UPDATE agent_tasks SET status = ?, next_run_at = NULL, last_error = ?, updated_at = ? WHERE task_id = ?",
                        (new_status, str(reason or "")[:500], now, task_id),
                    )
            conn.commit()

    def recover_interrupted_runs(self) -> int:
        """插件重启恢复：将遗留的 running 状态任务与运行记录安全恢复，避免卡死。"""
        now = time.time()
        recovered = 0
        with self._session() as conn:
            conn.execute(
                """
                UPDATE task_runs
                SET status = 'failed', error = '宿主或插件重启导致任务中断', finished_at = ?
                WHERE status = 'running'
                """,
                (now,),
            )
            rows = conn.execute("SELECT * FROM agent_tasks WHERE status = 'running'").fetchall()
            for row in rows:
                tid = row["task_id"]
                stype = row["schedule_type"]
                if stype in ("cron", "interval"):
                    next_ts = now + max(60, int(row["interval_seconds"] or 60))
                    if stype == "cron":
                        try:
                            next_ts = next_cron_time(
                                row["cron_expr"],
                                after_dt=datetime.fromtimestamp(now).astimezone(),
                            ).timestamp()
                        except Exception:
                            next_ts = now + 60
                    conn.execute(
                        "UPDATE agent_tasks SET status = 'scheduled', next_run_at = ?, last_error = '上次执行因重启中断', updated_at = ? WHERE task_id = ?",
                        (next_ts, now, tid),
                    )
                else:
                    conn.execute(
                        "UPDATE agent_tasks SET status = 'failed', next_run_at = NULL, last_status = 'failed', last_error = '上次执行因重启中断', updated_at = ? WHERE task_id = ?",
                        (now, tid),
                    )
                recovered += 1
            conn.commit()
        return recovered
