# -*- coding: utf-8 -*-
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from core.cron_expr import next_cron_time, parse_duration_seconds, parse_schedule_spec, validate_cron


class TestCronExpr(unittest.TestCase):
    def test_validate_cron_standard_and_aliases(self) -> None:
        ok, expr = validate_cron("0 9 * * 1-5")
        self.assertTrue(ok)
        self.assertEqual(expr, "0 9 * * 1-5")

        ok_daily, expr_daily = validate_cron("@daily")
        self.assertTrue(ok_daily)
        self.assertEqual(expr_daily, "0 0 * * *")

        ok_named, _ = validate_cron("30 14 1 JAN-MAR MON,FRI")
        self.assertTrue(ok_named)

        ok_5_7, _ = validate_cron("0 9 * * 5-7")
        self.assertTrue(ok_5_7)

    def test_validate_cron_invalid(self) -> None:
        self.assertFalse(validate_cron("")[0])
        self.assertFalse(validate_cron("* * *")[0])
        self.assertFalse(validate_cron("65 * * * *")[0])
        self.assertFalse(validate_cron("0 0 31 2 *")[0])
        self.assertFalse(validate_cron("*/0 * * * *")[0])
        self.assertFalse(validate_cron("0 9 * * 7-5")[0])

    def test_next_cron_time(self) -> None:
        base = datetime(2026, 11, 29, 8, 50, 30, tzinfo=timezone.utc)
        nxt = next_cron_time("0 9 * * *", after_dt=base)
        self.assertEqual(nxt, datetime(2026, 11, 29, 9, 0, 0, tzinfo=timezone.utc))

        nxt2 = next_cron_time("*/15 * * * *", after_dt=datetime(2026, 11, 29, 9, 0, 0, tzinfo=timezone.utc))
        self.assertEqual(nxt2, datetime(2026, 11, 29, 9, 15, 0, tzinfo=timezone.utc))

    def test_parse_duration_and_schedule_spec(self) -> None:
        self.assertEqual(parse_duration_seconds("10m"), 600)
        self.assertEqual(parse_duration_seconds("2h"), 7200)
        self.assertEqual(parse_duration_seconds("1d"), 86400)
        self.assertIsNone(parse_duration_seconds("-5m"))

        now = 1_700_000_000.0
        ok, spec = parse_schedule_spec("interval", interval_seconds=120, now_ts=now)
        self.assertTrue(ok)
        self.assertEqual(spec["next_run_at"], now + 120)

        ok_bad, _ = parse_schedule_spec("interval", interval_seconds=10, now_ts=now)
        self.assertFalse(ok_bad)

        ok_once, once_spec = parse_schedule_spec("once", delay_seconds=300, now_ts=now)
        self.assertTrue(ok_once)
        self.assertEqual(once_spec["next_run_at"], now + 300)

        ok_huge, _ = parse_schedule_spec("once", delay_seconds=10**12, now_ts=now)
        self.assertFalse(ok_huge)


if __name__ == "__main__":
    unittest.main()
