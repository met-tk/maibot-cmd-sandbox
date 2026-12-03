# -*- coding: utf-8 -*-
"""零依赖 5 字段 Cron 表达式与多类型调度时间解析器。"""

from __future__ import annotations

import calendar
import re
from datetime import datetime, timedelta
from typing import Any


_CRON_ALIASES: dict[str, str] = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}

_MONTH_NAMES: dict[str, int] = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}

_DOW_NAMES: dict[str, int] = {
    "sun": 0,
    "mon": 1,
    "tue": 2,
    "wed": 3,
    "thu": 4,
    "fri": 5,
    "sat": 6,
}

_DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhdSMHD]?)\s*$")


def _replace_names(token: str, name_map: dict[str, int]) -> str:
    result = token.lower()
    for name, val in name_map.items():
        result = re.sub(rf"\b{name}\b", str(val), result)
    return result


def _parse_cron_field(
    field_str: str,
    min_val: int,
    max_val: int,
    name_map: dict[str, int] | None = None,
    is_dow: bool = False,
) -> tuple[bool, set[int] | str, bool]:
    """解析单个 Cron 字段，返回 (ok, values_or_error, is_wildcard)。"""
    raw = str(field_str or "").strip()
    if not raw:
        return False, "字段不能为空", False

    is_wildcard = raw == "*"
    if name_map:
        raw = _replace_names(raw, name_map)

    values: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            return False, f"非法空分段: {field_str}", False

        if "/" in part:
            pieces = part.split("/")
            if len(pieces) != 2 or not pieces[1].isdigit():
                return False, f"步长格式错误: {part}", False
            step = int(pieces[1])
            if step <= 0:
                return False, f"步长必须大于 0: {part}", False
            base = pieces[0].strip()
        else:
            step = 1
            base = part

        if base == "*":
            start, end = min_val, max_val
        elif "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                return False, f"范围格式错误: {part}", False
            start, end = int(bounds[0]), int(bounds[1])
            max_allowed = 7 if is_dow else max_val
            if start < min_val or end > max_allowed:
                return False, f"范围越界 ({min_val}-{max_val}): {part}", False
            if is_dow and start == 7 and end == 7:
                start = end = 0
            if start > end:
                return False, f"范围起止顺序错误 ({start}>{end}): {part}", False
        else:
            if not base.isdigit():
                return False, f"非法数值: {part}", False
            val = int(base)
            if is_dow and val == 7:
                val = 0
            if val < min_val or val > max_val:
                return False, f"数值越界 ({min_val}-{max_val}): {part}", False
            start = end = val

        for num in range(start, end + 1, step):
            values.add(0 if (is_dow and num == 7) else num)

    if not values:
        return False, f"字段未匹配到任何有效数值: {field_str}", False
    return True, values, is_wildcard


def _compile_cron(expr: str) -> tuple[bool, dict[str, Any] | str]:
    raw = str(expr or "").strip()
    if not raw:
        return False, "Cron 表达式不能为空"
    normalized = _CRON_ALIASES.get(raw.lower(), raw)
    parts = normalized.split()
    if len(parts) != 5:
        return False, f"Cron 表达式必须包含 5 个字段（分 时 日 月 周），当前收到 {len(parts)} 个: {raw}"

    ok_min, minutes, _ = _parse_cron_field(parts[0], 0, 59)
    if not ok_min:
        return False, f"分钟字段错误: {minutes}"

    ok_hr, hours, _ = _parse_cron_field(parts[1], 0, 23)
    if not ok_hr:
        return False, f"小时字段错误: {hours}"

    ok_dom, doms, dom_wild = _parse_cron_field(parts[2], 1, 31)
    if not ok_dom:
        return False, f"日期字段错误: {doms}"

    ok_mon, months, _ = _parse_cron_field(parts[3], 1, 12, name_map=_MONTH_NAMES)
    if not ok_mon:
        return False, f"月份字段错误: {months}"

    ok_dow, dows, dow_wild = _parse_cron_field(parts[4], 0, 6, name_map=_DOW_NAMES, is_dow=True)
    if not ok_dow:
        return False, f"星期字段错误: {dows}"

    # 检查是否存在逻辑上永不匹配的月份/日期组合（仅当星期为通配符且日期固定时）
    assert isinstance(doms, set) and isinstance(months, set)
    if dow_wild:
        max_days_map = {1: 31, 2: 29, 3: 31, 4: 30, 5: 31, 6: 30, 7: 31, 8: 31, 9: 30, 10: 31, 11: 30, 12: 31}
        if not any(d <= max_days_map[m] for m in months for d in doms):
            return False, f"月份与日期组合在日历上永远不会发生: {raw}"

    return True, {
        "expr": normalized,
        "minutes": sorted(minutes),  # type: ignore[arg-type]
        "hours": sorted(hours),  # type: ignore[arg-type]
        "doms": doms,
        "months": sorted(months),  # type: ignore[arg-type]
        "dows": dows,
        "dom_wild": dom_wild,
        "dow_wild": dow_wild,
    }


def validate_cron(expr: str) -> tuple[bool, str]:
    """校验 5 字段 Cron 表达式或预设别名是否合法。"""
    ok, res = _compile_cron(expr)
    if not ok:
        return False, str(res)
    assert isinstance(res, dict)
    return True, str(res["expr"])


def _day_matches(spec: dict[str, Any], year: int, month: int, day: int) -> bool:
    dom_match = day in spec["doms"]
    # Python weekday(): Monday=0 .. Sunday=6; Cron: Sunday=0, Monday=1 .. Saturday=6
    cron_dow = (datetime(year, month, day).weekday() + 1) % 7
    dow_match = cron_dow in spec["dows"]
    if not spec["dom_wild"] and not spec["dow_wild"]:
        return dom_match or dow_match
    return dom_match and dow_match


def next_cron_time(
    expr: str,
    after_dt: datetime | None = None,
    max_search_days: int = 366 * 4,
) -> datetime:
    """计算严格晚于 after_dt 的下一次 Cron 触发时间（按月/日/时/分跳跃推进）。"""
    ok, spec = _compile_cron(expr)
    if not ok or not isinstance(spec, dict):
        raise ValueError(str(spec))

    base = after_dt or datetime.now().astimezone()
    candidate = base.replace(second=0, microsecond=0) + timedelta(minutes=1)
    deadline = base + timedelta(days=max_search_days)

    minutes: list[int] = spec["minutes"]
    hours: list[int] = spec["hours"]
    months: list[int] = spec["months"]

    while candidate <= deadline:
        if candidate.month not in months:
            next_months = [m for m in months if m > candidate.month]
            if next_months:
                candidate = candidate.replace(month=next_months[0], day=1, hour=0, minute=0)
            else:
                candidate = candidate.replace(year=candidate.year + 1, month=months[0], day=1, hour=0, minute=0)
            continue

        days_in_month = calendar.monthrange(candidate.year, candidate.month)[1]
        if candidate.day > days_in_month or not _day_matches(spec, candidate.year, candidate.month, candidate.day):
            candidate = (candidate.replace(hour=0, minute=0) + timedelta(days=1))
            continue

        if candidate.hour not in hours:
            next_hours = [h for h in hours if h > candidate.hour]
            if next_hours:
                candidate = candidate.replace(hour=next_hours[0], minute=minutes[0])
            else:
                candidate = candidate.replace(hour=0, minute=0) + timedelta(days=1)
            continue

        if candidate.minute not in minutes:
            next_mins = [m for m in minutes if m > candidate.minute]
            if next_mins:
                candidate = candidate.replace(minute=next_mins[0])
            else:
                next_hours = [h for h in hours if h > candidate.hour]
                if next_hours:
                    candidate = candidate.replace(hour=next_hours[0], minute=minutes[0])
                else:
                    candidate = candidate.replace(hour=0, minute=0) + timedelta(days=1)
            continue

        return candidate

    raise ValueError(f"在未来 {max_search_days} 天内未找到匹配的 Cron 触发时间: {expr}")


def parse_duration_seconds(raw: str | int | float | None) -> int | None:
    """解析时长字符串（如 '30s', '10m', '2h', '1d' 或整数秒）为秒数。"""
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        val = int(raw)
        return val if val > 0 else None
    text = str(raw).strip()
    if not text:
        return None
    match = _DURATION_RE.match(text)
    if not match:
        return None
    num = float(match.group(1))
    unit = (match.group(2) or "s").lower()
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    seconds = int(round(num * mult))
    return seconds if seconds > 0 else None


def parse_schedule_spec(
    schedule_type: str,
    cron_expr: str = "",
    interval_seconds: int = 0,
    run_at: str = "",
    delay_seconds: int = 0,
    now_ts: float | None = None,
) -> tuple[bool, dict[str, Any] | str]:
    """统一校验调度参数并计算首次 next_run_at 时间戳。"""
    stype = str(schedule_type or "immediate").strip().lower()
    now_val = float(now_ts) if now_ts is not None else datetime.now().astimezone().timestamp()
    now_dt = datetime.fromtimestamp(now_val).astimezone()

    if stype in ("immediate", "now", "即时", "立即"):
        return True, {
            "schedule_type": "immediate",
            "cron_expr": "",
            "interval_seconds": 0,
            "run_at": None,
            "next_run_at": now_val,
        }

    if stype in ("once", "delay", "单次", "定时"):
        target_ts: float | None = None
        try:
            delay_val = int(delay_seconds or 0)
        except (TypeError, ValueError):
            return False, "delay_seconds 必须为整数秒。"
        max_future = 365 * 86400
        run_at_str = str(run_at or "").strip()
        if delay_val > 0:
            if delay_val > max_future:
                return False, "单次延时任务的最大延时不能超过 365 天。"
            target_ts = now_val + max(1, delay_val)
        elif run_at_str:
            parsed_dur = parse_duration_seconds(run_at_str)
            if parsed_dur is not None:
                if parsed_dur > max_future:
                    return False, "单次延时任务的最大延时不能超过 365 天。"
                target_ts = now_val + parsed_dur
            else:
                try:
                    dt = datetime.fromisoformat(run_at_str.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.astimezone()
                    target_ts = dt.timestamp()
                except (ValueError, OSError, OverflowError):
                    return False, f"无法解析单次执行时间 run_at: {run_at_str}（请使用 ISO 时间格式如 2026-11-30T09:00:00 或传入 delay_seconds）"
                if target_ts <= now_val:
                    return False, "单次定时任务的触发时间必须在未来。"
                if target_ts - now_val > max_future:
                    return False, "单次定时任务的触发时间不能超过未来 365 天。"
        else:
            return False, "单次定时任务必须提供 delay_seconds（延时秒数）或 run_at（目标时间）。"

        return True, {
            "schedule_type": "once",
            "cron_expr": "",
            "interval_seconds": 0,
            "run_at": target_ts,
            "next_run_at": target_ts,
        }

    if stype in ("interval", "every", "间隔", "周期"):
        try:
            sec = int(interval_seconds or 0)
        except (TypeError, ValueError):
            return False, "interval_seconds 必须为整数秒。"
        if sec < 60:
            return False, "间隔周期任务的 interval_seconds 最小为 60 秒（防止高频刷屏与资源耗尽）。"
        if sec > 365 * 86400:
            return False, "间隔周期任务的 interval_seconds 不能超过 365 天。"
        return True, {
            "schedule_type": "interval",
            "cron_expr": "",
            "interval_seconds": sec,
            "run_at": None,
            "next_run_at": now_val + sec,
        }

    if stype in ("cron", "crontab"):
        ok, norm_or_err = validate_cron(cron_expr)
        if not ok:
            return False, norm_or_err
        try:
            nxt = next_cron_time(norm_or_err, after_dt=now_dt)
        except ValueError as exc:
            return False, str(exc)
        return True, {
            "schedule_type": "cron",
            "cron_expr": norm_or_err,
            "interval_seconds": 0,
            "run_at": None,
            "next_run_at": nxt.timestamp(),
        }

    return False, f"不支持的调度类型: {schedule_type}（支持 immediate / once / interval / cron）。"
