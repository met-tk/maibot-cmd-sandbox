# -*- coding: utf-8 -*-
import asyncio
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, Sequence
from uuid import uuid4

from maibot_sdk import Command, Field, HookHandler, MaiBotPlugin, PluginConfigBase, Tool
from maibot_sdk.types import ErrorPolicy, HookMode, HookOrder, ToolParamType, ToolParameterInfo

try:
    from maibot_sdk.components import _COMPONENT_INFO_ATTR, _build_tool_parameters_schema
except ImportError:  # pragma: no cover - 兼容精简版 SDK
    _COMPONENT_INFO_ATTR = "__maibot_component_info__"
    _build_tool_parameters_schema = None

try:
    from .core import (
        DEFAULT_SAFETY_RULES,
        AgentSafetyEvaluator,
        AgentTaskEngine,
        AuditLogger,
        BackgroundJobManager,
        GroupAdminIntentVerifier,
        GroupAdminLease,
        GroupAdminLeaseStore,
        PendingConfirmationStore,
        SandboxToolsmith,
        SystemWatchdog,
        TaskStore,
        Win32DesktopController,
        assess_command_risk,
        assess_process_kill_risk,
        detect_bot_addressed,
        extract_clean_sender_text,
        extract_command_paths,
        extract_msg_ids_and_bot_flag,
        extract_reply_mode_from_output_items,
        find_files,
        format_scoped_id,
        get_hardware_status_summary,
        is_mutating_command,
        is_path_in_sandbox,
        load_local_image_base64,
        match_scoped_identity,
        parse_duration_seconds,
        parse_schedule_spec,
        read_file_lines,
        resolve_safe_path,
        resolve_safety_rules,
        run_subprocess_decoded,
        search_text_in_path,
        split_report_to_forward_items,
        strip_win32_namespace_prefix,
    )
except ImportError:
    _PLUGIN_ROOT = str(Path(__file__).resolve().parent)
    if _PLUGIN_ROOT not in sys.path:
        sys.path.insert(0, _PLUGIN_ROOT)
    from core import (
        DEFAULT_SAFETY_RULES,
        AgentSafetyEvaluator,
        AgentTaskEngine,
        AuditLogger,
        BackgroundJobManager,
        GroupAdminIntentVerifier,
        GroupAdminLease,
        GroupAdminLeaseStore,
        PendingConfirmationStore,
        SandboxToolsmith,
        SystemWatchdog,
        TaskStore,
        Win32DesktopController,
        assess_command_risk,
        assess_process_kill_risk,
        detect_bot_addressed,
        extract_clean_sender_text,
        extract_command_paths,
        extract_msg_ids_and_bot_flag,
        extract_reply_mode_from_output_items,
        find_files,
        format_scoped_id,
        get_hardware_status_summary,
        is_mutating_command,
        is_path_in_sandbox,
        load_local_image_base64,
        match_scoped_identity,
        parse_duration_seconds,
        parse_schedule_spec,
        read_file_lines,
        resolve_safe_path,
        resolve_safety_rules,
        run_subprocess_decoded,
        search_text_in_path,
        split_report_to_forward_items,
        strip_win32_namespace_prefix,
    )


MAX_FORWARD_NODES = 30
MAX_FORWARD_NODE_CHARS = 1800
MAX_FORWARD_TOTAL_CHARS = 24000
LONG_OUTPUT_HINT_CHARS = 350
LONG_OUTPUT_HINT_LINES = 6
_CORE_EXPOSED_TOOL_ATTRS = (
    "handle_tool_send_forward_report",
    "handle_tool_workspace_tools",
    "handle_tool_manage_agent_task",
)
_ALL_SANDBOX_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "list_desktop_windows",
        "desktop_screenshot",
        "control_window",
        "gui_input",
        "get_system_status",
        "manage_file",
        "send_local_image",
        "open_application_or_url",
        "manage_process",
        "execute_terminal_command",
        "manage_job",
        "manage_watchdog",
        "computer_power_control",
        "manage_agent_task",
        "manage_workspace_tools",
        "send_forward_report",
    }
)
_COMMAND_ALIASES: dict[str, tuple[str, ...]] = {
    "cmd_group_cmd": ("/群聊控制", "/cmd_group", "/允许群聊", "/禁用群聊"),
    "screenshot_cmd": ("/截图", "/screen"),
    "confirm_write_cmd": ("/确认写入", "/confirm_write", "/确认执行", "/confirm_exec"),
    "terminal_cmd": ("/cmd", "/terminal"),
    "job_cmd": ("/job", "/后台任务"),
    "watchdog_cmd": ("/watchdog", "/监控"),
    "audit_cmd": ("/audit", "/审计"),
    "power_cmd": ("/关机", "/重启", "/取消关机"),
    "task_cmd": ("/task", "/任务"),
    "tools_cmd": ("/tools", "/工具箱"),
}


# ----------------------------------------------------------------------
# 配置结构定义
# ----------------------------------------------------------------------


class PluginSection(PluginConfigBase):
    """插件启用状态与配置版本元数据。"""

    __ui_label__ = "基础设置"
    __ui_order__ = 0

    enabled: bool = Field(
        default=True,
        description="是否启用沙盒终端与全能系统控制插件",
        json_schema_extra={
            "label": "启用插件",
            "hint": "是否启用沙盒终端与全能系统控制插件。",
        },
    )
    config_version: str = Field(
        default="1.7.0",
        description="配置文件结构版本号",
        json_schema_extra={
            "label": "配置版本",
            "hint": "内部配置文件结构版本号，通常无需手动修改。",
            "hidden": True,
        },
    )


class SecuritySection(PluginConfigBase):
    """配置管理员账号、群聊执行白名单、大模型自然语言工具开关及越权拦截提示。"""

    __ui_label__ = "安全与权限控制"
    __ui_order__ = 1

    admin_users: list[str] = Field(
        default_factory=list,
        description="管理员账号列表，仅允许管理员执行系统控制与终端命令",
        json_schema_extra={
            "label": "管理员账号列表",
            "group": "身份鉴权",
            "placeholder": "例如 123456789 或 qq:123456789",
            "hint": "允许调用本插件所有命令与工具的管理员账号。支持填纯账号（如 123456789）或带平台前缀（如 qq:123456789）。",
        },
    )
    unauthorized_message: str = Field(
        default="权限不足：该系统控制与截图命令仅允许管理员执行。",
        description="非管理员触发命令时的拦截回复（留空则静默不回复）",
        json_schema_extra={
            "label": "非管理员拦截提示",
            "group": "身份鉴权",
            "placeholder": "留空则在拦截时不回复",
            "hint": "当非管理员尝试触发插件命令时的拒绝回复；清空留白则改为静默拦截。",
        },
    )
    enable_llm_tools: bool = Field(
        default=True,
        description="是否允许大模型通过自然语言调用系统控制与终端工具",
        json_schema_extra={
            "label": "启用大模型工具调用",
            "group": "身份鉴权",
            "hint": "开启后，麦麦可通过自然语言自主调用截图、终端执行、文件检索、窗口控制和系统监控等内置工具（仍受管理员权限校验）。",
        },
    )
    allow_in_groups: bool = Field(
        default=False,
        description="是否允许在指定的群聊中执行系统控制与终端命令（总开关）",
        json_schema_extra={
            "label": "允许群聊执行（总开关）",
            "group": "群聊权限",
            "hint": "群聊环境总开关。仅当此项开启且目标群号位于下方白名单内时，管理员才可在该群触发命令与工具。",
        },
    )
    allowed_groups: list[str] = Field(
        default_factory=list,
        description="允许执行系统控制与终端命令的群聊白名单列表（支持纯群号或如 qq:12345678）",
        json_schema_extra={
            "label": "授权群聊白名单",
            "group": "群聊权限",
            "placeholder": "例如 12345678 或 qq:12345678",
            "hint": "允许执行系统控制与终端命令的群聊列表（需同时开启上方群聊总开关）。支持填纯群号或带平台前缀。",
        },
    )
    unauthorized_group_message: str = Field(
        default="未授权群聊：当前群未开启系统命令执行权限，仅在管理员授权的指定群聊或私聊中可用。",
        description="未授权群聊触发命令时的提示回复（留空则静默不回复）",
        json_schema_extra={
            "label": "未授权群聊拦截提示",
            "group": "群聊权限",
            "placeholder": "留空则未授权群聊静默拦截",
            "hint": "在未授权群聊中管理员触发命令时的回复文本（对非管理员在未授权群聊中始终保持静默）。",
        },
    )
    group_require_mention: bool = Field(
        default=True,
        description="群聊自然语言调用系统工具是否要求明确 @机器人、回复机器人或呼唤机器人名字",
        json_schema_extra={
            "label": "群聊自然语言需点名触发",
            "group": "群聊权限",
            "hint": "开启后，管理员在授权群聊中通过自然语言触发系统工具前，必须 @机器人、直接回复机器人消息或在发言中点名机器人昵称/别名。",
        },
    )
    group_verify_intent: bool = Field(
        default=True,
        description="群聊系统工具执行前是否启用独立净室模型核验管理员本轮纯净原话意图",
        json_schema_extra={
            "label": "群聊工具启用意图核验门禁",
            "group": "群聊权限",
            "hint": "开启后，在群聊中实际执行系统工具前，独立评审模型仅审阅管理员本人本轮原话（隔离他人引用与上下文干扰），确认工具与参数确由管理员本人明确要求。",
        },
    )
    group_intent_ttl_seconds: int = Field(
        default=90,
        ge=15,
        le=300,
        description="群聊管理员单轮自然语言授权租约有效期（秒）",
        json_schema_extra={
            "label": "群聊授权租约有效期（秒）",
            "group": "群聊权限",
            "placeholder": "默认 90（范围 15-300）",
            "hint": "管理员在群聊点名或下达指令后，当前轮次授权保持有效的最长秒数（范围 15-300 秒）。",
        },
    )
    group_intent_eval_timeout_seconds: int = Field(
        default=20,
        ge=5,
        le=60,
        description="群聊意图核验单次评审超时秒数（超时按 Fail-Closed 拒绝）",
        json_schema_extra={
            "label": "群聊意图核验超时（秒）",
            "group": "群聊权限",
            "placeholder": "默认 20（范围 5-60）",
            "hint": "独立净室意图核验等待模型返回的最长秒数；超时或评审异常时按安全优先原则拒绝执行。",
        },
    )


class SandboxSection(PluginConfigBase):
    """配置沙盒工作区路径、命令超时与确认门禁、桌面与键鼠权限、图片外发、后台长任务、审计日志及看门狗告警。"""

    __ui_label__ = "沙盒、控制与运维监控"
    __ui_order__ = 2

    workspace_dir: str = Field(
        default="D:\\Agentworkspace",
        description="默认沙盒工作区目录，Agent 在此路径下编写脚本、搭建工具套件与执行命令",
        json_schema_extra={
            "label": "沙盒工作区目录",
            "group": "沙盒与终端限制",
            "placeholder": "例如 D:\\Agentworkspace",
            "hint": "终端命令默认所在的工作目录，也是脚本文件、审计日志与后台任务日志的根目录（不存在时会自动创建）。",
        },
    )
    sandbox_only_write: bool = Field(
        default=True,
        description="写入权限约束：是否默认仅允许在沙盒工作区内进行文件写入",
        json_schema_extra={
            "label": "严格限制沙盒内写入",
            "group": "沙盒与终端限制",
            "hint": "开启后，通过插件写文件或改文件仅允许落在沙盒工作区目录以内，关闭后才允许涉及工作区外部路径。",
        },
    )
    allow_write_outside_with_confirm: bool = Field(
        default=True,
        description="沙盒外写入风控门禁：在沙盒外写入时，是否必须经高危安全门禁校验才允许写入",
        json_schema_extra={
            "label": "沙盒外写入启用高危门禁",
            "group": "沙盒与终端限制",
            "hint": "开启后，针对沙盒工作区以外的文件写入将进入高危风控门禁（按「高危操作处置方式」执行二次确认、Agent 自主安全评估或直接拒绝）；关闭且同时开启纯沙盒写入限制时将直接禁止沙盒外写入。",
        },
    )
    timeout_seconds: int = Field(
        default=30,
        description="终端命令单次执行超时秒数",
        json_schema_extra={
            "label": "单次命令超时（秒）",
            "group": "沙盒与终端限制",
            "placeholder": "默认 30",
            "hint": "同步终端命令单次执行的最长等待秒数，超时将被强行终止；耗时较长的任务建议使用后台任务工具。",
        },
    )
    max_output_chars: int = Field(
        default=2000,
        description="命令输出最大截断字符数",
        json_schema_extra={
            "label": "命令输出最大字符数",
            "group": "沙盒与终端限制",
            "placeholder": "默认 2000",
            "hint": "单次命令回传给聊天的最大字符数上限，超出部分将被截断以防消息刷屏。",
        },
    )
    allow_system_control: bool = Field(
        default=True,
        description="是否允许执行系统电源控制（关机/重启）",
        json_schema_extra={
            "label": "允许系统电源控制",
            "group": "桌面控制与系统电源",
            "hint": "开启后才允许通过指令或大模型工具执行关机、重启等电源控制操作。",
        },
    )
    shutdown_delay_seconds: int = Field(
        default=60,
        description="关机/重启默认延时秒数",
        json_schema_extra={
            "label": "关机/重启延时（秒）",
            "group": "桌面控制与系统电源",
            "placeholder": "默认 60",
            "hint": "触发关机或重启时的默认倒计时秒数，用于预留取消与保存工作现场的缓冲时间。",
        },
    )
    allow_window_control: bool = Field(
        default=True,
        description="是否允许控制桌面窗口状态（恢复、最小化、最大化、置前、移动缩放、温和关闭）",
        json_schema_extra={
            "label": "允许桌面窗口控制",
            "group": "桌面控制与系统电源",
            "hint": "开启后允许枚举桌面窗口，并执行还原、最小化、最大化、置前、移动缩放及温和关闭窗口等操作。",
        },
    )
    allow_gui_input: bool = Field(
        default=False,
        description="是否允许受控 GUI 键鼠交互（高敏感能力，默认关闭）",
        json_schema_extra={
            "label": "允许模拟键鼠交互（高危）",
            "group": "桌面控制与系统电源",
            "hint": "高敏感能力开关，默认关闭。开启后才允许向目标窗口或桌面发送鼠标点击、移动或键盘按键操作。",
        },
    )
    require_confirm_gui_input: bool = Field(
        default=True,
        description="开启 GUI 键鼠交互后，每次键鼠动作是否需要经过高危风控门禁校验",
        json_schema_extra={
            "label": "键鼠交互启用高危门禁",
            "group": "桌面控制与系统电源",
            "hint": "开启模拟键鼠交互后，每次动作是否必须经过高危风控门禁校验（按「高危操作处置方式」执行二次确认、Agent 自主评估或直接拒绝）。",
        },
    )
    confirm_high_risk_commands: bool = Field(
        default=True,
        description="命中高危特征的终端命令、后台任务与关键进程终止是否启用高危风控门禁",
        json_schema_extra={
            "label": "启用高危操作安全门禁",
            "group": "高危风控与安全规则",
            "hint": "开启后，命中危险特征的终端命令、关键系统进程终止及高危后台任务会进入高危门禁（具体按下方「高危操作处置方式」处理）。",
        },
    )
    high_risk_policy: Literal["confirm", "agent_eval", "reject"] = Field(
        default="confirm",
        description="命中高危安全门禁时的处置方式：confirm（聊天二次确认）、agent_eval（Agent 依据安全规则自主评估放行或直接拒绝，不推确认消息）、reject（一律直接拒绝）",
        json_schema_extra={
            "label": "高危操作处置方式",
            "group": "高危风控与安全规则",
            "hint": "决定触发高危门禁时的处置方式：选「Agent 自主安全评估」时，将由独立评审模型依据下方安全规则自动放行或直接拒绝，且不触发聊天确认推送。",
            "i18n": {
                "zh-CN": {
                    "choice:confirm": "管理员聊天二次确认 (confirm)",
                    "choice:agent_eval": "Agent 自主安全评估（不推确认）(agent_eval)",
                    "choice:reject": "一律直接拒绝 (reject)",
                }
            },
        },
    )
    safety_rules: str = Field(
        default=DEFAULT_SAFETY_RULES,
        description="Agent 自主安全评估遵循的安全规则（支持 {workspace_dir} 占位符；留空自动使用默认纯沙盒基准规则）",
        json_schema_extra={
            "label": "Agent 安全评估规则",
            "group": "高危风控与安全规则",
            "x-widget": "textarea",
            "rows": 10,
            "placeholder": "填写 Agent 判定操作是否安全可控的规则，支持 {workspace_dir} 占位符（留空回退默认基准规则）",
            "hint": "当高危操作处置方式设为 agent_eval 时生效。默认基准为严禁编辑沙盒工作区以外的任何内容，只在沙盒内进行文件改动；可在此直接编辑定制。",
        },
    )
    safety_eval_model_task: str = Field(
        default="",
        description="可选：Agent 安全评估调用的模型任务名（如 planner / utils；留空则复用 agent_tasks.model_task）",
        json_schema_extra={
            "label": "安全评估模型任务名（可选）",
            "group": "高危风控与安全规则",
            "placeholder": "留空默认复用 agent_tasks.model_task",
            "hint": "指定执行安全风控评审的 MaiBot 模型任务名；留空时复用自主任务引擎的模型任务配置（默认为 planner）。",
        },
    )
    safety_eval_model_name: str = Field(
        default="",
        description="可选：直选安全评估使用的具体模型名称（留空则按任务名路由）",
        json_schema_extra={
            "label": "直选安全评估模型（可选）",
            "group": "高危风控与安全规则",
            "placeholder": "留空按上方任务名默认模型路由",
            "hint": "若填写具体模型名称，将优先直选该模型担任安全风控评审员。",
        },
    )
    safety_eval_timeout_seconds: int = Field(
        default=30,
        ge=5,
        le=120,
        description="Agent 安全评估单次评审超时秒数（超时按 Fail-Closed 拒绝）",
        json_schema_extra={
            "label": "安全评估超时（秒）",
            "group": "高危风控与安全规则",
            "placeholder": "默认 30（范围 5-120）",
            "hint": "单次安全评估等待模型返回的最长秒数；超时或评审异常时将按安全优先原则直接拒绝操作。",
        },
    )
    allow_send_image_outside_sandbox: bool = Field(
        default=False,
        description="是否允许发送沙盒工作区外部的本地图片文件",
        json_schema_extra={
            "label": "允许发送沙盒外本地图片",
            "group": "本地图片外发",
            "hint": "开启后允许直接读取并发送沙盒目录以外的本地图片；默认关闭，仅限发送沙盒内图片或即时桌面截图。",
        },
    )
    max_send_image_mb: int = Field(
        default=15,
        description="本地直发图片允许的最大体积（MB）",
        json_schema_extra={
            "label": "单张图片外发上限（MB）",
            "group": "本地图片外发",
            "placeholder": "默认 15",
            "hint": "通过本地直发图片功能发送单张图片时允许的最大文件大小（单位：MB）。",
        },
    )
    max_concurrent_jobs: int = Field(
        default=5,
        description="后台长任务最大同时运行数",
        json_schema_extra={
            "label": "后台任务最大并发数",
            "group": "后台任务与审计日志",
            "placeholder": "默认 5",
            "hint": "异步后台长任务池允许同时运行的最大任务数量。",
        },
    )
    max_job_runtime_seconds: int = Field(
        default=3600,
        description="单个后台长任务最长运行时长（秒）",
        json_schema_extra={
            "label": "单个后台任务超时（秒）",
            "group": "后台任务与审计日志",
            "placeholder": "默认 3600",
            "hint": "单个后台长任务允许持续运行的最长秒数，超时后自动结束进程以防长期占用系统资源。",
        },
    )
    enable_audit_log: bool = Field(
        default=True,
        description="是否启用本地结构化操作审计日志（落盘至沙盒 audit_logs 目录）",
        json_schema_extra={
            "label": "启用本地审计日志",
            "group": "后台任务与审计日志",
            "hint": "记录权限校验、命令执行、文件读写、窗口与键鼠等关键操作到沙盒 audit_logs/ 目录，并自动脱敏敏感凭据。",
        },
    )
    audit_retention_days: int = Field(
        default=30,
        description="审计日志保留天数",
        json_schema_extra={
            "label": "审计日志保留天数",
            "group": "后台任务与审计日志",
            "placeholder": "默认 30",
            "hint": "按天写入的审计日志文件最多保留的天数，过期旧日志会在写入新日志时自动清理。",
        },
    )
    watchdog_enabled: bool = Field(
        default=False,
        description="是否启用后台运维看门狗（磁盘空间、关键进程、锁屏变更告警）",
        json_schema_extra={
            "label": "启用后台运维看门狗",
            "group": "运维看门狗告警",
            "hint": "总开关，默认关闭。开启后在插件运行期间定时巡检磁盘空间、关键进程存活与锁屏变化，并主动推送告警。",
        },
    )
    watchdog_interval_seconds: int = Field(
        default=60,
        description="看门狗轮询间隔秒数（最小 10 秒）",
        json_schema_extra={
            "label": "看门狗巡检间隔（秒）",
            "group": "运维看门狗告警",
            "placeholder": "默认 60，最小 10",
            "hint": "后台看门狗每轮检查状态的时间间隔（单位：秒，运行时最小限制为 10 秒）。",
        },
    )
    watchdog_cooldown_seconds: int = Field(
        default=300,
        description="同类型看门狗告警最小冷却秒数（防刷屏）",
        json_schema_extra={
            "label": "同类型告警冷却（秒）",
            "group": "运维看门狗告警",
            "placeholder": "默认 300，最小 30",
            "hint": "同一类异常在冷却时间内不会重复触发推送，用于防止持续刷屏（运行时最小限制为 30 秒）。",
        },
    )
    watchdog_disk_min_free_gb: float = Field(
        default=10.0,
        description="磁盘剩余空间告警阈值（GB，设为 0 则关闭磁盘告警）",
        json_schema_extra={
            "label": "磁盘剩余空间告警阈值（GB）",
            "group": "运维看门狗告警",
            "placeholder": "默认 10.0（填 0 关闭）",
            "hint": "当任意本地固定磁盘剩余可用空间低于该值（单位：GB）时触发告警；设为 0 则关闭磁盘空间检查。",
        },
    )
    watchdog_processes: list[str] = Field(
        default_factory=list,
        description="看门狗监控的进程名列表（当曾活跃的进程退出时发出告警）",
        json_schema_extra={
            "label": "受监控进程列表",
            "group": "运维看门狗告警",
            "placeholder": "例如 QQ.exe 或 python.exe",
            "hint": "填写需盯防的程序可执行文件名（如 QQ.exe、WeChat.exe、python.exe，不区分大小写，可省略 .exe；勿填窗口标题或完整路径）。当曾检测到运行的进程退出时推送告警。",
        },
    )
    watchdog_lock_state: bool = Field(
        default=False,
        description="是否监控锁屏与解锁状态变化并通知管理员",
        json_schema_extra={
            "label": "监控锁屏与解锁状态",
            "group": "运维看门狗告警",
            "hint": "开启后，当宿主电脑发生锁屏或解锁状态切换时自动向管理员推送一条变更提醒。",
        },
    )
    watchdog_notify_stream_id: str = Field(
        default="",
        description="看门狗主动告警默认推送会话 stream_id（留空则尝试发给首位管理员私聊）",
        json_schema_extra={
            "label": "告警推送会话 ID",
            "group": "运维看门狗告警",
            "placeholder": "留空则自动发给首位管理员私聊",
            "hint": "看门狗主动发出告警时推送的目标会话 stream_id（如 qq:123456:private）；留空时默认尝试发给首位管理员私聊。",
        },
    )


class AgentTaskSection(PluginConfigBase):
    """配置自然语言自主任务调度、后台多轮 Harness 推理与沙盒工具间参数。"""

    __ui_label__ = "自主任务与沙盒工具间"
    __ui_order__ = 3

    enabled: bool = Field(
        default=True,
        description="是否启用自然语言自主任务拆解、定时调度与沙盒工具间",
        json_schema_extra={
            "label": "启用自主任务引擎",
            "group": "任务引擎基础设置",
            "hint": "开启后，管理员可通过自然语言或 /task 指令安排复杂抓取、整理分析及周期定时任务，并在沙盒中沉淀复用工具。",
        },
    )
    model_task: str = Field(
        default="planner",
        description="后台自主任务推理使用的宿主模型任务名（如 planner / replyer / utils）",
        json_schema_extra={
            "label": "宿主模型任务名",
            "group": "模型与推理预算",
            "placeholder": "默认 planner",
            "hint": "指定后台自主任务调用哪一个 MaiBot 模型任务配置，建议使用具备强工具调用和编码能力的模型任务（如 planner）。",
        },
    )
    model_name: str = Field(
        default="",
        description="可选直选宿主具体模型名称（留空则按 model_task 路由）",
        json_schema_extra={
            "label": "直选模型名称（可选）",
            "group": "模型与推理预算",
            "placeholder": "留空则使用上方任务名默认模型",
            "hint": "若填写具体模型名，将优先直选该模型执行后台任务。",
        },
    )
    max_rounds: int = Field(
        default=20,
        description="单次自主任务最大多轮工具推理步数",
        json_schema_extra={
            "label": "单次任务最大推理轮数",
            "group": "模型与推理预算",
            "placeholder": "默认 20",
            "hint": "控制后台多轮工具循环的最大轮数，达到上限时会自动做一次总结收尾。",
        },
    )
    max_concurrent_tasks: int = Field(
        default=3,
        description="后台自主任务最大并发运行数",
        json_schema_extra={
            "label": "任务最大并发数",
            "group": "调度与超时控制",
            "placeholder": "默认 3",
            "hint": "同时运行中的后台自主任务数量上限。",
        },
    )
    task_timeout_seconds: int = Field(
        default=600,
        description="单次任务执行最长超时秒数",
        json_schema_extra={
            "label": "单次任务总超时（秒）",
            "group": "调度与超时控制",
            "placeholder": "默认 600",
            "hint": "单次任务从启动到完成的最大运行时长（秒）。",
        },
    )
    scheduler_poll_seconds: int = Field(
        default=5,
        description="定时调度器扫描间隔秒数",
        json_schema_extra={
            "label": "调度扫描间隔（秒）",
            "group": "调度与超时控制",
            "placeholder": "默认 5",
            "hint": "后台定时调度循环检查到期任务的间隔秒数。",
        },
    )
    allow_pip_install: bool = Field(
        default=True,
        description="是否允许自主任务按需初始化沙盒 .venv 并安装 PyPI 依赖",
        json_schema_extra={
            "label": "允许沙盒自动安装依赖",
            "group": "沙盒工具间策略",
            "hint": "开启后，Agent 可在沙盒独立 .venv 中安装 Python 第三方库（不污染宿主环境）。",
        },
    )
    enable_compiled_fast_path: bool = Field(
        default=True,
        description="周期性任务绑定沙盒工具后，是否启用直接跑工具 + 单次总结快路径",
        json_schema_extra={
            "label": "启用定时任务快路径与自愈",
            "group": "沙盒工具间策略",
            "hint": "绑定了稳定沙盒工具的周期任务，后续触发直接运行该脚本并仅调用一次模型总结，脚本出错时自动唤醒多轮 Agent 修复。",
        },
    )
    polish_result_with_persona: bool = Field(
        default=True,
        description="汇报最终任务结果时，是否尝试调用麦麦人格润色回复",
        json_schema_extra={
            "label": "启用麦麦人格润色汇报",
            "group": "沙盒工具间策略",
            "hint": "开启后，后台任务完成时优先通过麦麦 Replyer 生成自然语言汇报，失败时自动降级为结构化文本发送。",
        },
    )
    max_consecutive_failures: int = Field(
        default=5,
        description="周期性任务连续失败多少次后自动暂停",
        json_schema_extra={
            "label": "连续失败自动暂停阈值",
            "group": "调度与超时控制",
            "placeholder": "默认 5",
            "hint": "防止周期性任务在长期报错时无限重试消耗资源。",
        },
    )


class SandboxPluginConfig(PluginConfigBase):
    plugin: PluginSection = Field(default_factory=PluginSection)
    security: SecuritySection = Field(default_factory=SecuritySection)
    sandbox: SandboxSection = Field(default_factory=SandboxSection)
    agent_tasks: AgentTaskSection = Field(default_factory=AgentTaskSection)


# ----------------------------------------------------------------------
# 核心插件类实现
# ----------------------------------------------------------------------


class SandboxCommandPlugin(MaiBotPlugin):
    """为麦麦提供多粒度桌面截图、窗口与键鼠控制、异步后台任务、沙盒文件检索、系统监控与安全审计"""

    config_model = SandboxPluginConfig

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._custom_config: SandboxPluginConfig | None = None
        self._desktop = Win32DesktopController(logger_cb=self._log)
        self._confirm_store = PendingConfirmationStore(ttl_seconds=60, max_pending=20)
        self._safety_evaluator = AgentSafetyEvaluator(
            llm_generate_cb=self._engine_llm_generate,
            logger_cb=self._log,
        )
        self._audit = AuditLogger(
            workspace_provider=self._get_workspace_path,
            enabled=True,
            retention_days=30,
        )
        self._job_manager = BackgroundJobManager(
            workspace_provider=self._get_workspace_path,
            max_concurrent_jobs=5,
            default_max_runtime_seconds=3600,
        )
        self._watchdog = SystemWatchdog(
            desktop_ctrl=self._desktop,
            notify_callback=self._send_watchdog_alert,
        )
        self._toolsmith = SandboxToolsmith(workspace_provider=self._get_workspace_path)
        self._task_store = TaskStore(workspace_provider=self._get_workspace_path)
        self._task_engine = AgentTaskEngine(
            workspace_provider=self._get_workspace_path,
            toolsmith=self._toolsmith,
            task_store=self._task_store,
            llm_generate_cb=self._engine_llm_generate,
            llm_generate_with_tools_cb=self._engine_llm_generate_with_tools,
            web_search_cb=self._engine_web_search,
            web_fetch_cb=self._engine_web_fetch,
            polish_reply_cb=self._engine_polish_reply,
            send_text_cb=self._engine_send_text,
            send_image_cb=self._engine_send_image,
            send_forward_cb=self._engine_send_forward,
            authorize_check_cb=self._check_task_still_authorized,
            audit_cb=self._audit.log,
            logger_cb=self._log,
        )
        self._components_synced = False
        self._auth_stream_cache_ts: float = 0.0
        self._auth_stream_ids: set[str] = set()
        self._auth_private_stream_ids: set[str] = set()
        self._auth_group_stream_ids: set[str] = set()
        self._stream_meta_cache: dict[str, dict[str, Any]] = {}
        self._bot_nickname_cache: tuple[float, str] = (0.0, "")
        self._bot_keywords_cache: tuple[float, list[str]] = (0.0, [])
        self._bot_qq_cache: tuple[float, str] = (0.0, "")
        self._group_lease_store = GroupAdminLeaseStore()
        self._group_intent_verifier = GroupAdminIntentVerifier(
            llm_generate_cb=self._engine_llm_generate,
            logger_cb=self._log,
        )

    @property
    def _cfg(self) -> SandboxPluginConfig:
        if self._custom_config is not None:
            return self._custom_config
        try:
            cfg = super().config
            if isinstance(cfg, SandboxPluginConfig):
                return cfg
        except Exception:
            pass
        cfg_path = Path(__file__).parent / "config.toml"
        if cfg_path.exists():
            try:
                import tomllib

                data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
                self._custom_config = SandboxPluginConfig.model_validate(data)
                return self._custom_config
            except Exception:
                pass
        self._custom_config = SandboxPluginConfig()
        return self._custom_config

    def _sync_runtime_components(self) -> None:
        """将当前配置同步至审计器、任务池与看门狗实例。"""
        sb = self._cfg.sandbox
        self._audit.configure(
            enabled=sb.enable_audit_log,
            retention_days=sb.audit_retention_days,
        )
        self._job_manager.configure(
            max_concurrent_jobs=sb.max_concurrent_jobs,
            default_max_runtime_seconds=sb.max_job_runtime_seconds,
        )
        self._watchdog.configure(
            enabled=sb.watchdog_enabled,
            interval_seconds=sb.watchdog_interval_seconds,
            cooldown_seconds=sb.watchdog_cooldown_seconds,
            disk_min_free_gb=sb.watchdog_disk_min_free_gb,
            watched_processes=list(sb.watchdog_processes),
            watch_lock_state=sb.watchdog_lock_state,
            notify_stream_id=sb.watchdog_notify_stream_id,
        )
        at = self._cfg.agent_tasks
        self._task_engine.configure(
            enabled=at.enabled,
            model_task=at.model_task,
            model_name=at.model_name,
            max_rounds=at.max_rounds,
            max_concurrent_tasks=at.max_concurrent_tasks,
            task_timeout_seconds=at.task_timeout_seconds,
            scheduler_poll_seconds=at.scheduler_poll_seconds,
            allow_pip_install=at.allow_pip_install,
            enable_compiled_fast_path=at.enable_compiled_fast_path,
            polish_result_with_persona=at.polish_result_with_persona,
            max_consecutive_failures=at.max_consecutive_failures,
        )
        self._components_synced = True

    def _ensure_components_synced(self) -> None:
        if not self._components_synced:
            self._sync_runtime_components()

    def _log(self, level: str, msg: str, *args: Any) -> None:
        """安全输出日志，支持离线测试与未注入 Context 回退"""
        try:
            logger = getattr(self.ctx, "logger", None)
            if logger:
                fn = getattr(logger, level, None)
                if fn:
                    fn(msg, *args)
                    return
        except Exception:
            pass

    # ------------------------------------------------------------------
    # 抽象生命周期方法实现
    # ------------------------------------------------------------------

    async def on_load(self) -> None:
        ws = self._get_workspace_path()
        self._sync_runtime_components()
        if self._cfg.sandbox.watchdog_enabled:
            await self._watchdog.start()
        if self._cfg.agent_tasks.enabled:
            await self._task_engine.start()
        self._log(
            "info",
            "沙盒终端与全能系统控制插件(v%s)已成功加载，沙盒工作区: %s",
            self._cfg.plugin.config_version,
            ws,
        )

    async def on_unload(self) -> None:
        await self._task_engine.stop()
        await self._watchdog.stop()
        await self._job_manager.shutdown_all()
        self._confirm_store.clear()
        self._group_lease_store.clear()
        self._log("info", "沙盒终端与全能系统控制插件已安全卸载（自主任务、后台任务与看门狗已全部清理）。")

    def _invalidate_auth_caches(self) -> None:
        """清空所有会话授权、群聊轮次租约与流元数据缓存（配置热更新或白名单变更时调用）。"""
        self._auth_stream_cache_ts = 0.0
        self._auth_stream_ids.clear()
        self._auth_private_stream_ids.clear()
        self._auth_group_stream_ids.clear()
        self._stream_meta_cache.clear()
        self._bot_nickname_cache = (0.0, "")
        self._bot_keywords_cache = (0.0, [])
        self._bot_qq_cache = (0.0, "")
        self._group_lease_store.clear()

    async def on_config_update(self, scope: str, config_data: dict[str, Any], version: str) -> None:
        try:
            self._custom_config = SandboxPluginConfig.model_validate(config_data)
            self._plugin_config_instance = self._custom_config
            self._invalidate_auth_caches()
            self._get_workspace_path()
            self._sync_runtime_components()
            if self._cfg.sandbox.watchdog_enabled:
                await self._watchdog.start()
            else:
                await self._watchdog.stop()
            if self._cfg.agent_tasks.enabled:
                await self._task_engine.start()
            else:
                await self._task_engine.stop()
            self._log("info", "沙盒控制插件配置已动态更新至版本 %s", version)
        except Exception as exc:
            self._log("error", "沙盒控制插件配置更新校验失败: %s", exc)

    # ------------------------------------------------------------------
    # 鉴权与身份核验辅助
    # ------------------------------------------------------------------

    @staticmethod
    def _match_configured_identity(
        target_id: str | None,
        configured_list: Sequence[str],
        *,
        platform: str = "",
    ) -> bool:
        return match_scoped_identity(target_id, configured_list, platform=platform)

    def _is_admin(self, user_id: str | None, *, platform: str = "") -> bool:
        return self._match_configured_identity(user_id, self._cfg.security.admin_users, platform=platform)

    def _is_group_allowed(self, group_id: str | None, *, platform: str = "") -> bool:
        """检查群聊是否被允许执行系统控制与终端命令（总开关开启且在白名单中）。"""
        if not self._cfg.security.allow_in_groups:
            return False
        return self._match_configured_identity(group_id, self._cfg.security.allowed_groups, platform=platform)

    def _infer_stream_platform(
        self,
        stream_id: str,
        kwargs: dict[str, Any] | None = None,
        msg: dict[str, Any] | None = None,
    ) -> str:
        """推断当前事件所属真实平台标识（优先消息与流元数据，其次前缀）。"""
        if isinstance(msg, dict):
            msg_info = msg.get("message_info") or {}
            if not isinstance(msg_info, dict):
                msg_info = {}
            u_info = msg_info.get("user_info") or msg.get("sender") or {}
            g_info = msg_info.get("group_info") or msg.get("group") or {}
            for cand in (
                msg.get("platform"),
                msg_info.get("platform"),
                u_info.get("platform") if isinstance(u_info, dict) else None,
                g_info.get("platform") if isinstance(g_info, dict) else None,
            ):
                if cand and not isinstance(cand, (dict, list, set)):
                    plat_val = str(cand).strip().lower()
                    if plat_val:
                        return plat_val

        sid = str(stream_id or "").strip()
        if sid:
            meta = self._stream_meta_cache.get(sid)
            if isinstance(meta, dict):
                meta_plat = str(meta.get("platform") or "").strip().lower()
                if meta_plat:
                    return meta_plat

        if isinstance(kwargs, dict):
            kw_plat = kwargs.get("platform")
            if kw_plat and not isinstance(kw_plat, (dict, list, set)):
                plat_str = str(kw_plat).strip().lower()
                if plat_str:
                    return plat_str

        if ":" in sid:
            prefix = sid.split(":", 1)[0].strip().lower()
            if prefix and len(prefix) <= 20 and re.fullmatch(r"[a-z0-9_-]+", prefix):
                return prefix
        return ""

    def _extract_caller_info_with_platform(self, kwargs: dict[str, Any]) -> tuple[str, str, str, str]:
        """从宿主指令事件中提取可靠的 (user_id, group_id, stream_id, platform)。"""
        stream_id = str(kwargs.get("stream_id", "") or "").strip()
        user_id = ""
        group_id = ""

        msg = kwargs.get("message")
        if isinstance(msg, dict):
            msg_info = msg.get("message_info") or {}
            if isinstance(msg_info, dict):
                g_info = msg_info.get("group_info") or {}
                if isinstance(g_info, dict):
                    gid = g_info.get("group_id") or g_info.get("id")
                    if gid and not isinstance(gid, (dict, list, set)):
                        group_id = str(gid).strip()

                u_info = msg_info.get("user_info") or {}
                if isinstance(u_info, dict):
                    for k in ("user_id", "sender_id", "id"):
                        v = u_info.get(k)
                        if v and not isinstance(v, (dict, list, set)):
                            user_id = str(v).strip()
                            break

            if not user_id:
                sender = msg.get("sender") or {}
                if isinstance(sender, dict):
                    v = sender.get("user_id") or sender.get("id")
                    if v and not isinstance(v, (dict, list, set)):
                        user_id = str(v).strip()

            if not group_id:
                grp = msg.get("group") or {}
                if isinstance(grp, dict):
                    gid = grp.get("id") or grp.get("group_id")
                    if gid and not isinstance(gid, (dict, list, set)):
                        group_id = str(gid).strip()

            if not stream_id:
                stream_id = str(msg.get("session_id") or "").strip()

        if not user_id:
            for k in ("from_user_id", "user_id"):
                val = kwargs.get(k)
                if val and not isinstance(val, (dict, list, set)):
                    user_id = str(val).strip()
                    break

        if not group_id:
            top_gid = kwargs.get("group_id")
            if top_gid and not isinstance(top_gid, (dict, list, set)):
                group_id = str(top_gid).strip()

        if not group_id and stream_id:
            meta = self._stream_meta_cache.get(stream_id)
            if isinstance(meta, dict) and meta.get("is_group_session") and meta.get("group_id"):
                group_id = str(meta["group_id"]).strip()

        platform = self._infer_stream_platform(stream_id, kwargs, msg if isinstance(msg, dict) else None)
        return user_id, group_id, stream_id, platform

    def _extract_caller_info(self, kwargs: dict[str, Any]) -> tuple[str, str, str]:
        """从宿主指令事件中提取可靠的 (user_id, group_id, stream_id)。"""
        user_id, group_id, stream_id, _ = self._extract_caller_info_with_platform(kwargs)
        return user_id, group_id, stream_id

    def _extract_command_context(self, kwargs: dict[str, Any]) -> tuple[str, str]:
        user_id, _, stream_id = self._extract_caller_info(kwargs)
        return user_id, stream_id

    def _extract_command_text(self, kwargs: dict[str, Any]) -> str:
        msg = kwargs.get("message")
        if isinstance(msg, dict):
            for k in ("plain_text", "text", "raw_message", "content"):
                v = msg.get(k)
                if isinstance(v, str) and v.strip():
                    return v.strip()
        for k in ("plain_text", "text", "raw_message", "content"):
            v = kwargs.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
        return ""

    @staticmethod
    def _match_command_prefix(raw_text: str, aliases: Sequence[str]) -> bool:
        """校验命令词边界（别名后必须为字符串结尾或空白，防止普通对话误触发）。"""
        text = str(raw_text or "").strip()
        if not text or not aliases:
            return True
        low = text.lower()
        for alias in aliases:
            a = str(alias or "").strip().lower()
            if not a or not low.startswith(a):
                continue
            if len(low) == len(a) or low[len(a)].isspace():
                return True
        return False

    async def _check_command_access(
        self,
        kwargs: dict[str, Any],
        *,
        aliases: Sequence[str] = (),
    ) -> tuple[bool, str, str, str]:
        """统一校验直达前缀命令的权限（支持启用开关、词边界校验、群聊白名单静默拦截与平台作用域身份校验）。"""
        self._ensure_components_synced()
        if not self._cfg.plugin.enabled:
            return False, "", "", ""

        user_id, group_id, stream_id, platform = self._extract_caller_info_with_platform(kwargs)
        if aliases:
            raw_text = self._extract_command_text(kwargs)
            if raw_text and not self._match_command_prefix(raw_text, aliases):
                return False, user_id, group_id, stream_id

        if not group_id and stream_id:
            meta = self._stream_meta_cache.get(stream_id)
            if meta is None:
                await self._refresh_authorized_streams_cache(force=False)
                meta = self._stream_meta_cache.get(stream_id)
            if isinstance(meta, dict) and meta.get("is_group_session"):
                group_id = str(meta.get("group_id") or "").strip()
                if not platform:
                    platform = str(meta.get("platform") or "").strip().lower()
            elif stream_id.endswith(":group"):
                parts = stream_id.split(":")
                group_id = parts[1].strip() if len(parts) >= 3 and parts[1].strip() else "__unknown_group__"
                if not platform and len(parts) >= 3 and parts[0].strip():
                    platform = parts[0].strip().lower()

        if group_id:
            if not self._cfg.security.allow_in_groups or not self._is_group_allowed(group_id, platform=platform):
                if self._is_admin(user_id, platform=platform) and self._cfg.security.unauthorized_group_message:
                    await self.ctx.send.text(self._cfg.security.unauthorized_group_message, stream_id)
                return False, user_id, group_id, stream_id

        if not self._is_admin(user_id, platform=platform):
            if self._cfg.security.unauthorized_message:
                await self.ctx.send.text(self._cfg.security.unauthorized_message, stream_id)
            return False, user_id, group_id, stream_id

        return True, user_id, group_id, stream_id

    def _save_security_config(
        self,
        allow_in_groups: bool | None = None,
        allowed_groups: list[str] | None = None,
    ) -> bool:
        """持久化保存群聊安全配置到 config.toml，并同步内存配置"""
        cfg_path = Path(__file__).parent / "config.toml"
        if not cfg_path.exists():
            return False

        try:
            content = cfg_path.read_text(encoding="utf-8")

            if allow_in_groups is not None:
                self._cfg.security.allow_in_groups = allow_in_groups
                bool_str = "true" if allow_in_groups else "false"
                if re.search(r"^allow_in_groups\s*=.*$", content, flags=re.MULTILINE):
                    content = re.sub(
                        r"^allow_in_groups\s*=.*$",
                        f"allow_in_groups = {bool_str}",
                        content,
                        flags=re.MULTILINE,
                    )
                else:
                    content = content.replace("[security]", f"[security]\nallow_in_groups = {bool_str}")

            if allowed_groups is not None:
                seen = set()
                dedup_groups = []
                for g in allowed_groups:
                    clean_g = str(g).strip()
                    if clean_g and clean_g not in seen:
                        seen.add(clean_g)
                        dedup_groups.append(clean_g)
                self._cfg.security.allowed_groups = dedup_groups
                groups_repr = "[" + ", ".join(f'"{g}"' for g in dedup_groups) + "]"
                if re.search(r"^allowed_groups\s*=\s*\[[\s\S]*?\]", content, flags=re.MULTILINE):
                    content = re.sub(
                        r"^allowed_groups\s*=\s*\[[\s\S]*?\]",
                        f"allowed_groups = {groups_repr}",
                        content,
                        flags=re.MULTILINE,
                    )
                else:
                    content = content.replace("[security]", f"[security]\nallowed_groups = {groups_repr}")

            cfg_path.write_text(content, encoding="utf-8")
            self._invalidate_auth_caches()
            return True
        except Exception as exc:
            self._log("error", "保存群聊配置到 config.toml 失败: %s", exc)
            return False

    def _collect_known_bot_ids_sync(
        self,
        stream_id: str = "",
        msg: dict[str, Any] | None = None,
    ) -> set[str]:
        bot_ids: set[str] = set()
        if isinstance(msg, dict):
            acct = str(msg.get("account_id") or "").strip()
            if acct:
                bot_ids.add(acct)
                if ":" in acct:
                    bot_ids.add(acct.split(":", 1)[-1].strip())
        if stream_id:
            stream_meta = self._stream_meta_cache.get(stream_id)
            if isinstance(stream_meta, dict):
                acct = str(stream_meta.get("account_id") or "").strip()
                if acct:
                    bot_ids.add(acct)
                    if ":" in acct:
                        bot_ids.add(acct.split(":", 1)[-1].strip())
        cached_bot_qq = str(self._bot_qq_cache[1] or "").strip()
        if cached_bot_qq:
            bot_ids.add(cached_bot_qq)
            if ":" in cached_bot_qq:
                bot_ids.add(cached_bot_qq.split(":", 1)[-1].strip())
        return {b for b in bot_ids if b}

    async def _collect_known_bot_ids(
        self,
        stream_id: str = "",
        msg: dict[str, Any] | None = None,
    ) -> set[str]:
        bot_ids = self._collect_known_bot_ids_sync(stream_id, msg)
        if not bot_ids:
            bot_qq = await self._get_bot_qq_account()
            if bot_qq:
                bot_ids.add(bot_qq)
                if ":" in bot_qq:
                    bot_ids.add(bot_qq.split(":", 1)[-1].strip())
        return {b for b in bot_ids if b}

    async def _resolve_group_turn_state(
        self,
        session_id: str,
        *,
        platform_hint: str = "",
    ) -> tuple[GroupAdminLease | None, str, str, str]:
        """解析群聊当前轮次的 (有效租约, 最新发言人裸ID, 群裸ID, 平台标识)。"""
        sid = str(session_id or "").strip()
        if not sid:
            return None, "", "", ""

        meta = self._stream_meta_cache.get(sid) or {}
        resolved_plat = (
            str(platform_hint or "").strip().lower()
            or str(meta.get("platform") or "").strip().lower()
            or self._infer_stream_platform(sid)
        )
        meta_gid = str(meta.get("group_id") or "").strip() if meta.get("is_group_session") else ""
        meta_gid_bare = meta_gid.split(":", 1)[-1].strip() if ":" in meta_gid else meta_gid

        lease = self._group_lease_store.get_valid_lease(sid)
        if lease is not None:
            return (
                lease,
                lease.admin_bare_id,
                lease.group_bare_id or meta_gid_bare,
                lease.platform or resolved_plat,
            )

        blocked, b_uid, b_gid = self._group_lease_store.is_blocked_by_hook(sid)
        if blocked:
            return None, b_uid, (b_gid or meta_gid_bare), resolved_plat

        try:
            message_cap = getattr(self.ctx, "message", None)
            if not message_cap:
                return None, "", meta_gid_bare, resolved_plat
            recent = await message_cap.get_recent(chat_id=sid, limit=8)
            if isinstance(recent, dict):
                recent = recent.get("messages") or recent.get("data") or []
            if not isinstance(recent, list):
                return None, "", meta_gid_bare, resolved_plat

            bot_ids = await self._collect_known_bot_ids(sid)
            bot_keywords = await self._get_bot_keywords()
            reconstructed, uid_bare, gid_bare = self._group_lease_store.reconstruct_from_recent(
                session_id=sid,
                recent_messages=recent,
                is_admin_fn=lambda uid, plat: self._is_admin(uid, platform=(plat or resolved_plat)),
                bot_account_ids=bot_ids,
                bot_keywords=bot_keywords,
                require_mention=self._cfg.security.group_require_mention,
                ttl_seconds=self._cfg.security.group_intent_ttl_seconds,
                default_platform=resolved_plat,
            )
            final_gid = gid_bare or meta_gid_bare
            final_plat = (reconstructed.platform if reconstructed is not None else "") or resolved_plat
            return reconstructed, uid_bare, final_gid, final_plat
        except Exception as exc:
            self._log("debug", "反查最近消息身份失败: %s", exc)
        return None, "", meta_gid_bare, resolved_plat

    async def _resolve_caller_identity_from_recent(self, stream_id: str) -> tuple[str, str]:
        _, uid_bare, gid_bare, _ = await self._resolve_group_turn_state(stream_id)
        return uid_bare, gid_bare

    def _get_configured_platforms(self) -> list[str]:
        """从 admin_users 与 allowed_groups 中收集已配置的平台列表（缺省含 qq）。"""
        platforms: list[str] = []
        seen: set[str] = set()
        has_bare = False
        for item in (*self._cfg.security.admin_users, *self._cfg.security.allowed_groups):
            s = str(item or "").strip()
            if not s:
                continue
            if ":" in s:
                plat = s.split(":", 1)[0].strip().lower()
                if plat and plat not in seen:
                    seen.add(plat)
                    platforms.append(plat)
            else:
                has_bare = True
        if (has_bare or not platforms) and "qq" not in seen:
            platforms.append("qq")
        return platforms

    async def _verify_tool_caller_with_lease(
        self,
        kwargs: dict[str, Any],
    ) -> tuple[bool, str, str, str, str, GroupAdminLease | None]:
        """严格核验大模型工具调用 (@Tool) 上下文并返回 (ok, err, stream_id, user_id, group_id, lease)。"""
        self._ensure_components_synced()
        if not self._cfg.plugin.enabled:
            return False, "插件当前已配置禁用。", "", "", "", None
        if not self._cfg.security.enable_llm_tools:
            return False, "大模型自然语言系统控制工具已被配置禁用，请直接发送 /cmd、/截图 等直达指令。", "", "", "", None

        stream_id = str(kwargs.get("stream_id", "") or "").strip()
        if not stream_id:
            return False, "缺少有效的会话标识，无法确认调用环境。", "", "", "", None

        platform = self._infer_stream_platform(stream_id, kwargs)
        admin_list = self._cfg.security.admin_users
        configured_platforms = self._get_configured_platforms()
        query_platforms = [platform] if platform else configured_platforms

        is_private_admin = False
        matched_admin_uid = ""
        try:
            for query_plat in query_platforms:
                streams = await self.ctx.chat.get_private_streams(query_plat)
                for s in streams or []:
                    if not isinstance(s, dict):
                        continue
                    sid = str(s.get("session_id", "") or s.get("stream_id", "")).strip()
                    uid = str(s.get("user_id", "")).strip()
                    s_plat = str(s.get("platform") or "").strip().lower() or self._infer_stream_platform(sid)
                    if not sid or sid != stream_id or not uid or not s_plat:
                        continue
                    if platform and s_plat != platform:
                        continue
                    if self._is_admin(uid, platform=s_plat):
                        is_private_admin = True
                        matched_admin_uid = uid.split(":", 1)[-1].strip() if ":" in uid else uid
                        break
                if is_private_admin:
                    break
        except Exception as exc:
            self._log("debug", "通过 get_private_streams 验证会话失败: %s", exc)

        if not is_private_admin:
            try:
                for admin_raw in admin_list:
                    admin_str = str(admin_raw or "").strip()
                    if not admin_str:
                        continue
                    if ":" in admin_str:
                        cfg_plat, admin_bare = admin_str.split(":", 1)
                        cfg_plat = cfg_plat.strip().lower()
                        admin_bare = admin_bare.strip()
                        if platform and cfg_plat and cfg_plat != platform:
                            continue
                        lookup_plats = [cfg_plat] if cfg_plat else query_platforms
                    else:
                        admin_bare = admin_str
                        lookup_plats = [platform] if platform else configured_platforms
                    if not admin_bare:
                        continue
                    for lookup_plat in lookup_plats:
                        if not lookup_plat:
                            continue
                        admin_stream = await self.ctx.chat.get_stream_by_user_id(admin_bare, platform=lookup_plat)
                        if not isinstance(admin_stream, dict):
                            continue
                        admin_sid = str(admin_stream.get("session_id", "") or admin_stream.get("stream_id", "")).strip()
                        ret_plat = str(admin_stream.get("platform") or "").strip().lower() or self._infer_stream_platform(admin_sid)
                        is_ret_group = bool(admin_stream.get("is_group_session")) or bool(admin_stream.get("group_id"))
                        ret_uid = str(admin_stream.get("user_id") or "").strip()
                        if (
                            admin_sid
                            and admin_sid == stream_id
                            and not is_ret_group
                            and bool(ret_uid)
                            and bool(ret_plat)
                            and ret_plat == lookup_plat
                            and (not platform or ret_plat == platform)
                            and self._is_admin(ret_uid, platform=ret_plat)
                        ):
                            is_private_admin = True
                            matched_admin_uid = ret_uid.split(":", 1)[-1].strip() if ":" in ret_uid else ret_uid
                            break
                    if is_private_admin:
                        break
            except Exception as exc:
                self._log("debug", "通过 get_stream_by_user_id 验证管理员流失败: %s", exc)

        if not is_private_admin:
            if await self._refresh_authorized_streams_cache(force=False) and stream_id in self._auth_private_stream_ids:
                meta = self._stream_meta_cache.get(stream_id) or {}
                meta_plat = str(meta.get("platform") or "").strip().lower()
                if (
                    meta.get("is_group_session") is False
                    and meta_plat
                    and (not platform or meta_plat == platform)
                ):
                    raw_muid = str(meta.get("user_id") or "").strip()
                    if raw_muid and self._is_admin(raw_muid, platform=meta_plat):
                        is_private_admin = True
                        matched_admin_uid = raw_muid.split(":", 1)[-1].strip() if ":" in raw_muid else raw_muid

        if is_private_admin:
            return True, "", stream_id, matched_admin_uid, "", None

        lease, real_uid, real_gid, resolved_plat = await self._resolve_group_turn_state(
            stream_id,
            platform_hint=platform,
        )
        meta = self._stream_meta_cache.get(stream_id) or {}
        if not real_gid and meta.get("is_group_session") and meta.get("group_id"):
            real_gid = str(meta["group_id"]).strip()

        if real_gid or meta.get("is_group_session"):
            if not self._cfg.security.allow_in_groups or not self._is_group_allowed(real_gid, platform=resolved_plat):
                return (
                    False,
                    "权限受限：当前会话未开启系统工具授权，仅限管理员在授权会话中使用。",
                    stream_id,
                    real_uid,
                    real_gid,
                    None,
                )

            if lease is None or not real_uid or not self._is_admin(real_uid, platform=resolved_plat):
                return (
                    False,
                    "权限不足：系统工具仅限管理员本人直接在当前会话向机器人下达指令时调用，非管理员及旁观上下文无权触发。",
                    stream_id,
                    real_uid,
                    real_gid,
                    None,
                )

            return True, "", stream_id, real_uid, real_gid, lease

        return False, "权限受限：该操作仅允许管理员在私聊或已授权的群聊会话中通过自然语言驱动。", stream_id, real_uid, "", None

    async def _verify_tool_caller_detail(self, kwargs: dict[str, Any]) -> tuple[bool, str, str, str, str]:
        """严格核验大模型工具调用 (@Tool) 上下文并返回 (ok, err, stream_id, user_id, group_id)。"""
        ok, err, stream_id, user_id, group_id, _ = await self._verify_tool_caller_with_lease(kwargs)
        return ok, err, stream_id, user_id, group_id

    async def _authorize_tool_invocation(
        self,
        tool_name: str,
        tool_args: dict[str, Any],
        kwargs: dict[str, Any],
    ) -> tuple[bool, str, str, str, str]:
        """工具统一鉴权与群聊净室意图核验入口（私聊零额外延迟，群聊双重闭环门禁 + 异步复核）。"""
        ok, err, stream_id, user_id, group_id, lease = await self._verify_tool_caller_with_lease(kwargs)
        if not ok:
            return False, err, stream_id, user_id, group_id

        if not group_id:
            return True, "", stream_id, user_id, group_id

        if lease is None:
            self._audit.log("Tool", f"{tool_name}_lease_missing", user_id, stream_id, group_id, {}, "high", False, "缺少有效群聊轮次租约")
            return (
                False,
                "权限不足：系统工具仅限管理员本人直接在当前会话向机器人下达指令时调用，请勿使用旁观上下文触发。",
                stream_id,
                user_id,
                group_id,
            )

        if self._cfg.security.group_verify_intent:
            model_task, model_name = self._resolve_safety_eval_model_route()
            intent_ok, intent_reason = await self._group_intent_verifier.evaluate(
                lease=lease,
                tool_name=tool_name,
                tool_args=tool_args,
                model_task=model_task,
                model_name=model_name,
                timeout_seconds=self._cfg.security.group_intent_eval_timeout_seconds,
            )
            if not intent_ok:
                self._audit.log(
                    "Tool",
                    f"{tool_name}_intent_rejected",
                    user_id,
                    stream_id,
                    group_id,
                    {"admin_text": lease.clean_text[:200], "tool_name": tool_name},
                    "high",
                    False,
                    intent_reason,
                )
                return (
                    False,
                    f"安全拦截（群聊意图核验未通过）：{intent_reason}（请勿尝试再次调用或引导用户发送确认指令。）",
                    stream_id,
                    user_id,
                    group_id,
                )

            # 异步模型评审耗时期间，复核配置开关、白名单及租约未被切换/过期/作废（防 TOCTOU）
            recheck_plat = lease.platform or self._infer_stream_platform(stream_id, kwargs)
            if (
                not self._cfg.plugin.enabled
                or not self._cfg.security.enable_llm_tools
                or not self._cfg.security.allow_in_groups
                or not self._is_group_allowed(group_id, platform=recheck_plat)
                or not self._is_admin(user_id, platform=recheck_plat)
            ):
                self._audit.log("Tool", f"{tool_name}_recheck_denied", user_id, stream_id, group_id, {}, "high", False, "核验期间权限状态已变更")
                return (
                    False,
                    "安全拦截：当前群聊或管理员执行授权状态已变更，操作已终止。",
                    stream_id,
                    user_id,
                    group_id,
                )

            if lease.source == "hook":
                cur_lease = self._group_lease_store.get_valid_lease(stream_id)
                if cur_lease is None or cur_lease.lease_id != lease.lease_id or cur_lease.reply_completed:
                    self._audit.log("Tool", f"{tool_name}_lease_invalidated", user_id, stream_id, group_id, {}, "high", False, "核验期间租约已失效或轮次已切换")
                    return (
                        False,
                        "安全拦截：当前群聊轮次租约在核验期间已结束或被新对话切换，已阻断执行。",
                        stream_id,
                        user_id,
                        group_id,
                    )
            else:
                blocked, _, _ = self._group_lease_store.is_blocked_by_hook(stream_id)
                if blocked or time.time() > lease.expires_at:
                    self._audit.log("Tool", f"{tool_name}_lease_expired", user_id, stream_id, group_id, {}, "high", False, "回溯租约已过期或被阻断")
                    return (
                        False,
                        "安全拦截：当前群聊授权窗口已过期或已终止，已阻断执行。",
                        stream_id,
                        user_id,
                        group_id,
                    )
        else:
            max_calls = self._group_intent_verifier.max_tool_calls_per_lease
            if lease.tool_call_count >= max_calls:
                return False, f"安全拦截：本轮群聊系统工具调用次数已达上限（{max_calls} 次）。", stream_id, user_id, group_id
            lease.tool_call_count += 1
            if tool_name not in lease.approved_tools:
                lease.approved_tools.append(tool_name)

        return True, "", stream_id, user_id, group_id

    async def _verify_tool_caller(self, kwargs: dict[str, Any]) -> tuple[bool, str, str]:
        ok, err, stream_id, _, _ = await self._verify_tool_caller_detail(kwargs)
        return ok, err, stream_id

    # ------------------------------------------------------------------
    # 路径与沙盒文件管控辅助（委托至 core.file_ops）
    # ------------------------------------------------------------------

    def _get_workspace_path(self) -> Path:
        ws_str = self._cfg.sandbox.workspace_dir or "D:\\Agentworkspace"
        path = Path(ws_str).resolve()
        try:
            path.mkdir(parents=True, exist_ok=True)
            return path
        except Exception as exc:
            for candidate in (
                (Path.home() / "Agentworkspace").resolve(),
                (Path(tempfile.gettempdir()) / "maibot_agent_workspace").resolve(),
            ):
                try:
                    candidate.mkdir(parents=True, exist_ok=True)
                    self._log("warning", "创建沙盒目录 %s 失败，已安全回退至 %s: %s", path, candidate, exc)
                    return candidate
                except Exception:
                    continue
            raise RuntimeError(f"无法创建默认或回退沙盒目录 ({path}): {exc}") from exc

    def _is_path_in_sandbox(self, target_path: Path) -> bool:
        return is_path_in_sandbox(target_path, self._get_workspace_path())

    def _resolve_friendly_path(self, path_str: str) -> Path:
        return resolve_safe_path(path_str, self._get_workspace_path())

    @staticmethod
    def _get_plugin_dir() -> Path:
        return Path(__file__).resolve().parent

    def _is_path_in_plugin_dir(self, target_path: Path) -> bool:
        cleaned = strip_win32_namespace_prefix(str(target_path))
        if not cleaned:
            return False
        return is_path_in_sandbox(Path(cleaned), self._get_plugin_dir())

    def _is_path_touching_plugin_dir(self, target_path: Path, *, check_ancestor: bool = False) -> bool:
        cleaned = strip_win32_namespace_prefix(str(target_path))
        if not cleaned:
            return False
        plugin_dir = self._get_plugin_dir()
        if is_path_in_sandbox(Path(cleaned), plugin_dir):
            return True
        if check_ancestor:
            try:
                plugin_real = Path(os.path.realpath(strip_win32_namespace_prefix(str(plugin_dir))))
                cand_real = Path(os.path.realpath(cleaned))
                plugin_real.relative_to(cand_real)
                return True
            except Exception:
                return False
        return False

    def _effective_high_risk_policy(self) -> str:
        raw = str(getattr(self._cfg.sandbox, "high_risk_policy", "confirm") or "confirm").strip().lower()
        return raw if raw in ("confirm", "agent_eval", "reject") else "confirm"

    def _resolve_safety_eval_model_route(self) -> tuple[str, str]:
        sb = self._cfg.sandbox
        at = self._cfg.agent_tasks
        custom_task = str(getattr(sb, "safety_eval_model_task", "") or "").strip()
        custom_model = str(getattr(sb, "safety_eval_model_name", "") or "").strip()
        if custom_task:
            return custom_task, custom_model
        fallback_task = str(getattr(at, "model_task", "planner") or "planner").strip() or "planner"
        fallback_model = custom_model or str(getattr(at, "model_name", "") or "").strip()
        return fallback_task, fallback_model

    @staticmethod
    def _write_text_file(target_path: Path, act: str, content: str) -> int:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if act == "append" else "w"
        text = content or ""
        with open(target_path, mode, encoding="utf-8") as fh:
            fh.write(text)
        return len(text.encode("utf-8"))

    # ------------------------------------------------------------------
    # Win32 桌面控制与多粒度截图委托包装
    # ------------------------------------------------------------------

    def _detect_screen_lock_state(self) -> tuple[bool, str]:
        return self._desktop.detect_screen_lock_state()

    def _get_monitors_info(self) -> tuple[dict[str, int] | None, list[dict[str, Any]]]:
        return self._desktop.get_monitors_info()

    def _enumerate_windows(self, query: str = "") -> list[dict[str, Any]]:
        return self._desktop.enumerate_windows(query=query)

    def _resolve_target_window(self, window_spec: str) -> tuple[dict[str, Any] | None, str]:
        return self._desktop.resolve_target_window(window_spec)

    @staticmethod
    def _is_image_all_black(img: Any) -> bool:
        return Win32DesktopController.is_image_all_black(img)

    @staticmethod
    def _parse_region(region_str: str) -> tuple[tuple[int, int, int, int] | None, str]:
        return Win32DesktopController.parse_region(region_str)

    def _capture_window_image(self, win_info: dict[str, Any]) -> tuple[bool, Any, str, dict[str, Any]]:
        return self._desktop.capture_window_image(win_info)

    def _capture_desktop_image(
        self,
        screen: str = "primary",
        window: str = "",
        region: str = "",
    ) -> tuple[bool, Any, str, dict[str, Any]]:
        return self._desktop.capture_desktop_image(screen=screen, window=window, region=region)

    def _capture_and_encode(
        self,
        screen: str = "primary",
        save_path: Path | None = None,
        window: str = "",
        region: str = "",
    ) -> tuple[bool, str, str, dict[str, Any]]:
        return self._desktop.capture_and_encode(screen=screen, save_path=save_path, window=window, region=region)

    def _capture_screen_base64(
        self,
        screen: str = "primary",
        save_path: Path | None = None,
        window: str = "",
        region: str = "",
    ) -> tuple[bool, str, str]:
        ok, b64, msg, _ = self._desktop.capture_and_encode(
            screen=screen,
            save_path=save_path,
            window=window,
            region=region,
        )
        return ok, b64, msg

    # ------------------------------------------------------------------
    # 终端、后台任务、硬件状态、二次确认与看门狗辅助
    # ------------------------------------------------------------------

    async def _execute_powershell(
        self,
        command: str,
        cwd_override: str | None = None,
    ) -> tuple[int, str]:
        """执行 PowerShell 终端命令，支持指定工作目录，超时强杀派生进程树"""
        if cwd_override and Path(cwd_override).is_dir():
            cwd = str(Path(cwd_override).resolve())
        else:
            cwd = str(self._get_workspace_path())

        timeout = self._cfg.sandbox.timeout_seconds
        shell_exe = "powershell.exe" if os.name == "nt" else "/bin/bash"
        args = (
            [
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ]
            if os.name == "nt"
            else ["-c", command]
        )

        async def _kill_proc_tree() -> None:
            if process is None or process.returncode is not None:
                return
            try:
                if os.name == "nt":
                    await asyncio.to_thread(
                        subprocess.run,
                        ["taskkill", "/F", "/T", "/PID", str(process.pid)],
                        capture_output=True,
                        check=False,
                        timeout=10,
                    )
                else:
                    process.kill()
                await process.wait()
            except Exception as clean_err:
                self._log("error", "清理子进程异常: %s", clean_err)

        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                shell_exe,
                *args,
                cwd=cwd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            stdout_bytes, stderr_bytes = await asyncio.wait_for(process.communicate(), timeout=timeout)
            returncode = process.returncode or 0

            output = ""
            for raw in (stdout_bytes, stderr_bytes):
                if not raw:
                    continue
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    text = raw.decode("gbk", errors="replace")
                output += text

            if not output.strip():
                output = f"(命令已完成，无控制台输出，退出码: {returncode})"

            max_chars = self._cfg.sandbox.max_output_chars
            if len(output) > max_chars:
                output = output[:max_chars] + f"\n... [已截断，超出 {max_chars} 字符限制]"

            return returncode, output.strip()

        except asyncio.TimeoutError:
            await _kill_proc_tree()
            return -1, f"命令执行超时（超过 {timeout} 秒限制），已强制终止子进程树。"
        except asyncio.CancelledError:
            await _kill_proc_tree()
            raise
        except Exception as exc:
            return -1, f"命令启动执行失败: {exc}"

    def _get_hardware_status_summary(self, port_query: str = "") -> dict[str, Any]:
        return get_hardware_status_summary(
            workspace_path=self._get_workspace_path(),
            port_query=port_query,
            desktop_ctrl=self._desktop,
        )

    async def _handle_power_action(self, action: str, delay: int) -> tuple[bool, str]:
        if not self._cfg.sandbox.allow_system_control:
            return False, "系统电源控制功能当前已被配置禁用。"

        action_clean = action.lower().strip()
        delay_clamped = max(0, min(delay, 86400))

        if action_clean in ("shutdown", "关机"):
            args = ["shutdown.exe", "/s", "/t", str(delay_clamped), "/c", "MaiBot Administrator Shutdown Requested"]
            rc, _, stderr = await asyncio.to_thread(run_subprocess_decoded, args)
            if rc == 0:
                return True, f"已成功设定计算机在 {delay_clamped} 秒后关机。若需中止可执行 /取消关机。"
            return False, f"关机指令执行失败: {stderr.strip() or '权限不足'}"

        if action_clean in ("restart", "reboot", "重启"):
            args = ["shutdown.exe", "/r", "/t", str(delay_clamped), "/c", "MaiBot Administrator Restart Requested"]
            rc, _, stderr = await asyncio.to_thread(run_subprocess_decoded, args)
            if rc == 0:
                return True, f"已成功设定计算机在 {delay_clamped} 秒后重启。若需中止可执行 /取消关机。"
            return False, f"重启指令执行失败: {stderr.strip() or '权限不足'}"

        if action_clean in ("abort", "cancel", "取消", "取消关机"):
            args = ["shutdown.exe", "/a"]
            rc, _, stderr = await asyncio.to_thread(run_subprocess_decoded, args)
            if rc == 0:
                return True, "已成功取消计划中的关机或重启任务。"
            return False, f"取消计划失败（可能当前并没有激活的倒计时）: {stderr.strip()}"

        return False, f"未知的电源控制动作: {action}。支持的动作包括: 关机、重启、取消关机。"

    async def _is_stream_allowed_for_proactive_push(self, stream_id: str) -> tuple[bool, bool]:
        """发送后台通知/看门狗告警前严格复核目标会话权限（Fail-Closed），返回 (allowed, is_group_session)。"""
        sid = str(stream_id or "").strip()
        if not sid or not self._cfg.plugin.enabled:
            return False, False

        meta = self._stream_meta_cache.get(sid)
        if meta is None:
            await self._refresh_authorized_streams_cache(force=False)
            meta = self._stream_meta_cache.get(sid)

        if isinstance(meta, dict):
            plat = str(meta.get("platform") or "").strip().lower()
            if meta.get("is_group_session"):
                gid = str(meta.get("group_id") or "").strip()
                allowed = self._cfg.security.allow_in_groups and bool(gid) and self._is_group_allowed(gid, platform=plat)
                return allowed, True
            uid = str(meta.get("user_id") or "").strip()
            allowed = bool(uid) and bool(plat) and self._is_admin(uid, platform=plat)
            return allowed, False

        if sid.endswith(":group"):
            parts = sid.split(":")
            if len(parts) >= 3:
                plat_p = parts[0].strip().lower()
                gid_p = parts[1].strip()
                allowed = self._cfg.security.allow_in_groups and bool(gid_p) and self._is_group_allowed(gid_p, platform=plat_p)
                return allowed, True
            return False, True

        # 缓存未命中时仅允许经宿主明确核实为管理员私聊流的目标通过
        chat_cap = getattr(self.ctx, "chat", None)
        if chat_cap is not None:
            configured_platforms = self._get_configured_platforms()
            sid_plat = self._infer_stream_platform(sid)
            try:
                for admin_raw in self._cfg.security.admin_users:
                    admin_str = str(admin_raw or "").strip()
                    if not admin_str:
                        continue
                    if ":" in admin_str:
                        cfg_plat, admin_bare = admin_str.split(":", 1)
                        cfg_plat = cfg_plat.strip().lower()
                        admin_bare = admin_bare.strip()
                        if sid_plat and cfg_plat and cfg_plat != sid_plat:
                            continue
                        lookup_plats = [cfg_plat] if cfg_plat else configured_platforms
                    else:
                        admin_bare = admin_str
                        lookup_plats = [sid_plat] if sid_plat else configured_platforms
                    if not admin_bare:
                        continue
                    for lookup_plat in lookup_plats:
                        if not lookup_plat:
                            continue
                        get_by_uid = getattr(chat_cap, "get_stream_by_user_id", None)
                        if not callable(get_by_uid):
                            continue
                        admin_stream = get_by_uid(admin_bare, platform=lookup_plat)
                        if asyncio.iscoroutine(admin_stream) or hasattr(admin_stream, "__await__"):
                            admin_stream = await admin_stream
                        if isinstance(admin_stream, dict):
                            admin_sid = str(admin_stream.get("session_id", "") or admin_stream.get("stream_id", "")).strip()
                            ret_plat = str(admin_stream.get("platform") or "").strip().lower() or self._infer_stream_platform(admin_sid)
                            ret_uid = str(admin_stream.get("user_id") or "").strip()
                            is_grp = bool(admin_stream.get("is_group_session")) or bool(admin_stream.get("group_id"))
                            if (
                                admin_sid == sid
                                and not is_grp
                                and bool(ret_uid)
                                and bool(ret_plat)
                                and ret_plat == lookup_plat
                                and self._is_admin(ret_uid, platform=ret_plat)
                            ):
                                return True, False
            except Exception as exc:
                self._log("debug", "核验主动推送会话权限异常 (Fail-Closed): %s", exc)

        return False, False

    async def _on_job_finished(self, summary: dict[str, Any]) -> None:
        """后台长任务结束通知回调。"""
        stream_id = str(summary.get("stream_id") or "").strip()
        self._audit.log(
            source="BackgroundJob",
            action="job_finish",
            user_id="",
            stream_id=stream_id,
            group_id="",
            params={"job_id": summary.get("job_id"), "status": summary.get("status")},
            risk_level="low",
            success=summary.get("status") == "completed",
            detail=f"returncode={summary.get('returncode')} elapsed={summary.get('elapsed_seconds')}s",
        )
        if not stream_id:
            return
        push_ok, _ = await self._is_stream_allowed_for_proactive_push(stream_id)
        if not push_ok:
            self._log("warning", "后台任务结束通知已拦截：目标会话 [%s] 当前不再具备接收权限", stream_id)
            return
        tail = summary.get("tail_output") or "(无输出)"
        if len(tail) > 1200:
            tail = "...[已截断]\n" + tail[-1200:]
        msg = (
            f"【后台任务结束通知】\n"
            f"任务 ID: {summary.get('job_id')}\n"
            f"状态: {summary.get('status')} (退出码: {summary.get('returncode')})\n"
            f"耗时: {summary.get('elapsed_seconds')} 秒\n"
            f"日志文件: {summary.get('log_path')}\n"
            f"末尾输出:\n{tail}"
        )
        try:
            await self.ctx.send.text(msg, stream_id)
        except Exception as exc:
            self._log("debug", "发送后台任务通知失败: %s", exc)

    async def _send_watchdog_alert(self, text: str, target_stream_id: str) -> None:
        """看门狗主动告警推送（复核目标权限，否则自动查找首位管理员私聊流）。"""
        sid = str(target_stream_id or "").strip()
        if sid:
            push_ok, _ = await self._is_stream_allowed_for_proactive_push(sid)
            if not push_ok:
                self._log("warning", "看门狗目标会话 [%s] 已无群聊/接收权限，自动改发管理员私聊", sid)
                sid = ""
        if not sid:
            try:
                for admin_raw in self._cfg.security.admin_users:
                    admin_str = str(admin_raw or "").strip()
                    if not admin_str:
                        continue
                    if ":" in admin_str:
                        cfg_plat, admin_bare = admin_str.split(":", 1)
                        lookup_plat = cfg_plat.strip().lower() or "qq"
                        admin_bare = admin_bare.strip()
                    else:
                        lookup_plat = "qq"
                        admin_bare = admin_str
                    if not admin_bare:
                        continue
                    admin_stream = await self.ctx.chat.get_stream_by_user_id(admin_bare, platform=lookup_plat)
                    if isinstance(admin_stream, dict):
                        ret_plat = str(admin_stream.get("platform") or "").strip().lower() or lookup_plat
                        is_grp = bool(admin_stream.get("is_group_session")) or bool(admin_stream.get("group_id"))
                        if is_grp or ret_plat != lookup_plat:
                            continue
                        cand_sid = str(admin_stream.get("session_id", "") or admin_stream.get("stream_id", "")).strip()
                        if cand_sid:
                            sid = cand_sid
                            break
            except Exception:
                sid = ""
        if sid:
            try:
                await self.ctx.send.text(text, sid)
            except Exception as exc:
                self._log("debug", "发送看门狗告警失败: %s", exc)

    # ------------------------------------------------------------------
    # 自主任务引擎 SDK 能力桥接
    # ------------------------------------------------------------------

    async def _engine_llm_generate(
        self,
        prompt: str | list[dict[str, Any]],
        *,
        task_name: str = "planner",
        model_name: str = "",
        timeout_ms: int = 240000,
    ) -> dict[str, Any]:
        llm = getattr(self.ctx, "llm", None)
        if llm is None:
            return {"success": False, "error": "宿主 LLM 能力不可用"}
        resolved_task = str(task_name or "utils").strip() or "utils"
        resolved_model = str(model_name or "").strip()
        return await llm.generate(
            prompt=prompt,
            model="",
            task_name=resolved_task,
            model_name=resolved_model,
            timeout_ms=max(1000, int(timeout_ms)),
        )

    async def _engine_llm_generate_with_tools(
        self,
        prompt: str | list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]],
        task_name: str = "planner",
        model_name: str = "",
    ) -> dict[str, Any]:
        llm = getattr(self.ctx, "llm", None)
        if llm is None:
            return {"success": False, "error": "宿主 LLM 能力不可用"}
        resolved_task = str(task_name or "utils").strip() or "utils"
        resolved_model = str(model_name or "").strip()
        return await llm.generate_with_tools(
            prompt=prompt,
            tools=tools,
            model="",
            task_name=resolved_task,
            model_name=resolved_model,
            timeout_ms=240000,
        )

    @staticmethod
    def _unwrap_streams_payload(raw: Any) -> list[dict[str, Any]] | None:
        """从 SDK 或适配器返回值中安全提取流字典列表；若返回类型无效（如未配置 Mock）返回 None。"""
        if isinstance(raw, dict):
            raw = raw.get("streams") if "streams" in raw else raw.get("data")
        if isinstance(raw, (list, tuple)):
            return [s for s in raw if isinstance(s, dict)]
        return None

    async def _refresh_authorized_streams_cache(self, *, force: bool = False) -> bool:
        """刷新已授权私聊/群聊会话与活跃流元数据缓存（60 秒 TTL，异常 fail-closed）。"""
        now = time.time()
        if not force and now - self._auth_stream_cache_ts < 60.0:
            return True

        chat_cap = getattr(self.ctx, "chat", None)
        if chat_cap is None:
            return False

        next_meta: dict[str, dict[str, Any]] = {}
        next_priv: set[str] = set()
        next_grp: set[str] = set()
        fetched_any = False

        def _ingest_stream(
            s: dict[str, Any],
            force_group: bool | None = None,
            default_platform: str = "",
        ) -> None:
            s_id = str(s.get("session_id") or s.get("stream_id") or "").strip()
            if not s_id:
                return
            platform_val = str(s.get("platform") or "").strip().lower()
            if not platform_val:
                platform_val = self._infer_stream_platform(s_id) or str(default_platform or "").strip().lower()
            u_id = str(s.get("user_id") or "").strip()
            g_id = str(s.get("group_id") or s.get("id") or "").strip()
            acct_id = str(s.get("account_id") or "").strip()
            if force_group is not None:
                is_group = force_group
            else:
                raw_is_group = s.get("is_group_session")
                if isinstance(raw_is_group, bool):
                    is_group = raw_is_group
                else:
                    is_group = str(s.get("chat_type") or "").lower() == "group" or bool(g_id)

            next_meta[s_id] = {
                "session_id": s_id,
                "platform": platform_val,
                "user_id": u_id,
                "group_id": g_id,
                "account_id": acct_id,
                "is_group_session": is_group,
            }
            if not is_group:
                if self._is_admin(u_id, platform=platform_val):
                    next_priv.add(s_id)
            elif self._cfg.security.allow_in_groups:
                if self._is_group_allowed(g_id, platform=platform_val):
                    next_grp.add(s_id)

        all_fn = getattr(chat_cap, "get_all_streams", None)
        used_all_streams = False
        if callable(all_fn):
            try:
                raw_all = all_fn("all_platforms")
                if asyncio.iscoroutine(raw_all) or hasattr(raw_all, "__await__"):
                    raw_all = await raw_all
                parsed_all = self._unwrap_streams_payload(raw_all)
                if parsed_all is not None:
                    for item in parsed_all:
                        _ingest_stream(item, force_group=None, default_platform="")
                    fetched_any = True
                    used_all_streams = True
            except Exception as exc:
                self._log("debug", "调用 chat.get_all_streams 失败，回退分流查询: %s", exc)

        if not used_all_streams:
            try:
                priv_fn = getattr(chat_cap, "get_private_streams", None)
                grp_fn = getattr(chat_cap, "get_group_streams", None)
                for plat_q in self._get_configured_platforms():
                    if callable(priv_fn):
                        raw_priv = priv_fn(plat_q)
                        if asyncio.iscoroutine(raw_priv) or hasattr(raw_priv, "__await__"):
                            raw_priv = await raw_priv
                        parsed_priv = self._unwrap_streams_payload(raw_priv)
                        if parsed_priv is not None:
                            for item in parsed_priv:
                                _ingest_stream(item, force_group=False, default_platform="")
                            fetched_any = True

                    if callable(grp_fn):
                        raw_grp = grp_fn(plat_q)
                        if asyncio.iscoroutine(raw_grp) or hasattr(raw_grp, "__await__"):
                            raw_grp = await raw_grp
                        parsed_grp = self._unwrap_streams_payload(raw_grp)
                        if parsed_grp is not None:
                            for item in parsed_grp:
                                _ingest_stream(item, force_group=True, default_platform="")
                            fetched_any = True
            except Exception as exc:
                self._log("debug", "刷新已授权会话缓存失败 (fail-closed): %s", exc)
                return False

        if not fetched_any:
            return False

        self._stream_meta_cache = next_meta
        self._auth_private_stream_ids = next_priv
        self._auth_group_stream_ids = next_grp
        self._auth_stream_ids = next_priv | next_grp
        self._auth_stream_cache_ts = now
        return True

    async def _is_session_authorized_for_tools(self, session_id: str) -> bool:
        """检查当前会话是否属于管理员私聊或已授权群聊（带 60 秒缓存，异常 fail-closed）。"""
        sid = str(session_id or "").strip()
        if not sid:
            return False
        if not await self._refresh_authorized_streams_cache(force=False):
            return False
        return sid in self._auth_stream_ids

    async def _is_session_turn_authorized(self, session_id: str) -> tuple[bool, bool]:
        """细粒度校验当前 Hook 轮次是否允许工具暴露与防截断保护，返回 (authorized, is_group_session)。"""
        sid = str(session_id or "").strip()
        if not sid:
            return False, False
        if not await self._refresh_authorized_streams_cache(force=False):
            return False, False
        if sid in self._auth_private_stream_ids:
            return True, False
        if sid in self._auth_group_stream_ids and self._cfg.security.allow_in_groups:
            meta = self._stream_meta_cache.get(sid) or {}
            plat = str(meta.get("platform") or "").strip().lower() or self._infer_stream_platform(sid)
            lease, last_uid, real_gid, resolved_plat = await self._resolve_group_turn_state(
                sid,
                platform_hint=plat,
            )
            if (
                lease is not None
                and last_uid
                and self._is_admin(last_uid, platform=resolved_plat)
                and self._is_group_allowed(real_gid or str(meta.get("group_id") or ""), platform=resolved_plat)
            ):
                return True, True
            return False, True
        return False, False

    async def _read_host_config_str(self, key: str, default: str = "") -> str:
        """从宿主 config.get 安全读取字符串配置项。"""
        cfg_cap = getattr(self.ctx, "config", None)
        if cfg_cap is None:
            return default
        get_fn = getattr(cfg_cap, "get", None)
        if not callable(get_fn):
            return default
        try:
            raw = get_fn(key, default=default)
            if asyncio.iscoroutine(raw) or hasattr(raw, "__await__"):
                raw = await raw
            if isinstance(raw, dict) and "value" in raw:
                raw = raw.get("value")
            if isinstance(raw, bool) or not isinstance(raw, (str, int, float)):
                return default
            text = str(raw).strip()
            return text or default
        except Exception:
            return default

    async def _get_bot_nickname(self) -> str:
        now = time.time()
        ts, cached = self._bot_nickname_cache
        if cached and now - ts < 60.0:
            return cached
        resolved = await self._read_host_config_str("bot.nickname", "") or "麦麦"
        self._bot_nickname_cache = (now, resolved)
        return resolved

    async def _get_bot_keywords(self) -> list[str]:
        """获取机器人昵称与别名关键词列表（带 60 秒缓存，供群聊点名触发校验使用）。"""
        now = time.time()
        ts, cached = self._bot_keywords_cache
        if cached and now - ts < 60.0:
            return list(cached)

        keywords: list[str] = []
        nick = await self._get_bot_nickname()
        if nick:
            keywords.append(nick)

        cfg_cap = getattr(self.ctx, "config", None)
        get_fn = getattr(cfg_cap, "get", None) if cfg_cap is not None else None
        if callable(get_fn):
            try:
                raw_aliases = get_fn("bot.alias_names", default=[])
                if asyncio.iscoroutine(raw_aliases) or hasattr(raw_aliases, "__await__"):
                    raw_aliases = await raw_aliases
                if isinstance(raw_aliases, dict) and "value" in raw_aliases:
                    raw_aliases = raw_aliases.get("value")
                if isinstance(raw_aliases, (list, tuple, set)):
                    for item in raw_aliases:
                        s = str(item or "").strip()
                        if s:
                            keywords.append(s)
                elif isinstance(raw_aliases, str) and raw_aliases.strip():
                    for seg in re.split(r"[,，]+", raw_aliases):
                        s = seg.strip()
                        if s:
                            keywords.append(s)
            except Exception:
                pass

        dedup: list[str] = []
        seen: set[str] = set()
        for kw in keywords:
            k_low = kw.lower()
            if k_low and k_low not in seen:
                seen.add(k_low)
                dedup.append(kw)
        self._bot_keywords_cache = (now, dedup)
        return list(dedup)

    async def _get_bot_qq_account(self) -> str:
        now = time.time()
        ts, cached = self._bot_qq_cache
        if now - ts < 60.0:
            return cached
        resolved = await self._read_host_config_str("bot.qq_account", "")
        self._bot_qq_cache = (now, resolved)
        return resolved

    async def _resolve_forward_sender_identity(
        self,
        stream_id: str,
        fallback_user_id: str = "",
    ) -> tuple[str, str]:
        """解析合并转发节点所需的合规发送者身份 (user_id, nickname)，避免空 uin 被适配器拒收。"""
        meta = self._stream_meta_cache.get(stream_id)
        if not meta or not str(meta.get("account_id") or "").strip():
            await self._refresh_authorized_streams_cache(force=False)
            meta = self._stream_meta_cache.get(stream_id)

        bot_uid = str((meta or {}).get("account_id") or "").strip()
        if not bot_uid:
            bot_uid = await self._get_bot_qq_account()
        if not bot_uid:
            fb = str(fallback_user_id or "").strip()
            bot_uid = fb.split(":")[-1].strip() if ":" in fb else fb
        if not bot_uid:
            for admin_raw in self._cfg.security.admin_users:
                bare = str(admin_raw or "").split(":")[-1].strip()
                if bare:
                    bot_uid = bare
                    break
        if not bot_uid:
            bot_uid = "10000"

        bot_name = await self._get_bot_nickname()
        return bot_uid, bot_name

    def _build_core_tool_openai_definitions(self) -> list[dict[str, Any]]:
        """构造需在已授权会话中按需暴露给 Planner 的核心工具 OpenAI Function 定义。"""
        method_names = [
            attr
            for attr in _CORE_EXPOSED_TOOL_ATTRS
            if self._cfg.agent_tasks.enabled or attr != "handle_tool_manage_agent_task"
        ]

        definitions: list[dict[str, Any]] = []
        for method_name in method_names:
            method = getattr(self, method_name, None)
            if method is None:
                continue
            info = getattr(method, _COMPONENT_INFO_ATTR, None)
            if info is None:
                continue
            tool_name = str(getattr(info, "name", "") or "").strip()
            tool_desc = str(getattr(info, "description", "") or "").strip()
            if not tool_name or not tool_desc:
                continue

            raw_params = getattr(info, "parameters", None)
            schema: dict[str, Any] | None = None
            if _build_tool_parameters_schema is not None and isinstance(raw_params, list) and raw_params:
                schema = _build_tool_parameters_schema(raw_params)
            if schema is None:
                raw_dict = getattr(info, "parameters_raw", None)
                if isinstance(raw_dict, dict) and raw_dict:
                    schema = _build_tool_parameters_schema(raw_dict) if _build_tool_parameters_schema else dict(raw_dict)
            if not isinstance(schema, dict):
                schema = {"type": "object", "properties": {}, "required": []}
            else:
                schema = dict(schema)
                if not isinstance(schema.get("required"), list):
                    schema["required"] = []
                props = schema.get("properties")
                if isinstance(props, dict):
                    normalized_props: dict[str, Any] = {}
                    for pname, pschema in props.items():
                        if isinstance(pschema, dict) and pschema.get("type") == "object" and not isinstance(pschema.get("required"), list):
                            pschema_copy = dict(pschema)
                            pschema_copy["required"] = []
                            normalized_props[pname] = pschema_copy
                        else:
                            normalized_props[pname] = pschema
                    schema["properties"] = normalized_props

            definitions.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "description": tool_desc,
                        "parameters": schema,
                    },
                }
            )
        return definitions

    @staticmethod
    def _maybe_attach_delivery_hint(res: dict[str, Any], text_sample: Any) -> dict[str, Any]:
        """当成功工具输出较长或为多行结构化数据时，附加提示引导优先使用合并转发交付。"""
        if not isinstance(res, dict) or not res.get("success"):
            return res
        text = str(text_sample or "").strip()
        if not text:
            return res
        non_empty_lines = sum(1 for ln in text.splitlines() if ln.strip())
        if len(text) >= LONG_OUTPUT_HINT_CHARS or non_empty_lines >= LONG_OUTPUT_HINT_LINES:
            res["delivery_hint"] = (
                "输出内容较长或包含多条结构化信息（超过普通气泡舒适阅读范围）。"
                "如需向用户展示完整正文或列表，请优先调用 send_forward_report 打包成合并转发聊天记录发送，"
                "随后仅用 reply 发一两句简短提示；若只需一句话结论，可直接调用 reply 并把核心结论写进 chat_anlyze。"
            )
        return res

    def _get_all_sandbox_tool_names(self) -> set[str]:
        """返回本插件注册的全部工具名称集合，用于在未授权群聊/轮次动态剥离 Schema。"""
        names = set(_ALL_SANDBOX_TOOL_NAMES)
        for attr in dir(self):
            if not attr.startswith("handle_tool_"):
                continue
            method = getattr(self, attr, None)
            info = getattr(method, _COMPONENT_INFO_ATTR, None) if method is not None else None
            tname = str(getattr(info, "name", "") or "").strip() if info is not None else ""
            if tname:
                names.add(tname)
        return names

    def _strip_sandbox_tool_definitions(self, raw_tool_defs: list[Any]) -> list[Any]:
        """从 Planner 的 tool_definitions 列表中彻底移除本插件全部系统工具。"""
        sandbox_names = self._get_all_sandbox_tool_names()
        filtered: list[Any] = []
        for td in raw_tool_defs:
            if not isinstance(td, dict):
                filtered.append(td)
                continue
            fn = td.get("function")
            tname = fn.get("name") if isinstance(fn, dict) else td.get("name")
            if isinstance(tname, str) and tname.strip() in sandbox_names:
                continue
            filtered.append(td)
        return filtered

    @HookHandler(
        "chat.receive.after_process",
        name="sandbox_inbound_auth_observer",
        description="观察入站群聊消息，实时净化提取管理员本轮原话并维护轮次租约边界。",
        mode=HookMode.BLOCKING,
        order=HookOrder.NORMAL,
        timeout_ms=1500,
        error_policy=ErrorPolicy.SKIP,
    )
    async def observe_inbound_message_auth(self, **kwargs: Any) -> dict[str, Any]:
        """在入站消息完成后记录群聊管理员纯净发言与点名状态（绝不修改原消息对象）。"""
        self._ensure_components_synced()
        if not self._cfg.plugin.enabled:
            return {"action": "continue"}

        msg = kwargs.get("message")
        if not isinstance(msg, dict):
            return {"action": "continue"}

        session_id = str(msg.get("session_id") or kwargs.get("session_id") or kwargs.get("stream_id") or "").strip()
        if not session_id:
            return {"action": "continue"}

        # 私聊消息快速退出，避免触发异步宿主配置读取
        msg_info = msg.get("message_info") or {}
        g_info = (msg_info.get("group_info") if isinstance(msg_info, dict) else None) or msg.get("group_info") or msg.get("group") or {}
        has_group = bool(
            (isinstance(g_info, dict) and (g_info.get("group_id") or g_info.get("id")))
            or msg.get("group_id")
            or (isinstance(msg.get("group"), (str, int)) and str(msg.get("group")).strip())
        )
        if not has_group:
            return {"action": "continue"}

        bot_ids = await self._collect_known_bot_ids(session_id, msg)
        base_bot_ids = {b.lower() for b in bot_ids}
        is_bot, uid_raw, gid_raw, msg_plat = extract_msg_ids_and_bot_flag(msg, base_bot_ids)
        if not gid_raw or is_bot:
            return {"action": "continue"}

        plat = msg_plat or self._infer_stream_platform(session_id, kwargs, msg)
        uid_bare = uid_raw.split(":", 1)[-1].strip() if ":" in uid_raw else uid_raw
        gid_bare = gid_raw.split(":", 1)[-1].strip() if ":" in gid_raw else gid_raw

        if not self._is_group_allowed(gid_raw, platform=plat):
            self._group_lease_store.record_non_admin_message(
                session_id,
                sender_bare_id=uid_bare,
                group_bare_id=gid_bare,
            )
            return {"action": "continue"}

        if self._is_admin(uid_raw, platform=plat):
            clean_text = extract_clean_sender_text(msg)
            bot_keywords = await self._get_bot_keywords()
            mentioned = detect_bot_addressed(
                msg,
                clean_text,
                bot_account_ids=bot_ids,
                bot_keywords=bot_keywords,
            )
            self._group_lease_store.record_admin_message(
                session_id=session_id,
                admin_scoped_id=format_scoped_id(plat, uid_raw),
                group_scoped_id=format_scoped_id(plat, gid_raw),
                platform=plat,
                message_id=str(msg.get("message_id") or "").strip(),
                clean_text=clean_text,
                mentioned_bot=mentioned,
                require_mention=self._cfg.security.group_require_mention,
                ttl_seconds=self._cfg.security.group_intent_ttl_seconds,
                now=None,
            )
        else:
            self._group_lease_store.record_non_admin_message(
                session_id,
                sender_bare_id=uid_bare,
                group_bare_id=gid_bare,
            )
        return {"action": "continue"}

    @HookHandler(
        "maisaka.planner.before_request",
        name="sandbox_tools_context_inject",
        description="向已授权会话的 Planner 注入通用执行/交付准则、沙盒工具列表及核心工具定义。",
        mode=HookMode.BLOCKING,
        order=HookOrder.LATE,
        timeout_ms=2500,
        error_policy=ErrorPolicy.SKIP,
    )
    async def inject_sandbox_tools_context(self, **kwargs: Any) -> dict[str, Any]:
        """在 Planner 请求前按轮次授权状态动态注入或彻底剥离本插件系统工具与准则。"""
        modified_kwargs = dict(kwargs)
        self._ensure_components_synced()

        raw_tool_defs = kwargs.get("tool_definitions")
        if isinstance(raw_tool_defs, list) and len(raw_tool_defs) == 0:
            # 跳过 expression_selector / tool_result_condenser 等无工具内部辅助请求
            return {"action": "continue", "modified_kwargs": modified_kwargs}

        if not (self._cfg.plugin.enabled and self._cfg.security.enable_llm_tools):
            if isinstance(raw_tool_defs, list):
                modified_kwargs["tool_definitions"] = self._strip_sandbox_tool_definitions(raw_tool_defs)
            return {"action": "continue", "modified_kwargs": modified_kwargs}

        session_id = str(kwargs.get("session_id") or "").strip()
        items = kwargs.get("items")
        if not session_id or not isinstance(items, list):
            if isinstance(raw_tool_defs, list):
                modified_kwargs["tool_definitions"] = self._strip_sandbox_tool_definitions(raw_tool_defs)
            return {"action": "continue", "modified_kwargs": modified_kwargs}

        self._group_lease_store.expire_if_reply_completed(session_id)
        auth_ok, _ = await self._is_session_turn_authorized(session_id)
        if not auth_ok:
            if isinstance(raw_tool_defs, list):
                modified_kwargs["tool_definitions"] = self._strip_sandbox_tool_definitions(raw_tool_defs)
            return {"action": "continue", "modified_kwargs": modified_kwargs}

        lines = [
            "【管理员授权工具执行与交付准则】",
            "1. 复用优先：完成资料查询、抓取或周期检查等任务前，优先查阅下方沙盒工具箱，命中现成工具时直接调用 manage_workspace_tools(action=\"run\", name=...)。",
            "2. 复杂与定时任务：多步研究、长时间执行或周期/延时要求，调用 manage_agent_task 安排后台自主完成。",
            "3. 自建工具规范：调用 manage_workspace_tools(action=\"save\") 编写/修复工具时，必须包含 if __name__ == '__main__': 入口并向 stdout 打印 JSON（默认会自动试跑校验）。",
            "4. 结果交付路由：",
            "   - 简短回复（5 行以内且 350 字以内）：直接调用 reply，并务必把真实结论与关键数据完整写入 chat_anlyze，严禁未发出正文就空口承诺「整理好了这就发你」。",
            "   - 长报告、新闻简报、多条目列表或大段分析（超过 350 字或超过 5 行）：先调用 send_forward_report 打包为合并转发聊天记录送达，再调用 reply 发一两句简短提示，禁止大段文字直接刷屏或被分段器截断。",
        ]
        policy = self._effective_high_risk_policy()
        if policy == "agent_eval":
            lines.append(
                "5. 安全风控策略（Agent 自主评估模式）：系统已开启自主安全评估（high_risk_policy=agent_eval）。"
                "文件改动必须严格限制在沙盒工作区内；若工具调用被安全评估直接拒绝，不会触发聊天二次确认消息，"
                "严禁要求用户发送 /确认执行 或 /确认写入，请直接改用沙盒内安全操作或向用户说明限制。"
            )
        elif policy == "reject":
            lines.append(
                "5. 安全风控策略（严格直拒模式）：系统已开启高危直拒模式（high_risk_policy=reject）。"
                "命中高危风控或沙盒外写入会直接被拒绝且不触发聊天确认，严禁要求用户发送 /确认执行 或 /确认写入。"
            )
        if self._cfg.agent_tasks.enabled:
            tools = await asyncio.to_thread(self._toolsmith.list_tools)
            if tools:
                lines.append("")
                lines.append("【沙盒工具箱已沉淀工具清单】")
                for item in tools[:15]:
                    t_name = str(item.get("name") or "")
                    t_status = str(item.get("last_status") or "saved")
                    t_desc = str(item.get("description") or "").replace("\n", " ")[:100]
                    lines.append(f"- {t_name} [{t_status}]: {t_desc}")

        system_item = {
            "item_type": "SystemMessageItem",
            "meta": {
                "item_id": f"sandbox_tools_{uuid4().hex[:10]}",
                "logical_turn_id": None,
                "timestamp": datetime.now().isoformat(),
            },
            "parts": [{"type": "text", "text": "\n".join(lines)}],
        }
        modified_kwargs["items"] = [*items, system_item]

        if isinstance(raw_tool_defs, list):
            merged_defs = list(raw_tool_defs)
            existing_names: set[str] = set()
            for td in merged_defs:
                if not isinstance(td, dict):
                    continue
                fn = td.get("function")
                tname = fn.get("name") if isinstance(fn, dict) else td.get("name")
                if isinstance(tname, str) and tname.strip():
                    existing_names.add(tname.strip())
            for extra_def in self._build_core_tool_openai_definitions():
                ename = str((extra_def.get("function") or {}).get("name") or "").strip()
                if ename and ename not in existing_names:
                    merged_defs.append(extra_def)
                    existing_names.add(ename)
            modified_kwargs["tool_definitions"] = merged_defs

        return {"action": "continue", "modified_kwargs": modified_kwargs}

    @HookHandler(
        "maisaka.planner.after_response",
        name="sandbox_planner_turn_tracker",
        description="绑定群聊管理员授权租约与 Planner logical_turn_id，阻断跨轮重放。",
        mode=HookMode.BLOCKING,
        order=HookOrder.NORMAL,
        timeout_ms=1500,
        error_policy=ErrorPolicy.SKIP,
    )
    async def track_planner_turn_lifecycle(self, **kwargs: Any) -> dict[str, Any]:
        """跟踪真实 Planner logical_turn_id；检测到开启新轮次时立即销毁旧群聊租约。"""
        self._ensure_components_synced()
        if not self._cfg.plugin.enabled:
            return {"action": "continue"}

        session_id = str(kwargs.get("session_id") or "").strip()
        if not session_id:
            return {"action": "continue"}

        raw_outputs = kwargs.get("output_items") or kwargs.get("response_items") or []
        turn_id = str(kwargs.get("logical_turn_id") or "").strip()
        if not turn_id:
            if isinstance(raw_outputs, list):
                for out_item in raw_outputs:
                    if not isinstance(out_item, dict):
                        continue
                    meta = out_item.get("meta")
                    if isinstance(meta, dict):
                        lt = str(meta.get("logical_turn_id") or "").strip()
                        if lt:
                            turn_id = lt
                            break

        if turn_id:
            reply_mode = extract_reply_mode_from_output_items(raw_outputs)
            self._group_lease_store.on_planner_response(
                session_id,
                turn_id,
                pending_reply_mode=reply_mode,
            )
        return {"action": "continue"}

    @HookHandler(
        "maisaka.reply.before_post_process",
        name="sandbox_long_reply_guard",
        description="保护已授权会话的长回复不被宿主分段器误吞替换为随机默认文本。",
        mode=HookMode.BLOCKING,
        order=HookOrder.LATE,
        timeout_ms=2000,
        error_policy=ErrorPolicy.SKIP,
    )
    async def guard_authorized_long_reply(self, **kwargs: Any) -> dict[str, Any]:
        """当已授权会话生成的回复逼近宿主分段器截断阈值时，安全跳过规则拆句与长度拦截，并标记轮次回复完成。"""
        modified_kwargs = dict(kwargs)
        self._ensure_components_synced()
        session_id = str(kwargs.get("session_id") or "").strip()
        reply_tool_args = kwargs.get("reply_tool_args")
        after_reply: str | None = None
        if isinstance(reply_tool_args, dict) and "after_reply" in reply_tool_args:
            after_reply = str(reply_tool_args.get("after_reply") or "").strip() or None
        if session_id:
            self._group_lease_store.mark_reply_completed(session_id, after_reply=after_reply)

        if not (self._cfg.plugin.enabled and self._cfg.security.enable_llm_tools):
            return {"action": "continue", "modified_kwargs": modified_kwargs}

        if not session_id:
            return {"action": "continue", "modified_kwargs": modified_kwargs}

        auth_ok, _ = await self._is_session_turn_authorized(session_id)
        if not auth_ok:
            return {"action": "continue", "modified_kwargs": modified_kwargs}

        text = str(kwargs.get("response") or "").strip()
        if not text:
            return {"action": "continue", "modified_kwargs": modified_kwargs}

        reply_style = (
            str(reply_tool_args.get("reply_style") or "").strip()
            if isinstance(reply_tool_args, dict)
            else ""
        )
        non_empty_lines = sum(1 for ln in text.splitlines() if ln.strip())
        sentence_breaks = len(re.findall(r"[。！？!?]+|\n+", text))
        is_risky_long = (
            len(text) > 850
            or non_empty_lines >= 6
            or (sentence_breaks >= 7 and len(text) >= 200)
            or (reply_style == "长回复" and (len(text) >= 400 or non_empty_lines >= 5))
        )
        if is_risky_long:
            modified_kwargs["skip_post_process"] = True
            modified_kwargs["enable_splitter"] = False
            modified_kwargs["enable_chinese_typo"] = False

        return {"action": "continue", "modified_kwargs": modified_kwargs}

    async def _engine_web_search(self, query: str, max_results: int = 5) -> dict[str, Any]:
        web_cap = getattr(self.ctx, "web", None)
        if web_cap is None:
            raise RuntimeError("宿主联网搜索能力未注入")
        return await web_cap.search(query, max_results=max_results)

    async def _engine_web_fetch(self, url: str) -> dict[str, Any]:
        web_cap = getattr(self.ctx, "web", None)
        if web_cap is None:
            raise RuntimeError("宿主网页抓取能力未注入")
        return await web_cap.fetch(url)

    async def _engine_polish_reply(
        self,
        stream_id: str,
        reference: str,
        format_instruction: str,
    ) -> str | None:
        maisaka = getattr(self.ctx, "maisaka", None)
        reply_cap = getattr(maisaka, "reply", None) if maisaka is not None else None
        if reply_cap is None:
            return None
        res = await reply_cap.generate(
            stream_id=stream_id,
            reference=reference,
            format_instruction=format_instruction,
            timeout_ms=120000,
        )
        if isinstance(res, dict) and res.get("success") and str(res.get("text") or "").strip():
            return str(res["text"]).strip()
        return None

    async def _engine_send_text(self, text: str, stream_id: str) -> bool:
        send_cap = getattr(self.ctx, "send", None)
        if send_cap is None or not stream_id:
            return False
        push_ok, _ = await self._is_stream_allowed_for_proactive_push(stream_id)
        if not push_ok:
            self._log("warning", "自主任务文本汇报已拦截：目标会话 [%s] 当前不再具备接收权限", stream_id)
            return False
        res = await send_cap.text(
            text,
            stream_id,
            sync_to_maisaka_history=True,
            maisaka_source_kind="sandbox_agent_task",
        )
        if isinstance(res, dict):
            return bool(res.get("sent") or res.get("success"))
        return bool(res)

    async def _engine_send_image(self, image_b64: str, stream_id: str) -> bool:
        send_cap = getattr(self.ctx, "send", None)
        if send_cap is None or not stream_id:
            return False
        push_ok, _ = await self._is_stream_allowed_for_proactive_push(stream_id)
        if not push_ok:
            self._log("warning", "自主任务图片汇报已拦截：目标会话 [%s] 当前不再具备接收权限", stream_id)
            return False
        res = await send_cap.image(
            image_b64,
            stream_id,
            sync_to_maisaka_history=True,
            maisaka_source_kind="sandbox_agent_task",
        )
        if isinstance(res, dict):
            return bool(res.get("sent") or res.get("success"))
        return bool(res)

    @staticmethod
    def _split_fallback_text_chunks(text: str, max_chunk: int = 2400, max_chunks: int = 3) -> list[str]:
        clean = str(text or "").strip()
        if not clean:
            return []
        if len(clean) <= max_chunk:
            return [clean]
        chunks: list[str] = []
        remaining = clean
        while remaining and len(chunks) < max_chunks - 1:
            if len(remaining) <= max_chunk:
                chunks.append(remaining)
                remaining = ""
                break
            cut = remaining.rfind("\n", 0, max_chunk)
            if cut < max_chunk // 2:
                cut = max_chunk
            chunks.append(remaining[:cut].rstrip())
            remaining = remaining[cut:].lstrip()
        if remaining:
            if len(remaining) > max_chunk:
                remaining = remaining[: max_chunk - 24].rstrip() + "\n...[内容过长已截断]"
            chunks.append(remaining)
        return chunks

    async def _send_forward_report_impl(
        self,
        *,
        stream_id: str,
        title: str,
        items: list[str] | None = None,
        content: str = "",
        intro: str = "",
        footer: str = "",
        fallback_user_id: str = "",
        source_kind: str = "sandbox_forward_report",
        allow_text_fallback: bool = True,
    ) -> tuple[bool, str, int, int, str]:
        """构造并发送结构化合并转发报告，返回 (ok, delivery_mode, node_count, total_chars, err_msg)。"""
        clean_stream = str(stream_id or "").strip()
        if not clean_stream:
            return False, "none", 0, 0, "缺少目标会话 stream_id。"

        send_cap = getattr(self.ctx, "send", None)
        if send_cap is None:
            return False, "none", 0, 0, "宿主消息发送能力不可用。"

        clean_title = str(title or "").strip()[:120]
        clean_intro = str(intro or "").strip()
        clean_content = str(content or "").strip()
        clean_footer = str(footer or "").strip()

        raw_nodes: list[str] = []
        if clean_intro:
            intro_block = f"【{clean_title}】\n{clean_intro}" if clean_title else clean_intro
            raw_nodes.extend(
                split_report_to_forward_items(
                    intro_block,
                    max_node_chars=MAX_FORWARD_NODE_CHARS,
                    max_nodes=MAX_FORWARD_NODES,
                )
            )

        if isinstance(items, list):
            for raw_item in items:
                item_str = str(raw_item or "").strip()
                if not item_str:
                    continue
                if len(item_str) > MAX_FORWARD_NODE_CHARS:
                    raw_nodes.extend(
                        split_report_to_forward_items(
                            item_str,
                            max_node_chars=MAX_FORWARD_NODE_CHARS,
                            max_nodes=MAX_FORWARD_NODES,
                        )
                    )
                else:
                    raw_nodes.append(item_str)

        if clean_content:
            raw_nodes.extend(
                split_report_to_forward_items(
                    clean_content,
                    max_node_chars=MAX_FORWARD_NODE_CHARS,
                    max_nodes=MAX_FORWARD_NODES,
                )
            )

        if not raw_nodes:
            return False, "none", 0, 0, "items 与 content 不能同时为空。"

        if clean_title and not clean_intro:
            if not raw_nodes[0].startswith(f"【{clean_title}】") and not raw_nodes[0].startswith(clean_title):
                prefixed = f"【{clean_title}】\n\n{raw_nodes[0]}"
                if len(prefixed) > MAX_FORWARD_NODE_CHARS:
                    raw_nodes = [
                        *split_report_to_forward_items(
                            prefixed,
                            max_node_chars=MAX_FORWARD_NODE_CHARS,
                            max_nodes=MAX_FORWARD_NODES,
                        ),
                        *raw_nodes[1:],
                    ]
                else:
                    raw_nodes[0] = prefixed

        if clean_footer:
            footer_piece = clean_footer[:MAX_FORWARD_NODE_CHARS]
            if len(raw_nodes) < MAX_FORWARD_NODES:
                raw_nodes.append(footer_piece)
            else:
                merged_last = f"{raw_nodes[-1]}\n\n{footer_piece}"
                if len(merged_last) > MAX_FORWARD_NODE_CHARS:
                    suffix = "\n...[尾部过长已截断]"
                    cap = max(32, MAX_FORWARD_NODE_CHARS - len(suffix))
                    merged_last = merged_last[:cap].rstrip() + suffix
                raw_nodes[-1] = merged_last

        # 严格限制节点数量与总字符数上限，避免超大载荷触发对端超时或异常
        if len(raw_nodes) > MAX_FORWARD_NODES:
            kept = raw_nodes[: MAX_FORWARD_NODES - 1]
            tail = "\n\n".join(raw_nodes[MAX_FORWARD_NODES - 1 :])
            suffix = "\n...[节点超出上限已截断]"
            if len(tail) > MAX_FORWARD_NODE_CHARS:
                tail = tail[: MAX_FORWARD_NODE_CHARS - len(suffix)].rstrip() + suffix
            raw_nodes = [*kept, tail]

        bounded_nodes: list[str] = []
        total_chars = 0
        for idx, node_text in enumerate(raw_nodes):
            text_piece = node_text.strip()
            if not text_piece:
                continue
            remaining = MAX_FORWARD_TOTAL_CHARS - total_chars
            if remaining <= 0:
                break
            if len(text_piece) > remaining:
                trunc_suffix = "\n...[内容过长已截断]"
                cap = max(32, remaining - len(trunc_suffix))
                text_piece = text_piece[:cap].rstrip() + trunc_suffix
                bounded_nodes.append(text_piece)
                total_chars += len(text_piece)
                break
            bounded_nodes.append(text_piece)
            total_chars += len(text_piece)

        if not bounded_nodes:
            return False, "none", 0, 0, "报告正文经过清洗后为空。"

        bot_uid, bot_name = await self._resolve_forward_sender_identity(
            clean_stream,
            fallback_user_id=fallback_user_id,
        )
        forward_nodes = [
            {
                "user_id": bot_uid,
                "nickname": bot_name,
                "user_nickname": bot_name,
                "segments": [{"type": "text", "data": node_text}],
            }
            for node_text in bounded_nodes
        ]
        preview = bounded_nodes[0].replace("\n", " ")[:240]
        plain_summary = (
            f"[合并转发报告] {clean_title or '报告'}（共 {len(forward_nodes)} 条）\n{preview}"
        ).strip()

        fwd_fn = getattr(send_cap, "forward", None)
        fwd_error = ""
        if callable(fwd_fn):
            try:
                res = fwd_fn(
                    forward_nodes,
                    clean_stream,
                    processed_plain_text=plain_summary,
                    storage_message=True,
                    sync_to_maisaka_history=True,
                    maisaka_source_kind=source_kind,
                )
                if asyncio.iscoroutine(res) or hasattr(res, "__await__"):
                    res = await res
                ok = bool(res.get("sent") or res.get("success")) if isinstance(res, dict) else bool(res)
                if ok:
                    return True, "forward", len(forward_nodes), total_chars, ""
                fwd_error = str(res.get("error") or "send.forward 返回失败") if isinstance(res, dict) else "send.forward 返回失败"
            except Exception as exc:
                fwd_error = str(exc)
                self._log("debug", "发送合并转发报告失败: %s", exc)
        else:
            fwd_error = "宿主 send.forward 不可用"

        if not allow_text_fallback:
            return False, "none", len(forward_nodes), total_chars, fwd_error

        text_fn = getattr(send_cap, "text", None)
        if not callable(text_fn):
            return False, "none", len(forward_nodes), total_chars, fwd_error or "降级文本发送不可用"

        full_text = "\n\n".join(bounded_nodes)
        chunks = self._split_fallback_text_chunks(full_text)
        sent_chunks = 0
        for chunk in chunks:
            try:
                tres = text_fn(
                    chunk,
                    clean_stream,
                    sync_to_maisaka_history=True,
                    maisaka_source_kind=source_kind,
                )
                if asyncio.iscoroutine(tres) or hasattr(tres, "__await__"):
                    tres = await tres
                tok = bool(tres.get("sent") or tres.get("success")) if isinstance(tres, dict) else bool(tres)
                if tok:
                    sent_chunks += 1
            except Exception as exc:
                self._log("debug", "合并转发降级纯文本发送异常: %s", exc)

        if sent_chunks > 0:
            return True, "text_fallback", sent_chunks, total_chars, fwd_error
        return False, "none", len(forward_nodes), total_chars, fwd_error or "合并转发与纯文本降级均发送失败"

    async def _engine_send_forward(
        self,
        stream_id: str,
        title: str,
        items: list[str],
        intro: str = "",
        footer: str = "",
    ) -> bool:
        """供后台任务引擎调用的合并转发能力桥接（仅走 forward，失败留给引擎降级/重投）。"""
        push_ok, _ = await self._is_stream_allowed_for_proactive_push(stream_id)
        if not push_ok:
            self._log("warning", "自主任务合并转发汇报已拦截：目标会话 [%s] 当前不再具备接收权限", stream_id)
            return False
        ok, _, _, _, _ = await self._send_forward_report_impl(
            stream_id=stream_id,
            title=title,
            items=items,
            intro=intro,
            footer=footer,
            source_kind="sandbox_agent_task",
            allow_text_fallback=False,
        )
        return ok

    def _check_task_still_authorized(self, task: dict[str, Any]) -> tuple[bool, str]:
        """定时任务触发前复核当前配置下的管理员与群聊白名单授权是否仍然有效。"""
        if not self._cfg.plugin.enabled:
            return False, "插件当前已配置禁用"
        creator_uid = str(task.get("creator_user_id") or "").strip()
        group_id = str(task.get("group_id") or "").strip()
        stream_id = str(task.get("stream_id") or "").strip()
        plat = self._infer_stream_platform(stream_id)
        if not self._is_admin(creator_uid, platform=plat):
            return False, f"创建者 [{creator_uid}] 已不在 admin_users 列表中"
        if not group_id and stream_id:
            meta = self._stream_meta_cache.get(stream_id)
            if isinstance(meta, dict) and meta.get("is_group_session"):
                group_id = str(meta.get("group_id") or "").strip()
            elif stream_id.endswith(":group"):
                parts = stream_id.split(":")
                group_id = parts[1].strip() if len(parts) >= 3 and parts[1].strip() else "__unknown_group__"
        if group_id and (not self._cfg.security.allow_in_groups or not self._is_group_allowed(group_id, platform=plat)):
            return False, f"群聊 [{group_id}] 当前未开启执行授权"
        return True, ""

    @staticmethod
    def _format_ts(ts: float | None) -> str:
        if not ts:
            return "-"
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")

    async def _queue_confirmation(
        self,
        kind: str,
        payload: dict[str, Any],
        user_id: str,
        stream_id: str,
        title: str,
        detail_lines: list[str],
        reasons: list[str] | None = None,
    ) -> dict[str, Any]:
        """挂起高危操作或沙盒外写入请求并向会话发送统一确认提示。"""
        ticket = self._confirm_store.add(
            kind=kind,
            payload=payload,
            requester_user_id=user_id,
            stream_id=stream_id,
            summary=title,
        )
        req_id = ticket["req_id"]
        confirm_cmd = "/确认写入" if kind == "file_write" else "/确认执行"
        body = [f"【安全警告 - {title}】"] + detail_lines
        if reasons:
            body.append("风险依据: " + "；".join(reasons))
        body.append(
            f"\n请在 60 秒内由原发起管理员在当前会话发送「{confirm_cmd}」或「{confirm_cmd} {req_id}」以授权执行；若非您本人意图请忽略此消息。"
        )
        if stream_id:
            await self.ctx.send.text("\n".join(body), stream_id)
        return {
            "success": False,
            "status": "pending_admin_confirmation",
            "req_id": req_id,
            "error": f"安全拦截（{title}）：已向当前会话发送二次确认提示（ID: {req_id}）。在管理员发送 {confirm_cmd} 授权前，操作未执行。",
        }

    @staticmethod
    def _build_self_protect_rejection(title: str, reason: str) -> dict[str, Any]:
        return {
            "success": False,
            "status": "rejected_by_safety_policy",
            "risk_level": "critical",
            "reason": reason,
            "violated_rules": ["插件自身保护红线"],
            "error": (
                f"安全风控拦截（{title}）：{reason}（未触发聊天二次确认）。"
                "请勿要求用户发送 /确认执行 或 /确认写入。"
            ),
        }

    def _check_plugin_self_protection(
        self,
        kind: str,
        payload: dict[str, Any],
        *,
        mutating_only: bool = False,
    ) -> str:
        """前置硬检：防止任何模式或配置下修改、覆盖或连带删除插件自身目录及其配置文件。"""
        if kind == "file_write":
            raw_p = str(payload.get("path") or "").strip()
            if raw_p and self._is_path_in_plugin_dir(Path(raw_p)):
                return "绝对禁止修改插件自身安装目录或配置文件（硬性安全红线）"
            return ""

        if kind in ("terminal_cmd", "bg_job"):
            cmd_str = str(payload.get("command") or "")
            mutating = is_mutating_command(cmd_str)
            if mutating_only and not mutating:
                return ""

            cwd_raw = str(payload.get("cwd_override") or payload.get("cwd") or "").strip()
            cwd_cleaned = strip_win32_namespace_prefix(cwd_raw) if cwd_raw else str(self._get_workspace_path())
            cwd_path = Path(cwd_cleaned)
            if self._is_path_in_plugin_dir(cwd_path):
                return "绝对禁止将插件自身目录作为命令工作目录执行变更或高危操作（硬性安全红线）"

            for raw_p in extract_command_paths(cmd_str):
                if self._is_path_touching_plugin_dir(Path(raw_p), check_ancestor=mutating):
                    return "绝对禁止通过命令行修改或连带删除插件自身目录（硬性安全红线）"

            # 解析相对路径 token 与引号片段（防御以插件上级目录为工作目录的相对路径或通配/当前目录删除）
            plugin_name_low = self._get_plugin_dir().name.lower()
            cwd_is_ancestor = self._is_path_touching_plugin_dir(cwd_path, check_ancestor=True)
            if cwd_is_ancestor and mutating and plugin_name_low in cmd_str.lower():
                return "绝对禁止在插件上级目录中通过命令操作插件自身目录（硬性安全红线）"

            tokens: list[str] = []
            for dbl, sgl in re.findall(r'"([^"]+)"|\'([^\']+)\'', cmd_str):
                tokens.append(dbl or sgl)
            for piece in re.split(r"[\s;|&><,()]+", cmd_str):
                cleaned_tok = piece.strip().strip("\"'")
                if cleaned_tok:
                    tokens.append(cleaned_tok)

            for tok in tokens:
                if tok.startswith("-") or re.fullmatch(r"/[A-Za-z]{1,4}", tok):
                    continue
                if "://" in tok:
                    continue
                tok_stripped = strip_win32_namespace_prefix(tok)
                if not tok_stripped:
                    continue
                try:
                    cand = Path(tok_stripped)
                    if not cand.is_absolute():
                        cand = cwd_path / cand
                    if self._is_path_touching_plugin_dir(cand, check_ancestor=mutating):
                        return "绝对禁止通过相对路径或父目录操作修改或删除插件自身目录（硬性安全红线）"
                except Exception:
                    continue
        return ""

    async def _handle_high_risk_gate(
        self,
        *,
        source: str,
        audit_action: str,
        kind: str,
        payload: dict[str, Any],
        user_id: str,
        stream_id: str,
        group_id: str,
        title: str,
        detail_lines: list[str],
        reasons: list[str],
        operation_context: dict[str, Any],
        audit_params: dict[str, Any],
    ) -> tuple[bool, dict[str, Any]]:
        """统一分发高危操作风控门禁：支持聊天二次确认、Agent 自主安全评估与直接拒绝。"""
        policy = self._effective_high_risk_policy()

        if policy == "confirm":
            self._audit.log(
                source,
                f"{audit_action}_pending",
                user_id,
                stream_id,
                group_id,
                audit_params,
                "high",
                False,
                "; ".join(reasons) or "等待二次确认",
            )
            queued = await self._queue_confirmation(
                kind=kind,
                payload=payload,
                user_id=user_id,
                stream_id=stream_id,
                title=title,
                detail_lines=detail_lines,
                reasons=reasons,
            )
            return False, queued

        if policy == "reject":
            reason_text = "；".join(reasons) if reasons else "命中高危安全门禁规则"
            self._audit.log(
                source,
                f"{audit_action}_rejected",
                user_id,
                stream_id,
                group_id,
                audit_params,
                "high",
                False,
                reason_text,
            )
            return False, {
                "success": False,
                "status": "rejected_by_safety_policy",
                "risk_level": "high",
                "reason": reason_text,
                "violated_rules": list(reasons),
                "error": (
                    f"安全风控拦截（{title}）：当前处于严格直拒模式（high_risk_policy=reject），"
                    f"已直接拒绝该操作且未触发聊天确认。依据：{reason_text}。"
                    "请勿要求用户发送 /确认执行 或 /确认写入。"
                ),
            }

        # policy == "agent_eval"：零聊天确认推送，前置硬检 + 独立安全评审模型裁决
        protect_err = self._check_plugin_self_protection(kind, payload)
        if protect_err:
            self._audit.log(
                source,
                f"{audit_action}_self_protect_reject",
                user_id,
                stream_id,
                group_id,
                audit_params,
                "critical",
                False,
                protect_err,
            )
            return False, self._build_self_protect_rejection(title, protect_err)

        model_task, model_name = self._resolve_safety_eval_model_route()
        eval_res = await self._safety_evaluator.evaluate(
            kind=kind,
            source=source,
            title=title,
            operation_context=operation_context,
            static_reasons=reasons,
            workspace_dir=self._get_workspace_path(),
            plugin_dir=self._get_plugin_dir(),
            rules_text=self._cfg.sandbox.safety_rules,
            model_task=model_task,
            model_name=model_name,
            timeout_seconds=self._cfg.sandbox.safety_eval_timeout_seconds,
        )
        eval_risk = str(eval_res.get("risk_level") or "high")
        eval_reason = str(eval_res.get("reason") or "").strip()

        if eval_res.get("allowed"):
            self._audit.log(
                source,
                f"{audit_action}_eval_allow",
                user_id,
                stream_id,
                group_id,
                audit_params,
                eval_risk,
                True,
                eval_reason or "安全评审通过",
            )
            return True, {"safety_eval": eval_res}

        violated = list(eval_res.get("violated_rules") or [])
        self._audit.log(
            source,
            f"{audit_action}_eval_reject",
            user_id,
            stream_id,
            group_id,
            audit_params,
            eval_risk,
            False,
            eval_reason or "安全评审拒绝",
        )
        return False, {
            "success": False,
            "status": "rejected_by_safety_policy",
            "risk_level": eval_risk,
            "reason": eval_reason,
            "violated_rules": violated,
            "error": (
                f"安全风控拦截（{title}）：Agent 自主安全评估已直接拒绝该操作（未触发聊天二次确认）。"
                f"拒绝原因：{eval_reason}。"
                "请勿要求用户发送 /确认执行 或 /确认写入，请改为符合安全规则的操作或向用户说明限制。"
            ),
        }

    async def _execute_pending_ticket(self, ticket: dict[str, Any]) -> tuple[bool, str]:
        """核销票据后执行对应已授权操作。"""
        kind = ticket["kind"]
        payload = ticket["payload"]

        if kind == "file_write":
            req_path = Path(payload["path"])
            content = str(payload.get("content") or "")
            act = str(payload.get("action") or "write")
            try:
                byte_len = self._write_text_file(req_path, act, content)
                return (
                    True,
                    f"管理员已完成双重确认授权：\n成功向沙盒外部文件写入数据！\n路径: {req_path}\n模式: {act}\n大小: {byte_len} 字节",
                )
            except Exception as exc:
                return False, f"写入外部文件时发生系统错误: {exc}"

        if kind == "terminal_cmd":
            cmd = str(payload["command"])
            cwd_override = payload.get("cwd_override")
            returncode, output = await self._execute_powershell(cmd, cwd_override=cwd_override)
            status_text = "成功" if returncode == 0 else f"异常退出(状态码: {returncode})"
            return returncode == 0, f"【已授权高危命令执行结果: {status_text}】\n{output}"

        if kind == "bg_job":
            cmd = str(payload["command"])
            cwd = str(payload["cwd"])
            timeout_sec = payload.get("timeout_seconds")
            ok, res = await self._job_manager.start_job(
                command=cmd,
                cwd=cwd,
                stream_id=ticket["stream_id"],
                user_id=ticket["requester_user_id"],
                timeout_seconds=timeout_sec,
                notify_callback=self._on_job_finished,
            )
            if not ok:
                return False, str(res)
            assert isinstance(res, dict)
            return True, (
                f"【已授权启动高危后台任务】\n"
                f"任务 ID: {res['job_id']} | PID: {res['pid']}\n"
                f"日志: {res['log_path']}\n"
                f"可使用 /job logs {res['job_id']} 查看输出。"
            )

        if kind == "process_kill":
            q = str(payload["query"])

            def _kill_sync() -> tuple[bool, str]:
                if q.isdigit():
                    cmd_args = ["taskkill", "/F", "/PID", q]
                else:
                    img_name = q if q.lower().endswith(".exe") else f"{q}.exe"
                    cmd_args = ["taskkill", "/F", "/IM", img_name]
                rc, _, stderr = run_subprocess_decoded(cmd_args)
                if rc == 0:
                    return True, f"已按管理员授权强杀进程: {q}"
                return False, f"终止进程失败: {stderr.strip() or '未找到匹配进程或权限不足'}"

            return await asyncio.to_thread(_kill_sync)

        if kind == "gui_input":
            args = dict(payload["args"])
            ok, msg, _ = await asyncio.to_thread(
                self._desktop.send_gui_input,
                action=args.get("action", ""),
                x=args.get("x"),
                y=args.get("y"),
                text=args.get("text", ""),
                keys=args.get("keys", ""),
                delta=args.get("delta", 0),
                window=args.get("window", ""),
                self_pid=os.getpid(),
                parent_pid=os.getppid(),
            )
            return ok, msg

        return False, f"未知的待确认票据类型: {kind}"

    # ------------------------------------------------------------------
    # 直达前缀指令 (@Command)
    # ------------------------------------------------------------------

    @Command("cmd_group_cmd", aliases=["/群聊控制", "/cmd_group", "/允许群聊", "/禁用群聊"], description="管理允许执行系统命令的群聊白名单及开关（仅限管理员）")
    async def cmd_group_cmd(self, **kwargs: Any) -> None:
        self._ensure_components_synced()
        if not self._cfg.plugin.enabled:
            return

        user_id, group_id, stream_id, platform = self._extract_caller_info_with_platform(kwargs)
        raw_text = self._extract_command_text(kwargs)
        if raw_text and not self._match_command_prefix(raw_text, _COMMAND_ALIASES["cmd_group_cmd"]):
            return

        if not group_id and stream_id:
            meta = self._stream_meta_cache.get(stream_id)
            if meta is None:
                await self._refresh_authorized_streams_cache(force=False)
                meta = self._stream_meta_cache.get(stream_id)
            if isinstance(meta, dict) and meta.get("is_group_session"):
                group_id = str(meta.get("group_id") or "").strip()
                if not platform:
                    platform = str(meta.get("platform") or "").strip().lower()
            elif stream_id.endswith(":group"):
                parts = stream_id.split(":")
                group_id = parts[1].strip() if len(parts) >= 3 and parts[1].strip() else "__unknown_group__"
                if not platform and len(parts) >= 3 and parts[0].strip():
                    platform = parts[0].strip().lower()

        if not self._is_admin(user_id, platform=platform):
            # 在未授权群聊中对非管理员保持完全静默，不暴露插件存在
            if group_id and not self._is_group_allowed(group_id, platform=platform):
                return
            if self._cfg.security.unauthorized_message:
                await self.ctx.send.text(self._cfg.security.unauthorized_message, stream_id)
            return

        parts = raw_text.split()
        first_word = parts[0].lower() if parts else ""
        subcmd = parts[1].lower() if len(parts) > 1 else ""

        if "/允许群聊" in first_word and not subcmd:
            subcmd = "add"
        elif "/禁用群聊" in first_word and not subcmd:
            subcmd = "del"

        curr_groups = list(self._cfg.security.allowed_groups)

        if subcmd in ("on", "enable", "开启", "开"):
            self._save_security_config(allow_in_groups=True)
            self._audit.log("Command", "cmd_group_on", user_id, stream_id, group_id, {}, "low", True)
            await self.ctx.send.text(
                f"【群聊系统控制设置】\n群聊系统命令总开关已开启 (allow_in_groups = true)。\n当前白名单群列表: {curr_groups or '无（请使用 /cmd_group add 添加群聊）'}",
                stream_id,
            )
            return

        if subcmd in ("off", "disable", "关闭", "关"):
            self._save_security_config(allow_in_groups=False)
            self._audit.log("Command", "cmd_group_off", user_id, stream_id, group_id, {}, "low", True)
            await self.ctx.send.text(
                "【群聊系统控制设置】\n群聊系统命令总开关已关闭 (allow_in_groups = false)。\n所有群聊中的系统命令与大模型自然语言系统工具均已锁定（仅私聊可用）。",
                stream_id,
            )
            return

        if subcmd in ("add", "allow", "添加", "+"):
            target_gid = parts[2].strip() if len(parts) > 2 else group_id
            if not target_gid:
                await self.ctx.send.text("请指定要加入白名单的群号，例如: /cmd_group add qq:12345678", stream_id)
                return
            if not re.fullmatch(r"^[a-zA-Z0-9_\-:]+$", target_gid):
                await self.ctx.send.text(f"群号格式不合法: [{target_gid}]，仅允许字母、数字、下划线、短横线与平台冒号前缀。", stream_id)
                return
            scoped_gid = format_scoped_id(platform, target_gid) if (":" not in target_gid and platform) else target_gid
            if scoped_gid in curr_groups or self._match_configured_identity(scoped_gid, curr_groups, platform=platform):
                await self.ctx.send.text(f"群号 {scoped_gid} 已经在白名单中，无需重复添加。", stream_id)
                return
            curr_groups.append(scoped_gid)
            self._save_security_config(allow_in_groups=True, allowed_groups=curr_groups)
            self._audit.log("Command", "cmd_group_add", user_id, stream_id, group_id, {"target_gid": scoped_gid}, "low", True)
            await self.ctx.send.text(
                f"【群聊白名单更新成功】\n已将群聊 [{scoped_gid}] 加入系统命令授权白名单。\n群聊总开关已同步开启。",
                stream_id,
            )
            return

        if subcmd in ("del", "remove", "delete", "移除", "删除", "-"):
            target_gid = parts[2].strip() if len(parts) > 2 else group_id
            if not target_gid:
                await self.ctx.send.text("请指定要从白名单移除的群号，例如: /cmd_group del qq:12345678", stream_id)
                return
            scoped_target = format_scoped_id(platform, target_gid) if (":" not in target_gid and platform) else target_gid
            if target_gid in curr_groups:
                curr_groups.remove(target_gid)
            elif scoped_target in curr_groups:
                curr_groups.remove(scoped_target)
            else:
                matched = [
                    g
                    for g in curr_groups
                    if g == target_gid
                    or g == scoped_target
                    or (":" not in target_gid and not platform and g.split(":")[-1] == target_gid)
                ]
                if not matched:
                    await self.ctx.send.text(f"群号 {target_gid} 不在白名单列表中。", stream_id)
                    return
                for m in matched:
                    curr_groups.remove(m)

            self._save_security_config(allowed_groups=curr_groups)
            self._audit.log("Command", "cmd_group_del", user_id, stream_id, group_id, {"target_gid": target_gid}, "low", True)
            await self.ctx.send.text(
                f"【群聊白名单更新成功】\n已将群聊 [{target_gid}] 从系统命令白名单中移除。\n剩余白名单群: {curr_groups or '无'}",
                stream_id,
            )
            return

        status_text = "已开启 (ON)" if self._cfg.security.allow_in_groups else "已关闭 (OFF)"
        group_list_text = "\n".join(f"- {g}" for g in self._cfg.security.allowed_groups) if self._cfg.security.allowed_groups else "（暂无授权群聊）"
        help_msg = (
            f"【群聊系统命令控制面板】\n"
            f"总开关状态: {status_text}\n"
            f"当前授权群聊白名单:\n{group_list_text}\n\n"
            f"常用管理指令:\n"
            f"- /cmd_group on : 开启群聊系统命令总开关\n"
            f"- /cmd_group off : 关闭群聊系统命令总开关\n"
            f"- /cmd_group add [群号] : 将当前群或指定群加入白名单\n"
            f"- /cmd_group del [群号] : 将当前群或指定群移出白名单\n"
            f"- /cmd_group list : 查看白名单与开关状态"
        )
        await self.ctx.send.text(help_msg, stream_id)

    @Command(
        "screenshot_cmd",
        aliases=["/截图", "/screen"],
        description="截取电脑桌面、指定窗口或局部区域（支持 list / win <窗口> / rect x,y,w,h / all / primary / 1 / 2）",
    )
    async def screenshot_cmd(self, **kwargs: Any) -> None:
        allowed, user_id, group_id, stream_id = await self._check_command_access(
            kwargs,
            aliases=_COMMAND_ALIASES["screenshot_cmd"],
        )
        if not allowed:
            return

        raw_text = self._extract_command_text(kwargs)
        parts = raw_text.split()
        sub = parts[1].lower() if len(parts) > 1 else ""

        if sub in ("list", "ls", "windows", "列表", "窗口列表") or (sub == "窗口" and len(parts) <= 2):
            query = raw_text.split(None, 2)[2].strip() if len(parts) > 2 else ""

            def _inspect() -> tuple[bool, str, dict[str, int] | None, list[dict[str, Any]], list[dict[str, Any]]]:
                locked, reason = self._detect_screen_lock_state()
                virt, mons = self._get_monitors_info()
                wins = self._enumerate_windows(query=query)
                return locked, reason, virt, mons, wins

            is_locked, lock_reason, virtual, monitors, windows = await asyncio.to_thread(_inspect)
            lines = ["【桌面环境与窗口列表】"]
            lines.append(f"锁屏状态: {'已锁屏 (' + lock_reason + ')' if is_locked else '已解锁（可正常截图）'}")
            if virtual:
                lines.append(f"虚拟桌面总范围: left={virtual['left']}, top={virtual['top']}, {virtual['width']}x{virtual['height']}")
            for m in monitors:
                tag = " [主屏]" if m["is_primary"] else ""
                lines.append(f"- 显示器 {m['index']}{tag}: left={m['left']}, top={m['top']}, {m['width']}x{m['height']}")
            lines.append(f"可见窗口数量: {len(windows)}")
            for w in windows[:20]:
                flags = []
                if w["foreground"]:
                    flags.append("前台")
                if w["minimized"]:
                    flags.append("最小化")
                elif w["maximized"]:
                    flags.append("最大化")
                flag_str = f" [{'/'.join(flags)}]" if flags else ""
                lines.append(
                    f"- [{w['hwnd']}] {w['process']} | {w['title'][:45]} "
                    f"({w['left']},{w['top']} {w['width']}x{w['height']}){flag_str}"
                )
            if len(windows) > 20:
                lines.append(f"... 仅展示前 20 个窗口（共 {len(windows)} 个）")
            self._audit.log("Command", "screenshot_list", user_id, stream_id, group_id, {"query": query}, "low", True)
            await self.ctx.send.text("\n".join(lines), stream_id)
            return

        screen_arg = "primary"
        window_arg = ""
        region_arg = ""

        if sub in ("win", "window", "窗口"):
            if len(parts) <= 2:
                await self.ctx.send.text("请指定要截图的窗口标题、进程名或 HWND，例如: /截图 win Code.exe", stream_id)
                return
            window_arg = raw_text.split(None, 2)[2].strip()
        elif sub in ("rect", "region", "area", "区域"):
            if len(parts) <= 2:
                await self.ctx.send.text("请指定区域坐标 (x,y,width,height)，例如: /截图 rect 100,200,800,600", stream_id)
                return
            region_arg = raw_text.split(None, 2)[2].strip()
        elif len(parts) > 1:
            if "," in parts[1]:
                region_arg = raw_text.split(None, 1)[1].strip()
            else:
                screen_arg = parts[1]
                if len(parts) > 2:
                    region_arg = raw_text.split(None, 2)[2].strip()

        save_file = self._get_workspace_path() / "captures" / f"screen_{int(time.time())}.png"
        success, b64_data, msg = await asyncio.to_thread(
            self._capture_screen_base64,
            screen_arg,
            save_file,
            window_arg,
            region_arg,
        )
        self._audit.log(
            "Command",
            "screenshot",
            user_id,
            stream_id,
            group_id,
            {"screen": screen_arg, "window": window_arg, "region": region_arg},
            "low",
            success,
            msg,
        )
        if not success:
            await self.ctx.send.text(msg, stream_id)
            return

        await self.ctx.send.image(b64_data, stream_id)
        await self.ctx.send.text(f"{msg}\n本地存档: {save_file}", stream_id)

    @Command(
        "confirm_write_cmd",
        aliases=["/确认写入", "/confirm_write", "/确认执行", "/confirm_exec"],
        description="授权执行待管理员二次确认的操作请求（沙盒外写入/高危命令/进程/GUI输入）",
    )
    async def confirm_write_cmd(self, **kwargs: Any) -> None:
        allowed, user_id, group_id, stream_id = await self._check_command_access(
            kwargs,
            aliases=_COMMAND_ALIASES["confirm_write_cmd"],
        )
        if not allowed:
            return

        raw_text = self._extract_command_text(kwargs)
        parts = raw_text.split()
        cmd_word = parts[0].lower() if parts else ""
        req_id = parts[1].strip() if len(parts) > 1 else ""
        allowed_kinds: tuple[str, ...] | None = None
        if not req_id and ("确认写入" in cmd_word or "confirm_write" in cmd_word):
            allowed_kinds = ("file_write",)

        ticket, err = self._confirm_store.consume(
            req_id=req_id,
            caller_user_id=user_id,
            stream_id=stream_id,
            allowed_kinds=allowed_kinds,
        )
        if ticket is None:
            self._audit.log("Command", "confirm_action", user_id, stream_id, group_id, {"req_id": req_id}, "high", False, err)
            await self.ctx.send.text(err, stream_id)
            return

        ok, msg = await self._execute_pending_ticket(ticket)
        self._audit.log(
            "Command",
            f"confirm_{ticket['kind']}",
            user_id,
            stream_id,
            group_id,
            {"req_id": ticket["req_id"], "kind": ticket["kind"]},
            "high",
            ok,
            msg,
        )
        await self.ctx.send.text(msg, stream_id)

    @Command("terminal_cmd", aliases=["/cmd", "/terminal"], description="在电脑中执行终端命令（仅限管理员，高危命令受风控门禁保护）")
    async def terminal_cmd(self, **kwargs: Any) -> None:
        allowed, user_id, group_id, stream_id = await self._check_command_access(
            kwargs,
            aliases=_COMMAND_ALIASES["terminal_cmd"],
        )
        if not allowed:
            return

        raw_text = self._extract_command_text(kwargs)
        command = re.sub(r"^/(?:cmd|terminal)\s*", "", raw_text, flags=re.IGNORECASE).strip()
        if not command:
            await self.ctx.send.text("使用方法: /cmd <要执行的终端命令>\n例如: /cmd dir 或 /cmd tasklist", stream_id)
            return

        ws_path = self._get_workspace_path()
        protect_err = self._check_plugin_self_protection(
            "terminal_cmd",
            {"command": command, "cwd_override": None},
            mutating_only=True,
        )
        if protect_err:
            self._audit.log("Command", "terminal_cmd_self_protect_reject", user_id, stream_id, group_id, {"command": command}, "critical", False, protect_err)
            if stream_id:
                await self.ctx.send.text(f"【安全风控已拒绝执行】\n原因：{protect_err}", stream_id)
            return

        risk_level, reasons = assess_command_risk(
            command,
            workspace_dir=ws_path,
            sandbox_only_write=self._cfg.sandbox.sandbox_only_write,
        )
        if risk_level == "high" and self._cfg.sandbox.confirm_high_risk_commands:
            proceed, gate_res = await self._handle_high_risk_gate(
                source="Command",
                audit_action="terminal_cmd",
                kind="terminal_cmd",
                payload={"command": command, "cwd_override": None},
                user_id=user_id,
                stream_id=stream_id,
                group_id=group_id,
                title="高危终端命令安全拦截",
                detail_lines=[f"待执行命令: {command[:300]}"],
                reasons=reasons,
                operation_context={
                    "command": command,
                    "working_dir": str(ws_path),
                    "working_dir_in_sandbox": True,
                    "sandbox_only_write": self._cfg.sandbox.sandbox_only_write,
                },
                audit_params={"command": command},
            )
            if not proceed:
                if gate_res.get("status") != "pending_admin_confirmation" and stream_id:
                    await self.ctx.send.text(
                        f"【安全风控已拒绝执行】\n原因：{gate_res.get('reason') or gate_res.get('error')}",
                        stream_id,
                    )
                return

        returncode, output = await self._execute_powershell(command)
        self._audit.log("Command", "terminal_cmd", user_id, stream_id, group_id, {"command": command}, risk_level, returncode == 0, f"rc={returncode}")
        status_text = "成功" if returncode == 0 else f"异常退出(状态码: {returncode})"
        await self.ctx.send.text(f"【命令执行结果: {status_text}】\n{output}", stream_id)

    @Command("job_cmd", aliases=["/job", "/后台任务"], description="管理后台长耗时任务（list / status <id> / logs <id> / kill <id> / run <命令>）")
    async def job_cmd(self, **kwargs: Any) -> None:
        allowed, user_id, group_id, stream_id = await self._check_command_access(
            kwargs,
            aliases=_COMMAND_ALIASES["job_cmd"],
        )
        if not allowed:
            return

        raw_text = self._extract_command_text(kwargs)
        parts = raw_text.split()
        sub = parts[1].lower() if len(parts) > 1 else "list"

        if sub in ("list", "ls", "列表"):
            jobs = self._job_manager.list_jobs()
            if not jobs:
                await self.ctx.send.text("当前没有任何后台任务记录。", stream_id)
                return
            lines = ["【后台长任务列表】"]
            for j in jobs[:15]:
                lines.append(
                    f"- [{j['job_id']}] {j['status']} | PID: {j['pid']} | {j['elapsed_seconds']}s | {j['command'][:45]}"
                )
            await self.ctx.send.text("\n".join(lines), stream_id)
            return

        if sub in ("status", "info", "状态") and len(parts) > 2:
            st = self._job_manager.get_job_status(parts[2])
            if not st:
                await self.ctx.send.text(f"未找到任务 ID: {parts[2]}", stream_id)
                return
            await self.ctx.send.text(
                f"【任务状态】ID: {st['job_id']}\n状态: {st['status']} | PID: {st['pid']} | 退出码: {st['returncode']}\n"
                f"耗时: {st['elapsed_seconds']}s\n目录: {st['cwd']}\n日志: {st['log_path']}",
                stream_id,
            )
            return

        if sub in ("logs", "log", "日志") and len(parts) > 2:
            tail_n = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 40
            ok, res = self._job_manager.get_job_logs(parts[2], tail_lines=tail_n, max_chars=self._cfg.sandbox.max_output_chars)
            if not ok:
                await self.ctx.send.text(str(res), stream_id)
                return
            assert isinstance(res, dict)
            await self.ctx.send.text(f"【任务 {res['job_id']} ({res['status']}) 尾部日志】\n{res['logs']}", stream_id)
            return

        if sub in ("kill", "stop", "终止") and len(parts) > 2:
            ok, msg = await self._job_manager.kill_job(parts[2])
            self._audit.log("Command", "job_kill", user_id, stream_id, group_id, {"job_id": parts[2]}, "medium", ok, msg)
            await self.ctx.send.text(msg, stream_id)
            return

        if sub in ("run", "start", "启动") and len(parts) > 2:
            cmd = raw_text.split(None, 2)[2].strip()
            ws_path = self._get_workspace_path()
            cwd = str(ws_path)
            protect_err = self._check_plugin_self_protection(
                "bg_job",
                {"command": cmd, "cwd": cwd},
                mutating_only=True,
            )
            if protect_err:
                self._audit.log("Command", "job_start_self_protect_reject", user_id, stream_id, group_id, {"command": cmd, "cwd": cwd}, "critical", False, protect_err)
                if stream_id:
                    await self.ctx.send.text(f"【安全风控已拒绝启动后台任务】\n原因：{protect_err}", stream_id)
                return

            risk_level, reasons = assess_command_risk(cmd, ws_path, self._cfg.sandbox.sandbox_only_write)
            if risk_level == "high" and self._cfg.sandbox.confirm_high_risk_commands:
                proceed, gate_res = await self._handle_high_risk_gate(
                    source="Command",
                    audit_action="job_start",
                    kind="bg_job",
                    payload={"command": cmd, "cwd": cwd, "timeout_seconds": None},
                    user_id=user_id,
                    stream_id=stream_id,
                    group_id=group_id,
                    title="高危后台任务安全拦截",
                    detail_lines=[f"待启动命令: {cmd[:300]}", f"工作目录: {cwd}"],
                    reasons=reasons,
                    operation_context={
                        "command": cmd,
                        "working_dir": cwd,
                        "working_dir_in_sandbox": True,
                        "timeout_seconds": None,
                        "sandbox_only_write": self._cfg.sandbox.sandbox_only_write,
                    },
                    audit_params={"command": cmd, "cwd": cwd},
                )
                if not proceed:
                    if gate_res.get("status") != "pending_admin_confirmation" and stream_id:
                        await self.ctx.send.text(
                            f"【安全风控已拒绝启动后台任务】\n原因：{gate_res.get('reason') or gate_res.get('error')}",
                            stream_id,
                        )
                    return
            ok, res = await self._job_manager.start_job(
                command=cmd,
                cwd=cwd,
                stream_id=stream_id,
                user_id=user_id,
                notify_callback=self._on_job_finished,
            )
            self._audit.log("Command", "job_start", user_id, stream_id, group_id, {"command": cmd}, risk_level, ok, str(res))
            if not ok:
                await self.ctx.send.text(str(res), stream_id)
                return
            assert isinstance(res, dict)
            await self.ctx.send.text(
                f"已启动后台任务 [{res['job_id']}] (PID: {res['pid']})\n日志: {res['log_path']}\n任务完成后会自动推送通知。",
                stream_id,
            )
            return

        await self.ctx.send.text(
            "使用方法:\n"
            "- /job list : 查看全部后台任务\n"
            "- /job run <命令> : 后台启动长任务\n"
            "- /job status <ID> : 查看任务状态\n"
            "- /job logs <ID> [行数] : 查看尾部日志\n"
            "- /job kill <ID> : 强杀任务进程树",
            stream_id,
        )

    @Command("watchdog_cmd", aliases=["/watchdog", "/监控"], description="管理后台运维看门狗（status / on / off / disk <GB> / add_proc <名> / del_proc <名> / lock on|off）")
    async def watchdog_cmd(self, **kwargs: Any) -> None:
        allowed, user_id, group_id, stream_id = await self._check_command_access(
            kwargs,
            aliases=_COMMAND_ALIASES["watchdog_cmd"],
        )
        if not allowed:
            return

        raw_text = self._extract_command_text(kwargs)
        parts = raw_text.split()
        sub = parts[1].lower() if len(parts) > 1 else "status"

        if sub in ("on", "enable", "开启"):
            # 群聊场景禁止自动将主动告警流默认绑定为群会话，留空时由看门狗回退管理员私聊
            default_notify = self._watchdog.notify_stream_id or ("" if group_id else stream_id)
            self._watchdog.configure(notify_stream_id=default_notify)
            await self._watchdog.start()
            self._audit.log("Command", "watchdog_on", user_id, stream_id, group_id, {}, "low", True)
            await self.ctx.send.text(f"后台看门狗已启动（轮询间隔 {self._watchdog.interval_seconds} 秒，推送会话: {self._watchdog.notify_stream_id or '自动匹配管理员私聊'}）。", stream_id)
            return

        if sub in ("off", "disable", "关闭"):
            await self._watchdog.stop()
            self._audit.log("Command", "watchdog_off", user_id, stream_id, group_id, {}, "low", True)
            await self.ctx.send.text("后台看门狗已停止。", stream_id)
            return

        if sub == "disk" and len(parts) > 2:
            try:
                val = float(parts[2])
                if not math.isfinite(val):
                    raise ValueError("non-finite")
                self._watchdog.configure(disk_min_free_gb=val)
                await self.ctx.send.text(f"已更新磁盘剩余空间告警阈值为: {self._watchdog.disk_min_free_gb} GB（0 表示关闭）。", stream_id)
            except ValueError:
                await self.ctx.send.text("请输入有效的数字，例如: /watchdog disk 15", stream_id)
            return

        if sub == "add_proc" and len(parts) > 2:
            cur = list(self._watchdog.watched_processes)
            cur.append(parts[2])
            self._watchdog.configure(watched_processes=cur)
            await self.ctx.send.text(f"当前监控进程列表: {self._watchdog.watched_processes}", stream_id)
            return

        if sub == "del_proc" and len(parts) > 2:
            tgt = parts[2].strip().lower()
            tgt_exe = tgt if tgt.endswith(".exe") else f"{tgt}.exe"
            cur = [p for p in self._watchdog.watched_processes if p not in (tgt, tgt_exe)]
            self._watchdog.configure(watched_processes=cur)
            await self.ctx.send.text(f"当前监控进程列表: {self._watchdog.watched_processes or '无'}", stream_id)
            return

        if sub == "lock" and len(parts) > 2:
            flag = parts[2].lower() in ("on", "true", "1", "开启")
            self._watchdog.configure(watch_lock_state=flag)
            await self.ctx.send.text(f"锁屏状态变更提醒已{'开启' if flag else '关闭'}。", stream_id)
            return

        st = self._watchdog.get_status()
        await self.ctx.send.text(
            f"【系统看门狗状态】\n"
            f"运行中: {st['running']} | 轮询间隔: {st['interval_seconds']}s | 冷却: {st['cooldown_seconds']}s\n"
            f"磁盘阈值: {st['disk_min_free_gb']} GB | 锁屏提醒: {st['watch_lock_state']}\n"
            f"监控进程: {st['watched_processes'] or '无'}\n"
            f"推送会话: {st['notify_stream_id'] or '自动匹配管理员私聊'}",
            stream_id,
        )

    @Command("audit_cmd", aliases=["/audit", "/审计"], description="查看最近的操作审计日志摘要")
    async def audit_cmd(self, **kwargs: Any) -> None:
        allowed, _, _, stream_id = await self._check_command_access(
            kwargs,
            aliases=_COMMAND_ALIASES["audit_cmd"],
        )
        if not allowed:
            return

        raw_text = self._extract_command_text(kwargs)
        parts = raw_text.split()
        limit = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 10
        limit = max(1, min(limit, 30))

        entries = await asyncio.to_thread(self._audit.read_recent, limit)
        if not entries:
            await self.ctx.send.text("暂无审计日志记录。", stream_id)
            return

        lines = [f"【最近 {len(entries)} 条操作审计日志】"]
        for item in entries:
            ok_tag = "成功" if item.get("success") else "拦截/失败"
            lines.append(
                f"- {item.get('timestamp')} | {item.get('source')}:{item.get('action')} "
                f"| 风险:{item.get('risk_level')} | {ok_tag} | {str(item.get('detail') or '')[:60]}"
            )
        await self.ctx.send.text("\n".join(lines), stream_id)

    @Command("power_cmd", aliases=["/关机", "/重启", "/取消关机"], description="控制计算机电源关机、重启或取消倒计时")
    async def power_cmd(self, **kwargs: Any) -> None:
        allowed, user_id, group_id, stream_id = await self._check_command_access(
            kwargs,
            aliases=_COMMAND_ALIASES["power_cmd"],
        )
        if not allowed:
            return

        raw_text = self._extract_command_text(kwargs)
        parts = raw_text.split()
        first_word = parts[0].lower() if parts else ""

        delay = self._cfg.sandbox.shutdown_delay_seconds
        if len(parts) > 1 and parts[1].isdigit():
            delay = int(parts[1])

        if "/关机" in first_word:
            action = "关机"
        elif "/重启" in first_word:
            action = "重启"
        else:
            action = "取消关机"

        ok, msg = await self._handle_power_action(action, delay)
        self._audit.log("Command", "power", user_id, stream_id, group_id, {"action": action, "delay": delay}, "high", ok, msg)
        await self.ctx.send.text(msg, stream_id)

    @Command("task_cmd", aliases=["/task", "/任务"], description="管理自然语言自主任务与定时调度（add/cron/every/in/list/detail/run/pause/resume/cancel/del）")
    async def task_cmd(self, **kwargs: Any) -> None:
        allowed, user_id, group_id, stream_id = await self._check_command_access(
            kwargs,
            aliases=_COMMAND_ALIASES["task_cmd"],
        )
        if not allowed:
            return
        raw_msg_obj = kwargs.get("message")
        task_plat = self._infer_stream_platform(
            stream_id,
            kwargs,
            raw_msg_obj if isinstance(raw_msg_obj, dict) else None,
        )
        scoped_creator = format_scoped_id(task_plat, user_id)
        scoped_group = format_scoped_id(task_plat, group_id) if group_id else ""

        raw_text = self._extract_command_text(kwargs)
        parts = raw_text.split(maxsplit=2)
        sub = parts[1].lower() if len(parts) > 1 else "list"
        rest = parts[2].strip() if len(parts) > 2 else ""

        if sub in ("help", "帮助", "?"):
            help_text = (
                "【自主任务指令用法】\n"
                "/task list [status] - 列出自主任务（默认全部）\n"
                "/task add <任务目标> - 立即安排并自主执行任务\n"
                "/task in <10m|2h> <任务目标> - 延时单次定时任务\n"
                "/task every <30m|2h|1d> <任务目标> - 固定间隔周期任务\n"
                "/task cron \"<5字段表达式>\" <任务目标> - Cron 定时任务（如 \"0 9 * * *\"）\n"
                "/task detail <id> - 查看任务拆解步骤、绑定工具与运行历史\n"
                "/task run <id> - 立即触发执行一次\n"
                "/task pause <id> | resume <id> | cancel <id> | del <id>"
            )
            await self.ctx.send.text(help_text, stream_id)
            return

        if sub in ("list", "ls", "列表"):
            status_filter = rest if rest else "all"
            tasks = await asyncio.to_thread(self._task_store.list_tasks, status=status_filter, limit=15)
            if not tasks:
                await self.ctx.send.text("当前没有符合条件的自主任务。可使用 /task add <任务描述> 创建。", stream_id)
                return
            lines = [f"【自主任务列表 (共 {len(tasks)} 条)】"]
            for t in tasks:
                sched_desc = t["schedule_type"]
                if t["schedule_type"] == "cron":
                    sched_desc = f"cron:{t['cron_expr']}"
                elif t["schedule_type"] == "interval":
                    sched_desc = f"每{t['interval_seconds']}s"
                lines.append(
                    f"- [{t['task_id']}] {t['title']} | 状态:{t['status']} | 调度:{sched_desc} "
                    f"| 下次:{self._format_ts(t.get('next_run_at'))} | 已跑:{t.get('run_count', 0)}次"
                )
            await self.ctx.send.text("\n".join(lines), stream_id)
            return

        if sub in ("detail", "info", "详情"):
            if not rest:
                await self.ctx.send.text("用法: /task detail <task_id>", stream_id)
                return
            t = await asyncio.to_thread(self._task_store.get_task, rest)
            if not t:
                await self.ctx.send.text(f"未找到任务 ID: {rest}", stream_id)
                return
            runs = await asyncio.to_thread(self._task_store.list_runs, t["task_id"], 5)
            plan_lines = [
                f"  - [{s.get('status', 'pending')}] {s.get('title', '')}"
                for s in (t.get("plan") or [])
            ]
            run_lines = [
                f"  - {r['run_id']} | {r['execution_mode']} | {r['status']} | {r['rounds_used']}轮 | {self._format_ts(r['started_at'])}"
                for r in runs
            ]
            msg_lines = [
                f"【任务详情: {t['task_id']}】",
                f"标题: {t['title']}",
                f"状态: {t['status']} | 调度: {t['schedule_type']} ({t.get('cron_expr') or t.get('interval_seconds') or '-'})",
                f"下次触发: {self._format_ts(t.get('next_run_at'))} | 上次运行: {self._format_ts(t.get('last_run_at'))}",
                f"绑定快路径工具: {t.get('compiled_tool') or '无'}",
                f"目标: {t['goal'][:300]}",
            ]
            if plan_lines:
                msg_lines.append("拆解步骤:\n" + "\n".join(plan_lines))
            if run_lines:
                msg_lines.append("最近运行:\n" + "\n".join(run_lines))
            if t.get("last_error"):
                msg_lines.append(f"最近错误: {t['last_error'][:300]}")
            await self.ctx.send.text("\n".join(msg_lines), stream_id)
            return

        if sub in ("add", "立即", "新建"):
            if not rest:
                await self.ctx.send.text("用法: /task add <自然语言任务描述>", stream_id)
                return
            ok, res = await self._task_engine.create_task(
                goal=rest,
                creator_user_id=scoped_creator,
                stream_id=stream_id,
                group_id=scoped_group,
                schedule_type="immediate",
            )
            if not ok:
                await self.ctx.send.text(f"创建任务失败: {res}", stream_id)
                return
            assert isinstance(res, dict)
            await self.ctx.send.text(f"已安排后台自主任务 [{res['task_id']}]：{res['title']}，正在后台拆解执行，完成后将向您汇报。", stream_id)
            return

        if sub in ("in", "延时"):
            m = re.match(r"^\s*(\S+)\s+(.+)$", rest, re.DOTALL)
            if not m:
                await self.ctx.send.text("用法: /task in <10m|2h|30s> <任务目标>", stream_id)
                return
            sec = parse_duration_seconds(m.group(1))
            if not sec:
                await self.ctx.send.text(f"无法识别时长 [{m.group(1)}]，示例: 10m、2h、1d。", stream_id)
                return
            ok, res = await self._task_engine.create_task(
                goal=m.group(2).strip(),
                creator_user_id=scoped_creator,
                stream_id=stream_id,
                group_id=scoped_group,
                schedule_type="once",
                delay_seconds=sec,
            )
            if not ok:
                await self.ctx.send.text(f"创建延时任务失败: {res}", stream_id)
                return
            assert isinstance(res, dict)
            await self.ctx.send.text(
                f"已安排延时任务 [{res['task_id']}]，将于 {self._format_ts(res['next_run_at'])} 执行。",
                stream_id,
            )
            return

        if sub in ("every", "间隔", "周期"):
            m = re.match(r"^\s*(\S+)\s+(.+)$", rest, re.DOTALL)
            if not m:
                await self.ctx.send.text("用法: /task every <10m|2h|1d> <任务目标>", stream_id)
                return
            sec = parse_duration_seconds(m.group(1))
            if not sec:
                await self.ctx.send.text(f"无法识别间隔 [{m.group(1)}]，示例: 10m、2h、1d。", stream_id)
                return
            ok, res = await self._task_engine.create_task(
                goal=m.group(2).strip(),
                creator_user_id=scoped_creator,
                stream_id=stream_id,
                group_id=scoped_group,
                schedule_type="interval",
                interval_seconds=sec,
            )
            if not ok:
                await self.ctx.send.text(f"创建周期任务失败: {res}", stream_id)
                return
            assert isinstance(res, dict)
            await self.ctx.send.text(
                f"已创建周期任务 [{res['task_id']}]（每 {sec} 秒），首次触发: {self._format_ts(res['next_run_at'])}。",
                stream_id,
            )
            return

        if sub == "cron":
            m = re.match(r'^\s*"([^"]+)"\s+(.+)$', rest, re.DOTALL) or re.match(r"^\s*'([^']+)'\s+(.+)$", rest, re.DOTALL)
            if not m:
                await self.ctx.send.text('用法: /task cron "0 9 * * *" <任务目标>', stream_id)
                return
            ok, res = await self._task_engine.create_task(
                goal=m.group(2).strip(),
                creator_user_id=scoped_creator,
                stream_id=stream_id,
                group_id=scoped_group,
                schedule_type="cron",
                cron_expr=m.group(1).strip(),
            )
            if not ok:
                await self.ctx.send.text(f"创建 Cron 任务失败: {res}", stream_id)
                return
            assert isinstance(res, dict)
            await self.ctx.send.text(
                f"已创建 Cron 定时任务 [{res['task_id']}] ({res['cron_expr']})，下次触发: {self._format_ts(res['next_run_at'])}。",
                stream_id,
            )
            return

        if sub in ("run", "trigger", "执行"):
            ok, res = await self._task_engine.trigger_manual_run(rest)
            await self.ctx.send.text(
                f"已触发任务 [{rest}] 立即执行。" if ok else f"触发失败: {res}",
                stream_id,
            )
            return

        if sub in ("pause", "暂停"):
            _, msg = await self._task_engine.pause_task(rest)
            await self.ctx.send.text(msg, stream_id)
            return

        if sub in ("resume", "恢复"):
            _, msg = await self._task_engine.resume_task(rest)
            await self.ctx.send.text(msg, stream_id)
            return

        if sub in ("cancel", "取消"):
            _, msg = await self._task_engine.cancel_task(rest)
            await self.ctx.send.text(msg, stream_id)
            return

        if sub in ("del", "delete", "删除"):
            _, msg = await self._task_engine.delete_task(rest)
            await self.ctx.send.text(msg, stream_id)
            return

        await self.ctx.send.text(f"未知子命令: {sub}，请发送 /task help 查看用法。", stream_id)

    @Command("tools_cmd", aliases=["/tools", "/工具箱"], description="管理沙盒工具箱中的自建工具及独立 .venv 状态（list/info/run/del/venv）")
    async def tools_cmd(self, **kwargs: Any) -> None:
        allowed, user_id, group_id, stream_id = await self._check_command_access(
            kwargs,
            aliases=_COMMAND_ALIASES["tools_cmd"],
        )
        if not allowed:
            return
        if not self._cfg.agent_tasks.enabled:
            await self.ctx.send.text("沙盒工具间与自主任务功能当前已被配置禁用（agent_tasks.enabled = false）。", stream_id)
            return

        raw_text = self._extract_command_text(kwargs)
        parts = raw_text.split(maxsplit=2)
        sub = parts[1].lower() if len(parts) > 1 else "list"
        rest = parts[2].strip() if len(parts) > 2 else ""

        if sub in ("help", "帮助", "?"):
            await self.ctx.send.text(
                "【沙盒工具箱指令】\n"
                "/tools list [关键字] - 列出已沉淀的自建工具\n"
                "/tools info <工具名> - 查看工具说明、依赖与最近运行状态\n"
                "/tools run <工具名> [JSON参数] - 手动运行沙盒自建工具\n"
                "/tools del <工具名> - 删除自建工具\n"
                "/tools venv - 查看沙盒独立虚拟环境状态",
                stream_id,
            )
            return

        if sub == "venv":
            st = self._toolsmith.get_venv_status()
            await self.ctx.send.text(
                f"【沙盒 Python 环境状态】\n"
                f"独立 .venv 就绪: {st['venv_ready']}\n"
                f"虚拟环境目录: {st['venv_dir']}\n"
                f"当前执行 Python: {st['python_path']}",
                stream_id,
            )
            return

        if sub in ("list", "ls", "列表"):
            items = self._toolsmith.list_tools(query=rest)
            if not items:
                await self.ctx.send.text("沙盒工具箱目前为空。可以通过自然语言任务让 Bot 在工作中自动编写并沉淀工具。", stream_id)
                return
            lines = [f"【沙盒自建工具箱 (共 {len(items)} 个)】"]
            for it in items[:25]:
                lines.append(
                    f"- {it['name']} | 状态:{it.get('last_status', 'saved')} | 运行:{it.get('run_count', 0)}次 | {str(it.get('description', ''))[:60]}"
                )
            await self.ctx.send.text("\n".join(lines), stream_id)
            return

        if sub in ("info", "detail", "详情"):
            if not rest:
                await self.ctx.send.text("用法: /tools info <工具名>", stream_id)
                return
            detail = self._toolsmith.get_tool(rest, include_code=False)
            if not detail:
                await self.ctx.send.text(f"未找到沙盒工具: {rest}", stream_id)
                return
            await self.ctx.send.text(
                f"【工具详情: {detail['name']}】\n"
                f"描述: {detail.get('description')}\n"
                f"依赖: {', '.join(detail.get('dependencies') or []) or '无'}\n"
                f"状态: {detail.get('last_status')} (累计运行 {detail.get('run_count', 0)} 次)\n"
                f"入口文件: {detail.get('entrypoint')}",
                stream_id,
            )
            return

        if sub == "run":
            m = re.match(r"^\s*(\S+)(?:\s+([\s\S]+))?$", rest)
            if not m:
                await self.ctx.send.text("用法: /tools run <工具名> [JSON参数]", stream_id)
                return
            tname = m.group(1)
            raw_json = (m.group(2) or "").strip()
            targs: dict[str, Any] = {}
            if raw_json:
                try:
                    parsed = json.loads(raw_json)
                    if not isinstance(parsed, dict):
                        await self.ctx.send.text("工具参数必须为 JSON 对象，例如: {\"url\": \"https://example.com\"}", stream_id)
                        return
                    targs = parsed
                except Exception as exc:
                    await self.ctx.send.text(f"JSON 参数解析失败: {exc}", stream_id)
                    return
            res = await self._toolsmith.run_tool(tname, args=targs)
            self._audit.log("Command", "tool_run", user_id, stream_id, group_id, {"tool": tname}, "low", bool(res.get("success")))
            if res.get("success"):
                out_text = res.get("stdout") or "(执行成功，无输出)"
                await self.ctx.send.text(f"【工具 {tname} 运行成功】\n{out_text[:1500]}", stream_id)
            else:
                await self.ctx.send.text(f"【工具 {tname} 运行失败】\n{res.get('error') or res.get('stderr')}", stream_id)
            return

        if sub in ("del", "delete", "删除"):
            ok, msg = self._toolsmith.delete_tool(rest)
            self._audit.log("Command", "tool_delete", user_id, stream_id, group_id, {"tool": rest}, "medium", ok, msg)
            await self.ctx.send.text(msg, stream_id)
            return

        await self.ctx.send.text(f"未知子命令: {sub}，请发送 /tools help 查看用法。", stream_id)

    # ------------------------------------------------------------------
    # 大模型专属系统工具集 (@Tool) - 仅限管理员在私聊或授权群聊中自然语言调用
    # ------------------------------------------------------------------

    @Tool(
        "list_desktop_windows",
        description=(
            "探测当前电脑是否处于锁屏状态、所有显示器的分辨率与坐标布局，以及当前桌面可见应用窗口列表（含 HWND、进程名、标题、坐标宽高、前台与最小化状态）。"
            "当管理员询问电脑打开了什么、需要查看特定程序、或你想自主选择截取哪个窗口/哪块区域时，优先调用此工具获取目标信息。"
        ),
        parameters=[
            ToolParameterInfo(
                name="query",
                param_type=ToolParamType.STRING,
                description="可选过滤关键字（按窗口标题、进程名或 HWND 过滤，留空返回全部可见窗口）",
                required=False,
            ),
        ],
    )
    async def handle_tool_list_windows(self, query: str = "", **kwargs: Any) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "list_desktop_windows",
            {"query": query},
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        def _inspect() -> tuple[bool, str, dict[str, int] | None, list[dict[str, Any]], list[dict[str, Any]]]:
            locked, reason = self._detect_screen_lock_state()
            virt, mons = self._get_monitors_info()
            wins = self._enumerate_windows(query=query)
            return locked, reason, virt, mons, wins

        is_locked, lock_reason, virtual, monitors, windows = await asyncio.to_thread(_inspect)
        self._audit.log("Tool", "list_desktop_windows", user_id, stream_id, group_id, {"query": query}, "low", True, f"locked={is_locked}, count={len(windows)}")
        return {
            "success": True,
            "locked": is_locked,
            "lock_reason": lock_reason,
            "note": (
                "当前电脑已锁屏，无法获取桌面实时图像，请直接告知管理员电脑处于锁屏状态。"
                if is_locked
                else "桌面已解锁，可调用 desktop_screenshot 自主指定 screen、window 或 region 截取目标画面。"
            ),
            "virtual_screen": virtual,
            "monitors": monitors,
            "window_count": len(windows),
            "windows": windows[:40],
            "truncated": len(windows) > 40,
        }

    @Tool(
        "desktop_screenshot",
        description=(
            "截取电脑桌面、指定应用窗口或局部矩形区域，并将图片自动发送到当前聊天会话中。"
            "内置锁屏检测：若电脑处于锁屏状态将直接返回锁屏提示，不会发送锁屏壁纸图片。"
            "支持三种自主截图模式：1) 屏幕级截图（主屏/全屏全景/指定显示器）；"
            "2) 窗口级穿透截图（通过 window 参数指定进程名、标题或 HWND，即使窗口被其他程序遮挡也能精准抓取窗口自身内容）；"
            "3) 局部区域裁剪（通过 region 参数传入 'x,y,width,height' 放大查看界面局部细节）。"
        ),
        parameters=[
            ToolParameterInfo(
                name="screen",
                param_type=ToolParamType.STRING,
                description="屏幕目标（未传 window 时生效）：'primary'（默认，主显示器）、'all'（全部显示器拼接全景）、或指定屏幕序号（如 '1', '2', '3'）",
                required=False,
            ),
            ToolParameterInfo(
                name="window",
                param_type=ToolParamType.STRING,
                description="可选，指定要独立截取的窗口（支持 HWND 数字、进程名如 'Code.exe'/'WeChat.exe'、或窗口标题关键字）。传入此参数时将穿透遮挡单独截取该窗口",
                required=False,
            ),
            ToolParameterInfo(
                name="region",
                param_type=ToolParamType.STRING,
                description="可选，局部区域裁剪坐标，格式为 'x,y,width,height'（相对本次截取的屏幕或窗口图像左上角，如 '100,200,800,600'），用于局部放大查看细节",
                required=False,
            ),
        ],
    )
    async def handle_tool_screenshot(
        self,
        screen: str = "primary",
        window: str = "",
        region: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "desktop_screenshot",
            {"screen": screen, "window": window, "region": region},
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        save_file = self._get_workspace_path() / "captures" / f"screen_{int(time.time())}.png"
        success, b64_data, msg, meta = await asyncio.to_thread(
            self._capture_and_encode,
            screen,
            save_file,
            window,
            region,
        )
        self._audit.log(
            "Tool",
            "desktop_screenshot",
            user_id,
            stream_id,
            group_id,
            {"screen": screen, "window": window, "region": region},
            "low",
            success,
            msg,
        )

        if not success:
            resp: dict[str, Any] = {"success": False, "error": msg}
            if meta.get("locked"):
                resp["locked"] = True
                resp["lock_reason"] = meta.get("lock_reason", "")
            return resp

        if stream_id:
            await self.ctx.send.image(b64_data, stream_id)

        result: dict[str, Any] = {
            "success": True,
            "message": f"{msg}。图片已直接发送到当前聊天中，你可以在对话中提示用户查看图片。",
            "saved_local_path": str(save_file),
        }
        for key in ("image_size", "bounds", "crop_region"):
            if meta.get(key):
                result[key] = meta[key]
        return result

    @Tool(
        "control_window",
        description=(
            "控制桌面指定窗口的显示状态或位置尺寸。支持恢复最小化窗口（便于后续截图）、最小化、最大化、激活置前、置顶切换、移动调整大小以及温和关闭 (WM_CLOSE)。"
            "锁屏状态下自动拒绝；受保护的系统关键窗口禁止操作。"
        ),
        parameters=[
            ToolParameterInfo(
                name="window",
                param_type=ToolParamType.STRING,
                description="目标窗口标识：支持 HWND 数字、进程名（如 'Code.exe'）或窗口标题关键字",
                required=True,
            ),
            ToolParameterInfo(
                name="action",
                param_type=ToolParamType.STRING,
                description="窗口操作动作：'restore'（恢复）、'minimize'（最小化）、'maximize'（最大化）、'focus'（激活置前）、'topmost'（切换置顶）、'topmost_on'、'topmost_off'、'move_resize'（移动缩放）、'close'（温和关闭）",
                required=True,
            ),
            ToolParameterInfo(
                name="x",
                param_type=ToolParamType.INTEGER,
                description="仅 move_resize 时可选：目标左上角 X 坐标",
                required=False,
            ),
            ToolParameterInfo(
                name="y",
                param_type=ToolParamType.INTEGER,
                description="仅 move_resize 时可选：目标左上角 Y 坐标",
                required=False,
            ),
            ToolParameterInfo(
                name="width",
                param_type=ToolParamType.INTEGER,
                description="仅 move_resize 时可选：目标宽度（像素）",
                required=False,
            ),
            ToolParameterInfo(
                name="height",
                param_type=ToolParamType.INTEGER,
                description="仅 move_resize 时可选：目标高度（像素）",
                required=False,
            ),
        ],
    )
    async def handle_tool_control_window(
        self,
        window: str = "",
        action: str = "restore",
        x: int | None = None,
        y: int | None = None,
        width: int | None = None,
        height: int | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "control_window",
            {"window": window, "action": action, "x": x, "y": y, "width": width, "height": height},
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        if not self._cfg.sandbox.allow_window_control:
            return {"success": False, "error": "窗口控制功能当前已被配置禁用 (allow_window_control=false)。"}

        ok, msg, meta = await asyncio.to_thread(
            self._desktop.control_window,
            window,
            action,
            x,
            y,
            width,
            height,
            os.getpid(),
            os.getppid(),
        )
        self._audit.log(
            "Tool",
            "control_window",
            user_id,
            stream_id,
            group_id,
            {"window": window, "action": action, "x": x, "y": y, "width": width, "height": height},
            "medium" if str(action or "").strip().lower() in ("close", "关闭") else "low",
            ok,
            msg,
        )
        if not ok:
            return {"success": False, "error": msg, **({"locked": True} if meta.get("locked") else {})}
        return {"success": True, "message": msg, "window": meta}

    @Tool(
        "gui_input",
        description=(
            "受控 GUI 键鼠交互工具（基于 Win32 SendInput）。支持鼠标点击/双击/右击/移动/滚轮、Unicode 文本输入与快捷键（如 ctrl+s、media_play_pause）。"
            "仅当配置显式开启 allow_gui_input=true 时可用；锁屏状态及系统安全界面下强制禁止。"
        ),
        parameters=[
            ToolParameterInfo(
                name="action",
                param_type=ToolParamType.STRING,
                description="键鼠动作：'click'、'double_click'、'right_click'、'middle_click'、'move'、'scroll'、'type_text'、'hotkey'",
                required=True,
            ),
            ToolParameterInfo(
                name="x",
                param_type=ToolParamType.INTEGER,
                description="鼠标操作 X 坐标（若同时传入 window，则为相对该窗口左上角的坐标）",
                required=False,
            ),
            ToolParameterInfo(
                name="y",
                param_type=ToolParamType.INTEGER,
                description="鼠标操作 Y 坐标（若同时传入 window，则为相对该窗口左上角的坐标）",
                required=False,
            ),
            ToolParameterInfo(
                name="text",
                param_type=ToolParamType.STRING,
                description="action='type_text' 时要输入的文本（最多 500 字符）",
                required=False,
            ),
            ToolParameterInfo(
                name="keys",
                param_type=ToolParamType.STRING,
                description="action='hotkey' 时的快捷键组合（如 'ctrl+s'、'alt+tab'、'enter'、'volume_up'、'media_play_pause'）",
                required=False,
            ),
            ToolParameterInfo(
                name="delta",
                param_type=ToolParamType.INTEGER,
                description="action='scroll' 时的滚轮步数（正数向上，负数向下）",
                required=False,
            ),
            ToolParameterInfo(
                name="window",
                param_type=ToolParamType.STRING,
                description="可选，目标窗口（HWND/进程名/标题）；传入时先安全聚焦该窗口再相对窗口坐标执行操作",
                required=False,
            ),
        ],
    )
    async def handle_tool_gui_input(
        self,
        action: str = "click",
        x: int | None = None,
        y: int | None = None,
        text: str = "",
        keys: str = "",
        delta: int = 0,
        window: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "gui_input",
            {"action": action, "x": x, "y": y, "text": text, "keys": keys, "delta": delta, "window": window},
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        if not self._cfg.sandbox.allow_gui_input:
            return {
                "success": False,
                "error": "安全策略拦截：GUI 键鼠交互功能当前默认禁用 (allow_gui_input=false)。如需启用请在 config.toml 的 [sandbox] 中设置 allow_gui_input = true。",
            }

        is_locked, lock_reason = await asyncio.to_thread(self._desktop.detect_screen_lock_state)
        if is_locked:
            return {"success": False, "locked": True, "error": f"安全拦截：{lock_reason}，锁屏状态下严禁注入键鼠操作。"}

        args_dict = {
            "action": action,
            "x": x,
            "y": y,
            "text": text,
            "keys": keys,
            "delta": delta,
            "window": window,
        }
        audit_args = {
            "action": action,
            "x": x,
            "y": y,
            "text_len": len(text or ""),
            "keys": keys,
            "delta": delta,
            "window": window,
        }
        if self._cfg.sandbox.require_confirm_gui_input:
            proceed, gate_res = await self._handle_high_risk_gate(
                source="Tool",
                audit_action="gui_input",
                kind="gui_input",
                payload={"args": args_dict},
                user_id=user_id,
                stream_id=stream_id,
                group_id=group_id,
                title="GUI 键鼠操作安全风控",
                detail_lines=[
                    f"动作: {action}",
                    f"目标窗口: {window or '当前焦点/全屏坐标'}",
                    f"参数: x={x}, y={y}, keys={keys or '-'}, delta={delta}, text_len={len(text or '')}",
                ],
                reasons=["当前开启了 require_confirm_gui_input 安全门禁"],
                operation_context={
                    "action": action,
                    "window": window or "",
                    "x": x,
                    "y": y,
                    "keys": keys,
                    "delta": delta,
                    "text_length": len(text or ""),
                    "text_preview": str(text or "")[:200],
                },
                audit_params=audit_args,
            )
            if not proceed:
                return gate_res

        ok, msg, meta = await asyncio.to_thread(
            self._desktop.send_gui_input,
            action=action,
            x=x,
            y=y,
            text=text,
            keys=keys,
            delta=delta,
            window=window,
            self_pid=os.getpid(),
            parent_pid=os.getppid(),
        )
        self._audit.log("Tool", "gui_input", user_id, stream_id, group_id, audit_args, "high", ok, msg)
        if not ok:
            return {"success": False, "error": msg}
        return {"success": True, "message": msg, "detail": meta}

    @Tool(
        "get_system_status",
        description="获取电脑实时系统资源与硬件/网络状态，包括 CPU 使用率、物理内存、磁盘剩余空间、电池/供电、NVIDIA GPU（如有）、局域网 IP、开机时长，以及可选的端口占用排查。",
        parameters=[
            ToolParameterInfo(
                name="port_query",
                param_type=ToolParamType.STRING,
                description="可选，传入端口号或关键字（如 '8080'、'LISTENING'、'all'）以排查端口占用与对应进程",
                required=False,
            ),
        ],
    )
    async def handle_tool_system_status(self, port_query: str = "", **kwargs: Any) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "get_system_status",
            {"port_query": port_query},
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        data = await asyncio.to_thread(self._get_hardware_status_summary, port_query)
        self._audit.log("Tool", "get_system_status", user_id, stream_id, group_id, {"port_query": port_query}, "low", True)
        return {"success": True, "status": data}

    @Tool(
        "manage_file",
        description=(
            "安全管理电脑中的文件与目录。支持在沙盒工作区内读写、按行分片读取大日志（支持负数查看末尾行）、关键字/正则搜索文本、递归查找文件与查看目录/属性。"
            "沙盒外写入受高危安全门禁保护（按配置执行二次确认、Agent 自主风控评估或直接拒绝）。支持路径别名：'Workspace'、'Desktop'、'Downloads'、'Documents'。"
        ),
        parameters=[
            ToolParameterInfo(
                name="action",
                param_type=ToolParamType.STRING,
                description="文件动作：'read'（整文件读取）、'read_lines'（按行区间或末尾行读取）、'search'（搜索关键字或正则）、'find'（查找文件名）、'write'（写入/覆盖）、'append'（追加）、'list'（列目录）、'info'（属性）",
                required=True,
            ),
            ToolParameterInfo(
                name="path",
                param_type=ToolParamType.STRING,
                description="目标文件或目录路径。支持绝对路径、相对沙盒路径、或别名（如 'Desktop/notes.txt'、'Workspace/my_script.py'）",
                required=True,
            ),
            ToolParameterInfo(
                name="content",
                param_type=ToolParamType.STRING,
                description="action 为 'write' 或 'append' 时要写入的文本内容",
                required=False,
            ),
            ToolParameterInfo(
                name="start_line",
                param_type=ToolParamType.INTEGER,
                description="action='read_lines' 时的起始行号（1-based；传负数如 -100 表示读取文件最后 100 行）",
                required=False,
            ),
            ToolParameterInfo(
                name="end_line",
                param_type=ToolParamType.INTEGER,
                description="action='read_lines' 时的结束行号（正数区间时生效，0 表示自动向后读 200 行）",
                required=False,
            ),
            ToolParameterInfo(
                name="pattern",
                param_type=ToolParamType.STRING,
                description="action='search' 时的文本或正则关键字；action='find' 时的文件名通配符/关键字（如 '*.log'）",
                required=False,
            ),
            ToolParameterInfo(
                name="use_regex",
                param_type=ToolParamType.BOOLEAN,
                description="action='search' 时是否按正则表达式匹配（默认 false）",
                required=False,
            ),
        ],
    )
    async def handle_tool_file(
        self,
        action: str = "read",
        path: str = "",
        content: str = "",
        start_line: int = 1,
        end_line: int = 0,
        pattern: str = "",
        use_regex: bool = False,
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "manage_file",
            {
                "action": action,
                "path": path,
                "content": content,
                "start_line": start_line,
                "end_line": end_line,
                "pattern": pattern,
                "use_regex": use_regex,
            },
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        act = str(action or "read").lower().strip()
        raw_target = self._resolve_friendly_path(path)
        target_path = raw_target.resolve()
        is_in_sandbox = self._is_path_in_sandbox(raw_target) and self._is_path_in_sandbox(target_path)

        if act == "read":
            if not target_path.exists():
                return {"success": False, "error": f"目标文件不存在: {target_path}"}
            if not target_path.is_file():
                return {"success": False, "error": f"目标路径不是一个普通文件: {target_path}"}
            try:
                size = target_path.stat().st_size
                if size > 100 * 1024:
                    with open(target_path, "r", encoding="utf-8", errors="replace") as f:
                        text = f.read(50000)
                    res = {
                        "success": True,
                        "path": str(target_path),
                        "truncated": True,
                        "content": text + "\n... [已截断，文件超出 100KB 大小限制，建议使用 read_lines 或 search]",
                    }
                else:
                    with open(target_path, "r", encoding="utf-8", errors="replace") as f:
                        text = f.read()
                    res = {"success": True, "path": str(target_path), "content": text}
                self._audit.log("Tool", "file_read", user_id, stream_id, group_id, {"path": str(target_path), "in_sandbox": is_in_sandbox}, "low", True)
                return self._maybe_attach_delivery_hint(res, text)
            except Exception as exc:
                return {"success": False, "error": f"读取文件失败: {exc}"}

        if act == "read_lines":
            res = await asyncio.to_thread(read_file_lines, target_path, start_line, end_line)
            self._audit.log("Tool", "file_read_lines", user_id, stream_id, group_id, {"path": str(target_path), "start_line": start_line, "end_line": end_line}, "low", bool(res.get("success")))
            return self._maybe_attach_delivery_hint(res, res.get("content"))

        if act == "search":
            res = await asyncio.to_thread(search_text_in_path, target_path, pattern, bool(use_regex))
            self._audit.log("Tool", "file_search", user_id, stream_id, group_id, {"path": str(target_path), "pattern": pattern, "use_regex": bool(use_regex)}, "low", bool(res.get("success")))
            sample = "\n".join(
                f"{m.get('file', '')}:{m.get('line', '')}: {m.get('text', '')}"
                for m in (res.get("matches") or [])
                if isinstance(m, dict)
            )
            return self._maybe_attach_delivery_hint(res, sample)

        if act == "find":
            res = await asyncio.to_thread(find_files, target_path, pattern or "*")
            self._audit.log("Tool", "file_find", user_id, stream_id, group_id, {"path": str(target_path), "pattern": pattern}, "low", bool(res.get("success")))
            return res

        if act == "list":
            if not target_path.exists():
                return {"success": False, "error": f"目标目录不存在: {target_path}"}
            if not target_path.is_dir():
                return {"success": False, "error": f"目标路径不是目录: {target_path}"}
            try:
                entries = []
                for item in list(target_path.iterdir())[:100]:
                    try:
                        is_dir = item.is_dir()
                        size_bytes = item.stat().st_size if item.is_file() else 0
                    except OSError:
                        is_dir = False
                        size_bytes = 0
                    entries.append(
                        {
                            "name": item.name,
                            "is_dir": is_dir,
                            "size_bytes": size_bytes,
                        }
                    )
                self._audit.log("Tool", "file_list", user_id, stream_id, group_id, {"path": str(target_path)}, "low", True)
                return {"success": True, "path": str(target_path), "entries": entries}
            except Exception as exc:
                return {"success": False, "error": f"遍历目录失败: {exc}"}

        if act == "info":
            if not target_path.exists():
                return {"success": False, "error": f"目标不存在: {target_path}"}
            st = target_path.stat()
            return {
                "success": True,
                "path": str(target_path),
                "is_file": target_path.is_file(),
                "is_dir": target_path.is_dir(),
                "size_bytes": st.st_size,
                "in_sandbox": is_in_sandbox,
            }

        if act in ("write", "append"):
            if self._is_path_in_plugin_dir(raw_target) or self._is_path_in_plugin_dir(target_path):
                protect_err = "绝对禁止修改插件自身安装目录或配置文件（硬性安全红线）"
                self._audit.log("Tool", f"file_{act}_self_protect_reject", user_id, stream_id, group_id, {"path": str(target_path)}, "critical", False, protect_err)
                return self._build_self_protect_rejection("沙盒外写入安全风控", protect_err)

            if is_in_sandbox:
                try:
                    byte_len = self._write_text_file(target_path, act, content or "")
                    self._audit.log("Tool", f"file_{act}", user_id, stream_id, group_id, {"path": str(target_path), "in_sandbox": True, "bytes": byte_len}, "low", True)
                    return {
                        "success": True,
                        "message": f"成功在沙盒工作区内写入文件: {target_path} (模式: {act}, 大小: {byte_len} 字节)",
                        "path": str(target_path),
                        "in_sandbox": True,
                    }
                except Exception as exc:
                    return {"success": False, "error": f"写入沙盒文件失败: {exc}"}

            if self._cfg.sandbox.sandbox_only_write and not self._cfg.sandbox.allow_write_outside_with_confirm:
                self._audit.log("Tool", f"file_{act}_blocked", user_id, stream_id, group_id, {"path": str(target_path)}, "high", False, "禁止沙盒外写入")
                return {
                    "success": False,
                    "error": f"安全拦截：系统已启用纯沙盒写入限制（sandbox_only_write=true），严禁在沙盒工作区（{self._get_workspace_path()}）外部创建或修改文件。",
                }

            if self._cfg.sandbox.allow_write_outside_with_confirm:
                byte_len = len((content or "").encode("utf-8"))
                proceed, gate_res = await self._handle_high_risk_gate(
                    source="Tool",
                    audit_action=f"file_{act}",
                    kind="file_write",
                    payload={"path": str(target_path), "content": content or "", "action": act},
                    user_id=user_id,
                    stream_id=stream_id,
                    group_id=group_id,
                    title="沙盒外写入安全风控",
                    detail_lines=[
                        f"目标路径: {target_path}",
                        f"操作模式: {act}",
                        f"写入大小: {byte_len} 字节",
                    ],
                    reasons=[f"目标文件位于沙盒工作区外部: {target_path}"],
                    operation_context={
                        "action": act,
                        "target_path": str(target_path),
                        "in_sandbox": False,
                        "content_bytes": byte_len,
                        "content_preview": str(content or "")[:600],
                    },
                    audit_params={"path": str(target_path), "action": act, "bytes": byte_len},
                )
                if not proceed:
                    return gate_res
                try:
                    written_bytes = self._write_text_file(target_path, act, content or "")
                    self._audit.log(
                        "Tool",
                        f"file_{act}",
                        user_id,
                        stream_id,
                        group_id,
                        {"path": str(target_path), "in_sandbox": False, "bytes": written_bytes},
                        "high",
                        True,
                        "Agent安全评估放行",
                    )
                    return {
                        "success": True,
                        "message": f"安全评估已放行并成功写入沙盒外部文件: {target_path} (模式: {act}, 大小: {written_bytes} 字节)",
                        "path": str(target_path),
                        "in_sandbox": False,
                    }
                except Exception as exc:
                    return {"success": False, "error": f"写入沙盒外部文件失败: {exc}"}

            return {"success": False, "error": "系统未授权对沙盒外部路径进行写操作。"}

        return {"success": False, "error": f"不支持的文件操作动作: {act}"}

    @Tool(
        "send_local_image",
        description=(
            "将电脑本地已生成或保存的图片文件（如 Python 绘制的数据图表）直接发送到当前聊天会话中。"
            "默认开启严格沙盒限制，仅允许发送沙盒工作区（Workspace）内部且经过格式完整性校验的图片文件。"
        ),
        parameters=[
            ToolParameterInfo(
                name="path",
                param_type=ToolParamType.STRING,
                description="图片文件路径（支持相对沙盒路径或 'Workspace/chart.png' 别名）",
                required=True,
            ),
            ToolParameterInfo(
                name="caption",
                param_type=ToolParamType.STRING,
                description="可选的图片附带文字说明",
                required=False,
            ),
        ],
    )
    async def handle_tool_send_image(
        self,
        path: str = "",
        caption: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "send_local_image",
            {"path": path, "caption": caption},
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        target_path = self._resolve_friendly_path(path)
        ok, b64_data, msg, meta = await asyncio.to_thread(
            load_local_image_base64,
            target_path,
            self._get_workspace_path(),
            self._cfg.sandbox.allow_send_image_outside_sandbox,
            self._cfg.sandbox.max_send_image_mb,
        )
        self._audit.log("Tool", "send_local_image", user_id, stream_id, group_id, {"path": str(target_path)}, "low", ok, msg)
        if not ok:
            return {"success": False, "error": msg}

        if stream_id:
            await self.ctx.send.image(b64_data, stream_id)
            if str(caption or "").strip():
                await self.ctx.send.text(str(caption).strip(), stream_id)

        return {"success": True, "message": msg, "image": meta}

    @Tool(
        "open_application_or_url",
        description="在电脑上启动应用程序、打开指定路径的文件或在默认浏览器中打开指定网址。支持常见应用简称（如 'wechat', 'vscode', 'notepad', 'calc', 'taskmgr' 等）。当管理员要求打开网页或启动电脑软件时调用此工具。",
        parameters=[
            ToolParameterInfo(
                name="target",
                param_type=ToolParamType.STRING,
                description="要打开的目标：可以是网址链接（如 https://www.bing.com）、程序名称（如 'notepad'）、或文件的完整路径",
                required=True,
            ),
        ],
    )
    async def handle_tool_open(self, target: str = "", **kwargs: Any) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "open_application_or_url",
            {"target": target},
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        tgt = str(target or "").strip()
        if not tgt:
            return {"success": False, "error": "目标参数不能为空。"}

        alias_map = {
            "notepad": "notepad.exe",
            "记事本": "notepad.exe",
            "calc": "calc.exe",
            "计算器": "calc.exe",
            "taskmgr": "taskmgr.exe",
            "任务管理器": "taskmgr.exe",
            "explorer": "explorer.exe",
            "资源管理器": "explorer.exe",
            "cmd": "cmd.exe",
            "powershell": "powershell.exe",
            "wechat": "WeChat.exe",
            "微信": "WeChat.exe",
        }
        exec_target = alias_map.get(tgt.lower(), tgt)

        def _do_open() -> tuple[bool, str]:
            try:
                if hasattr(os, "startfile"):
                    os.startfile(exec_target)
                else:
                    subprocess.Popen([exec_target], shell=False)
                return True, f"已向操作系统发出启动程序或打开目标指令: {exec_target}"
            except Exception as exc:
                try:
                    env = os.environ.copy()
                    env["MAIBOT_OPEN_TARGET"] = exec_target
                    subprocess.Popen(
                        [
                            "powershell.exe",
                            "-NoProfile",
                            "-NonInteractive",
                            "-Command",
                            "Start-Process -FilePath $env:MAIBOT_OPEN_TARGET",
                        ],
                        env=env,
                        shell=False,
                    )
                    return True, f"已通过系统进程管理器启动目标: {exec_target}"
                except Exception as p_exc:
                    return False, f"启动程序失败: {exc} (回退启动亦失败: {p_exc})"

        ok, msg = await asyncio.to_thread(_do_open)
        self._audit.log("Tool", "open_application_or_url", user_id, stream_id, group_id, {"target": exec_target}, "low", ok, msg)
        return {"success": ok, "message": msg}

    @Tool(
        "manage_process",
        description="排查或结束电脑中运行的进程。支持根据关键字搜索活跃进程（查看 PID 和名称），或根据进程名/PID 强制结束卡死无响应的程序。内置关键系统进程保护与高危风控门禁机制。",
        parameters=[
            ToolParameterInfo(
                name="action",
                param_type=ToolParamType.STRING,
                description="进程操作：'list'（搜索并列出当前匹配的进程）、'kill'（强制结束进程）",
                required=True,
            ),
            ToolParameterInfo(
                name="query",
                param_type=ToolParamType.STRING,
                description="action 为 'list' 时为过滤关键字（留空列出常见进程）；action 为 'kill' 时为要结束的进程名称（如 'notepad.exe'）或纯数字 PID",
                required=False,
            ),
        ],
    )
    async def handle_tool_process(
        self,
        action: str = "list",
        query: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "manage_process",
            {"action": action, "query": query},
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        act = str(action or "list").lower().strip()
        q = str(query or "").strip()

        if act == "list":
            def _list_proc() -> list[str]:
                _, stdout, _ = run_subprocess_decoded(["tasklist", "/FO", "CSV", "/NH"])
                matched = []
                for line in stdout.strip().splitlines():
                    parts = line.split('","')
                    if len(parts) >= 2:
                        name = parts[0].replace('"', "")
                        pid = parts[1].replace('"', "")
                        mem = parts[4].replace('"', "") if len(parts) >= 5 else ""
                        item_str = f"PID: {pid} | 名称: {name} | 内存: {mem}"
                        if not q or q.lower() in name.lower() or q == pid:
                            matched.append(item_str)
                            if len(matched) >= 30:
                                break
                return matched

            procs = await asyncio.to_thread(_list_proc)
            return {"success": True, "count": len(procs), "processes": procs}

        if act == "kill":
            if not q:
                return {"success": False, "error": "结束进程必须提供进程名称或 PID。"}

            resolved_name = ""
            if q.isdigit():
                resolved_name = await asyncio.to_thread(self._desktop.get_process_name_by_pid, int(q))

            self_proc_name = await asyncio.to_thread(self._desktop.get_process_name_by_pid, os.getpid())
            parent_proc_name = await asyncio.to_thread(self._desktop.get_process_name_by_pid, os.getppid())

            risk_level, reasons = assess_process_kill_risk(
                q,
                self_pid=os.getpid(),
                parent_pid=os.getppid(),
                resolved_process_name=resolved_name,
                self_proc_name=self_proc_name,
                parent_proc_name=parent_proc_name,
            )
            if risk_level == "blocked":
                msg = "；".join(reasons)
                self._audit.log("Tool", "process_kill_blocked", user_id, stream_id, group_id, {"query": q}, "blocked", False, msg)
                return {"success": False, "error": f"安全拦截：{msg}"}

            if risk_level == "high" and self._cfg.sandbox.confirm_high_risk_commands:
                proceed, gate_res = await self._handle_high_risk_gate(
                    source="Tool",
                    audit_action="process_kill",
                    kind="process_kill",
                    payload={"query": q},
                    user_id=user_id,
                    stream_id=stream_id,
                    group_id=group_id,
                    title="关键进程终止安全风控",
                    detail_lines=[f"目标进程: {q} ({resolved_name or '按名称匹配'})"],
                    reasons=reasons,
                    operation_context={
                        "query": q,
                        "resolved_process_name": resolved_name,
                        "self_process_name": self_proc_name,
                        "parent_process_name": parent_proc_name,
                    },
                    audit_params={"query": q, "resolved_process_name": resolved_name},
                )
                if not proceed:
                    return gate_res

            def _kill_proc() -> tuple[bool, str]:
                if q.isdigit():
                    cmd = ["taskkill", "/F", "/PID", q]
                else:
                    img_name = q if q.lower().endswith(".exe") else f"{q}.exe"
                    cmd = ["taskkill", "/F", "/IM", img_name]
                rc, _, stderr = run_subprocess_decoded(cmd)
                if rc == 0:
                    return True, f"已成功强制终止进程: {q}"
                return False, f"终止进程失败: {stderr.strip() or '未找到匹配的进程或权限不足'}"

            ok, msg = await asyncio.to_thread(_kill_proc)
            self._audit.log("Tool", "process_kill", user_id, stream_id, group_id, {"query": q}, risk_level, ok, msg)
            return {"success": ok, "message": msg}

        return {"success": False, "error": f"不支持的进程操作: {act}"}

    @Tool(
        "execute_terminal_command",
        description=(
            "在电脑中执行原生的 PowerShell 命令（默认直接由 powershell.exe 执行，超时 30 秒；长耗时任务请使用 manage_job）。"
            "请直接传入 PowerShell 命令本体，不要在外层再套一层 powershell -Command \"...\" 以防引号转义出错。"
            "命中高危操作特征时将进入安全风控门禁（按配置执行二次确认、Agent 自主风控评估或直接拒绝）。"
        ),
        parameters=[
            ToolParameterInfo(
                name="command",
                param_type=ToolParamType.STRING,
                description="要执行的 PowerShell 命令本体（如：Get-Process、python xxx.py、dir、git status 等；请勿外层嵌套 powershell -Command）",
                required=True,
            ),
            ToolParameterInfo(
                name="working_dir",
                param_type=ToolParamType.STRING,
                description="命令执行的工作目录。留空则默认在沙盒工作区（D:\\Agentworkspace）中运行",
                required=False,
            ),
        ],
    )
    async def handle_tool_terminal(
        self,
        command: str = "",
        working_dir: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "execute_terminal_command",
            {"command": command, "working_dir": working_dir},
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        cmd_clean = str(command or "").strip()
        if not cmd_clean:
            return {"success": False, "error": "执行命令不能为空。"}

        target_dir: str | None = None
        if str(working_dir or "").strip():
            resolved = self._resolve_friendly_path(working_dir)
            if not resolved.is_dir():
                return {"success": False, "error": f"指定的工作目录不存在或不是文件夹: {resolved}"}
            target_dir = str(resolved)

        ws_path = self._get_workspace_path()
        effective_dir = target_dir or str(ws_path)
        protect_err = self._check_plugin_self_protection(
            "terminal_cmd",
            {"command": cmd_clean, "cwd_override": target_dir},
            mutating_only=True,
        )
        if protect_err:
            self._audit.log("Tool", "terminal_self_protect_reject", user_id, stream_id, group_id, {"command": cmd_clean, "working_dir": target_dir}, "critical", False, protect_err)
            return self._build_self_protect_rejection("高危终端命令安全风控", protect_err)

        risk_level, reasons = assess_command_risk(
            cmd_clean,
            workspace_dir=ws_path,
            sandbox_only_write=self._cfg.sandbox.sandbox_only_write,
            working_dir=Path(target_dir) if target_dir else None,
        )
        if risk_level == "high" and self._cfg.sandbox.confirm_high_risk_commands:
            proceed, gate_res = await self._handle_high_risk_gate(
                source="Tool",
                audit_action="terminal",
                kind="terminal_cmd",
                payload={"command": cmd_clean, "cwd_override": target_dir},
                user_id=user_id,
                stream_id=stream_id,
                group_id=group_id,
                title="高危终端命令安全风控",
                detail_lines=[f"待执行命令: {cmd_clean[:300]}", f"工作目录: {effective_dir}"],
                reasons=reasons,
                operation_context={
                    "command": cmd_clean,
                    "working_dir": effective_dir,
                    "working_dir_in_sandbox": self._is_path_in_sandbox(Path(effective_dir)),
                    "sandbox_only_write": self._cfg.sandbox.sandbox_only_write,
                },
                audit_params={"command": cmd_clean, "working_dir": target_dir},
            )
            if not proceed:
                return gate_res

        returncode, output = await self._execute_powershell(cmd_clean, cwd_override=target_dir)
        self._audit.log("Tool", "terminal", user_id, stream_id, group_id, {"command": cmd_clean, "working_dir": target_dir}, risk_level, returncode == 0, f"rc={returncode}")
        return self._maybe_attach_delivery_hint(
            {
                "success": returncode == 0,
                "returncode": returncode,
                "output": output,
                "workspace": target_dir or str(self._get_workspace_path()),
            },
            output,
        )

    @Tool(
        "manage_job",
        description=(
            "托管长耗时后台命令（突破 30 秒终端超时限制）。支持启动后台任务（立即返回 job_id，结束后自动通知）、查询状态、读取尾部实时日志、列出任务与强杀进程树。"
        ),
        parameters=[
            ToolParameterInfo(
                name="action",
                param_type=ToolParamType.STRING,
                description="任务动作：'start'（启动后台任务）、'status'（查状态）、'logs'（读尾部日志）、'list'（列出全部任务）、'kill'（终止进程树）",
                required=True,
            ),
            ToolParameterInfo(
                name="command",
                param_type=ToolParamType.STRING,
                description="action='start' 时要运行的 PowerShell/CMD 命令",
                required=False,
            ),
            ToolParameterInfo(
                name="job_id",
                param_type=ToolParamType.STRING,
                description="action 为 'status' / 'logs' / 'kill' 时的 8 位任务 ID",
                required=False,
            ),
            ToolParameterInfo(
                name="working_dir",
                param_type=ToolParamType.STRING,
                description="action='start' 时可选的工作目录（默认沙盒工作区）",
                required=False,
            ),
            ToolParameterInfo(
                name="tail_lines",
                param_type=ToolParamType.INTEGER,
                description="action='logs' 时读取的末尾行数（默认 50，最大 300）",
                required=False,
            ),
            ToolParameterInfo(
                name="timeout_seconds",
                param_type=ToolParamType.INTEGER,
                description="action='start' 时可选最长运行超时秒数（不超过配置上限）",
                required=False,
            ),
        ],
    )
    async def handle_tool_job(
        self,
        action: str = "list",
        command: str = "",
        job_id: str = "",
        working_dir: str = "",
        tail_lines: int = 50,
        timeout_seconds: int | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "manage_job",
            {
                "action": action,
                "command": command,
                "job_id": job_id,
                "working_dir": working_dir,
                "tail_lines": tail_lines,
                "timeout_seconds": timeout_seconds,
            },
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        act = str(action or "list").lower().strip()

        if act == "list":
            jobs = self._job_manager.list_jobs()
            return {"success": True, "count": len(jobs), "jobs": jobs}

        if act == "status":
            st = self._job_manager.get_job_status(job_id)
            if not st:
                return {"success": False, "error": f"未找到任务 ID: {job_id}"}
            return {"success": True, "job": st}

        if act == "logs":
            ok, res = self._job_manager.get_job_logs(job_id, tail_lines=tail_lines, max_chars=self._cfg.sandbox.max_output_chars)
            if not ok:
                return {"success": False, "error": str(res)}
            return {"success": True, "job": res}

        if act == "kill":
            ok, msg = await self._job_manager.kill_job(job_id)
            self._audit.log("Tool", "job_kill", user_id, stream_id, group_id, {"job_id": job_id}, "medium", ok, msg)
            return {"success": ok, "message": msg}

        if act == "start":
            cmd_clean = str(command or "").strip()
            if not cmd_clean:
                return {"success": False, "error": "启动后台任务必须提供 command 参数。"}
            cwd = str(self._get_workspace_path())
            if str(working_dir or "").strip():
                resolved = self._resolve_friendly_path(working_dir)
                if not resolved.is_dir():
                    return {"success": False, "error": f"指定的工作目录不存在或不是文件夹: {resolved}"}
                cwd = str(resolved)

            ws_path = self._get_workspace_path()
            protect_err = self._check_plugin_self_protection(
                "bg_job",
                {"command": cmd_clean, "cwd": cwd},
                mutating_only=True,
            )
            if protect_err:
                self._audit.log("Tool", "job_start_self_protect_reject", user_id, stream_id, group_id, {"command": cmd_clean, "cwd": cwd}, "critical", False, protect_err)
                return self._build_self_protect_rejection("高危后台任务安全风控", protect_err)

            risk_level, reasons = assess_command_risk(
                cmd_clean,
                workspace_dir=ws_path,
                sandbox_only_write=self._cfg.sandbox.sandbox_only_write,
                working_dir=Path(cwd),
            )
            if risk_level == "high" and self._cfg.sandbox.confirm_high_risk_commands:
                proceed, gate_res = await self._handle_high_risk_gate(
                    source="Tool",
                    audit_action="job_start",
                    kind="bg_job",
                    payload={"command": cmd_clean, "cwd": cwd, "timeout_seconds": timeout_seconds},
                    user_id=user_id,
                    stream_id=stream_id,
                    group_id=group_id,
                    title="高危后台任务安全风控",
                    detail_lines=[f"待启动命令: {cmd_clean[:300]}", f"工作目录: {cwd}"],
                    reasons=reasons,
                    operation_context={
                        "command": cmd_clean,
                        "working_dir": cwd,
                        "working_dir_in_sandbox": self._is_path_in_sandbox(Path(cwd)),
                        "timeout_seconds": timeout_seconds,
                        "sandbox_only_write": self._cfg.sandbox.sandbox_only_write,
                    },
                    audit_params={"command": cmd_clean, "cwd": cwd},
                )
                if not proceed:
                    return gate_res

            ok, res = await self._job_manager.start_job(
                command=cmd_clean,
                cwd=cwd,
                stream_id=stream_id,
                user_id=user_id,
                timeout_seconds=timeout_seconds,
                notify_callback=self._on_job_finished,
            )
            self._audit.log("Tool", "job_start", user_id, stream_id, group_id, {"command": cmd_clean, "cwd": cwd}, risk_level, ok, str(res))
            if not ok:
                return {"success": False, "error": str(res)}
            return {"success": True, "job": res, "message": f"后台任务已启动，任务结束时将自动通知当前会话。"}

        return {"success": False, "error": f"不支持的后台任务动作: {act}"}

    @Tool(
        "manage_watchdog",
        description="管理后台运维看门狗：查询状态、启停监控、配置磁盘剩余空间告警阈值、受监控关键进程列表及锁屏状态变化提醒。",
        parameters=[
            ToolParameterInfo(
                name="action",
                param_type=ToolParamType.STRING,
                description="看门狗动作：'status'（查看配置与状态）、'enable'（开启）、'disable'（关闭）、'configure'（更新阈值与监控项）",
                required=True,
            ),
            ToolParameterInfo(
                name="disk_min_free_gb",
                param_type=ToolParamType.NUMBER,
                description="磁盘剩余空间低于此 GB 时触发告警（0 表示关闭）",
                required=False,
            ),
            ToolParameterInfo(
                name="watched_processes",
                param_type=ToolParamType.STRING,
                description="受监控进程列表（逗号分隔，如 'python.exe,QQ.exe'）",
                required=False,
            ),
            ToolParameterInfo(
                name="watch_lock_state",
                param_type=ToolParamType.BOOLEAN,
                description="是否开启锁屏与解锁状态变更通知",
                required=False,
            ),
            ToolParameterInfo(
                name="interval_seconds",
                param_type=ToolParamType.INTEGER,
                description="轮询检查间隔秒数（最小 10 秒）",
                required=False,
            ),
        ],
    )
    async def handle_tool_watchdog(
        self,
        action: str = "status",
        disk_min_free_gb: float | None = None,
        watched_processes: str | None = None,
        watch_lock_state: bool | None = None,
        interval_seconds: int | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "manage_watchdog",
            {
                "action": action,
                "disk_min_free_gb": disk_min_free_gb,
                "watched_processes": watched_processes,
                "watch_lock_state": watch_lock_state,
                "interval_seconds": interval_seconds,
            },
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        act = str(action or "status").lower().strip()
        proc_list: list[str] | None = None
        if watched_processes is not None:
            proc_list = [p.strip() for p in str(watched_processes).split(",") if p.strip()]

        if act in ("configure", "enable", "on"):
            default_notify = self._watchdog.notify_stream_id or ("" if group_id else stream_id)
            self._watchdog.configure(
                interval_seconds=interval_seconds,
                disk_min_free_gb=disk_min_free_gb,
                watched_processes=proc_list,
                watch_lock_state=watch_lock_state,
                notify_stream_id=default_notify,
            )
            if act in ("enable", "on"):
                await self._watchdog.start()
            self._audit.log("Tool", f"watchdog_{act}", user_id, stream_id, group_id, {"disk_min_free_gb": disk_min_free_gb, "watched_processes": proc_list, "watch_lock_state": watch_lock_state}, "low", True)
            return {"success": True, "status": self._watchdog.get_status()}

        if act in ("disable", "off"):
            await self._watchdog.stop()
            self._audit.log("Tool", "watchdog_disable", user_id, stream_id, group_id, {}, "low", True)
            return {"success": True, "status": self._watchdog.get_status()}

        if act == "status":
            return {"success": True, "status": self._watchdog.get_status()}

        return {"success": False, "error": f"不支持的看门狗动作: {act}"}

    @Tool(
        "computer_power_control",
        description="执行电脑关机、重启或取消关机倒计时。当管理员在私聊或授权群聊对话中要求关机、重启或取消时调用此工具。",
        parameters=[
            ToolParameterInfo(
                name="action",
                param_type=ToolParamType.STRING,
                description="要执行的动作：'关机' (shutdown)、'重启' (restart)、或 '取消关机' (abort)",
                required=True,
            ),
            ToolParameterInfo(
                name="delay_seconds",
                param_type=ToolParamType.INTEGER,
                description="倒计时延时秒数（默认 60 秒，留出反悔缓冲时间）",
                required=False,
            ),
        ],
    )
    async def handle_tool_power(
        self,
        action: str = "关机",
        delay_seconds: int | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "computer_power_control",
            {"action": action, "delay_seconds": delay_seconds},
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        if delay_seconds is None:
            delay = int(self._cfg.sandbox.shutdown_delay_seconds)
        else:
            try:
                delay = int(delay_seconds)
            except (TypeError, ValueError):
                return {"success": False, "error": f"延时秒数参数无效: {delay_seconds}"}
        action_clean = str(action or "").lower().strip()
        is_power_risky = action_clean in ("shutdown", "关机", "restart", "reboot", "重启")
        if (
            is_power_risky
            and self._cfg.sandbox.allow_system_control
            and self._cfg.sandbox.confirm_high_risk_commands
            and self._effective_high_risk_policy() in ("agent_eval", "reject")
        ):
            proceed, gate_res = await self._handle_high_risk_gate(
                source="Tool",
                audit_action="power",
                kind="power_control",
                payload={"action": action, "delay": delay},
                user_id=user_id,
                stream_id=stream_id,
                group_id=group_id,
                title="系统电源控制安全风控",
                detail_lines=[f"电源动作: {action}", f"延时秒数: {delay}"],
                reasons=[f"请求执行宿主机电源控制操作: {action}"],
                operation_context={"action": action, "delay_seconds": delay},
                audit_params={"action": action, "delay": delay},
            )
            if not proceed:
                return gate_res

        success, msg = await self._handle_power_action(action, delay)
        self._audit.log("Tool", "power", user_id, stream_id, group_id, {"action": action, "delay": delay}, "high", success, msg)
        return {"success": success, "message": msg}

    @Tool(
        "manage_agent_task",
        description=(
            "用自然语言给 Bot 安排需要独立后台执行、拆解步骤、多轮网络搜索/抓取整合、编写并运行沙盒工具的复杂任务或定时任务。"
            "支持立即执行（immediate）、单次定时/延时（once）、固定间隔周期（interval）和 5 字段 Cron 周期（cron），以及查看列表、查详情、立即重跑、暂停、恢复、取消与删除。"
        ),
        parameters=[
            ToolParameterInfo(
                name="action",
                param_type=ToolParamType.STRING,
                description="任务操作类型",
                enum_values=["create", "list", "detail", "run_now", "pause", "resume", "cancel", "update", "delete"],
                required=True,
            ),
            ToolParameterInfo(
                name="goal",
                param_type=ToolParamType.STRING,
                description="action='create' 或 'update' 时的完整自然语言任务目标与验收要求（越具体越好）",
                required=False,
            ),
            ToolParameterInfo(
                name="title",
                param_type=ToolParamType.STRING,
                description="简短的任务标题（可选，省略时自动从 goal 截取）",
                required=False,
            ),
            ToolParameterInfo(
                name="schedule_type",
                param_type=ToolParamType.STRING,
                description="调度类型：'immediate'（立即后台执行，默认）、'once'（延时或定点执行一次）、'interval'（固定间隔重复）、'cron'（5 字段 Cron 表达式）",
                enum_values=["immediate", "once", "interval", "cron"],
                required=False,
            ),
            ToolParameterInfo(
                name="cron_expr",
                param_type=ToolParamType.STRING,
                description="schedule_type='cron' 时的 5 字段 Cron 表达式（如 '0 9 * * *' 表示每天 9 点）或预设别名（@hourly/@daily/@weekly）",
                required=False,
            ),
            ToolParameterInfo(
                name="interval_seconds",
                param_type=ToolParamType.INTEGER,
                description="schedule_type='interval' 时的间隔秒数（最小 60 秒）",
                required=False,
            ),
            ToolParameterInfo(
                name="delay_seconds",
                param_type=ToolParamType.INTEGER,
                description="schedule_type='once' 时的延时秒数",
                required=False,
            ),
            ToolParameterInfo(
                name="run_at",
                param_type=ToolParamType.STRING,
                description="schedule_type='once' 时的目标触发时间（ISO 8601 格式，如 '2026-11-30T09:00:00'）",
                required=False,
            ),
            ToolParameterInfo(
                name="task_id",
                param_type=ToolParamType.STRING,
                description="操作已有任务（detail/run_now/pause/resume/cancel/update/delete）时的 8 位任务 ID",
                required=False,
            ),
            ToolParameterInfo(
                name="status_filter",
                param_type=ToolParamType.STRING,
                description="action='list' 时的状态过滤（all/scheduled/running/completed/failed/paused/cancelled）",
                required=False,
            ),
        ],
    )
    async def handle_tool_manage_agent_task(
        self,
        action: str = "list",
        goal: str = "",
        title: str = "",
        schedule_type: str = "",
        cron_expr: str = "",
        interval_seconds: int = 0,
        delay_seconds: int = 0,
        run_at: str = "",
        task_id: str = "",
        status_filter: str = "all",
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "manage_agent_task",
            {
                "action": action,
                "goal": goal,
                "title": title,
                "schedule_type": schedule_type,
                "cron_expr": cron_expr,
                "interval_seconds": interval_seconds,
                "delay_seconds": delay_seconds,
                "run_at": run_at,
                "task_id": task_id,
                "status_filter": status_filter,
            },
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}
        if not self._cfg.agent_tasks.enabled:
            return {"success": False, "error": "沙盒工具间与自主任务功能当前已被配置禁用（agent_tasks.enabled = false）。"}

        act = str(action or "list").strip().lower()
        clean_goal = str(goal or "").strip()
        clean_title = str(title or "").strip()
        clean_sched = str(schedule_type or "").strip()
        clean_cron = str(cron_expr or "").strip()
        clean_run_at = str(run_at or "").strip()
        clean_task_id = str(task_id or "").strip()
        clean_status = str(status_filter or "all").strip()

        if act == "create":
            raw_msg_obj = kwargs.get("message")
            task_plat = self._infer_stream_platform(
                stream_id,
                kwargs,
                raw_msg_obj if isinstance(raw_msg_obj, dict) else None,
            )
            scoped_creator = format_scoped_id(task_plat, user_id)
            scoped_group = format_scoped_id(task_plat, group_id) if group_id else ""
            ok, res = await self._task_engine.create_task(
                goal=clean_goal,
                title=clean_title,
                creator_user_id=scoped_creator,
                stream_id=stream_id,
                group_id=scoped_group,
                schedule_type=clean_sched or "immediate",
                cron_expr=clean_cron,
                interval_seconds=interval_seconds,
                run_at=clean_run_at,
                delay_seconds=delay_seconds,
            )
            if not ok:
                return {"success": False, "error": str(res)}
            assert isinstance(res, dict)
            return {
                "success": True,
                "task": res,
                "next_run_local": self._format_ts(res.get("next_run_at")),
                "message": (
                    f"已创建自主任务 [{res['task_id']}]（{res['title']}），"
                    f"调度类型: {res['schedule_type']}，下次触发: {self._format_ts(res.get('next_run_at'))}。"
                    f"后台执行完成后将自动以自然语言向当前会话汇报。"
                ),
            }

        if act == "list":
            tasks = await asyncio.to_thread(self._task_store.list_tasks, status=clean_status, limit=25)
            for item in tasks:
                item["next_run_local"] = self._format_ts(item.get("next_run_at"))
                item["last_run_local"] = self._format_ts(item.get("last_run_at"))
            return {"success": True, "count": len(tasks), "tasks": tasks}

        if act == "detail":
            t = await asyncio.to_thread(self._task_store.get_task, clean_task_id)
            if not t:
                return {"success": False, "error": f"未找到任务 ID: {clean_task_id}"}
            runs = await asyncio.to_thread(self._task_store.list_runs, t["task_id"], 8)
            t["next_run_local"] = self._format_ts(t.get("next_run_at"))
            t["last_run_local"] = self._format_ts(t.get("last_run_at"))
            return {"success": True, "task": t, "recent_runs": runs}

        if act == "run_now":
            ok, res = await self._task_engine.trigger_manual_run(clean_task_id)
            if not ok:
                return {"success": False, "error": str(res)}
            return {"success": True, "task": res, "message": f"已手动触发任务 [{clean_task_id}] 立即执行。"}

        if act == "pause":
            ok, msg = await self._task_engine.pause_task(clean_task_id)
            return {"success": ok, "message": msg}

        if act == "resume":
            ok, msg = await self._task_engine.resume_task(clean_task_id)
            return {"success": ok, "message": msg}

        if act == "cancel":
            ok, msg = await self._task_engine.cancel_task(clean_task_id)
            return {"success": ok, "message": msg}

        if act == "delete":
            ok, msg = await self._task_engine.delete_task(clean_task_id)
            return {"success": ok, "message": msg}

        if act == "update":
            existing = await asyncio.to_thread(self._task_store.get_task, clean_task_id)
            if not existing:
                return {"success": False, "error": f"未找到任务 ID: {clean_task_id}"}
            if existing["status"] == "running":
                return {"success": False, "error": f"任务 [{clean_task_id}] 正在运行中，请等待本轮结束或暂停后再修改。"}
            updates: dict[str, Any] = {}
            if clean_goal:
                updates["goal"] = clean_goal
            if clean_title:
                updates["title"] = clean_title[:120]
            has_sched_change = bool(clean_sched or clean_cron or interval_seconds or delay_seconds or clean_run_at)
            if has_sched_change:
                target_sched = clean_sched or str(existing.get("schedule_type") or "immediate")
                ok_s, sched = parse_schedule_spec(
                    schedule_type=target_sched,
                    cron_expr=clean_cron or str(existing.get("cron_expr") or ""),
                    interval_seconds=interval_seconds or int(existing.get("interval_seconds") or 0),
                    run_at=clean_run_at,
                    delay_seconds=delay_seconds,
                )
                if not ok_s or not isinstance(sched, dict):
                    return {"success": False, "error": str(sched)}
                updates.update(sched)
                updates["status"] = "scheduled"
                updates["consecutive_failures"] = 0
            updated = await asyncio.to_thread(self._task_store.update_task, clean_task_id, **updates)
            return {"success": True, "task": updated}

        return {"success": False, "error": f"不支持的任务操作: {action}"}

    @Tool(
        "manage_workspace_tools",
        description=(
            "管理沙盒工具箱（D:\\Agentworkspace\\tools）中的 Bot 自建 Python 工具及沙盒独立虚拟环境（.venv）。"
            "支持列出已有工具、查看源码与参数、创建或更新工具、运行工具、删除工具，以及查看或安装沙盒隔离依赖。"
            "注意 CLI 执行契约：保存的工具在运行时是作为独立 Python 子进程执行（python main.py --args-file ...），"
            "不会自动 import 调用 def run()；必须包含 if __name__ == '__main__': 入口，并把结果通过 print(json.dumps(..., ensure_ascii=False)) 打印到 stdout。"
            "保存时默认开启自动试跑校验（verify=true），退出码非 0 或 stdout 为空会被拒绝保存。"
        ),
        parameters=[
            ToolParameterInfo(
                name="action",
                param_type=ToolParamType.STRING,
                description="操作类型",
                enum_values=["list", "get", "save", "run", "delete", "venv_status", "install_pkg"],
                required=True,
            ),
            ToolParameterInfo(
                name="name",
                param_type=ToolParamType.STRING,
                description="工具名称（小写字母开头，只含 a-z/0-9/_，长度 2-48）",
                required=False,
            ),
            ToolParameterInfo(
                name="description",
                param_type=ToolParamType.STRING,
                description="action='save' 时的工具用途与入参出参说明",
                required=False,
            ),
            ToolParameterInfo(
                name="code",
                param_type=ToolParamType.STRING,
                description=(
                    "action='save' 时的完整 Python 工具代码（独立进程执行，禁止只写 def run() 不调用打印）。"
                    "标准示例：\n"
                    "import argparse, json, sys\n"
                    "def run(args):\n"
                    "    return {'ok': True}\n"
                    "if __name__ == '__main__':\n"
                    "    p = argparse.ArgumentParser(); p.add_argument('--args-file', default=''); ns, _ = p.parse_known_args()\n"
                    "    raw = open(ns.args_file, encoding='utf-8').read() if ns.args_file else (sys.stdin.read() or '')\n"
                    "    print(json.dumps(run(json.loads(raw) if raw.strip() else {}), ensure_ascii=False))"
                ),
                required=False,
            ),
            ToolParameterInfo(
                name="args",
                param_type=ToolParamType.OBJECT,
                description="action='run' 时传给工具的 JSON 参数对象",
                properties={},
                required=False,
            ),
            ToolParameterInfo(
                name="dependencies",
                param_type=ToolParamType.ARRAY,
                description="action='save' 或 'install_pkg' 时的 PyPI 包名列表",
                items_schema={"type": "string"},
                required=False,
            ),
            ToolParameterInfo(
                name="query",
                param_type=ToolParamType.STRING,
                description="action='list' 时的搜索关键字",
                required=False,
            ),
            ToolParameterInfo(
                name="verify",
                param_type=ToolParamType.BOOLEAN,
                description="action='save' 时是否在落盘前自动试跑校验退出码为 0 且 stdout 非空（默认 true；仅带外部副作用不便试跑的工具可显式传 false）",
                required=False,
            ),
            ToolParameterInfo(
                name="test_args",
                param_type=ToolParamType.OBJECT,
                description="action='save' 且 verify=true 时传给工具试跑的测试参数 JSON 对象",
                properties={},
                required=False,
            ),
        ],
    )
    async def handle_tool_workspace_tools(
        self,
        action: str = "list",
        name: str = "",
        description: str = "",
        code: str = "",
        args: dict[str, Any] | None = None,
        dependencies: list[str] | None = None,
        query: str = "",
        verify: bool = True,
        test_args: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "manage_workspace_tools",
            {
                "action": action,
                "name": name,
                "description": description,
                "code": code,
                "args": args,
                "dependencies": dependencies,
                "query": query,
                "verify": verify,
            },
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}
        if not self._cfg.agent_tasks.enabled:
            return {"success": False, "error": "沙盒工具间与自主任务功能当前已被配置禁用（agent_tasks.enabled = false）。"}

        act = str(action or "list").strip().lower()
        if act == "list":
            items = self._toolsmith.list_tools(query=query)
            return {"success": True, "count": len(items), "tools": items}

        if act == "get":
            detail = self._toolsmith.get_tool(name, include_code=True)
            if not detail:
                return {"success": False, "error": f"未找到沙盒工具: {name}"}
            return {"success": True, "tool": detail}

        if act == "save":
            ok, res = await self._toolsmith.save_tool(
                name=name,
                description=description,
                code=code,
                dependencies=dependencies,
                auto_install_deps=bool(dependencies and self._cfg.agent_tasks.allow_pip_install),
                allow_overwrite=True,
                verify=bool(verify),
                test_args=test_args if isinstance(test_args, dict) else None,
            )
            self._audit.log("Tool", "workspace_tool_save", user_id, stream_id, group_id, {"name": name, "verify": bool(verify)}, "medium", ok)
            if not ok:
                return {"success": False, "error": str(res)}
            return {"success": True, "tool": res}

        if act == "run":
            res = await self._toolsmith.run_tool(name=name, args=args or {})
            self._audit.log("Tool", "workspace_tool_run", user_id, stream_id, group_id, {"name": name}, "low", bool(res.get("success")))
            text_sample = res.get("stdout") or ""
            if not str(text_sample).strip() and res.get("parsed_output") is not None:
                text_sample = json.dumps(res.get("parsed_output"), ensure_ascii=False, indent=2)
            return self._maybe_attach_delivery_hint(res, text_sample)

        if act == "delete":
            ok, msg = self._toolsmith.delete_tool(name)
            self._audit.log("Tool", "workspace_tool_delete", user_id, stream_id, group_id, {"name": name}, "medium", ok, msg)
            return {"success": ok, "message": msg}

        if act == "venv_status":
            return {"success": True, "venv": self._toolsmith.get_venv_status()}

        if act == "install_pkg":
            if not self._cfg.agent_tasks.allow_pip_install:
                return {"success": False, "error": "配置已禁用沙盒安装第三方包（agent_tasks.allow_pip_install = false）。"}
            ok, msg = await self._toolsmith.install_packages(dependencies or [])
            self._audit.log("Tool", "workspace_pip_install", user_id, stream_id, group_id, {"packages": dependencies}, "medium", ok)
            return {"success": ok, "message": msg}

        return {"success": False, "error": f"不支持的工具箱操作: {action}"}

    @Tool(
        "send_forward_report",
        description=(
            "将长报告、新闻简报、多条目清单、分析摘要或长段日志打包为聊天记录合并转发卡片发送到当前授权会话。"
            "该通道完全绕过普通消息分段截断限制，不会刷屏也不会被系统截断为默认短句。"
            "支持传入分组好的 items 字符串数组，或整篇结构化长文本 content（会自动按标题/空行/序号智能拆分为多条卡片记录）；"
            "若合并转发通道临时失败会自动降级为分片纯文本送达。"
        ),
        parameters=[
            ToolParameterInfo(
                name="title",
                param_type=ToolParamType.STRING,
                description="报告或简报主题标题（必填，如 '24小时外媒重点要闻'）",
                required=True,
            ),
            ToolParameterInfo(
                name="items",
                param_type=ToolParamType.ARRAY,
                description="可选，已分条整理好的文本条目列表（每个元素成为转发卡片里的一条消息记录）",
                items_schema={"type": "string"},
                required=False,
            ),
            ToolParameterInfo(
                name="content",
                param_type=ToolParamType.STRING,
                description="可选，整篇结构化长文本（未传 items 或需补充正文时使用，会自动智能切分为多条卡片记录）",
                required=False,
            ),
            ToolParameterInfo(
                name="intro",
                param_type=ToolParamType.STRING,
                description="可选，显示在合并转发首条卡片的简短导语",
                required=False,
            ),
            ToolParameterInfo(
                name="footer",
                param_type=ToolParamType.STRING,
                description="可选，附在合并转发末尾的补充说明或来源标注",
                required=False,
            ),
        ],
    )
    async def handle_tool_send_forward_report(
        self,
        title: str = "",
        items: list[str] | None = None,
        content: str = "",
        intro: str = "",
        footer: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        verified, err, stream_id, user_id, group_id = await self._authorize_tool_invocation(
            "send_forward_report",
            {
                "title": title,
                "items": items if isinstance(items, list) else None,
                "content": content,
                "intro": intro,
                "footer": footer,
            },
            kwargs,
        )
        if not verified:
            return {"success": False, "error": err}

        clean_title = str(title or "").strip()
        if not clean_title:
            return {"success": False, "error": "报告主题 title 不能为空。"}

        normalized_items = [str(it) for it in items] if isinstance(items, list) else None
        clean_content = str(content or "").strip()
        if not (normalized_items and any(it.strip() for it in normalized_items)) and not clean_content:
            return {"success": False, "error": "items 与 content 至少需要提供一项有效正文内容。"}

        ok, mode, node_count, total_chars, send_err = await self._send_forward_report_impl(
            stream_id=stream_id,
            title=clean_title,
            items=normalized_items,
            content=clean_content,
            intro=intro,
            footer=footer,
            fallback_user_id=user_id,
            source_kind="sandbox_forward_report",
            allow_text_fallback=True,
        )
        self._audit.log(
            "Tool",
            "send_forward_report",
            user_id,
            stream_id,
            group_id,
            {"title": clean_title[:80], "mode": mode, "nodes": node_count, "chars": total_chars},
            "low",
            ok,
            send_err or mode,
        )
        if not ok:
            return {"success": False, "error": f"合并转发报告发送失败: {send_err}"}

        mode_desc = "聊天记录合并转发" if mode == "forward" else "降级分段纯文本"
        return {
            "success": True,
            "delivery_mode": mode,
            "node_count": node_count,
            "total_chars": total_chars,
            "message": (
                f"已通过{mode_desc}将「{clean_title}」完整送达当前会话（共 {node_count} 段，{total_chars} 字）。"
                "完整内容已发出，请只需调用 reply 发送一两句简短提示，不要再次粘贴全文。"
            ),
        }


def create_plugin() -> SandboxCommandPlugin:
    """Runner 插件工厂函数"""
    return SandboxCommandPlugin()
