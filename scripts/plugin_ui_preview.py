"""Solen 插件声明式界面（`ui.version = 1 / 2`）本地校验器、敏感日志脱敏与离线预览渲染器。"""

from __future__ import annotations

import html
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import TYPE_CHECKING

from registry_pack import UI_KEY_RE, RegistryError, as_dict, as_list

if TYPE_CHECKING:
    from collections.abc import Mapping

MAX_VIEW_JSON_BYTES = 256 * 1024
MAX_VIEW_BLOCKS = 16
MAX_VIEW_INPUTS = 32
MAX_CHOICE_ITEMS = 100
MAX_VIEW_ACTIONS = 4
MAX_NAVIGATION_BLOCKS = 3
MAX_NAVIGATION_TOOLS = 3
MAX_QR_PAYLOAD_BYTES = 2048
MIN_QR_EXPIRES_SECS = 5
MAX_QR_EXPIRES_SECS = 600
MAX_LIST_ITEM_ID_LEN = 128
MAX_LABEL_LEN = 256
MAX_MULTILINE_LEN = 4096
UI_VERSION_1 = 1
UI_VERSION_2 = 2
SUPPORTED_LOCALES: tuple[str, ...] = ("zh-Hans", "zh-Hant", "en")

_VIEW_ALLOWED_KEYS: frozenset[str] = frozenset({"rev", "title", "title_i18n", "blocks", "actions"})
_ACTION_ALLOWED_KEYS: frozenset[str] = frozenset({"id", "label", "label_i18n", "send"})
_NOTE_ALLOWED_KEYS: frozenset[str] = frozenset({"type", "text", "text_i18n", "tone"})
_FORM_ALLOWED_KEYS: frozenset[str] = frozenset({"type", "fields"})
_LIST_ALLOWED_KEYS: frozenset[str] = frozenset({"type", "key", "label", "label_i18n", "items", "value"})
_NAV_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"type", "key", "label", "label_i18n", "items", "value", "pending", "more", "reuse", "action", "tools"}
)
_MULTI_LIST_ALLOWED_KEYS: frozenset[str] = frozenset({"type", "key", "label", "label_i18n", "items", "value", "more"})
_QR_ALLOWED_KEYS: frozenset[str] = frozenset({"type", "payload", "expires_in", "poll_ms", "caption", "caption_i18n"})
_LIST_ITEM_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"id", "title", "title_i18n", "detail", "detail_i18n", "avatar_jpeg", "avatar_pending", "caption"}
)
_ENUM_OPTION_ALLOWED_KEYS: frozenset[str] = frozenset({"value", "label", "label_i18n"})
_FIELD_ALLOWED_KEYS: dict[str, frozenset[str]] = {
    "text": frozenset({"type", "key", "label", "label_i18n", "placeholder", "placeholder_i18n", "value", "required"}),
    "bool": frozenset({"type", "key", "label", "label_i18n", "value", "required"}),
    "enum": frozenset({"type", "key", "label", "label_i18n", "options", "value", "required", "on_change"}),
    "otp": frozenset({"type", "key", "label", "label_i18n", "length", "required"}),
    "password": frozenset({"type", "key", "label", "label_i18n", "placeholder", "placeholder_i18n", "required"}),
}

_SENSITIVE_FIELD_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "otp",
        "code",
        "pin",
        "two_fa",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "secret",
        "client_secret",
        "authorization",
        "cookie",
        "cookies",
        "set-cookie",
        "session",
        "session_id",
        "private_key",
        "payload",
    }
)
_SENSITIVE_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (
        re.compile(
            r'(?i)("(?:password|passwd|pwd|otp|token|access_token|refresh_token|secret|client_secret|api_key|private_key|session_id|cookie)"\s*:\s*")'
            r'(?:\\.|[^"\\])*(")'
        ),
        r"\1[REDACTED]\2",
    ),
    (
        re.compile(
            r"(?i)\b((?:password|passwd|pwd|otp|token|access_token|refresh_token|secret|client_secret|api_key|session_id)\s*=\s*)[^\s&;\"']+"
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?i)\b(ghp_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|hf_[A-Za-z0-9]{12,})\b"), "[REDACTED]"),
)


class UiValidationError(RegistryError):
    """声明式界面视图不符合 Solen `ui.version = 1 / 2` 协议规范。"""


@dataclass(frozen=True)
class UiValidationReport:
    """声明式视图校验通过后的结构摘要。"""

    rev: int
    ui_version: int
    op: str
    block_count: int
    input_keys: tuple[str, ...]
    action_ids: tuple[str, ...]
    navigation_count: int
    json_bytes: int


def _require_list(raw: object, what: str) -> list[object]:
    items = as_list(raw)
    if not isinstance(raw, list):
        msg = f"{what} 须为数组"
        raise UiValidationError(msg)
    return items


def _check_optional_bool(mapping: Mapping[str, object], key: str, what: str) -> None:
    if key in mapping and not isinstance(mapping[key], bool):
        msg = f"{what}.{key} 须为布尔值，实得 {mapping[key]!r}"
        raise UiValidationError(msg)


def redact_log_text(text: str) -> str:
    """对调试控制台输出文本中的凭据、令牌、Cookie 与密码字段执行自动脱敏。"""
    redacted = text
    for pattern, repl in _SENSITIVE_TEXT_PATTERNS:
        redacted = pattern.sub(repl, redacted)
    return redacted


def _redact_all_values(value: object) -> object:
    """将对象下全部叶子标量替换为 `[REDACTED]`（用于 `login` 提交值整体脱敏）。"""
    mapping = as_dict(value)
    if mapping is not None:
        return {k: _redact_all_values(v) for k, v in mapping.items()}
    items = as_list(value)
    if isinstance(value, list):
        return [_redact_all_values(item) for item in items]
    return "[REDACTED]"


def redact_payload(value: object, *, parent_key: str = "") -> object:
    """递归脱敏 JSON 协议消息中的敏感字段（密码、验证码、Token、Cookie、二维码 payload 与 login 提交值）。"""
    lower_parent = parent_key.strip().lower()
    mapping = as_dict(value)
    if mapping is not None:
        is_qr_block = mapping.get("type") == "qr"
        is_login_msg = mapping.get("op") == "login"
        out: dict[str, object] = {}
        for k, v in mapping.items():
            lk = k.strip().lower()
            if (is_login_msg and lk == "values") or (lk in _SENSITIVE_FIELD_KEYS and (lk != "payload" or is_qr_block)):
                out[k] = _redact_all_values(v)
            else:
                out[k] = redact_payload(v, parent_key=k)
        return out
    items = as_list(value)
    if isinstance(value, list):
        return [redact_payload(item, parent_key=parent_key) for item in items]
    if lower_parent in _SENSITIVE_FIELD_KEYS:
        return "[REDACTED]"
    if isinstance(value, str):
        return redact_log_text(value)
    return value


def _check_single_line(value: object, what: str, *, allow_empty: bool = False, max_len: int = MAX_LABEL_LEN) -> str:
    if not isinstance(value, str):
        msg = f"{what} 须为字符串"
        raise UiValidationError(msg)
    if not allow_empty and not value.strip():
        msg = f"{what} 不能为空"
        raise UiValidationError(msg)
    if len(value.encode("utf-8")) > max_len:
        msg = f"{what} 超过最大长度 {max_len} 字节"
        raise UiValidationError(msg)
    if any(unicodedata.category(ch) == "Cc" for ch in value):
        msg = f"{what} 不能包含换行或控制字符"
        raise UiValidationError(msg)
    return value


def _check_multiline(value: object, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        msg = f"{what} 不能为空字符串"
        raise UiValidationError(msg)
    if len(value.encode("utf-8")) > MAX_MULTILINE_LEN:
        msg = f"{what} 超过最大长度 {MAX_MULTILINE_LEN} 字节"
        raise UiValidationError(msg)
    if any(unicodedata.category(ch) == "Cc" and ch != "\n" for ch in value):
        msg = f"{what} 包含不支持的控制字符"
        raise UiValidationError(msg)
    return value


def _check_ui_key(value: object, what: str) -> str:
    if not isinstance(value, str) or not UI_KEY_RE.match(value):
        msg = f"{what} {value!r} 不合法（须匹配 ^[a-z0-9][a-z0-9_-]{{0,63}}$）"
        raise UiValidationError(msg)
    return value


def _check_i18n_map(raw: object, what: str) -> None:
    if raw is None:
        return
    mapping = as_dict(raw)
    if mapping is None:
        msg = f"{what} 须为 JSON 对象"
        raise UiValidationError(msg)
    for lang, text in mapping.items():
        if lang not in SUPPORTED_LOCALES:
            msg = f"{what} 包含不支持的语言键：{lang!r}"
            raise UiValidationError(msg)
        _check_multiline(text, f"{what}[{lang}]")


def _check_list_items(raw_items: object, what: str, *, allow_empty: bool) -> set[str]:
    items = _require_list(raw_items, what)
    if not allow_empty and not items:
        msg = f"{what} 不能为空"
        raise UiValidationError(msg)
    if len(items) > MAX_CHOICE_ITEMS:
        msg = f"{what} 最多允许 {MAX_CHOICE_ITEMS} 项，实得 {len(items)} 项"
        raise UiValidationError(msg)
    ids: set[str] = set()
    for idx, raw in enumerate(items):
        item = as_dict(raw)
        if item is None:
            msg = f"{what}[{idx}] 须为 JSON 对象"
            raise UiValidationError(msg)
        unknown = set(item) - _LIST_ITEM_ALLOWED_KEYS
        if unknown:
            msg = f"{what}[{idx}] 包含未知字段：{sorted(unknown)}"
            raise UiValidationError(msg)
        item_id = _check_single_line(item.get("id"), f"{what}[{idx}].id", max_len=MAX_LIST_ITEM_ID_LEN)
        if item_id in ids:
            msg = f"{what} 中条目 id 重复：{item_id!r}"
            raise UiValidationError(msg)
        ids.add(item_id)
        _check_single_line(item.get("title"), f"{what}[{idx}].title")
        _check_i18n_map(item.get("title_i18n"), f"{what}[{idx}].title_i18n")
        if "detail" in item and item["detail"] is not None:
            _check_single_line(item["detail"], f"{what}[{idx}].detail")
        _check_i18n_map(item.get("detail_i18n"), f"{what}[{idx}].detail_i18n")
        _check_optional_bool(item, "avatar_pending", f"{what}[{idx}]")
    return ids


def _validate_action(
    raw: object,
    what: str,
    sendable_inputs: set[str],
    seen_ids: set[str],
    *,
    require_empty_send: bool = False,
) -> str:
    action = as_dict(raw)
    if action is None:
        msg = f"{what} 须为 JSON 对象"
        raise UiValidationError(msg)
    unknown = set(action) - _ACTION_ALLOWED_KEYS
    if unknown:
        msg = f"{what} 包含未知字段：{sorted(unknown)}"
        raise UiValidationError(msg)
    act_id = _check_ui_key(action.get("id"), f"{what}.id")
    if act_id in seen_ids:
        msg = f"动作 id 重复：{act_id!r}"
        raise UiValidationError(msg)
    seen_ids.add(act_id)
    _check_single_line(action.get("label"), f"{what}.label")
    _check_i18n_map(action.get("label_i18n"), f"{what}.label_i18n")
    send_items = _require_list(action.get("send"), f"{what}.send")
    if require_empty_send and send_items:
        msg = f"{what}.send 必须为空数组"
        raise UiValidationError(msg)
    seen_send: set[str] = set()
    for field_key in send_items:
        if not isinstance(field_key, str):
            msg = f"{what}.send 元素须为字符串"
            raise UiValidationError(msg)
        if field_key in seen_send:
            msg = f"{what}.send 包含重复键：{field_key!r}"
            raise UiValidationError(msg)
        if field_key not in sendable_inputs:
            msg = f"{what}.send 引用了当前视图不存在或不可由按钮提交的输入键：{field_key!r}"
            raise UiValidationError(msg)
        seen_send.add(field_key)
    return act_id


def _validate_enum_field(field: Mapping[str, object], fkey: str) -> None:
    opts = _require_list(field.get("options"), f"enum 字段 {fkey} 的 options")
    if not opts or len(opts) > MAX_CHOICE_ITEMS:
        msg = f"enum 字段 {fkey} 的 options 数量须在 1..={MAX_CHOICE_ITEMS}"
        raise UiValidationError(msg)
    valid_vals: set[str] = set()
    for idx, opt_raw in enumerate(opts):
        opt = as_dict(opt_raw)
        if opt is None:
            msg = f"enum 字段 {fkey} 的选项须为 JSON 对象"
            raise UiValidationError(msg)
        unknown = set(opt) - _ENUM_OPTION_ALLOWED_KEYS
        if unknown:
            msg = f"enum[{fkey}].options[{idx}] 包含未知字段：{sorted(unknown)}"
            raise UiValidationError(msg)
        val = _check_single_line(opt.get("value"), f"enum[{fkey}].options[{idx}].value")
        if val in valid_vals:
            msg = f"enum 字段 {fkey} 的 options 包含重复 value：{val!r}"
            raise UiValidationError(msg)
        _check_single_line(opt.get("label"), f"enum[{fkey}].options[{idx}].label")
        _check_i18n_map(opt.get("label_i18n"), f"enum[{fkey}].options[{idx}].label_i18n")
        valid_vals.add(val)
    cur_val = field.get("value")
    if not isinstance(cur_val, str) or cur_val not in valid_vals:
        msg = f"enum 字段 {fkey} 的初值 {cur_val!r} 不在 options 中"
        raise UiValidationError(msg)


def _validate_field_value(field: Mapping[str, object], ftype: str, fkey: str, idx: int, op: str) -> None:
    if ftype in ("otp", "password"):
        if op != "login":
            msg = f"仅 login 操作允许使用 {ftype} 控件，当前操作为 {op!r}"
            raise UiValidationError(msg)
    elif ftype == "text":
        _check_single_line(field.get("value"), f"form.fields[{idx}].value", allow_empty=True, max_len=MAX_MULTILINE_LEN)
    elif ftype == "bool":
        if not isinstance(field.get("value"), bool):
            msg = f"bool 字段 {fkey} 的 value 须为布尔值"
            raise UiValidationError(msg)
    elif ftype == "enum":
        _validate_enum_field(field, fkey)


def _validate_form_field(raw: object, idx: int, state: _BlockScanState) -> None:
    field = as_dict(raw)
    if field is None:
        msg = f"form.fields[{idx}] 须为 JSON 对象"
        raise UiValidationError(msg)
    ftype = field.get("type")
    if not isinstance(ftype, str) or ftype not in _FIELD_ALLOWED_KEYS:
        msg = f"未知表单控件类型：{ftype!r}"
        raise UiValidationError(msg)
    if ftype in ("otp", "password") and "value" in field:
        msg = f"敏感控件 {ftype} 禁止携带初值 value"
        raise UiValidationError(msg)
    unknown = set(field) - _FIELD_ALLOWED_KEYS[ftype]
    if unknown:
        msg = f"form.fields[{idx}]（{ftype}）包含未知字段：{sorted(unknown)}"
        raise UiValidationError(msg)
    _check_optional_bool(field, "required", f"form.fields[{idx}]")
    fkey = _register_input_key(field.get("key"), f"form.fields[{idx}].key", state, sendable=True)
    _check_single_line(field.get("label"), f"form.fields[{idx}].label")
    _check_i18n_map(field.get("label_i18n"), f"form.fields[{idx}].label_i18n")
    _validate_field_value(field, ftype, fkey, idx, state.op)


@dataclass
class _BlockScanState:
    op: str
    ui_version: int
    input_keys: list[str]
    seen_inputs: set[str]
    sendable_inputs: set[str]
    nav_action_ids: set[str]
    nav_count: int = 0
    seen_non_nav: bool = False
    qr_count: int = 0


def _register_input_key(raw_key: object, what: str, state: _BlockScanState, *, sendable: bool) -> str:
    key = _check_ui_key(raw_key, what)
    if key in state.seen_inputs:
        msg = f"输入键重复：{key!r}"
        raise UiValidationError(msg)
    state.seen_inputs.add(key)
    state.input_keys.append(key)
    if sendable:
        state.sendable_inputs.add(key)
    return key


def _validate_note_block(block: Mapping[str, object], idx: int) -> None:
    unknown = set(block) - _NOTE_ALLOWED_KEYS
    if unknown:
        msg = f"note 块包含未知字段：{sorted(unknown)}"
        raise UiValidationError(msg)
    _check_multiline(block.get("text"), f"blocks[{idx}].text")
    _check_i18n_map(block.get("text_i18n"), f"blocks[{idx}].text_i18n")
    if block.get("tone", "normal") not in ("normal", "error"):
        msg = f"note.tone 不合法：{block.get('tone')!r}"
        raise UiValidationError(msg)


def _validate_form_block(block: Mapping[str, object], idx: int, state: _BlockScanState) -> None:
    unknown = set(block) - _FORM_ALLOWED_KEYS
    if unknown:
        msg = f"form 块包含未知字段：{sorted(unknown)}"
        raise UiValidationError(msg)
    fields = _require_list(block.get("fields"), f"blocks[{idx}].fields")
    if not fields:
        msg = f"blocks[{idx}].fields 须为非空数组"
        raise UiValidationError(msg)
    for f_idx, raw_field in enumerate(fields):
        _validate_form_field(raw_field, f_idx, state)


def _validate_list_block(block: Mapping[str, object], state: _BlockScanState) -> None:
    unknown = set(block) - _LIST_ALLOWED_KEYS
    if unknown:
        msg = f"list 块包含未知字段：{sorted(unknown)}"
        raise UiValidationError(msg)
    key = _register_input_key(block.get("key"), "list.key", state, sendable=True)
    _check_single_line(block.get("label"), "list.label")
    _check_i18n_map(block.get("label_i18n"), "list.label_i18n")
    item_ids = _check_list_items(block.get("items"), f"list[{key}].items", allow_empty=False)
    val = block.get("value")
    if not isinstance(val, str) or val not in item_ids:
        msg = f"list[{key}].value {val!r} 未命中 items"
        raise UiValidationError(msg)


def _check_navigation_flags(block: Mapping[str, object], key: str, nav_index: int) -> None:
    for flag in ("pending", "more", "reuse"):
        _check_optional_bool(block, flag, f"navigation[{key}]")
    if nav_index == 0 and ("more" in block or "reuse" in block):
        msg = "第一栏 navigation 禁止声明 more 或 reuse"
        raise UiValidationError(msg)
    if nav_index > 0 and "pending" in block:
        msg = "仅第一栏 navigation 允许声明 pending"
        raise UiValidationError(msg)


def _validate_navigation_block(block: Mapping[str, object], state: _BlockScanState) -> None:
    if state.op != "browse" or state.ui_version < UI_VERSION_2:
        msg = "navigation 块仅在 browse 操作且 ui.version >= 2 中可用"
        raise UiValidationError(msg)
    if state.seen_non_nav:
        msg = "navigation 块必须连续位于 blocks 开头"
        raise UiValidationError(msg)
    unknown = set(block) - _NAV_ALLOWED_KEYS
    if unknown:
        msg = f"navigation 块包含未知字段：{sorted(unknown)}"
        raise UiValidationError(msg)
    nav_index = state.nav_count
    state.nav_count += 1
    if state.nav_count > MAX_NAVIGATION_BLOCKS:
        msg = f"navigation 块最多允许 {MAX_NAVIGATION_BLOCKS} 栏"
        raise UiValidationError(msg)
    key = _register_input_key(block.get("key"), "navigation.key", state, sendable=False)
    _check_single_line(block.get("label"), "navigation.label")
    _check_i18n_map(block.get("label_i18n"), "navigation.label_i18n")
    nav_action = _check_ui_key(block.get("action"), "navigation.action")
    if nav_action in state.nav_action_ids:
        msg = f"navigation.action 重复：{nav_action!r}"
        raise UiValidationError(msg)
    state.nav_action_ids.add(nav_action)
    _check_navigation_flags(block, key, nav_index)
    item_ids = _check_list_items(block.get("items"), f"navigation[{key}].items", allow_empty=True)
    val = block.get("value")
    if val is not None and (not isinstance(val, str) or val not in item_ids):
        msg = f"navigation[{key}].value {val!r} 未命中 items"
        raise UiValidationError(msg)
    tools = _require_list(block.get("tools", []), f"navigation[{key}].tools")
    if len(tools) > MAX_NAVIGATION_TOOLS:
        msg = f"navigation[{key}].tools 最多允许 {MAX_NAVIGATION_TOOLS} 项"
        raise UiValidationError(msg)


def _validate_multi_list_block(block: Mapping[str, object], state: _BlockScanState) -> None:
    if state.op != "browse" or state.ui_version < UI_VERSION_2:
        msg = "multi_list 块仅在 browse 操作且 ui.version >= 2 中可用"
        raise UiValidationError(msg)
    unknown = set(block) - _MULTI_LIST_ALLOWED_KEYS
    if unknown:
        msg = f"multi_list 块包含未知字段：{sorted(unknown)}"
        raise UiValidationError(msg)
    key = _register_input_key(block.get("key"), "multi_list.key", state, sendable=True)
    _check_single_line(block.get("label"), "multi_list.label")
    _check_i18n_map(block.get("label_i18n"), "multi_list.label_i18n")
    _check_optional_bool(block, "more", f"multi_list[{key}]")
    allow_empty = "more" in block
    item_ids = _check_list_items(block.get("items"), f"multi_list[{key}].items", allow_empty=allow_empty)
    selected_items = _require_list(block.get("value"), f"multi_list[{key}].value")
    seen_selected: set[str] = set()
    for selected in selected_items:
        if not isinstance(selected, str) or selected not in item_ids:
            msg = f"multi_list[{key}].value 包含未命中 items 的条目：{selected!r}"
            raise UiValidationError(msg)
        if selected in seen_selected:
            msg = f"multi_list[{key}].value 包含重复条目：{selected!r}"
            raise UiValidationError(msg)
        seen_selected.add(selected)


def _validate_qr_block(block: Mapping[str, object], state: _BlockScanState) -> None:
    if state.op != "login":
        msg = f"仅 login 操作允许返回 qr 块，当前操作为 {state.op!r}"
        raise UiValidationError(msg)
    unknown = set(block) - _QR_ALLOWED_KEYS
    if unknown:
        msg = f"qr 块包含未知字段：{sorted(unknown)}"
        raise UiValidationError(msg)
    state.qr_count += 1
    if state.qr_count > 1:
        msg = "同一视图最多包含 1 个 qr 块"
        raise UiValidationError(msg)
    _check_single_line(block.get("payload"), "qr.payload", max_len=MAX_QR_PAYLOAD_BYTES)
    if "caption" in block and block["caption"] is not None:
        _check_multiline(block["caption"], "qr.caption")
    _check_i18n_map(block.get("caption_i18n"), "qr.caption_i18n")
    exp = block.get("expires_in")
    if isinstance(exp, bool) or not isinstance(exp, int) or not (MIN_QR_EXPIRES_SECS <= exp <= MAX_QR_EXPIRES_SECS):
        msg = f"qr.expires_in 须为 {MIN_QR_EXPIRES_SECS}..={MAX_QR_EXPIRES_SECS} 的整数"
        raise UiValidationError(msg)
    poll_ms = block.get("poll_ms")
    if isinstance(poll_ms, bool) or not isinstance(poll_ms, int) or poll_ms < 0:
        msg = "qr.poll_ms 须为非负整数"
        raise UiValidationError(msg)


def _validate_single_block(raw_block: object, idx: int, state: _BlockScanState) -> None:
    block = as_dict(raw_block)
    if block is None:
        msg = f"blocks[{idx}] 须为 JSON 对象"
        raise UiValidationError(msg)
    btype = block.get("type")
    if btype == "navigation":
        _validate_navigation_block(block, state)
        return
    state.seen_non_nav = True
    if btype == "note":
        _validate_note_block(block, idx)
    elif btype == "form":
        _validate_form_block(block, idx, state)
    elif btype == "list":
        _validate_list_block(block, state)
    elif btype == "multi_list":
        _validate_multi_list_block(block, state)
    elif btype == "qr":
        _validate_qr_block(block, state)
    else:
        msg = f"未知块类型：{btype!r}"
        raise UiValidationError(msg)


def _validate_all_actions(
    blocks: list[object],
    actions: list[object],
    state: _BlockScanState,
) -> list[str]:
    if not actions and state.qr_count == 0 and state.nav_count == 0:
        msg = "不含 qr 或 navigation 的视图至少须提供 1 个动作按钮"
        raise UiValidationError(msg)
    seen_action_ids: set[str] = set(state.nav_action_ids)
    action_ids = [
        _validate_action(raw_act, f"actions[{idx}]", state.sendable_inputs, seen_action_ids)
        for idx, raw_act in enumerate(actions)
    ]
    for raw_block in blocks:
        block = as_dict(raw_block)
        if block is not None and block.get("type") == "navigation":
            for t_idx, raw_tool in enumerate(as_list(block.get("tools"))):
                _validate_action(
                    raw_tool,
                    f"navigation.tools[{t_idx}]",
                    state.sendable_inputs,
                    seen_action_ids,
                    require_empty_send=True,
                )
    return action_ids


def validate_ui_view(
    raw_view: Mapping[str, object],
    *,
    op: str = "browse",
    ui_version: int = UI_VERSION_2,
) -> UiValidationReport:
    """按 Solen 宿主 `crates/plugin/src/ui.rs` 白名单与上限严格校验声明式视图对象。"""
    if op not in ("login", "browse"):
        msg = f"不支持的交互操作：{op!r}（仅支持 login / browse）"
        raise UiValidationError(msg)
    if ui_version not in (UI_VERSION_1, UI_VERSION_2):
        msg = f"不支持的界面协议版本：{ui_version!r}"
        raise UiValidationError(msg)

    encoded = json.dumps(raw_view, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(encoded) > MAX_VIEW_JSON_BYTES:
        msg = f"view 序列化大小 {len(encoded)} 字节超过上限 {MAX_VIEW_JSON_BYTES} 字节"
        raise UiValidationError(msg)

    unknown_top = set(raw_view) - _VIEW_ALLOWED_KEYS
    if unknown_top:
        msg = f"view 包含未知顶层字段：{sorted(unknown_top)}"
        raise UiValidationError(msg)

    rev = raw_view.get("rev")
    if isinstance(rev, bool) or not isinstance(rev, int) or rev < 1:
        msg = f"view.rev 须为正整数，实得 {rev!r}"
        raise UiValidationError(msg)
    _check_single_line(raw_view.get("title"), "view.title")
    _check_i18n_map(raw_view.get("title_i18n"), "view.title_i18n")

    blocks = _require_list(raw_view.get("blocks"), "view.blocks")
    if not blocks or len(blocks) > MAX_VIEW_BLOCKS:
        msg = f"view.blocks 长度须在 1..={MAX_VIEW_BLOCKS}，实得 {len(blocks)}"
        raise UiValidationError(msg)

    state = _BlockScanState(
        op=op,
        ui_version=ui_version,
        input_keys=[],
        seen_inputs=set(),
        sendable_inputs=set(),
        nav_action_ids=set(),
    )
    for idx, raw_block in enumerate(blocks):
        _validate_single_block(raw_block, idx, state)
    if len(state.input_keys) > MAX_VIEW_INPUTS:
        msg = f"跨块输入项总数 {len(state.input_keys)} 超过上限 {MAX_VIEW_INPUTS}"
        raise UiValidationError(msg)

    actions = _require_list(raw_view.get("actions"), "view.actions")
    if len(actions) > MAX_VIEW_ACTIONS:
        msg = f"view.actions 长度 {len(actions)} 超过上限 {MAX_VIEW_ACTIONS}"
        raise UiValidationError(msg)
    action_ids = _validate_all_actions(blocks, actions, state)

    return UiValidationReport(
        rev=rev,
        ui_version=ui_version,
        op=op,
        block_count=len(blocks),
        input_keys=tuple(state.input_keys),
        action_ids=tuple(action_ids),
        navigation_count=state.nav_count,
        json_bytes=len(encoded),
    )


def _localized(obj: Mapping[str, object], field: str, locale: str) -> str:
    i18n_map = as_dict(obj.get(f"{field}_i18n"))
    if i18n_map is not None:
        val = i18n_map.get(locale)
        if isinstance(val, str) and val.strip():
            return val
    return str(obj.get(field) or "")


def _render_terminal_block(block: Mapping[str, object], locale: str) -> list[str]:
    btype = str(block.get("type") or "")
    lines: list[str] = []
    if btype == "note":
        prefix = "[错误提示]" if block.get("tone") == "error" else "[说明]"
        lines.append(f"  {prefix} {_localized(block, 'text', locale)}")
    elif btype == "form":
        lines.append("  [表单]")
        for raw_f in as_list(block.get("fields")):
            field = as_dict(raw_f)
            if field is None:
                continue
            ft = str(field.get("type") or "")
            req = "*" if field.get("required") else ""
            val_desc = "[REDACTED]" if ft in ("otp", "password") else repr(field.get("value"))
            lines.append(f"    - ({ft}) {field.get('key')}{req}: {_localized(field, 'label', locale)} = {val_desc}")
    elif btype in ("list", "navigation", "multi_list"):
        label = _localized(block, "label", locale)
        lines.append(f"  [{btype}] {block.get('key')} · {label} (value={block.get('value')!r})")
        for raw_item in as_list(block.get("items")):
            item = as_dict(raw_item)
            if item is None:
                continue
            detail = _localized(item, "detail", locale)
            suffix = f" — {detail}" if detail else ""
            lines.append(f"    * [{item.get('id')}] {_localized(item, 'title', locale)}{suffix}")
    elif btype == "qr":
        lines.append(
            f"  [二维码] payload=[REDACTED] expires_in={block.get('expires_in')}s poll={block.get('poll_ms')}ms"
        )
    return lines


def render_view_terminal(view: Mapping[str, object], *, locale: str = "zh-Hans") -> str:
    """将已校验的声明式视图渲染为终端结构化文本预览（自动脱敏敏感字段）。"""
    title = _localized(view, "title", locale)
    lines: list[str] = [f"=== [{locale}] {title} (rev={view.get('rev')}) ==="]
    for raw_block in as_list(view.get("blocks")):
        block = as_dict(raw_block)
        if block is not None:
            lines.extend(_render_terminal_block(block, locale))
    actions = [a for a in (as_dict(x) for x in as_list(view.get("actions"))) if a is not None]
    if actions:
        btn_labels = [f"[{a.get('id')}] {_localized(a, 'label', locale)} (send={a.get('send')})" for a in actions]
        lines.append("  [动作] " + " | ".join(btn_labels))
    return "\n".join(lines) + "\n"


def _render_html_block(block: Mapping[str, object], locale: str) -> str:
    esc = html.escape
    btype = str(block.get("type") or "")
    if btype == "note":
        cls = "block note-error" if block.get("tone") == "error" else "block"
        return f'<div class="{cls}">{esc(_localized(block, "text", locale))}</div>'
    if btype == "form":
        items_html: list[str] = []
        for raw_f in as_list(block.get("fields")):
            field = as_dict(raw_f)
            if field is None:
                continue
            ft = str(field.get("type") or "")
            val_text = "[REDACTED]" if ft in ("otp", "password") else str(field.get("value"))
            items_html.append(
                f"<li><strong>{esc(_localized(field, 'label', locale))}</strong> "
                f"(<code>{esc(str(field.get('key')))}</code> · {esc(ft)}): <code>{esc(val_text)}</code></li>"
            )
        return f'<div class="block"><h3>Form</h3><ul>{"".join(items_html)}</ul></div>'
    if btype in ("list", "navigation", "multi_list"):
        rows: list[str] = []
        for raw_item in as_list(block.get("items")):
            item = as_dict(raw_item)
            if item is None:
                continue
            det = _localized(item, "detail", locale)
            det_html = f" <small>({esc(det)})</small>" if det else ""
            rows.append(
                f"<li><code>{esc(str(item.get('id')))}</code> — {esc(_localized(item, 'title', locale))}{det_html}</li>"
            )
        heading = f"{esc(btype)}: {esc(_localized(block, 'label', locale))}"
        return f'<div class="block"><h3>{heading}</h3><ul>{"".join(rows)}</ul></div>'
    if btype == "qr":
        return (
            f'<div class="block"><h3>QR Code</h3><p>payload: <code>[REDACTED]</code> · '
            f"expires_in: {esc(str(block.get('expires_in')))}s</p></div>"
        )
    return ""


def render_view_html(
    view: Mapping[str, object],
    *,
    plugin_id: str,
    op: str = "browse",
    locale: str = "zh-Hans",
) -> str:
    """将已校验的声明式视图渲染为无脚本离线 HTML 静态预览页（全量 HTML 转义与敏感脱敏）。"""
    esc = html.escape
    title = esc(_localized(view, "title", locale))
    meta_html = (
        f'<div class="meta">Plugin: <code>{esc(plugin_id)}</code> · op: <code>{esc(op)}</code> · '
        f"rev: <code>{esc(str(view.get('rev')))}</code> · locale: <code>{esc(locale)}</code></div>"
    )
    parts: list[str] = [
        "<!doctype html>",
        f'<html lang="{esc(locale)}"><head><meta charset="utf-8">',
        f"<title>{title} — Solen UI Preview</title>",
        "<style>",
        "body{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;background:#fafafa}",
        ".card{background:#fff;border:1px solid #e4e4e7;border-radius:12px;padding:1.25rem}",
        ".meta{font-size:.85rem;color:#71717a;margin-bottom:1rem}",
        ".block{margin:1rem 0;padding:.75rem 1rem;border:1px solid #e4e4e7;border-radius:8px}",
        ".note-error{border-color:#fca5a5;background:#fef2f2;color:#991b1b}",
        ".actions{display:flex;gap:.5rem;margin-top:1rem;flex-wrap:wrap}",
        ".btn{padding:.45rem .9rem;border-radius:6px;border:1px solid #d4d4d8;background:#f4f4f5}",
        ".btn-primary{background:#18181b;color:#fff;border-color:#18181b}",
        '</style></head><body><div class="card">',
        meta_html,
        f"<h1>{title}</h1>",
    ]
    for raw_block in as_list(view.get("blocks")):
        block = as_dict(raw_block)
        if block is not None:
            rendered = _render_html_block(block, locale)
            if rendered:
                parts.append(rendered)

    action_btns: list[str] = []
    for idx, raw_act in enumerate(as_list(view.get("actions"))):
        act = as_dict(raw_act)
        if act is not None:
            cls = "btn btn-primary" if idx == 0 else "btn"
            action_btns.append(f'<span class="{cls}">{esc(_localized(act, "label", locale))}</span>')
    if action_btns:
        parts.append(f'<div class="actions">{"".join(action_btns)}</div>')
    parts.append("</div></body></html>\n")
    return "\n".join(parts)


# --- 协议第 3 版（provides）契约响应校验 ---

V3_STORAGE_ROOT_KINDS: frozenset[str] = frozenset({"folder", "chat", "group", "topic"})
V3_GENERIC_VIEWS: frozenset[str] = frozenset({"rows", "grid", "chips"})
V3_IMAGE_ASPECTS: frozenset[str] = frozenset({"poster", "wide", "square", "icon"})
V3_OPEN_KINDS: frozenset[str] = frozenset({"download", "page", "expand"})
V3_ATTR_KEYS: frozenset[str] = frozenset(
    {
        "size",
        "duration",
        "updated_at",
        "year",
        "episodes",
        "files",
        "seeders",
        "leechers",
        "downloads",
        "likes",
        "stars",
        "resolution",
        "language",
        "region",
        "license",
    }
)
V3_IDENTITY_KEYS: frozenset[str] = frozenset({"infohash", "sha256", "imdb", "tmdb", "douban"})
V3_MAX_HEADER_DESC_CHARS = 600
V3_MAX_TABS_OPTIONS = 12
V3_MAX_FILTERS = 4
V3_MAX_COLUMNS = 3
V3_MAX_BADGES = 3
V3_MAX_BADGE_CHARS = 12
V3_MAX_CURSOR_BYTES = 256


def _validate_v3_image(raw: object, what: str) -> None:
    obj = as_dict(raw)
    if obj is None:
        msg = f"{what} 须为对象"
        raise UiValidationError(msg)
    url = obj.get("url")
    if not isinstance(url, str) or not url.startswith("https://"):
        msg = f"{what}.url 须为 https:// 地址，收到 {url!r}"
        raise UiValidationError(msg)
    aspect = obj.get("aspect")
    if not isinstance(aspect, str) or aspect not in V3_IMAGE_ASPECTS:
        msg = f"{what}.aspect 不合法：{aspect!r}"
        raise UiValidationError(msg)


def _validate_v3_attrs(raw: object, what: str) -> None:
    obj = as_dict(raw)
    if obj is None:
        msg = f"{what} 须为对象"
        raise UiValidationError(msg)
    unknown = set(obj) - V3_ATTR_KEYS
    if unknown:
        msg = f"{what} 包含不在封闭词表中的键：{sorted(unknown)}"
        raise UiValidationError(msg)


def _validate_v3_badges(raw: object, what: str) -> None:
    badges = _require_list(raw, f"{what}.badges")
    if len(badges) > V3_MAX_BADGES:
        msg = f"{what}.badges 最多允许 {V3_MAX_BADGES} 个"
        raise UiValidationError(msg)
    for idx, badge in enumerate(badges):
        if not isinstance(badge, str) or not badge.strip() or len(badge) > V3_MAX_BADGE_CHARS:
            msg = f"{what}.badges[{idx}] 须为 1..{V3_MAX_BADGE_CHARS} 字符的非空字符串"
            raise UiValidationError(msg)


def _validate_v3_open(raw: object, what: str) -> None:
    open_obj = as_dict(raw)
    if open_obj is None:
        msg = f"{what}.open 须为对象"
        raise UiValidationError(msg)
    kind = open_obj.get("kind")
    if not isinstance(kind, str) or kind not in V3_OPEN_KINDS:
        msg = f"{what}.open.kind 不合法：{kind!r}"
        raise UiValidationError(msg)
    if kind in {"page", "expand"}:
        target = open_obj.get("target")
        if not isinstance(target, str) or not target.strip():
            msg = f"{what}.open.target 须为非空字符串"
            raise UiValidationError(msg)


def _validate_v3_item(raw: object, what: str) -> None:
    item = as_dict(raw)
    if item is None:
        msg = f"{what} 须为对象"
        raise UiValidationError(msg)
    for req_key in ("id", "title"):
        val = item.get(req_key)
        if not isinstance(val, str) or not val.strip():
            msg = f"{what}.{req_key} 须为非空字符串"
            raise UiValidationError(msg)
    if item.get("image") is not None:
        _validate_v3_image(item["image"], f"{what}.image")
    if item.get("badges") is not None:
        _validate_v3_badges(item["badges"], what)
    if item.get("attrs") is not None:
        _validate_v3_attrs(item["attrs"], f"{what}.attrs")
    if item.get("identities") is not None:
        ident = as_dict(item["identities"])
        if ident is None:
            msg = f"{what}.identities 须为对象"
            raise UiValidationError(msg)
        unknown_id = set(ident) - V3_IDENTITY_KEYS
        if unknown_id:
            msg = f"{what}.identities 包含未知键：{sorted(unknown_id)}"
            raise UiValidationError(msg)
    _validate_v3_open(item.get("open"), what)


def _validate_v3_header(raw: object) -> None:
    header = as_dict(raw)
    if header is None or not isinstance(header.get("title"), str) or not str(header["title"]).strip():
        msg = "Page.header.title 须为非空字符串"
        raise UiValidationError(msg)
    desc = header.get("description")
    if desc is not None and (not isinstance(desc, str) or len(desc) > V3_MAX_HEADER_DESC_CHARS):
        msg = f"Page.header.description 须为不超过 {V3_MAX_HEADER_DESC_CHARS} 字符的字符串"
        raise UiValidationError(msg)
    if header.get("image") is not None:
        _validate_v3_image(header["image"], "Page.header.image")
    if header.get("attrs") is not None:
        _validate_v3_attrs(header["attrs"], "Page.header.attrs")


def _validate_v3_columns(raw: object) -> None:
    cols = _require_list(raw, "Page.columns")
    if len(cols) > V3_MAX_COLUMNS:
        msg = f"Page.columns 最多允许 {V3_MAX_COLUMNS} 列"
        raise UiValidationError(msg)
    for col in cols:
        if not isinstance(col, str) or col not in V3_ATTR_KEYS:
            msg = f"Page.columns 包含不在封闭词表中的列：{col!r}"
            raise UiValidationError(msg)


def _validate_v3_page_controls(page: Mapping[str, object]) -> None:
    if page.get("tabs") is not None:
        tabs = as_dict(page["tabs"])
        if tabs is None:
            msg = "Page.tabs 须为对象"
            raise UiValidationError(msg)
        if len(_require_list(tabs.get("options"), "Page.tabs.options")) > V3_MAX_TABS_OPTIONS:
            msg = f"Page.tabs.options 最多允许 {V3_MAX_TABS_OPTIONS} 项"
            raise UiValidationError(msg)
    if page.get("filters") is not None and len(_require_list(page["filters"], "Page.filters")) > V3_MAX_FILTERS:
        msg = f"Page.filters 最多允许 {V3_MAX_FILTERS} 项"
        raise UiValidationError(msg)
    if page.get("columns") is not None:
        _validate_v3_columns(page["columns"])
    if page.get("next_cursor") is not None:
        cursor = page["next_cursor"]
        if not isinstance(cursor, str) or len(cursor.encode("utf-8")) > V3_MAX_CURSOR_BYTES:
            msg = f"Page.next_cursor 须为不超过 {V3_MAX_CURSOR_BYTES} 字节的字符串"
            raise UiValidationError(msg)


def validate_generic_page(page: Mapping[str, object]) -> None:
    """校验协议第 3 版 `generic.list` / `generic.search` 返回的 `Page` 数据契约。"""
    title = page.get("title")
    if not isinstance(title, str) or not title.strip():
        msg = "Page.title 须为非空字符串"
        raise UiValidationError(msg)
    view = page.get("view")
    if not isinstance(view, str) or view not in V3_GENERIC_VIEWS:
        msg = f"Page.view 不合法：{view!r}"
        raise UiValidationError(msg)
    if page.get("header") is not None:
        _validate_v3_header(page["header"])
    _validate_v3_page_controls(page)
    sections = _require_list(page.get("sections"), "Page.sections")
    for s_idx, raw_sec in enumerate(sections):
        sec = as_dict(raw_sec)
        if sec is None:
            msg = f"Page.sections[{s_idx}] 须为对象"
            raise UiValidationError(msg)
        if sec.get("view") is not None:
            sec_view = sec["view"]
            if not isinstance(sec_view, str) or sec_view not in V3_GENERIC_VIEWS:
                msg = f"Page.sections[{s_idx}].view 不合法：{sec_view!r}"
                raise UiValidationError(msg)
        for i_idx, raw_item in enumerate(as_list(sec.get("items"))):
            _validate_v3_item(raw_item, f"Page.sections[{s_idx}].items[{i_idx}]")


def validate_storage_roots(resp: Mapping[str, object]) -> None:
    """校验协议第 3 版 `storage.roots` 响应。"""
    roots = _require_list(resp.get("roots"), "storage.roots.roots")
    for idx, raw_root in enumerate(roots):
        root = as_dict(raw_root)
        if root is None:
            msg = f"storage.roots[{idx}] 须为对象"
            raise UiValidationError(msg)
        for key in ("id", "name"):
            val = root.get(key)
            if not isinstance(val, str) or not val.strip():
                msg = f"storage.roots[{idx}].{key} 须为非空字符串"
                raise UiValidationError(msg)
        kind = root.get("kind")
        if not isinstance(kind, str) or kind not in V3_STORAGE_ROOT_KINDS:
            msg = f"storage.roots[{idx}].kind 不合法：{kind!r}"
            raise UiValidationError(msg)


def validate_storage_list(resp: Mapping[str, object]) -> None:
    """校验协议第 3 版 `storage.list` 响应。"""
    entries = _require_list(resp.get("entries"), "storage.list.entries")
    for idx, raw_entry in enumerate(entries):
        entry = as_dict(raw_entry)
        if entry is None:
            msg = f"storage.list.entries[{idx}] 须为对象"
            raise UiValidationError(msg)
        if not isinstance(entry.get("name"), str) or not str(entry["name"]).strip():
            msg = f"storage.list.entries[{idx}].name 须为非空字符串"
            raise UiValidationError(msg)
        if not isinstance(entry.get("path"), str):
            msg = f"storage.list.entries[{idx}].path 须为字符串"
            raise UiValidationError(msg)
        if not isinstance(entry.get("dir"), bool):
            msg = f"storage.list.entries[{idx}].dir 须为布尔值"
            raise UiValidationError(msg)
        if "thumb" in entry and entry["thumb"] is not None:
            thumb = entry["thumb"]
            if not isinstance(thumb, str) or not thumb.startswith("https://"):
                msg = f"storage.list.entries[{idx}].thumb 须为 https:// 地址"
                raise UiValidationError(msg)
    if "next" in resp and resp["next"] is not None:
        nxt = resp["next"]
        if not isinstance(nxt, str) or len(nxt.encode("utf-8")) > V3_MAX_CURSOR_BYTES:
            msg = f"storage.list.next 须为不超过 {V3_MAX_CURSOR_BYTES} 字节的字符串"
            raise UiValidationError(msg)


def validate_storage_resolve(resp: Mapping[str, object]) -> None:
    """校验协议第 3 版 `storage.resolve` 响应。"""
    url = resp.get("url")
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        msg = f"storage.resolve.url 须为 http(s) 地址，收到 {url!r}"
        raise UiValidationError(msg)
    if "headers" in resp and resp["headers"] is not None:
        hdrs = as_dict(resp["headers"])
        if hdrs is None:
            msg = "storage.resolve.headers 须为对象"
            raise UiValidationError(msg)


def validate_claims_resolve_url(resp: Mapping[str, object]) -> None:
    """校验协议第 3 版 `claims.resolve_url` 响应（`download` 与 `open` 互斥）。"""
    has_download = "download" in resp
    has_open = "open" in resp
    if has_download == has_open:
        msg = "claims.resolve_url 必须且只能返回 download 或 open 之一"
        raise UiValidationError(msg)
    if has_download:
        items = _require_list(resp["download"], "claims.resolve_url.download")
        if not items:
            msg = "claims.resolve_url.download 不能为空数组"
            raise UiValidationError(msg)
        return
    open_obj = as_dict(resp["open"])
    if open_obj is None or len(open_obj) != 1:
        msg = "claims.resolve_url.open 须为含单个契约目标键的对象"
        raise UiValidationError(msg)
    target_kind = next(iter(open_obj))
    if target_kind not in {"video", "storage", "generic"}:
        msg = f"claims.resolve_url.open 包含未知目标类型：{target_kind!r}"
        raise UiValidationError(msg)
