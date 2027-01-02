"""插件构建、沙盒一致性检查、确定性 .zip 打包与包文件差异比对。"""

from __future__ import annotations

import dataclasses
import difflib
import hashlib
import io
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unicodedata
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

import zstandard

from qjs_check import QjsCheckError, is_valid_host_pattern, run_quickjs_plugin_check

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

TARGET_TRIPLES: tuple[str, ...] = (
    "aarch64-apple-darwin",
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
)
ZIP_FIXED_TIMESTAMP: tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)
ZIP_REGULAR_FILE_ATTR = 0o100644 << 16
ZIP_UNIX_SYSTEM = 3
SHA256_HEX_LEN = 64
HTTP_NOT_FOUND = 404
DEFAULT_MAX_ASK = 30
MIN_CAPABILITY_SOLEN_VERSION: tuple[int, int, int] = (0, 7, 0)
MIN_V3_SOLEN_VERSION: tuple[int, int, int] = (0, 7, 12)
MIN_POSTPROCESS_SOLEN_VERSION: tuple[int, int, int] = (0, 8, 1)
MIN_TORRENT_INSTANCES_SOLEN_VERSION: tuple[int, int, int] = (0, 9, 0)
MIN_QUICKJS_SOLEN_VERSION: tuple[int, int, int] = (0, 9, 0)
SOLEN_VERSION_PARTS = 3
PROTOCOL_V2 = 2
PROTOCOL_V3 = 3
MAX_SUPPORTED_PROTOCOL = PROTOCOL_V3
ALLOWED_RUNTIMES: frozenset[str] = frozenset({"python", "quickjs"})
QUICKJS_ENTRY_SUFFIXES: tuple[str, ...] = (".js", ".mjs")
SUPPORTED_UI_VERSIONS = (1, 2)
MAX_UI_ENTRIES = 16
MAX_UI_ENTRY_LABEL_BYTES = 64
UI_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
UI_ALLOWED_KEYS: frozenset[str] = frozenset({"version", "entries"})
UI_ENTRY_ALLOWED_KEYS: frozenset[str] = frozenset({"key", "op", "label", "label_i18n", "requires_account"})
SESSION_ALLOWED_KEYS: frozenset[str] = frozenset({"mode", "scope"})
TRANSPORT_PRIMITIVES: frozenset[str] = frozenset({"hello", "cancel", "control", "shutdown"})
V1_OPS: frozenset[str] = frozenset({"resolve", "download", "claim", "options", "key", "segment", "search"})
V2_ONLY_OPS: frozenset[str] = frozenset({"login", "browse", "logout", "cleanup"})
V3_ONLY_OPS: frozenset[str] = frozenset(
    {
        "claims.resolve_url",
        "storage.roots",
        "storage.list",
        "storage.resolve",
        "generic.search",
        "generic.list",
        "postprocess.run",
        "video.categories",
        "video.search",
        "video.browse",
        "video.detail",
        "video.resolve",
        "video.validate_instance",
        "torrent.search",
        "torrent.files",
        "torrent.validate_instance",
        "cloud.offload",
        "cloud.poll",
        "cloud.files",
        "cloud.link",
        "cloud.cleanup",
    }
)
V090_CLOUD_OPS: frozenset[str] = frozenset(
    {"cloud.offload", "cloud.poll", "cloud.files", "cloud.link", "cloud.cleanup"}
)
KNOWN_OPS: frozenset[str] = V1_OPS | V2_ONLY_OPS | V3_ONLY_OPS
PROVIDES_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"claims", "video", "torrent", "storage", "generic", "postprocess", "cloud"}
)
PROVIDES_CLOUD_ALLOWED_KEYS: frozenset[str] = frozenset({"version", "offload_schemes", "accounts"})
CLOUD_OFFLOAD_SCHEMES: frozenset[str] = frozenset({"magnet", "ed2k", "torrent"})
PROVIDES_CLAIMS_ALLOWED_KEYS: frozenset[str] = frozenset({"version", "hosts", "patterns", "any_host", "refuse", "ask"})
PROVIDES_STORAGE_ALLOWED_KEYS: frozenset[str] = frozenset({"version", "accounts"})
PROVIDES_GENERIC_ALLOWED_KEYS: frozenset[str] = frozenset({"version", "search", "lists"})
PROVIDES_GENERIC_LIST_ALLOWED_KEYS: frozenset[str] = frozenset({"id", "title", "title_i18n", "requires_account"})
PROVIDES_VIDEO_ALLOWED_KEYS: frozenset[str] = frozenset({"version", "search", "browse", "instances"})
PROVIDES_INSTANCES_ALLOWED_KEYS: frozenset[str] = frozenset({"import", "fields", "presets"})
PROVIDES_IMPORT_MODES: frozenset[str] = frozenset({"lines", "json"})
PROVIDES_INSTANCE_FIELD_TYPES: frozenset[str] = frozenset({"text", "password", "bool", "toggle", "enum"})
PROVIDES_INSTANCE_FIELD_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"type", "key", "label", "label_i18n", "placeholder", "placeholder_i18n", "default", "options", "required"}
)
PROVIDES_INSTANCE_ENUM_OPTION_ALLOWED_KEYS: frozenset[str] = frozenset({"value", "label", "label_i18n"})
PROVIDES_INSTANCE_PRESET_ALLOWED_KEYS: frozenset[str] = frozenset({"id", "name", "name_i18n", "enabled", "fields"})
MAX_INSTANCE_PRESET_NAME_BYTES = 128
PROVIDES_TORRENT_ALLOWED_KEYS: frozenset[str] = frozenset({"version", "search", "files", "instances"})
PROVIDES_POSTPROCESS_ALLOWED_KEYS: frozenset[str] = frozenset({"version", "actions"})
PROVIDES_POSTPROCESS_ACTION_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "title",
        "title_i18n",
        "description",
        "description_i18n",
        "badge",
        "badge_i18n",
        "input_kinds",
        "extensions",
        "mime_types",
        "lossless",
        "output_ext",
        "params",
    }
)
POSTPROCESS_INPUT_KINDS: frozenset[str] = frozenset({"video", "audio", "subtitle", "any"})
POSTPROCESS_PARAM_TYPES: frozenset[str] = frozenset({"select", "bool", "int", "float", "string"})
POSTPROCESS_PARAM_OPTION_ALLOWED_KEYS: frozenset[str] = frozenset({"value", "label", "label_i18n"})
POSTPROCESS_PARAM_ALLOWED_KEYS: dict[str, frozenset[str]] = {
    "select": frozenset({"type", "key", "label", "label_i18n", "options", "default"}),
    "bool": frozenset({"type", "key", "label", "label_i18n", "default"}),
    "int": frozenset({"type", "key", "label", "label_i18n", "default", "min", "max", "step"}),
    "float": frozenset({"type", "key", "label", "label_i18n", "default", "min", "max", "step"}),
    "string": frozenset({"type", "key", "label", "label_i18n", "default", "placeholder", "placeholder_i18n"}),
}
POSTPROCESS_UNSAFE_EXTS: frozenset[str] = frozenset(
    {
        "app",
        "bash",
        "bat",
        "cmd",
        "com",
        "command",
        "dll",
        "dmg",
        "dylib",
        "exe",
        "hta",
        "jar",
        "js",
        "jse",
        "lnk",
        "msi",
        "pif",
        "pkg",
        "pl",
        "ps1",
        "py",
        "rb",
        "reg",
        "scr",
        "sh",
        "so",
        "vbs",
        "wsf",
        "wsh",
        "zsh",
    }
)
MAX_POSTPROCESS_ACTIONS = 16
MAX_POSTPROCESS_PARAMS = 16
MAX_POSTPROCESS_PARAM_OPTIONS = 32
MAX_POSTPROCESS_EXT_LEN = 12
SUPPORTED_CONTRACT_VERSION = 1
MAX_GENERIC_LISTS = 16
SESSION_MODES: frozenset[str] = frozenset({"stateless", "multiplex"})
SESSION_SCOPES: frozenset[str] = frozenset({"account", "plugin"})
BINARY_SUFFIXES: frozenset[str] = frozenset({".exe", ".dll", ".so", ".dylib", ".pyd", ".bin", ".wasm"})
BINARY_MAGICS: tuple[bytes, ...] = (
    b"\x7fELF",
    b"\x00asm",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)
EXCLUDED_ZIP_TOP_DIRS: frozenset[str] = frozenset({"locks", "tests", "src", "node_modules"})
EXCLUDED_ZIP_FILES: frozenset[str] = frozenset(
    {"claims.tests.json", "tsconfig.json", "package.json", "package-lock.json"}
)
EXCLUDED_ZIP_SUFFIXES: frozenset[str] = frozenset({".pyc", ".pyo"})


class RegistryError(RuntimeError):
    """插件仓库校验、构建或发布错误。"""


def as_dict(value: object) -> dict[str, object] | None:
    """若 `value` 为字典则收敛为字符串键字典。"""
    if not isinstance(value, dict):
        return None
    return {str(k): v for k, v in cast("dict[object, object]", value).items()}


def as_list(value: object) -> list[object]:
    """若 `value` 为列表或元组则收敛为列表。"""
    if isinstance(value, list):
        return cast("list[object]", value)
    if isinstance(value, tuple):
        return list(cast("tuple[object, ...]", value))
    return []


def canonical_pkg_name(raw: str) -> str:
    """按 PEP 503 规范化 PyPI 包名。"""
    parts: list[str] = []
    cur: list[str] = []
    for ch in raw.strip().lower():
        if ch in "-_.":
            if cur:
                parts.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur))
    return "-".join(parts)


def safe_tag_version(version: str) -> str:
    """将版本号中的 `+` 编码为 `--`，用于 Git 标签与 GitHub Release 资产文件名。"""
    return version.replace("+", "--")


def parse_solen_version(raw: str) -> tuple[int, int, int]:
    """严格解析 `主.次.修订` 三段非负十进制整数（不允许空白、前导零或后缀）。"""
    parts = raw.split(".")
    if len(parts) != SOLEN_VERSION_PARTS:
        msg = f"min_solen_version {raw!r} 须为 主.次.修订 三段非负整数"
        raise RegistryError(msg)
    nums: list[int] = []
    for part in parts:
        if not part or not part.isascii() or not part.isdigit() or (len(part) > 1 and part.startswith("0")):
            msg = f"min_solen_version {raw!r} 须为 主.次.修订 三段非负整数"
            raise RegistryError(msg)
        nums.append(int(part))
    return (nums[0], nums[1], nums[2])


def _instances_use_i18n(contract_obj: Mapping[str, object] | None) -> bool:
    inst_obj = as_dict(contract_obj.get("instances")) if contract_obj is not None else None
    if inst_obj is None:
        return False
    for raw_field in as_list(inst_obj.get("fields")):
        field_obj = as_dict(raw_field)
        if field_obj is None:
            continue
        if "label_i18n" in field_obj or "placeholder_i18n" in field_obj:
            return True
        if any(
            (opt := as_dict(raw_opt)) is not None and "label_i18n" in opt
            for raw_opt in as_list(field_obj.get("options"))
        ):
            return True
    for raw_preset in as_list(inst_obj.get("presets")):
        preset_obj = as_dict(raw_preset)
        if preset_obj is not None and "name_i18n" in preset_obj:
            return True
    return False


def _postprocess_uses_i18n(postprocess_obj: Mapping[str, object] | None) -> bool:
    if postprocess_obj is None:
        return False
    for raw_act in as_list(postprocess_obj.get("actions")):
        act = as_dict(raw_act)
        if act is None:
            continue
        if any(k in act for k in ("title_i18n", "description_i18n", "badge_i18n")):
            return True
        for raw_param in as_list(act.get("params")):
            param = as_dict(raw_param)
            if param is None:
                continue
            if "label_i18n" in param or "placeholder_i18n" in param:
                return True
            if any(
                (opt := as_dict(raw_opt)) is not None and "label_i18n" in opt
                for raw_opt in as_list(param.get("options"))
            ):
                return True
    return False


def _provides_uses_i18n(manifest: Mapping[str, object]) -> bool:
    provides_obj = as_dict(manifest.get("provides"))
    if provides_obj is None:
        return False
    generic_obj = as_dict(provides_obj.get("generic"))
    if generic_obj is not None:
        for raw_list_item in as_list(generic_obj.get("lists")):
            item_obj = as_dict(raw_list_item)
            if item_obj is not None and "title_i18n" in item_obj:
                return True
    return (
        _instances_use_i18n(as_dict(provides_obj.get("video")))
        or _instances_use_i18n(as_dict(provides_obj.get("torrent")))
        or _postprocess_uses_i18n(as_dict(provides_obj.get("postprocess")))
    )


def _settings_use_i18n(manifest: Mapping[str, object]) -> bool:
    for raw_setting in as_list(manifest.get("settings")):
        setting = as_dict(raw_setting)
        if setting is None:
            continue
        if "title_i18n" in setting:
            return True
        if any(
            (opt := as_dict(raw_opt)) is not None and "label_i18n" in opt for raw_opt in as_list(setting.get("options"))
        ):
            return True
    return False


def manifest_uses_i18n(manifest: Mapping[str, object]) -> bool:
    """判断清单是否包含 0.7.0 引入的任何 `_i18n` 字段键（即使为空对象也算，因 0.6.x 拒收未知字段）。"""
    if "name_i18n" in manifest or "description_i18n" in manifest:
        return True
    ui_obj = as_dict(manifest.get("ui"))
    if ui_obj is not None and any(
        (entry := as_dict(raw_entry)) is not None and "label_i18n" in entry
        for raw_entry in as_list(ui_obj.get("entries"))
    ):
        return True
    return _settings_use_i18n(manifest) or _provides_uses_i18n(manifest)


def _parse_manifest_min_version(manifest: Mapping[str, object]) -> str | None:
    if "min_solen_version" not in manifest:
        return None
    raw_min = manifest.get("min_solen_version")
    if not isinstance(raw_min, str):
        msg = "min_solen_version 须为 主.次.修订 格式的字符串"
        raise RegistryError(msg)
    if parse_solen_version(raw_min) < MIN_CAPABILITY_SOLEN_VERSION:
        min_label = ".".join(str(x) for x in MIN_CAPABILITY_SOLEN_VERSION)
        msg = f"min_solen_version 不能低于 {min_label}（0.6.x 无法解析该字段，兼容旧版请省略）"
        raise RegistryError(msg)
    return raw_min


def _parse_manifest_ui(manifest: Mapping[str, object]) -> tuple[int | None, int, bool]:
    """解析并严格校验 `ui` 字段，返回 `(ui_version, browse_entry_count, any_requires_account)`。"""
    if "ui" not in manifest:
        return None, 0, False
    ui_obj = as_dict(manifest.get("ui"))
    if ui_obj is None:
        msg = "plugin.json 的 ui 须为 JSON 对象"
        raise RegistryError(msg)
    unknown_ui = set(ui_obj) - UI_ALLOWED_KEYS
    if unknown_ui:
        msg = f"plugin.json 的 ui 包含未知字段：{sorted(unknown_ui)}"
        raise RegistryError(msg)
    raw_ui_ver = ui_obj.get("version")
    if isinstance(raw_ui_ver, bool) or not isinstance(raw_ui_ver, int) or raw_ui_ver < 1:
        msg = f"plugin.json 的 ui.version 须为正整数，收到 {raw_ui_ver!r}"
        raise RegistryError(msg)
    raw_entries = ui_obj.get("entries", [])
    if not isinstance(raw_entries, list):
        msg = "plugin.json 的 ui.entries 须为数组"
        raise RegistryError(msg)
    entries = as_list(ui_obj.get("entries"))
    if len(entries) > MAX_UI_ENTRIES:
        msg = f"ui.entries 最多允许 {MAX_UI_ENTRIES} 项，当前为 {len(entries)} 项"
        raise RegistryError(msg)
    browse_count, any_requires_account = _validate_ui_entries(entries)
    return raw_ui_ver, browse_count, any_requires_account


def _validate_single_ui_entry(item: object, seen_keys: set[str]) -> bool:
    entry = as_dict(item)
    if entry is None:
        msg = "plugin.json 的 ui.entries 元素须为 JSON 对象"
        raise RegistryError(msg)
    unknown_entry = set(entry) - UI_ENTRY_ALLOWED_KEYS
    if unknown_entry:
        msg = f"plugin.json 的 ui.entries[] 包含未知字段：{sorted(unknown_entry)}"
        raise RegistryError(msg)
    raw_key = entry.get("key")
    if not isinstance(raw_key, str) or not UI_KEY_RE.match(raw_key):
        msg = f"ui.entries[].key 不合法：{raw_key!r}"
        raise RegistryError(msg)
    if raw_key in seen_keys:
        msg = f"ui.entries 中 key 重复：{raw_key}"
        raise RegistryError(msg)
    seen_keys.add(raw_key)
    raw_op = entry.get("op")
    if raw_op != "browse":
        msg = f"ui.entries[{raw_key}] 的 op 须为 browse，收到 {raw_op!r}"
        raise RegistryError(msg)
    raw_label = entry.get("label")
    if (
        not isinstance(raw_label, str)
        or not raw_label.strip()
        or len(raw_label.encode("utf-8")) > MAX_UI_ENTRY_LABEL_BYTES
        or any(unicodedata.category(ch) == "Cc" for ch in raw_label)
    ):
        msg = f"ui.entries[{raw_key}] 的 label 不能为空、不能含控制字符且不超过 {MAX_UI_ENTRY_LABEL_BYTES} 字节"
        raise RegistryError(msg)
    if "requires_account" not in entry:
        return False
    raw_req_acc = entry["requires_account"]
    if not isinstance(raw_req_acc, bool):
        msg = f"ui.entries[{raw_key}] 的 requires_account 须为布尔值，收到 {raw_req_acc!r}"
        raise RegistryError(msg)
    return raw_req_acc


def _validate_ui_entries(entries: Sequence[object]) -> tuple[int, bool]:
    seen_keys: set[str] = set()
    browse_count = 0
    any_requires_account = False
    for item in entries:
        if _validate_single_ui_entry(item, seen_keys):
            any_requires_account = True
        browse_count += 1
    return browse_count, any_requires_account


def _parse_manifest_session(manifest: Mapping[str, object]) -> tuple[str, str | None]:
    """解析并严格校验 `session` 字段，返回 `(mode, scope)`（省略时返回 `("stateless", None)`）。"""
    if "session" not in manifest:
        return "stateless", None
    session_obj = as_dict(manifest.get("session"))
    if session_obj is None:
        msg = "plugin.json 的 session 须为 JSON 对象"
        raise RegistryError(msg)
    unknown_session = set(session_obj) - SESSION_ALLOWED_KEYS
    if unknown_session:
        msg = f"plugin.json 的 session 包含未知字段：{sorted(unknown_session)}"
        raise RegistryError(msg)
    raw_mode = session_obj.get("mode")
    if not isinstance(raw_mode, str) or raw_mode not in SESSION_MODES:
        msg = f"plugin.json 的 session.mode 不合法：{raw_mode!r}"
        raise RegistryError(msg)
    raw_scope = session_obj.get("scope")
    if raw_mode == "stateless":
        if raw_scope is not None:
            msg = "session.mode 为 stateless 时禁止声明 scope"
            raise RegistryError(msg)
        return raw_mode, None
    if not isinstance(raw_scope, str) or raw_scope not in SESSION_SCOPES:
        msg = "session.mode 为 multiplex 时必须显式声明 scope（account 或 plugin）"
        raise RegistryError(msg)
    return raw_mode, raw_scope


def _validate_single_op(raw_op: object, protocol: int, seen_ops: set[str]) -> str:
    if not isinstance(raw_op, str):
        msg = "plugin.json 的 ops 元素须为字符串"
        raise RegistryError(msg)
    if raw_op in TRANSPORT_PRIMITIVES:
        msg = f"传输层协议原语 {raw_op!r} 禁止写入业务 ops"
        raise RegistryError(msg)
    if raw_op not in KNOWN_OPS:
        msg = f"plugin.json 的 ops 包含未知操作：{raw_op!r}"
        raise RegistryError(msg)
    if protocol < PROTOCOL_V2 and raw_op in V2_ONLY_OPS:
        msg = f"操作 {raw_op} 仅在 protocol >= 2 时可用"
        raise RegistryError(msg)
    if protocol < PROTOCOL_V3 and raw_op in V3_ONLY_OPS:
        msg = f"操作 {raw_op} 仅在 protocol >= 3 时可用"
        raise RegistryError(msg)
    if raw_op in seen_ops:
        msg = f"ops 中包含重复项：{raw_op}"
        raise RegistryError(msg)
    seen_ops.add(raw_op)
    return raw_op


def _parse_manifest_ops(manifest: Mapping[str, object], protocol: int) -> list[str]:
    if "ops" not in manifest:
        msg = "plugin.json 缺少必填字段 ops"
        raise RegistryError(msg)
    raw_ops = manifest.get("ops")
    if not isinstance(raw_ops, list):
        msg = "plugin.json 的 ops 须为字符串数组"
        raise RegistryError(msg)
    seen_ops: set[str] = set()
    ops = [_validate_single_op(raw_op, protocol, seen_ops) for raw_op in as_list(manifest.get("ops"))]
    if not ops:
        msg = "ops 至少要声明一项操作"
        raise RegistryError(msg)
    return ops


def _validate_v2_capability_matrix(
    ops: Sequence[str],
    ui_info: tuple[int | None, int, bool],
    session_info: tuple[str, str | None],
) -> None:
    ui_version, browse_entry_count, any_requires_account = ui_info
    session_mode, session_scope = session_info
    op_set = set(ops)
    has_login = "login" in op_set
    has_browse = "browse" in op_set
    has_logout = "logout" in op_set
    has_cleanup = "cleanup" in op_set
    is_account_scope = session_mode == "multiplex" and session_scope == "account"

    if is_account_scope and not has_login:
        msg = "session.scope 为 account 时 ops 必须包含 login"
        raise RegistryError(msg)
    if (has_login or has_browse or ui_version is not None) and ui_version not in SUPPORTED_UI_VERSIONS:
        msg = "交互式插件必须声明 ui.version 为 1 或 2"
        raise RegistryError(msg)
    if has_browse and browse_entry_count == 0:
        msg = "ops 声明 browse 时，ui.entries 必须至少包含一个 op 为 browse 的入口"
        raise RegistryError(msg)
    if browse_entry_count > 0 and not has_browse:
        msg = "ui.entries 包含 browse 入口时，ops 必须声明 browse"
        raise RegistryError(msg)
    if any_requires_account and not has_login:
        msg = "ui.entries 声明 requires_account 时，ops 必须包含 login"
        raise RegistryError(msg)
    if has_logout and not has_login:
        msg = "ops 声明 logout 时必须同时声明 login"
        raise RegistryError(msg)
    if has_login and not is_account_scope and not has_logout:
        msg = '非 scope: "account" 的插件声明 login 时，ops 必须同时包含 logout 以清理自管凭据'
        raise RegistryError(msg)
    if has_cleanup and "download" not in op_set:
        msg = "ops 声明 cleanup 时必须同时声明 download"
        raise RegistryError(msg)


def _validate_non_empty_str_list(raw: object, what: str) -> None:
    if not isinstance(raw, list):
        msg = f"{what} 须为字符串数组"
        raise RegistryError(msg)
    for item in cast("list[object]", raw):
        if not isinstance(item, str) or not item.strip():
            msg = f"{what} 的元素须为非空字符串"
            raise RegistryError(msg)


def _validate_contract_version(obj: Mapping[str, object], name: str) -> None:
    raw_ver = obj.get("version")
    if isinstance(raw_ver, bool) or not isinstance(raw_ver, int) or raw_ver != SUPPORTED_CONTRACT_VERSION:
        msg = f"provides.{name}.version 须为整数 {SUPPORTED_CONTRACT_VERSION}，收到 {raw_ver!r}"
        raise RegistryError(msg)


def _validate_claims_host_policy(obj: Mapping[str, object], *, any_host: bool) -> None:
    has_hosts = bool(as_list(obj.get("hosts")))
    has_patterns = bool(as_list(obj.get("patterns")))
    if any_host:
        if has_hosts:
            msg = "provides.claims 不能同时声明 any_host 与 hosts"
            raise RegistryError(msg)
        if not has_patterns:
            msg = "provides.claims 声明 any_host 时必须提供非空 patterns"
            raise RegistryError(msg)
    elif not has_hosts:
        msg = "provides.claims 缺少 hosts"
        raise RegistryError(msg)


def _validate_claims_hosts_and_patterns(obj: Mapping[str, object]) -> None:
    if "hosts" in obj:
        _validate_non_empty_str_list(obj["hosts"], "provides.claims.hosts")
        for host in as_list(obj["hosts"]):
            if not isinstance(host, str) or not is_valid_host_pattern(host):
                msg = f"provides.claims.hosts 包含非法主机模式：{host!r}"
                raise RegistryError(msg)
    if "patterns" in obj:
        _validate_non_empty_str_list(obj["patterns"], "provides.claims.patterns")
        for pattern in as_list(obj["patterns"]):
            if isinstance(pattern, str):
                try:
                    re.compile(pattern)
                except re.error as err:
                    msg = f"provides.claims.patterns 包含非法正则 {pattern!r}：{err}"
                    raise RegistryError(msg) from err


def _validate_provides_claims(raw: object, *, permissions: set[str], op_set: set[str]) -> None:
    obj = as_dict(raw)
    if obj is None:
        msg = "provides.claims 须为 JSON 对象"
        raise RegistryError(msg)
    unknown = set(obj) - PROVIDES_CLAIMS_ALLOWED_KEYS
    if unknown:
        msg = f"provides.claims 包含未知字段：{sorted(unknown)}"
        raise RegistryError(msg)
    if "version" in obj:
        _validate_contract_version(obj, "claims")
    any_host = obj.get("any_host", False)
    if not isinstance(any_host, bool):
        msg = "provides.claims.any_host 须为布尔值"
        raise RegistryError(msg)
    ask = obj.get("ask", False)
    if not isinstance(ask, bool):
        msg = "provides.claims.ask 须为布尔值"
        raise RegistryError(msg)
    if "refuse" in obj and obj["refuse"] != "drm":
        msg = f"provides.claims.refuse 仅支持 'drm'，收到 {obj['refuse']!r}"
        raise RegistryError(msg)
    if any_host and "any-host" not in permissions:
        msg = "provides.claims 声明 any_host 时，permissions 必须包含 'any-host'"
        raise RegistryError(msg)
    if ask and "claim" not in op_set:
        msg = "provides.claims 声明 ask: true 时，ops 必须包含 'claim'"
        raise RegistryError(msg)
    _validate_claims_hosts_and_patterns(obj)
    _validate_claims_host_policy(obj, any_host=any_host)


def _validate_provides_storage(raw: object) -> bool:
    obj = as_dict(raw)
    if obj is None:
        msg = "provides.storage 须为 JSON 对象"
        raise RegistryError(msg)
    unknown = set(obj) - PROVIDES_STORAGE_ALLOWED_KEYS
    if unknown:
        msg = f"provides.storage 包含未知字段：{sorted(unknown)}"
        raise RegistryError(msg)
    _validate_contract_version(obj, "storage")
    accounts = obj.get("accounts", False)
    if not isinstance(accounts, bool):
        msg = f"provides.storage.accounts 须为布尔值，收到 {accounts!r}"
        raise RegistryError(msg)
    return accounts


def _validate_generic_list_i18n(item: Mapping[str, object], lid: str) -> None:
    if "title_i18n" not in item:
        return
    i18n_obj = as_dict(item["title_i18n"])
    if i18n_obj is None:
        msg = f"provides.generic.lists[{lid}].title_i18n 须为对象"
        raise RegistryError(msg)
    for lang, val in i18n_obj.items():
        if not isinstance(val, str) or not val.strip():
            msg = f"provides.generic.lists[{lid}].title_i18n[{lang}] 须为非空字符串"
            raise RegistryError(msg)


def _validate_generic_list_item(raw_item: object, seen_ids: set[str]) -> bool:
    item = as_dict(raw_item)
    if item is None:
        msg = "provides.generic.lists[] 元素须为 JSON 对象"
        raise RegistryError(msg)
    unknown_item = set(item) - PROVIDES_GENERIC_LIST_ALLOWED_KEYS
    if unknown_item:
        msg = f"provides.generic.lists[] 包含未知字段：{sorted(unknown_item)}"
        raise RegistryError(msg)
    lid = item.get("id")
    if not isinstance(lid, str) or not UI_KEY_RE.match(lid):
        msg = f"provides.generic.lists[].id 不合法：{lid!r}"
        raise RegistryError(msg)
    if lid in seen_ids:
        msg = f"provides.generic.lists 中 id 重复：{lid}"
        raise RegistryError(msg)
    seen_ids.add(lid)
    title = item.get("title")
    if (
        not isinstance(title, str)
        or not title.strip()
        or len(title.encode("utf-8")) > MAX_UI_ENTRY_LABEL_BYTES
        or any(unicodedata.category(ch) == "Cc" for ch in title)
    ):
        msg = f"provides.generic.lists[{lid}].title 不能为空、不能含控制字符且不超过 {MAX_UI_ENTRY_LABEL_BYTES} 字节"
        raise RegistryError(msg)
    _validate_generic_list_i18n(item, lid)
    req_acc = item.get("requires_account", False)
    if not isinstance(req_acc, bool):
        msg = f"provides.generic.lists[{lid}].requires_account 须为布尔值"
        raise RegistryError(msg)
    return req_acc


def _validate_generic_search_flag(obj: Mapping[str, object]) -> bool:
    if "search" not in obj:
        return False
    search_obj = as_dict(obj["search"])
    if search_obj is None:
        msg = "provides.generic.search 须为 JSON 对象"
        raise RegistryError(msg)
    unknown_search = set(search_obj) - {"filters"}
    if unknown_search:
        msg = f"provides.generic.search 包含未知字段：{sorted(unknown_search)}"
        raise RegistryError(msg)
    if "filters" in search_obj and not isinstance(search_obj["filters"], list):
        msg = "provides.generic.search.filters 须为数组"
        raise RegistryError(msg)
    return True


def _validate_provides_generic(raw: object) -> tuple[bool, bool, bool]:
    obj = as_dict(raw)
    if obj is None:
        msg = "provides.generic 须为 JSON 对象"
        raise RegistryError(msg)
    unknown = set(obj) - PROVIDES_GENERIC_ALLOWED_KEYS
    if unknown:
        msg = f"provides.generic 包含未知字段：{sorted(unknown)}"
        raise RegistryError(msg)
    _validate_contract_version(obj, "generic")
    has_search = _validate_generic_search_flag(obj)
    has_lists = False
    any_list_requires_account = False
    if "lists" in obj:
        raw_lists_val = obj["lists"]
        if not isinstance(raw_lists_val, list):
            msg = "provides.generic.lists 须为数组"
            raise RegistryError(msg)
        raw_lists = cast("list[object]", raw_lists_val)
        if len(raw_lists) > MAX_GENERIC_LISTS:
            msg = f"provides.generic.lists 最多允许 {MAX_GENERIC_LISTS} 项"
            raise RegistryError(msg)
        has_lists = len(raw_lists) > 0
        seen_ids: set[str] = set()
        for raw_item in raw_lists:
            if _validate_generic_list_item(raw_item, seen_ids):
                any_list_requires_account = True
    return has_search, has_lists, any_list_requires_account


def _has_control_or_linebreak(text: str) -> bool:
    return any(unicodedata.category(ch) in {"Cc", "Zl", "Zp"} for ch in text)


def _validate_instance_enum_options(field_obj: Mapping[str, object], prefix: str, fkey: str) -> frozenset[str]:
    raw_opts = field_obj.get("options")
    if not isinstance(raw_opts, list) or not raw_opts:
        msg = f"{prefix}.fields[{fkey}].options 须为非空数组"
        raise RegistryError(msg)
    opt_values: set[str] = set()
    for raw_opt in cast("list[object]", raw_opts):
        opt = as_dict(raw_opt)
        if opt is None:
            msg = f"{prefix}.fields[{fkey}].options[] 须为 JSON 对象"
            raise RegistryError(msg)
        unknown_opt = set(opt) - PROVIDES_INSTANCE_ENUM_OPTION_ALLOWED_KEYS
        if unknown_opt:
            msg = f"{prefix}.fields[{fkey}].options[] 包含未知字段：{sorted(unknown_opt)}"
            raise RegistryError(msg)
        val = opt.get("value")
        lbl = opt.get("label")
        if not isinstance(val, str) or not val.strip() or _has_control_or_linebreak(val):
            msg = f"{prefix}.fields[{fkey}].options[] 缺少有效 value"
            raise RegistryError(msg)
        if not isinstance(lbl, str) or not lbl.strip() or _has_control_or_linebreak(lbl):
            msg = f"{prefix}.fields[{fkey}].options[{val}] 缺少有效 label"
            raise RegistryError(msg)
        if val in opt_values:
            msg = f"{prefix}.fields[{fkey}].options 中 value 重复：{val}"
            raise RegistryError(msg)
        opt_values.add(val)
    if "default" in field_obj:
        default_val = field_obj["default"]
        if not isinstance(default_val, str) or default_val not in opt_values:
            msg = f"{prefix}.fields[{fkey}].default ({default_val!r}) 不在 options 中"
            raise RegistryError(msg)
    return frozenset(opt_values)


def _validate_single_instance_field(
    raw_field: object,
    seen_keys: set[str],
    prefix: str,
) -> tuple[str, str, frozenset[str] | None]:
    field_obj = as_dict(raw_field)
    if field_obj is None:
        msg = f"{prefix}.fields[] 元素须为 JSON 对象"
        raise RegistryError(msg)
    unknown = set(field_obj) - PROVIDES_INSTANCE_FIELD_ALLOWED_KEYS
    if unknown:
        msg = f"{prefix}.fields[] 包含未知字段：{sorted(unknown)}"
        raise RegistryError(msg)
    ftype = field_obj.get("type")
    if not isinstance(ftype, str) or ftype not in PROVIDES_INSTANCE_FIELD_TYPES:
        msg = f"{prefix}.fields[].type 不受支持：{ftype!r}"
        raise RegistryError(msg)
    fkey = field_obj.get("key")
    if not isinstance(fkey, str) or not UI_KEY_RE.match(fkey):
        msg = f"{prefix}.fields[].key 不合法：{fkey!r}"
        raise RegistryError(msg)
    if fkey in seen_keys:
        msg = f"{prefix}.fields 中 key 重复：{fkey}"
        raise RegistryError(msg)
    seen_keys.add(fkey)
    label = field_obj.get("label")
    if not isinstance(label, str) or not label.strip() or _has_control_or_linebreak(label):
        msg = f"{prefix}.fields[{fkey}].label 不能为空或含控制字符"
        raise RegistryError(msg)
    if "required" in field_obj and not isinstance(field_obj["required"], bool):
        msg = f"{prefix}.fields[{fkey}].required 须为布尔值"
        raise RegistryError(msg)
    enum_opts = _validate_instance_enum_options(field_obj, prefix, fkey) if ftype == "enum" else None
    return fkey, ftype, enum_opts


def _validate_preset_name_i18n(preset: Mapping[str, object], prefix: str, pid: str) -> None:
    if "name_i18n" not in preset:
        return
    i18n_obj = as_dict(preset["name_i18n"])
    if i18n_obj is None or not i18n_obj:
        msg = f"{prefix}.presets[{pid}].name_i18n 须为非空对象"
        raise RegistryError(msg)
    for lang, val in i18n_obj.items():
        if (
            not isinstance(val, str)
            or not val.strip()
            or len(val.encode("utf-8")) > MAX_INSTANCE_PRESET_NAME_BYTES
            or _has_control_or_linebreak(val)
        ):
            msg = (
                f"{prefix}.presets[{pid}].name_i18n[{lang}] 须为不超过 "
                f"{MAX_INSTANCE_PRESET_NAME_BYTES} 字节的单行非空无控制字符字符串"
            )
            raise RegistryError(msg)


def _validate_preset_field_value(
    fval: object,
    spec: tuple[str, frozenset[str] | None],
    loc: str,
) -> None:
    ftype, enum_opts = spec
    if ftype == "password":
        if not isinstance(fval, str) or fval != "":
            msg = f"{loc} 严禁为 password 类型字段提供非空预置值"
            raise RegistryError(msg)
        return
    if ftype in {"bool", "toggle"}:
        if not isinstance(fval, bool):
            msg = f"{loc} 的值须为布尔值（字段类型 {ftype}），收到 {fval!r}"
            raise RegistryError(msg)
        return
    if not isinstance(fval, str) or _has_control_or_linebreak(fval):
        msg = f"{loc} 的值须为不含控制字符的字符串（字段类型 {ftype}），收到 {fval!r}"
        raise RegistryError(msg)
    if ftype == "enum" and enum_opts is not None and fval not in enum_opts:
        msg = f"{loc} 的值 {fval!r} 不在 enum options 候选中"
        raise RegistryError(msg)


def _validate_preset_fields_map(
    preset: Mapping[str, object],
    field_specs: Mapping[str, tuple[str, frozenset[str] | None]],
    prefix: str,
    pid: str,
) -> None:
    if "fields" not in preset:
        msg = f"{prefix}.presets[{pid}] 缺少必填字段 fields"
        raise RegistryError(msg)
    pfields = as_dict(preset["fields"])
    if pfields is None:
        msg = f"{prefix}.presets[{pid}].fields 须为 JSON 对象"
        raise RegistryError(msg)
    for fkey, fval in pfields.items():
        if fkey not in field_specs:
            msg = f"{prefix}.presets[{pid}].fields 包含未在 {prefix}.fields 中声明的字段：{fkey!r}"
            raise RegistryError(msg)
        _validate_preset_field_value(fval, field_specs[fkey], f"{prefix}.presets[{pid}].fields[{fkey}]")


def _validate_single_instance_preset(
    raw_preset: object,
    seen_ids: set[str],
    field_specs: Mapping[str, tuple[str, frozenset[str] | None]],
    prefix: str,
) -> None:
    preset = as_dict(raw_preset)
    if preset is None:
        msg = f"{prefix}.presets[] 元素须为 JSON 对象"
        raise RegistryError(msg)
    unknown = set(preset) - PROVIDES_INSTANCE_PRESET_ALLOWED_KEYS
    if unknown:
        msg = f"{prefix}.presets[] 包含未知字段：{sorted(unknown)}"
        raise RegistryError(msg)
    pid = preset.get("id")
    if not isinstance(pid, str) or not UI_KEY_RE.match(pid):
        msg = f"{prefix}.presets[].id 不合法：{pid!r}"
        raise RegistryError(msg)
    if pid in seen_ids:
        msg = f"{prefix}.presets 中 id 重复：{pid}"
        raise RegistryError(msg)
    seen_ids.add(pid)
    pname = preset.get("name")
    if (
        not isinstance(pname, str)
        or not pname.strip()
        or len(pname.encode("utf-8")) > MAX_INSTANCE_PRESET_NAME_BYTES
        or _has_control_or_linebreak(pname)
    ):
        msg = f"{prefix}.presets[{pid}].name 须为不超过 {MAX_INSTANCE_PRESET_NAME_BYTES} 字节的单行非空无控制字符字符串"
        raise RegistryError(msg)
    _validate_preset_name_i18n(preset, prefix, pid)
    if "enabled" in preset and not isinstance(preset["enabled"], bool):
        msg = f"{prefix}.presets[{pid}].enabled 须为布尔值，收到 {preset['enabled']!r}"
        raise RegistryError(msg)
    _validate_preset_fields_map(preset, field_specs, prefix, pid)


def _validate_instances_spec(raw: object, prefix: str) -> None:
    inst_obj = as_dict(raw)
    if inst_obj is None:
        msg = f"{prefix} 须为 JSON 对象"
        raise RegistryError(msg)
    unknown_inst = set(inst_obj) - PROVIDES_INSTANCES_ALLOWED_KEYS
    if unknown_inst:
        msg = f"{prefix} 包含未知字段：{sorted(unknown_inst)}"
        raise RegistryError(msg)
    if "import" in inst_obj:
        imp = inst_obj["import"]
        if not isinstance(imp, str) or imp not in PROVIDES_IMPORT_MODES:
            msg = f"{prefix}.import 仅支持 {sorted(PROVIDES_IMPORT_MODES)}，收到 {imp!r}"
            raise RegistryError(msg)
    raw_fields = inst_obj.get("fields")
    if not isinstance(raw_fields, list) or not raw_fields:
        msg = f"{prefix}.fields 须为非空数组"
        raise RegistryError(msg)
    seen_keys: set[str] = set()
    field_specs: dict[str, tuple[str, frozenset[str] | None]] = {}
    for raw_field in cast("list[object]", raw_fields):
        fkey, ftype, enum_opts = _validate_single_instance_field(raw_field, seen_keys, prefix)
        field_specs[fkey] = (ftype, enum_opts)
    if "presets" in inst_obj:
        raw_presets = inst_obj["presets"]
        if not isinstance(raw_presets, list):
            msg = f"{prefix}.presets 须为数组"
            raise RegistryError(msg)
        seen_preset_ids: set[str] = set()
        for raw_preset in cast("list[object]", raw_presets):
            _validate_single_instance_preset(raw_preset, seen_preset_ids, field_specs, prefix)


def _validate_provides_video(raw: object) -> tuple[bool, bool, bool]:
    obj = as_dict(raw)
    if obj is None:
        msg = "provides.video 须为 JSON 对象"
        raise RegistryError(msg)
    unknown = set(obj) - PROVIDES_VIDEO_ALLOWED_KEYS
    if unknown:
        msg = f"provides.video 包含未知字段：{sorted(unknown)}"
        raise RegistryError(msg)
    _validate_contract_version(obj, "video")
    search_flag = obj.get("search", False)
    browse_flag = obj.get("browse", False)
    if not isinstance(search_flag, bool) or not isinstance(browse_flag, bool):
        msg = "provides.video 的 search 与 browse 须为布尔值"
        raise RegistryError(msg)
    has_instances = False
    if "instances" in obj:
        _validate_instances_spec(obj["instances"], "provides.video.instances")
        has_instances = True
    return search_flag, browse_flag, has_instances


def _validate_provides_torrent(raw: object) -> tuple[bool, bool, bool]:
    obj = as_dict(raw)
    if obj is None:
        msg = "provides.torrent 须为 JSON 对象"
        raise RegistryError(msg)
    unknown = set(obj) - PROVIDES_TORRENT_ALLOWED_KEYS
    if unknown:
        msg = f"provides.torrent 包含未知字段：{sorted(unknown)}"
        raise RegistryError(msg)
    _validate_contract_version(obj, "torrent")
    search_flag = obj.get("search", True)
    files_flag = obj.get("files", False)
    if not isinstance(search_flag, bool):
        msg = f"provides.torrent.search 须为布尔值，收到 {search_flag!r}"
        raise RegistryError(msg)
    if not isinstance(files_flag, bool):
        msg = f"provides.torrent.files 须为布尔值，收到 {files_flag!r}"
        raise RegistryError(msg)
    if not search_flag and not files_flag:
        msg = "provides.torrent 的 search 与 files 不能同时为 false"
        raise RegistryError(msg)
    has_instances = False
    if "instances" in obj:
        _validate_instances_spec(obj["instances"], "provides.torrent.instances")
        has_instances = True
    return search_flag, files_flag, has_instances


def _validate_postprocess_ext(raw: object, what: str, *, reject_executable: bool = False) -> None:
    if (
        not isinstance(raw, str)
        or not raw.strip()
        or raw.startswith(".")
        or len(raw) > MAX_POSTPROCESS_EXT_LEN
        or not raw.isascii()
        or not raw.isalnum()
    ):
        msg = f"{what} 须为不含点号的 1–{MAX_POSTPROCESS_EXT_LEN} 位 ASCII 字母数字扩展名，收到 {raw!r}"
        raise RegistryError(msg)
    if reject_executable and raw.lower() in POSTPROCESS_UNSAFE_EXTS:
        msg = f"{what} 禁止使用可执行或脚本扩展名：{raw!r}"
        raise RegistryError(msg)


def _validate_select_param_options(param: Mapping[str, object], prefix: str, pkey: str) -> None:
    raw_opts = param.get("options")
    opts_list = cast("list[object]", raw_opts) if isinstance(raw_opts, list) else None
    if opts_list is None or not (1 <= len(opts_list) <= MAX_POSTPROCESS_PARAM_OPTIONS):
        msg = f"{prefix}[{pkey}].options 须包含 1–{MAX_POSTPROCESS_PARAM_OPTIONS} 项"
        raise RegistryError(msg)
    opt_values: set[str] = set()
    for raw_opt in opts_list:
        opt = as_dict(raw_opt)
        if opt is None:
            msg = f"{prefix}[{pkey}].options[] 须为 JSON 对象"
            raise RegistryError(msg)
        unknown_opt = set(opt) - POSTPROCESS_PARAM_OPTION_ALLOWED_KEYS
        if unknown_opt:
            msg = f"{prefix}[{pkey}].options[] 包含未知字段：{sorted(unknown_opt)}"
            raise RegistryError(msg)
        val = opt.get("value")
        lbl = opt.get("label")
        if not isinstance(val, str) or not val.strip() or any(unicodedata.category(ch) == "Cc" for ch in val):
            msg = f"{prefix}[{pkey}].options[] 缺少有效 value"
            raise RegistryError(msg)
        if not isinstance(lbl, str) or not lbl.strip() or any(unicodedata.category(ch) == "Cc" for ch in lbl):
            msg = f"{prefix}[{pkey}].options[{val}] 缺少有效 label"
            raise RegistryError(msg)
        if val in opt_values:
            msg = f"{prefix}[{pkey}].options 中 value 重复：{val}"
            raise RegistryError(msg)
        opt_values.add(val)
    default_val = param.get("default")
    if not isinstance(default_val, str) or default_val not in opt_values:
        msg = f"{prefix}[{pkey}].default ({default_val!r}) 不在 options 中"
        raise RegistryError(msg)


def _as_numeric_bound(raw: object, *, is_int: bool, field_label: str) -> float:
    if isinstance(raw, bool):
        msg = f"{field_label} 须为数值，不能为布尔值"
        raise RegistryError(msg)
    if is_int:
        if not isinstance(raw, int):
            msg = f"{field_label} 须为整数，收到 {raw!r}"
            raise RegistryError(msg)
        return float(raw)
    if not isinstance(raw, (int, float)) or not math.isfinite(float(raw)):
        msg = f"{field_label} 须为有限浮点数，收到 {raw!r}"
        raise RegistryError(msg)
    return float(raw)


def _validate_numeric_param(param: Mapping[str, object], prefix: str, pkey: str, *, is_int: bool) -> None:
    if "default" not in param:
        msg = f"{prefix}[{pkey}] 缺少 default"
        raise RegistryError(msg)
    default_num = _as_numeric_bound(param["default"], is_int=is_int, field_label=f"{prefix}[{pkey}].default")
    min_num = (
        _as_numeric_bound(param["min"], is_int=is_int, field_label=f"{prefix}[{pkey}].min")
        if param.get("min") is not None
        else None
    )
    max_num = (
        _as_numeric_bound(param["max"], is_int=is_int, field_label=f"{prefix}[{pkey}].max")
        if param.get("max") is not None
        else None
    )
    if min_num is not None and max_num is not None and min_num > max_num:
        msg = f"{prefix}[{pkey}] 的 min 不能大于 max"
        raise RegistryError(msg)
    if min_num is not None and default_num < min_num:
        msg = f"{prefix}[{pkey}] 的 default 小于 min"
        raise RegistryError(msg)
    if max_num is not None and default_num > max_num:
        msg = f"{prefix}[{pkey}] 的 default 大于 max"
        raise RegistryError(msg)
    if param.get("step") is not None:
        step_num = _as_numeric_bound(param["step"], is_int=is_int, field_label=f"{prefix}[{pkey}].step")
        if step_num <= 0:
            msg = f"{prefix}[{pkey}] 的 step 须大于 0"
            raise RegistryError(msg)


def _validate_postprocess_param_value(param: Mapping[str, object], ptype: str, prefix: str, pkey: str) -> None:
    if ptype == "select":
        _validate_select_param_options(param, prefix, pkey)
    elif ptype in {"int", "float"}:
        _validate_numeric_param(param, prefix, pkey, is_int=ptype == "int")
    elif ptype == "bool" and "default" in param and not isinstance(param["default"], bool):
        msg = f"{prefix}[{pkey}].default 须为布尔值"
        raise RegistryError(msg)
    elif ptype == "string" and "default" in param and not isinstance(param["default"], str):
        msg = f"{prefix}[{pkey}].default 须为字符串"
        raise RegistryError(msg)


def _validate_postprocess_param(raw: object, seen_keys: set[str], prefix: str) -> None:
    param = as_dict(raw)
    if param is None:
        msg = f"{prefix} 元素须为 JSON 对象"
        raise RegistryError(msg)
    ptype = param.get("type")
    if not isinstance(ptype, str) or ptype not in POSTPROCESS_PARAM_TYPES:
        msg = f"{prefix}.type 不受支持：{ptype!r}"
        raise RegistryError(msg)
    unknown = set(param) - POSTPROCESS_PARAM_ALLOWED_KEYS[ptype]
    if unknown:
        msg = f"{prefix} ({ptype}) 包含未知字段：{sorted(unknown)}"
        raise RegistryError(msg)
    pkey = param.get("key")
    if not isinstance(pkey, str) or not UI_KEY_RE.match(pkey):
        msg = f"{prefix}.key 不合法：{pkey!r}"
        raise RegistryError(msg)
    if pkey in seen_keys:
        msg = f"{prefix} 中 key 重复：{pkey}"
        raise RegistryError(msg)
    seen_keys.add(pkey)
    label = param.get("label")
    if (
        not isinstance(label, str)
        or not label.strip()
        or len(label.encode("utf-8")) > MAX_UI_ENTRY_LABEL_BYTES
        or any(unicodedata.category(ch) == "Cc" for ch in label)
    ):
        msg = f"{prefix}[{pkey}].label 不能为空、不能含控制字符且不超过 {MAX_UI_ENTRY_LABEL_BYTES} 字节"
        raise RegistryError(msg)
    _validate_postprocess_param_value(param, ptype, prefix, pkey)


def _validate_postprocess_action_io(act: Mapping[str, object], aid: str) -> None:
    if "input_kinds" in act:
        raw_kinds = act["input_kinds"]
        kinds_list = cast("list[object]", raw_kinds) if isinstance(raw_kinds, list) else None
        if not kinds_list:
            msg = f"provides.postprocess.actions[{aid}].input_kinds 须为非空数组"
            raise RegistryError(msg)
        for kind in kinds_list:
            if not isinstance(kind, str) or kind not in POSTPROCESS_INPUT_KINDS:
                msg = f"provides.postprocess.actions[{aid}].input_kinds 包含不支持的类型：{kind!r}"
                raise RegistryError(msg)
    if "extensions" in act:
        raw_exts = act["extensions"]
        if not isinstance(raw_exts, list):
            msg = f"provides.postprocess.actions[{aid}].extensions 须为数组"
            raise RegistryError(msg)
        for ext in cast("list[object]", raw_exts):
            _validate_postprocess_ext(ext, f"provides.postprocess.actions[{aid}].extensions[]")
    if "output_ext" in act and act["output_ext"] is not None:
        _validate_postprocess_ext(
            act["output_ext"],
            f"provides.postprocess.actions[{aid}].output_ext",
            reject_executable=True,
        )


def _validate_postprocess_action(raw: object, seen_ids: set[str]) -> None:
    act = as_dict(raw)
    if act is None:
        msg = "provides.postprocess.actions[] 元素须为 JSON 对象"
        raise RegistryError(msg)
    unknown = set(act) - PROVIDES_POSTPROCESS_ACTION_ALLOWED_KEYS
    if unknown:
        msg = f"provides.postprocess.actions[] 包含未知字段：{sorted(unknown)}"
        raise RegistryError(msg)
    aid = act.get("id")
    if not isinstance(aid, str) or not UI_KEY_RE.match(aid):
        msg = f"provides.postprocess.actions[].id 不合法：{aid!r}"
        raise RegistryError(msg)
    if aid in seen_ids:
        msg = f"provides.postprocess.actions 中 id 重复：{aid}"
        raise RegistryError(msg)
    seen_ids.add(aid)
    title = act.get("title")
    if (
        not isinstance(title, str)
        or not title.strip()
        or len(title.encode("utf-8")) > MAX_UI_ENTRY_LABEL_BYTES
        or any(unicodedata.category(ch) == "Cc" for ch in title)
    ):
        msg = (
            f"provides.postprocess.actions[{aid}].title 不能为空、不能含控制字符且不超过 "
            f"{MAX_UI_ENTRY_LABEL_BYTES} 字节"
        )
        raise RegistryError(msg)
    _validate_postprocess_action_io(act, aid)
    if "params" in act:
        raw_params = act["params"]
        params_list = cast("list[object]", raw_params) if isinstance(raw_params, list) else None
        if params_list is None or len(params_list) > MAX_POSTPROCESS_PARAMS:
            msg = f"provides.postprocess.actions[{aid}].params 须为不超过 {MAX_POSTPROCESS_PARAMS} 项的数组"
            raise RegistryError(msg)
        seen_keys: set[str] = set()
        for raw_param in params_list:
            _validate_postprocess_param(raw_param, seen_keys, f"provides.postprocess.actions[{aid}].params")


def _validate_provides_postprocess(raw: object) -> None:
    obj = as_dict(raw)
    if obj is None:
        msg = "provides.postprocess 须为 JSON 对象"
        raise RegistryError(msg)
    unknown = set(obj) - PROVIDES_POSTPROCESS_ALLOWED_KEYS
    if unknown:
        msg = f"provides.postprocess 包含未知字段：{sorted(unknown)}"
        raise RegistryError(msg)
    _validate_contract_version(obj, "postprocess")
    raw_actions = obj.get("actions")
    actions_list = cast("list[object]", raw_actions) if isinstance(raw_actions, list) else None
    if actions_list is None or not (1 <= len(actions_list) <= MAX_POSTPROCESS_ACTIONS):
        msg = f"provides.postprocess.actions 须包含 1–{MAX_POSTPROCESS_ACTIONS} 项"
        raise RegistryError(msg)
    seen_ids: set[str] = set()
    for raw_act in actions_list:
        _validate_postprocess_action(raw_act, seen_ids)


def _check_required_ops(contract: str, required: set[str], op_set: set[str]) -> None:
    missing = sorted(required - op_set)
    if missing:
        msg = f"provides 声明了 {contract}，ops 缺少必需操作：{missing}"
        raise RegistryError(msg)


def _check_provides_storage_ops(raw: object, op_set: set[str]) -> None:
    accounts = _validate_provides_storage(raw)
    _check_required_ops("storage", {"storage.roots", "storage.list", "storage.resolve"}, op_set)
    if accounts and "login" not in op_set:
        msg = "provides.storage.accounts 为 true 时，ops 必须包含 login"
        raise RegistryError(msg)


def _check_provides_generic_ops(raw: object, op_set: set[str]) -> None:
    has_search, has_lists, list_requires_account = _validate_provides_generic(raw)
    required: set[str] = set()
    if has_lists:
        required.add("generic.list")
    if has_search:
        required.add("generic.search")
    if required:
        _check_required_ops("generic", required, op_set)
    if list_requires_account and "login" not in op_set:
        msg = "provides.generic.lists 声明 requires_account 时，ops 必须包含 login"
        raise RegistryError(msg)


def _check_provides_video_ops(raw: object, op_set: set[str]) -> None:
    v_search, v_browse, v_instances = _validate_provides_video(raw)
    req_video = {"video.categories", "video.detail", "video.resolve"}
    if v_search:
        req_video.add("video.search")
    if v_browse:
        req_video.add("video.browse")
    if v_instances:
        req_video.add("video.validate_instance")
    _check_required_ops("video", req_video, op_set)


def _check_provides_torrent_ops(raw: object, op_set: set[str]) -> None:
    t_search, t_files, t_instances = _validate_provides_torrent(raw)
    req_torrent: set[str] = set()
    if t_search:
        req_torrent.add("torrent.search")
    if t_files:
        req_torrent.add("torrent.files")
    if t_instances:
        req_torrent.add("torrent.validate_instance")
    _check_required_ops("torrent", req_torrent, op_set)


def _validate_provides_cloud(raw: object) -> bool:
    obj = as_dict(raw)
    if obj is None:
        msg = "provides.cloud 须为 JSON 对象"
        raise RegistryError(msg)
    unknown = set(obj) - PROVIDES_CLOUD_ALLOWED_KEYS
    if unknown:
        msg = f"provides.cloud 包含未知字段：{sorted(unknown)}"
        raise RegistryError(msg)
    _validate_contract_version(obj, "cloud")
    if "offload_schemes" in obj:
        raw_schemes = obj["offload_schemes"]
        if not isinstance(raw_schemes, list) or not raw_schemes:
            msg = "provides.cloud.offload_schemes 须为非空数组"
            raise RegistryError(msg)
        schemes = cast("list[object]", raw_schemes)
        seen: set[str] = set()
        for raw_s in schemes:
            if not isinstance(raw_s, str) or raw_s not in CLOUD_OFFLOAD_SCHEMES:
                msg = f"provides.cloud.offload_schemes 仅支持 {sorted(CLOUD_OFFLOAD_SCHEMES)}，收到 {raw_s!r}"
                raise RegistryError(msg)
            if raw_s in seen:
                msg = f"provides.cloud.offload_schemes 中存在重复项：{raw_s}"
                raise RegistryError(msg)
            seen.add(raw_s)
    accounts = obj.get("accounts", False)
    if not isinstance(accounts, bool):
        msg = f"provides.cloud.accounts 须为布尔值，收到 {accounts!r}"
        raise RegistryError(msg)
    return accounts


def _check_provides_cloud_ops(raw: object, op_set: set[str]) -> None:
    accounts = _validate_provides_cloud(raw)
    _check_required_ops(
        "cloud",
        {"cloud.offload", "cloud.poll", "cloud.files", "cloud.link", "cloud.cleanup"},
        op_set,
    )
    if accounts and "login" not in op_set:
        msg = "provides.cloud.accounts 为 true 时，ops 必须包含 login"
        raise RegistryError(msg)


def _check_provides_postprocess_ops(raw: object, op_set: set[str]) -> None:
    _validate_provides_postprocess(raw)
    _check_required_ops("postprocess", {"postprocess.run"}, op_set)


def _parse_manifest_provides(manifest: Mapping[str, object], ops: Sequence[str]) -> dict[str, object]:
    """解析并严格校验协议第 3 版 `provides` 字段及与 `ops` 的能力自洽性。"""
    provides_obj = as_dict(manifest.get("provides"))
    if provides_obj is None or not provides_obj:
        msg = "protocol >= 3 的插件清单必须声明非空 provides 对象"
        raise RegistryError(msg)
    unknown = set(provides_obj) - PROVIDES_ALLOWED_KEYS
    if unknown:
        msg = f"plugin.json 的 provides 包含未知契约：{sorted(unknown)}"
        raise RegistryError(msg)
    op_set = set(ops)
    permissions = {str(p) for p in as_list(manifest.get("permissions")) if isinstance(p, str)}
    if "claims" in provides_obj:
        _validate_provides_claims(provides_obj["claims"], permissions=permissions, op_set=op_set)
        _check_required_ops("claims", {"claims.resolve_url"}, op_set)
    if "storage" in provides_obj:
        _check_provides_storage_ops(provides_obj["storage"], op_set)
    if "generic" in provides_obj:
        _check_provides_generic_ops(provides_obj["generic"], op_set)
    if "video" in provides_obj:
        _check_provides_video_ops(provides_obj["video"], op_set)
    if "torrent" in provides_obj:
        _check_provides_torrent_ops(provides_obj["torrent"], op_set)
    if "postprocess" in provides_obj:
        _check_provides_postprocess_ops(provides_obj["postprocess"], op_set)
    if "cloud" in provides_obj:
        _check_provides_cloud_ops(provides_obj["cloud"], op_set)
    return provides_obj


def is_quickjs_only_manifest(manifest: Mapping[str, object]) -> bool:
    """判断清单是否声明为纯 QuickJS-NG 运行时插件。"""
    raw_runtimes = manifest.get("runtimes")
    if not isinstance(raw_runtimes, list):
        return False
    runtimes = [str(r) for r in cast("list[object]", raw_runtimes) if isinstance(r, str)]
    return runtimes == ["quickjs"]


def _validate_manifest_network(manifest: Mapping[str, object]) -> None:
    if "network" not in manifest:
        return
    raw_net = manifest.get("network")
    if not isinstance(raw_net, list):
        msg = "plugin.json 的 network 须为域名字符串数组"
        raise RegistryError(msg)
    seen: set[str] = set()
    for item in cast("list[object]", raw_net):
        if not isinstance(item, str) or not is_valid_host_pattern(item):
            msg = f"plugin.json 的 network 包含非法域名模式：{item!r}"
            raise RegistryError(msg)
        lowered = item.lower()
        if lowered in seen:
            msg = f"plugin.json 的 network 包含重复域名：{item}"
            raise RegistryError(msg)
        seen.add(lowered)


def _parse_manifest_runtimes(manifest: Mapping[str, object]) -> list[str]:
    raw_runtimes = manifest.get("runtimes")
    if raw_runtimes is None:
        return ["python"]
    if not isinstance(raw_runtimes, list) or not raw_runtimes:
        msg = "plugin.json 的 runtimes 须为非空字符串数组"
        raise RegistryError(msg)
    runtimes: list[str] = []
    seen_rt: set[str] = set()
    for raw_rt in cast("list[object]", raw_runtimes):
        if not isinstance(raw_rt, str) or raw_rt not in ALLOWED_RUNTIMES:
            msg = f"plugin.json 的 runtimes 仅支持 {sorted(ALLOWED_RUNTIMES)}，收到 {raw_rt!r}"
            raise RegistryError(msg)
        if raw_rt in seen_rt:
            msg = f"plugin.json 的 runtimes 包含重复项：{raw_rt}"
            raise RegistryError(msg)
        seen_rt.add(raw_rt)
        runtimes.append(raw_rt)
    return runtimes


def _validate_manifest_runtimes_and_entry(
    manifest: Mapping[str, object],
    protocol: int,
    min_ver_str: str | None,
) -> bool:
    """校验 `runtimes`、`entry` 与 `network`，返回是否为纯 QuickJS-NG 插件。"""
    runtimes = _parse_manifest_runtimes(manifest)
    raw_entry = manifest.get("entry")
    if not isinstance(raw_entry, str) or not raw_entry.strip():
        msg = "plugin.json 缺少合法的 entry 字段"
        raise RegistryError(msg)
    if raw_entry.startswith("/") or "\\" in raw_entry or any(seg in {"", ".", ".."} for seg in raw_entry.split("/")):
        msg = f"plugin.json 的 entry 路径不合法：{raw_entry!r}"
        raise RegistryError(msg)

    _validate_manifest_network(manifest)

    quickjs_only = runtimes == ["quickjs"]
    if quickjs_only:
        if not raw_entry.lower().endswith(QUICKJS_ENTRY_SUFFIXES):
            msg = f"QuickJS 插件入口文件 {raw_entry!r} 须以 .js 或 .mjs 结尾"
            raise RegistryError(msg)
        if protocol < PROTOCOL_V3:
            msg = 'runtimes: ["quickjs"] 仅在 protocol >= 3 时可用'
            raise RegistryError(msg)
        if min_ver_str is None or parse_solen_version(min_ver_str) < MIN_QUICKJS_SOLEN_VERSION:
            qjs_label = ".".join(str(x) for x in MIN_QUICKJS_SOLEN_VERSION)
            msg = f"QuickJS 插件必须声明 min_solen_version 不低于 {qjs_label}"
            raise RegistryError(msg)
        if as_list(manifest.get("requires")) or manifest.get("follow"):
            msg = "QuickJS 插件禁止声明 Python requires 或 follow 依赖"
            raise RegistryError(msg)
    elif not raw_entry.lower().endswith(".py"):
        msg = f"Python 插件入口文件 {raw_entry!r} 须以 .py 结尾"
        raise RegistryError(msg)
    return quickjs_only


def _check_min_version_floors(
    protocol: int,
    min_ver_str: str | None,
    provides_obj: Mapping[str, object],
    ops: Sequence[str],
    *,
    requires_cap_floor: tuple[bool, bool, bool],
) -> None:
    has_ui_key, has_session_key, uses_i18n = requires_cap_floor
    min_label = ".".join(str(x) for x in MIN_CAPABILITY_SOLEN_VERSION)
    if min_ver_str is None and (protocol >= PROTOCOL_V2 or has_ui_key or has_session_key or uses_i18n):
        if protocol >= PROTOCOL_V2:
            reason = f"插件协议第 {protocol} 版"
        elif has_ui_key or has_session_key:
            reason = "清单声明了 ui 或 session"
        else:
            reason = "清单使用了多语言译文字段"
        msg = f"{reason}，必须声明 min_solen_version（不低于 {min_label}）"
        raise RegistryError(msg)
    if protocol >= PROTOCOL_V3 and (min_ver_str is None or parse_solen_version(min_ver_str) < MIN_V3_SOLEN_VERSION):
        v3_label = ".".join(str(x) for x in MIN_V3_SOLEN_VERSION)
        msg = f"插件协议第 {protocol} 版必须声明 min_solen_version 不低于 {v3_label}"
        raise RegistryError(msg)
    if "postprocess" in provides_obj and (
        min_ver_str is None or parse_solen_version(min_ver_str) < MIN_POSTPROCESS_SOLEN_VERSION
    ):
        pp_label = ".".join(str(x) for x in MIN_POSTPROCESS_SOLEN_VERSION)
        msg = f"声明 provides.postprocess 时 min_solen_version 不能低于 {pp_label}"
        raise RegistryError(msg)
    video_obj = as_dict(provides_obj.get("video"))
    video_inst = as_dict(video_obj.get("instances")) if video_obj is not None else None
    torrent_obj = as_dict(provides_obj.get("torrent"))
    uses_v090 = (
        (torrent_obj is not None and ("instances" in torrent_obj or "search" in torrent_obj))
        or (video_inst is not None and "presets" in video_inst)
        or "torrent.validate_instance" in ops
        or "cloud" in provides_obj
        or any(op in V090_CLOUD_OPS for op in ops)
    )
    if uses_v090 and (min_ver_str is None or parse_solen_version(min_ver_str) < MIN_TORRENT_INSTANCES_SOLEN_VERSION):
        ti_label = ".".join(str(x) for x in MIN_TORRENT_INSTANCES_SOLEN_VERSION)
        msg = f"声明 network / cloud / torrent(search/instances) 等 0.9.0 能力时 min_solen_version 不能低于 {ti_label}"
        raise RegistryError(msg)


def validate_manifest_compat(manifest: Mapping[str, object]) -> tuple[int, str | None, int | None, bool]:
    """校验清单协议与兼容自洽性，返回 `(protocol, min_solen_version, ui_version, legacy_compatible)`。"""
    raw_proto = manifest.get("protocol")
    if isinstance(raw_proto, bool) or not isinstance(raw_proto, int) or raw_proto < 1:
        msg = f"plugin.json 的 protocol 须为正整数，收到 {raw_proto!r}"
        raise RegistryError(msg)
    if raw_proto > MAX_SUPPORTED_PROTOCOL:
        msg = f"plugin.json 的 protocol 不受支持：{raw_proto}（当前最高支持 {MAX_SUPPORTED_PROTOCOL}）"
        raise RegistryError(msg)
    protocol = raw_proto
    has_ui_key = "ui" in manifest
    has_session_key = "session" in manifest
    has_provides_key = "provides" in manifest
    if protocol < PROTOCOL_V2 and (has_ui_key or has_session_key):
        msg = "protocol < 2 的插件清单禁止携带 ui 或 session 字段"
        raise RegistryError(msg)
    if protocol < PROTOCOL_V3 and has_provides_key:
        msg = "protocol < 3 的插件清单禁止携带 provides 字段"
        raise RegistryError(msg)

    min_ver_str = _parse_manifest_min_version(manifest)
    ui_info = _parse_manifest_ui(manifest)
    session_info = _parse_manifest_session(manifest)
    ops = _parse_manifest_ops(manifest, protocol)
    _validate_v2_capability_matrix(ops, ui_info, session_info)
    provides_obj = _parse_manifest_provides(manifest, ops) if protocol >= PROTOCOL_V3 else {}
    quickjs_only = _validate_manifest_runtimes_and_entry(manifest, protocol, min_ver_str)
    has_network_key = "network" in manifest
    if has_network_key and protocol < PROTOCOL_V3:
        msg = "network 域名白名单仅在 protocol >= 3 时可用"
        raise RegistryError(msg)
    if has_network_key and (min_ver_str is None or parse_solen_version(min_ver_str) < MIN_QUICKJS_SOLEN_VERSION):
        qjs_label = ".".join(str(x) for x in MIN_QUICKJS_SOLEN_VERSION)
        msg = f"声明 network 域名白名单时 min_solen_version 不能低于 {qjs_label}"
        raise RegistryError(msg)
    uses_i18n = manifest_uses_i18n(manifest)
    _check_min_version_floors(
        protocol,
        min_ver_str,
        provides_obj,
        ops,
        requires_cap_floor=(has_ui_key, has_session_key, uses_i18n),
    )

    legacy_compatible = (
        protocol == 1
        and "min_solen_version" not in manifest
        and not has_ui_key
        and not has_session_key
        and not has_provides_key
        and not has_network_key
        and not quickjs_only
        and not uses_i18n
    )
    return protocol, min_ver_str, ui_info[0], legacy_compatible


@dataclass(frozen=True)
class RuntimeEnv:
    """构建与运行 `plugin-check` 所需的运行时与工具路径。"""

    python: Path
    quickjs: Path | None
    sdk_file: Path
    plugin_check: Path
    simple_url: str | None = None
    allowed_files_prefix: str | None = None


@dataclass(frozen=True)
class BuiltChannel:
    """单个插件单条渠道完成校验与确定性打包后的元数据。"""

    plugin_id: str
    channel: str
    prerelease: bool
    manifest_version: str
    published_version: str
    package_version: str | None
    tag: str
    asset_name: str
    zip_path: Path
    size: int
    sha256: str
    wheels: dict[str, dict[str, int]]
    claims: list[dict[str, object]]
    isolated: bool
    isolation: str
    total_rules: int
    ask_rules: int
    tested_urls: int
    protocol: int = 1
    min_solen_version: str | None = None
    ui_version: int | None = None
    legacy_compatible: bool = True
    ops: list[str] = dataclasses.field(default_factory=list)
    runtimes: list[str] = dataclasses.field(default_factory=lambda: ["python"])
    permissions: list[str] = dataclasses.field(default_factory=list)
    follow: str | None = None
    has_settings: bool = False
    name: str = ""
    name_i18n: dict[str, str] = dataclasses.field(default_factory=dict)
    description: str | None = None
    description_i18n: dict[str, str] = dataclasses.field(default_factory=dict)
    author: str | None = None
    provides: dict[str, object] = dataclasses.field(default_factory=dict)

    def to_json_dict(self) -> dict[str, object]:
        """序列化为跨作业传递的 JSON 字典。"""
        data = dataclasses.asdict(self)
        data["zip_path"] = str(self.zip_path)
        return data

    @classmethod
    def from_json_dict(cls, raw: Mapping[str, object], base_dir: Path) -> BuiltChannel:
        """从元数据 JSON 字典还原 `BuiltChannel`。"""
        asset_name = str(raw["asset_name"])
        raw_zip = Path(str(raw.get("zip_path") or ""))
        zip_path = raw_zip if raw_zip.is_file() else (base_dir / asset_name)
        raw_wheels = as_dict(raw.get("wheels")) or {}
        wheels: dict[str, dict[str, int]] = {}
        for triple, item in raw_wheels.items():
            item_map = as_dict(item) or {}
            wheels[triple] = {
                "count": _to_int(item_map.get("count")),
                "size": _to_int(item_map.get("size")),
            }
        claims = [item for item in (as_dict(c) for c in as_list(raw.get("claims"))) if item is not None]
        pkg_ver = raw.get("package_version")
        raw_min = raw.get("min_solen_version")
        raw_ui = raw.get("ui_version")
        ui_ver = raw_ui if isinstance(raw_ui, int) and not isinstance(raw_ui, bool) else None
        raw_proto = raw.get("protocol", 1)
        proto = raw_proto if isinstance(raw_proto, int) and not isinstance(raw_proto, bool) else 1
        raw_follow = raw.get("follow")
        raw_desc = raw.get("description")
        raw_author = raw.get("author")
        raw_runtimes = [str(r) for r in as_list(raw.get("runtimes")) if isinstance(r, str)]
        return cls(
            plugin_id=str(raw["plugin_id"]),
            channel=str(raw["channel"]),
            prerelease=bool(raw.get("prerelease", False)),
            manifest_version=str(raw["manifest_version"]),
            published_version=str(raw["published_version"]),
            package_version=str(pkg_ver) if isinstance(pkg_ver, str) and pkg_ver else None,
            tag=str(raw["tag"]),
            asset_name=asset_name,
            zip_path=zip_path,
            size=_to_int(raw["size"]),
            sha256=str(raw["sha256"]),
            wheels=wheels,
            claims=claims,
            isolated=bool(raw.get("isolated", False)),
            isolation=str(raw.get("isolation") or ""),
            total_rules=_to_int(raw.get("total_rules")),
            ask_rules=_to_int(raw.get("ask_rules")),
            tested_urls=_to_int(raw.get("tested_urls")),
            protocol=proto,
            min_solen_version=str(raw_min) if isinstance(raw_min, str) and raw_min else None,
            ui_version=ui_ver,
            legacy_compatible=bool(raw.get("legacy_compatible", True)),
            ops=[str(op) for op in as_list(raw.get("ops")) if isinstance(op, str)],
            runtimes=raw_runtimes or ["python"],
            permissions=[str(p) for p in as_list(raw.get("permissions")) if isinstance(p, str)],
            follow=str(raw_follow) if isinstance(raw_follow, str) and raw_follow else None,
            has_settings=bool(raw.get("has_settings", False)),
            name=str(raw.get("name") or ""),
            name_i18n=_as_str_map(raw.get("name_i18n")),
            description=str(raw_desc) if isinstance(raw_desc, str) else None,
            description_i18n=_as_str_map(raw.get("description_i18n")),
            author=str(raw_author) if isinstance(raw_author, str) else None,
            provides=as_dict(raw.get("provides")) or {},
        )


def _as_str_map(value: object) -> dict[str, str]:
    raw = as_dict(value)
    if raw is None:
        return {}
    return {str(k): str(v) for k, v in raw.items() if isinstance(v, str)}


def _to_int(value: object) -> int:
    if isinstance(value, bool):
        return 0
    return int(value) if isinstance(value, (int, float, str)) else 0


@dataclass(frozen=True)
class RuntimeOverrides:
    """测试或本地调试时显式覆盖的运行时与工具路径。"""

    python: Path | None = None
    quickjs: Path | None = None
    sdk: Path | None = None
    plugin_check: Path | None = None


def resolve_runtime_env(
    solen_core: Path | None,
    work_dir: Path,
    overrides: RuntimeOverrides | None = None,
) -> RuntimeEnv:
    """从 `solen-app/solen` 检出目录解出随带 CPython 与 QuickJS-NG，或使用显式指定的工具路径。"""
    ov = overrides or RuntimeOverrides()
    sdk_file = ov.sdk or (solen_core / "crates/plugin/src/solen_plugin.py" if solen_core else None)
    if sdk_file is None or not sdk_file.is_file():
        msg = f"找不到 solen_plugin.py：{sdk_file}"
        raise RegistryError(msg)

    plugin_check = ov.plugin_check or _find_plugin_check(solen_core)
    if ov.python is not None:
        return RuntimeEnv(
            python=ov.python.resolve(),
            quickjs=ov.quickjs.resolve() if ov.quickjs else None,
            sdk_file=sdk_file.resolve(),
            plugin_check=plugin_check.resolve(),
        )

    if solen_core is None:
        msg = "未提供 --python 时必须通过 --solen-core 指定主仓库路径"
        raise RegistryError(msg)
    return _unpack_bundled_runtime(solen_core, work_dir, sdk_file.resolve(), plugin_check.resolve())


def _find_plugin_check(solen_core: Path | None) -> Path:
    exe_name = "plugin-check.exe" if sys.platform == "win32" else "plugin-check"
    if solen_core is not None:
        for profile in ("release", "debug"):
            candidate = solen_core / "target" / profile / exe_name
            if candidate.is_file():
                return candidate
    msg = f"找不到已编译的 {exe_name}，请先运行 cargo build -p solen-plugin --bin plugin-check"
    raise RegistryError(msg)


def _unpack_bundled_runtime(solen_core: Path, work_dir: Path, sdk_file: Path, plugin_check: Path) -> RuntimeEnv:
    dist_dir = solen_core / "third_party/runtime/dist"
    env_file = dist_dir / "bundle.env"
    archive_file = dist_dir / "python.tar.zst"
    if not env_file.is_file() or not archive_file.is_file():
        msg = f"主仓库随带运行时未备好（缺少 {env_file} 或 {archive_file}），请先运行 scripts/runtime.py"
        raise RegistryError(msg)

    kv: dict[str, str] = {}
    for line in env_file.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()

    py_rel = kv.get("PYTHON_EXECUTABLE", "")
    qjs_name = kv.get("QUICKJS_FILE", "")
    unpack_root = work_dir / "bundled-runtime"
    py_bin = unpack_root / py_rel
    if not py_bin.is_file():
        shutil.rmtree(unpack_root, ignore_errors=True)
        unpack_root.mkdir(parents=True, exist_ok=True)
        dctx = zstandard.ZstdDecompressor()
        with archive_file.open("rb") as compressed, dctx.stream_reader(compressed) as reader:
            tar_bytes = reader.read()
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tar:
            tar.extractall(unpack_root, filter="data")

    qjs_path = dist_dir / qjs_name if qjs_name else None
    if not py_bin.is_file():
        msg = f"解包随带 Python 后找不到可执行文件：{py_bin}"
        raise RegistryError(msg)
    if qjs_path is not None and not qjs_path.is_file():
        msg = f"找不到随带 QuickJS-NG：{qjs_path}"
        raise RegistryError(msg)

    return RuntimeEnv(
        python=py_bin.resolve(),
        quickjs=qjs_path.resolve() if qjs_path else None,
        sdk_file=sdk_file,
        plugin_check=plugin_check,
    )


def load_manifest(plugin_dir: Path) -> dict[str, object]:
    """读取并做基础结构校验的 `plugin.json`。"""
    manifest_path = plugin_dir / "plugin.json"
    if not manifest_path.is_file():
        msg = f"插件目录缺少 plugin.json：{plugin_dir}"
        raise RegistryError(msg)
    parsed = as_dict(json.loads(manifest_path.read_text(encoding="utf-8")))
    if parsed is None:
        msg = f"{manifest_path} 顶层须为 JSON 对象"
        raise RegistryError(msg)
    return parsed


def channels_of(manifest: Mapping[str, object]) -> dict[str, bool]:
    """返回清单声明的 `{渠道名: 是否允许预发布}`（未声明时默认 `{"stable": False}`）。"""
    raw = as_dict(manifest.get("channels"))
    if not raw:
        return {"stable": False}
    return {name: bool((as_dict(spec) or {}).get("prerelease", False)) for name, spec in raw.items()}


def default_channel_of(manifest: Mapping[str, object]) -> str:
    """返回插件默认渠道名（含 `stable` 时取 `stable`，否则取首个声明渠道）。"""
    channels = channels_of(manifest)
    return "stable" if "stable" in channels else next(iter(channels))


def validate_plugin_source_tree(plugin_dir: Path) -> dict[str, object]:
    """核对源码树目录名、README、兼容声明、禁止提交的构建生成物以及禁止夹带可执行二进制文件。"""
    manifest = load_manifest(plugin_dir)
    validate_manifest_compat(manifest)
    plugin_id = str(manifest.get("id") or "")
    if plugin_id != plugin_dir.name:
        msg = f"{plugin_dir}/plugin.json 的 id ({plugin_id!r}) 与目录名 ({plugin_dir.name!r}) 不一致"
        raise RegistryError(msg)
    readme = plugin_dir / "README.md"
    if not readme.is_file() or not readme.read_text(encoding="utf-8").strip():
        msg = f"插件 {plugin_id} 缺少非空的 README.md"
        raise RegistryError(msg)

    build_rel = manifest.get("build")
    claims_field = manifest.get("claims")
    if isinstance(build_rel, str) and build_rel:
        build_file = plugin_dir / build_rel
        if not build_file.is_file():
            msg = f"插件 {plugin_id} 声明的构建脚本不存在：{build_rel}"
            raise RegistryError(msg)
        if isinstance(claims_field, str) and (plugin_dir / claims_field).exists():
            msg = f"插件 {plugin_id} 声明了 build 脚本，生成物 {claims_field} 不应提交进版本库"
            raise RegistryError(msg)

    assert_no_binaries_or_symlinks(plugin_dir)
    return manifest


def _is_pe_binary(path: Path) -> bool:
    dos_header_min = 64
    with path.open("rb") as fh:
        dos = fh.read(dos_header_min)
        if len(dos) < dos_header_min or not dos.startswith(b"MZ"):
            return False
        pe_offset = int.from_bytes(dos[60:64], "little")
        fh.seek(pe_offset)
        return fh.read(4) == b"PE\x00\x00"


def assert_no_binaries_or_symlinks(root: Path) -> None:
    """拒绝目录中任何符号链接或原生可执行文件/动态库/Wasm 模块。"""
    if root.is_symlink():
        msg = f"插件目录不允许为符号链接：{root}"
        raise RegistryError(msg)
    for item in sorted(root.rglob("*")):
        rel = item.relative_to(root).as_posix()
        if item.is_symlink():
            msg = f"插件目录内禁止包含符号链接：{rel}"
            raise RegistryError(msg)
        if not item.is_file():
            continue
        if item.suffix.lower() in BINARY_SUFFIXES:
            msg = f"插件禁止自带可执行文件或原生动态库：{rel}"
            raise RegistryError(msg)
        with item.open("rb") as fh:
            head = fh.read(4)
        if any(head.startswith(magic) for magic in BINARY_MAGICS):
            msg = f"插件禁止自带原生二进制文件：{rel}"
            raise RegistryError(msg)
        if head.startswith(b"MZ") and _is_pe_binary(item):
            msg = f"插件禁止自带 PE 二进制文件：{rel}"
            raise RegistryError(msg)


def locked_follow_version(lock_doc: Mapping[str, object], follow_pkg: str) -> str:
    """从锁定文件中读取 `follow` 包的锁定版本，并核对跨平台版本一致。"""
    target = canonical_pkg_name(follow_pkg)
    any_found = _pkg_version_in_bucket(as_list(lock_doc.get("any")), target)
    if any_found is not None:
        return any_found

    per_triple = {triple: _pkg_version_in_bucket(as_list(lock_doc.get(triple)), target) for triple in TARGET_TRIPLES}
    if any(ver is None for ver in per_triple.values()):
        msg = f"锁定文件中并非所有目标平台都包含 follow 包 {follow_pkg!r}：{per_triple}"
        raise RegistryError(msg)
    unique = {ver for ver in per_triple.values() if ver is not None}
    if len(unique) != 1:
        msg = f"follow 包 {follow_pkg!r} 在不同平台锁定了不同版本：{per_triple}"
        raise RegistryError(msg)
    return next(iter(unique))


def _pkg_version_in_bucket(entries: Sequence[object], canonical_name: str) -> str | None:
    for raw in entries:
        entry = as_dict(raw)
        if entry is not None and canonical_pkg_name(str(entry.get("name") or "")) == canonical_name:
            ver = str(entry.get("version") or "").strip()
            if ver:
                return ver
    return None


def compute_wheels_summary(lock_doc: Mapping[str, object] | None) -> dict[str, dict[str, int]]:
    """计算每个目标平台需下载的 wheel 总个数与总字节数（`any` + 平台专属）。"""
    if lock_doc is None:
        return {triple: {"count": 0, "size": 0} for triple in TARGET_TRIPLES}
    any_list = [e for e in (as_dict(x) for x in as_list(lock_doc.get("any"))) if e is not None]
    any_count = len(any_list)
    any_size = sum(_to_int(e.get("size")) for e in any_list)
    summary: dict[str, dict[str, int]] = {}
    for triple in TARGET_TRIPLES:
        plat_list = [e for e in (as_dict(x) for x in as_list(lock_doc.get(triple))) if e is not None]
        summary[triple] = {
            "count": any_count + len(plat_list),
            "size": any_size + sum(_to_int(e.get("size")) for e in plat_list),
        }
    return summary


def _load_channel_lock_doc(
    plugin_dir: Path,
    manifest: Mapping[str, object],
    channel: str,
) -> dict[str, object] | None:
    plugin_id = str(manifest["id"])
    requires = [str(r) for r in as_list(manifest.get("requires")) if isinstance(r, str) and r.strip()]
    lock_src = plugin_dir / "locks" / f"{channel}.json"
    if requires:
        if not lock_src.is_file():
            msg = f"插件 {plugin_id} 声明了 requires，但缺少渠道锁定文件：{lock_src}"
            raise RegistryError(msg)
        lock_doc = as_dict(json.loads(lock_src.read_text(encoding="utf-8")))
        if lock_doc is None:
            msg = f"{lock_src} 顶层须为 JSON 对象"
            raise RegistryError(msg)
        return lock_doc
    if lock_src.exists():
        msg = f"插件 {plugin_id} 未声明 requires，不应存在锁定文件：{lock_src}"
        raise RegistryError(msg)
    return None


def verify_and_pack_channel(
    plugin_dir: Path,
    channel: str,
    *,
    prerelease: bool,
    runtime: RuntimeEnv,
    out_dir: Path,
) -> BuiltChannel:
    """对插件的单个渠道依次执行：锁定核对与离线安装、构建脚本、沙盒一致性检查、双打确定性 .zip 与解包复检。"""
    manifest = validate_plugin_source_tree(plugin_dir)
    plugin_id = str(manifest["id"])
    base_version = str(manifest["version"])
    lock_doc = _load_channel_lock_doc(plugin_dir, manifest, channel)

    raw_follow = manifest.get("follow")
    follow_pkg = str(raw_follow).strip() if isinstance(raw_follow, str) and raw_follow.strip() else None
    pkg_version = locked_follow_version(lock_doc or {}, follow_pkg) if follow_pkg else None
    published_version = f"{base_version}+{pkg_version}" if pkg_version else base_version

    with tempfile.TemporaryDirectory(prefix=f"solen-pack-{plugin_id}-{channel}-") as tmp_str:
        tmp_root = Path(tmp_str)
        staged_dir = tmp_root / "plugin"
        site_dir = tmp_root / "site"
        shutil.copytree(plugin_dir, staged_dir)

        if is_quickjs_only_manifest(manifest):
            _verify_ts_bundle_consistency(staged_dir, manifest)
        else:
            _run_verify_lock(staged_dir, channel, site_dir, runtime)
        _run_build_if_declared(staged_dir, manifest, site_dir, runtime)
        _rewrite_manifest_version(staged_dir, published_version)
        assert_no_binaries_or_symlinks(staged_dir)
        staged_manifest = load_manifest(staged_dir)
        protocol, min_solen_version, ui_version, legacy_compatible = validate_manifest_compat(staged_manifest)

        report = _run_plugin_check(staged_dir, site_dir, runtime, staged_manifest)
        if "legacy_compatible" in report and bool(report["legacy_compatible"]) != legacy_compatible:
            msg = (
                f"插件 {plugin_id} ({channel}) 的旧版兼容判定不一致："
                f"plugin-check={report['legacy_compatible']!r}，仓库脚本={legacy_compatible!r}"
            )
            raise RegistryError(msg)
        claims = read_resolved_claims(staged_dir)
        verify_claims_rule_count(staged_manifest, claims, report, channel=channel)

        zip_first = build_deterministic_zip_bytes(staged_dir, channel)
        zip_second = build_deterministic_zip_bytes(staged_dir, channel)
        if zip_first != zip_second:
            msg = f"插件 {plugin_id} ({channel}) 连续两次打包字节不一致，违反确定性构建要求"
            raise RegistryError(msg)

        _verify_unpacked_zip(zip_first, tmp_root / "unpacked", site_dir, runtime, manifest)

        safe_ver = safe_tag_version(published_version)
        tag = f"{plugin_id}-{channel}-{safe_ver}"
        asset_name = f"{tag}.zip"
        out_dir.mkdir(parents=True, exist_ok=True)
        zip_path = out_dir / asset_name
        zip_path.write_bytes(zip_first)
        built = _make_built_channel(
            _PackBuildInput(
                staged_manifest=staged_manifest,
                report=report,
                claims=claims,
                lock_doc=lock_doc,
                zip_bytes=zip_first,
                zip_path=zip_path,
                channel=channel,
                prerelease=prerelease,
                base_version=base_version,
                published_version=published_version,
                pkg_version=pkg_version,
                tag=tag,
                asset_name=asset_name,
                compat=(protocol, min_solen_version, ui_version, legacy_compatible),
                follow_pkg=follow_pkg,
            )
        )
        meta_path = out_dir / f"{plugin_id}-{channel}.meta.json"
        meta_path.write_text(json.dumps(built.to_json_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return built


@dataclass(frozen=True)
class _PackBuildInput:
    staged_manifest: Mapping[str, object]
    report: Mapping[str, object]
    claims: list[dict[str, object]]
    lock_doc: Mapping[str, object] | None
    zip_bytes: bytes
    zip_path: Path
    channel: str
    prerelease: bool
    base_version: str
    published_version: str
    pkg_version: str | None
    tag: str
    asset_name: str
    compat: tuple[int, str | None, int | None, bool]
    follow_pkg: str | None


def _make_built_channel(inp: _PackBuildInput) -> BuiltChannel:
    protocol, min_solen_version, ui_version, legacy_compatible = inp.compat
    manifest = inp.staged_manifest
    raw_runtimes = [str(r) for r in as_list(manifest.get("runtimes")) if isinstance(r, str)]
    raw_desc = manifest.get("description")
    raw_author = manifest.get("author")
    return BuiltChannel(
        plugin_id=str(manifest["id"]),
        channel=inp.channel,
        prerelease=inp.prerelease,
        manifest_version=inp.base_version,
        published_version=inp.published_version,
        package_version=inp.pkg_version,
        tag=inp.tag,
        asset_name=inp.asset_name,
        zip_path=inp.zip_path,
        size=len(inp.zip_bytes),
        sha256=hashlib.sha256(inp.zip_bytes).hexdigest(),
        wheels=compute_wheels_summary(inp.lock_doc),
        claims=inp.claims,
        isolated=bool(inp.report.get("isolated", False)),
        isolation=str(inp.report.get("isolation") or ""),
        total_rules=_to_int(inp.report.get("total_rules")),
        ask_rules=_to_int(inp.report.get("ask_rules")),
        tested_urls=_to_int(inp.report.get("tested_urls")),
        protocol=protocol,
        min_solen_version=min_solen_version,
        ui_version=ui_version,
        legacy_compatible=legacy_compatible,
        ops=[str(op) for op in as_list(manifest.get("ops")) if isinstance(op, str)],
        runtimes=raw_runtimes or ["python"],
        permissions=[str(p) for p in as_list(manifest.get("permissions")) if isinstance(p, str)],
        follow=inp.follow_pkg,
        has_settings=bool(as_list(manifest.get("settings"))),
        name=str(manifest.get("name") or ""),
        name_i18n=_as_str_map(manifest.get("name_i18n")),
        description=str(raw_desc) if isinstance(raw_desc, str) else None,
        description_i18n=_as_str_map(manifest.get("description_i18n")),
        author=str(raw_author) if isinstance(raw_author, str) else None,
        provides=as_dict(manifest.get("provides")) or {},
    )


def _verify_ts_bundle_consistency(staged_dir: Path, manifest: Mapping[str, object]) -> None:
    src_entry = staged_dir / "src" / "index.ts"
    if not src_entry.is_file():
        return
    repo_root = Path(__file__).resolve().parent.parent
    cli_script = repo_root / "packages/plugin-sdk/bin/solen-plugin-build.mjs"
    dist_cli = repo_root / "packages/plugin-sdk/dist/cli.js"
    node_bin = shutil.which("node")
    if not (cli_script.is_file() and dist_cli.is_file() and node_bin):
        return
    out_entry = staged_dir / str(manifest.get("entry") or "main.js")
    completed = subprocess.run(
        [node_bin, str(cli_script), "check", "--entry", str(src_entry), "--out", str(out_entry)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        msg = f"TypeScript 源码与打包产物 {out_entry.name} 不一致：\n{detail}"
        raise RegistryError(msg)


def _run_verify_lock(staged_dir: Path, channel: str, site_dir: Path, runtime: RuntimeEnv) -> None:
    cmd = [
        str(runtime.python),
        "-I",
        "-X",
        "utf8",
        str(runtime.sdk_file),
        "verify-lock",
        str(staged_dir),
        "--channel",
        channel,
        "--install-dir",
        str(site_dir),
    ]
    if runtime.simple_url:
        cmd.extend(["--simple-url", runtime.simple_url])
    if runtime.allowed_files_prefix:
        cmd.extend(["--allowed-files-prefix", runtime.allowed_files_prefix])
    completed = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        msg = f"verify-lock 校验失败（{staged_dir.name} / {channel}）：\n{detail}"
        raise RegistryError(msg)


def _run_build_if_declared(
    staged_dir: Path,
    manifest: Mapping[str, object],
    site_dir: Path,
    runtime: RuntimeEnv,
) -> None:
    build_rel = manifest.get("build")
    if not isinstance(build_rel, str) or not build_rel:
        return
    build_script = staged_dir / build_rel
    env = {
        k: v for k, v in os.environ.items() if k.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
    }
    py_paths = [str(runtime.sdk_file.parent), str(site_dir)]
    env.update(
        {
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": os.pathsep.join(py_paths),
            "SOLEN_PLUGIN_DIR": str(staged_dir),
            "SOLEN_SITE_PACKAGES": str(site_dir),
            "SOLEN_PLUGIN_CHECK": str(runtime.plugin_check),
            "SOLEN_RUNTIME_PYTHON": str(runtime.python),
            "SOLEN_CLAIMS_TESTS_OUT": str(staged_dir / "claims.tests.json"),
        }
    )
    if runtime.quickjs is not None:
        env["SOLEN_RUNTIME_QUICKJS"] = str(runtime.quickjs)

    cmd = [str(runtime.python), "-X", "utf8", str(build_script)]
    completed = subprocess.run(cmd, cwd=staged_dir, env=env, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        msg = f"构建脚本 {build_rel} 执行失败（退出码 {completed.returncode}）：\n{detail}"
        raise RegistryError(msg)


def _rewrite_manifest_version(staged_dir: Path, published_version: str) -> None:
    manifest_path = staged_dir / "plugin.json"
    manifest = load_manifest(staged_dir)
    manifest["version"] = published_version
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _declares_v090_torrent_capability(manifest: Mapping[str, object]) -> bool:
    provides = as_dict(manifest.get("provides")) or {}
    torrent_obj = as_dict(provides.get("torrent"))
    video_obj = as_dict(provides.get("video"))
    video_inst = as_dict(video_obj.get("instances")) if video_obj is not None else None
    ops = {str(op) for op in as_list(manifest.get("ops")) if isinstance(op, str)}
    return (
        (torrent_obj is not None and ("instances" in torrent_obj or "search" in torrent_obj))
        or (video_inst is not None and "presets" in video_inst)
        or "torrent.validate_instance" in ops
    )


def _is_forward_host_capability_error(manifest: Mapping[str, object], detail: str) -> bool:
    raw_min = manifest.get("min_solen_version")
    if not isinstance(raw_min, str):
        return False
    if parse_solen_version(raw_min) < MIN_TORRENT_INSTANCES_SOLEN_VERSION:
        return False
    if not _declares_v090_torrent_capability(manifest):
        return False
    known_forward_markers = (
        "unknown field `instances`",
        "unknown field `presets`",
        "unknown field `search`",
        "torrent.validate_instance",
        "torrent.search",
        "torrent",
    )
    if any(m in detail for m in ("unknown field `instances`", "unknown field `presets`", "unknown field `search`")):
        return True
    return "需要当前版本不支持的插件能力" in detail and any(m in detail for m in known_forward_markers)


def _run_forward_compat_python_check(
    target_dir: Path,
    site_dir: Path,
    runtime: RuntimeEnv,
    manifest: Mapping[str, object],
) -> dict[str, object]:
    """针对 `min_solen_version >= 0.9.0` 且旧版 `plugin-check` 尚不识别的 torrent 新能力，以随带 Python 验证握手。"""
    claims = read_resolved_claims(target_dir)
    expanded = expand_provides_claims(manifest)
    if claims or expanded or (target_dir / "claims.tests.json").exists():
        msg = f"插件 {manifest.get('id')} 声明了 claims 或携带 claims.tests.json，前向回退模式不跳过认领沙盒测试"
        raise RegistryError(msg)

    entry_rel = str(manifest.get("entry") or "main.py")
    cmd = [
        str(runtime.python),
        "-I",
        "-X",
        "utf8",
        str(runtime.sdk_file),
        "--boot",
        str(target_dir),
        entry_rel,
    ]
    if site_dir.is_dir():
        cmd.append(str(site_dir))

    clean_env = {
        k: v for k, v in os.environ.items() if k.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
    }
    clean_env["PYTHONNOUSERSITE"] = "1"
    clean_env["PYTHONDONTWRITEBYTECODE"] = "1"

    with tempfile.TemporaryDirectory(prefix="solen-fwd-check-") as tmp_str:
        tmp_root = Path(tmp_str)
        data_dir = tmp_root / "data"
        cache_dir = tmp_root / "cache"
        data_dir.mkdir(parents=True, exist_ok=True)
        cache_dir.mkdir(parents=True, exist_ok=True)

        hello_frame: dict[str, object] = {
            "id": 0,
            "op": "hello",
            "protocol": manifest.get("protocol", PROTOCOL_V3),
            "ui_versions": [1, 2],
            "contracts": {
                "claims": [1],
                "storage": [1],
                "generic": [1],
                "postprocess": [1],
                "video": [1],
                "torrent": [1],
            },
            "runtimes": {"python": str(runtime.python)},
            "data_dir": str(data_dir),
            "cache_dir": str(cache_dir),
            "settings": {},
            "proxy": "",
            "speed_limit": None,
        }
        shutdown_frame: dict[str, object] = {"id": 1, "op": "shutdown"}
        stdin_payload = json.dumps(hello_frame) + "\n" + json.dumps(shutdown_frame) + "\n"
        completed = subprocess.run(
            cmd,
            input=stdin_payload,
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip()
            msg = f"前向协议 Python 握手自检失败（{manifest.get('id')}）：\n{detail}"
            raise RegistryError(msg)

        lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
        if not lines:
            msg = f"前向协议 Python 握手自检未输出响应（{manifest.get('id')}）"
            raise RegistryError(msg)
        ack_msg = as_dict(json.loads(lines[0]))
        ack_ok = as_dict(ack_msg.get("ok")) if ack_msg is not None else None
        if ack_ok is None:
            msg = f"前向协议 hello 握手失败（{manifest.get('id')}）：{lines[0]}"
            raise RegistryError(msg)

        expected_id = str(manifest.get("id") or "")
        expected_ver = str(manifest.get("version") or "")
        if str(ack_ok.get("id") or "") != expected_id or str(ack_ok.get("version") or "") != expected_ver:
            msg = f"前向协议 hello 回报 id/version 与清单不一致：{ack_ok!r}"
            raise RegistryError(msg)

        declared_ops = {str(op) for op in as_list(manifest.get("ops")) if isinstance(op, str)}
        reported_ops = {str(op) for op in as_list(ack_ok.get("ops")) if isinstance(op, str)}
        missing_ops = sorted(declared_ops - reported_ops)
        if missing_ops:
            msg = f"前向协议 hello 回报缺少清单声明的操作：{missing_ops}"
            raise RegistryError(msg)

        return {
            "plugin_id": expected_id,
            "version": expected_ver,
            "legacy_compatible": False,
            "isolated": False,
            "isolation": f"前向协议 {manifest.get('min_solen_version')}+（已通过随带 Python 隔离握手自检）",
            "total_rules": 0,
            "ask_rules": 0,
            "tested_urls": 0,
            "forward_compat_checked": True,
        }


def _run_plugin_check(
    target_dir: Path,
    site_dir: Path,
    runtime: RuntimeEnv,
    manifest: Mapping[str, object],
) -> dict[str, object]:
    if is_quickjs_only_manifest(manifest):
        if runtime.quickjs is None or not runtime.quickjs.is_file():
            msg = f"校验 QuickJS 插件 {manifest.get('id')} 需要可用的 QuickJS-NG 二进制"
            raise RegistryError(msg)
        try:
            return run_quickjs_plugin_check(
                target_dir,
                runtime.quickjs,
                manifest,
                max_ask=DEFAULT_MAX_ASK,
            )
        except QjsCheckError as err:
            msg = f"QuickJS 协议校验未通过（{manifest.get('id')}）：{err}"
            raise RegistryError(msg) from err

    cmd = [
        str(runtime.plugin_check),
        str(target_dir),
        "--python",
        str(runtime.python),
        "--site",
        str(site_dir),
        "--max-ask",
        str(DEFAULT_MAX_ASK),
        "--json",
    ]
    if runtime.quickjs is not None:
        cmd.extend(["--quickjs", str(runtime.quickjs)])
    completed = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        if _is_forward_host_capability_error(manifest, detail):
            return _run_forward_compat_python_check(target_dir, site_dir, runtime, manifest)
        msg = f"plugin-check 未通过（{manifest.get('id')}）：\n{detail}"
        raise RegistryError(msg)
    report = as_dict(json.loads(completed.stdout))
    if report is None:
        msg = f"plugin-check 输出非法：{completed.stdout!r}"
        raise RegistryError(msg)

    expected_ver = str(manifest.get("version") or "")
    actual_ver = str(report.get("version") or "")
    if expected_ver and actual_ver != expected_ver:
        msg = f"插件 hello 回报版本 {actual_ver!r} 与清单版本 {expected_ver!r} 不一致"
        raise RegistryError(msg)

    permissions = {str(p) for p in as_list(manifest.get("permissions"))}
    if (
        "browser-cookies" not in permissions
        and sys.platform in ("darwin", "linux")
        and report.get("isolated") is not True
    ):
        isolation_str = report.get("isolation")
        msg = f"未声明 browser-cookies 的插件在 {sys.platform} 上须在系统沙盒下运行，实得：{isolation_str}"
        raise RegistryError(msg)
    return report


def expand_provides_claims(manifest: Mapping[str, object]) -> list[dict[str, object]]:
    """按宿主 `ClaimsContractSpec::to_claim_rules` 规则展开清单中的 `provides.claims`。"""
    provides = as_dict(manifest.get("provides"))
    claims_spec = as_dict(provides.get("claims")) if provides is not None else None
    if claims_spec is None:
        return []
    hosts = [h for h in as_list(claims_spec.get("hosts")) if isinstance(h, str) and h.strip()]
    patterns = [p for p in as_list(claims_spec.get("patterns")) if isinstance(p, str) and p.strip()]
    any_host = bool(claims_spec.get("any_host", False))
    base: dict[str, object] = {}
    if hosts:
        base["hosts"] = hosts
    if any_host:
        base["any_host"] = True
    raw_refuse = claims_spec.get("refuse")
    if isinstance(raw_refuse, str) and raw_refuse:
        base["refuse"] = raw_refuse
    if bool(claims_spec.get("ask", False)):
        base["ask"] = True
    if not patterns:
        return [base]
    return [{**base, "pattern": pat} for pat in patterns]


def read_resolved_claims(staged_dir: Path) -> list[dict[str, object]]:
    """仅读取插件清单顶层 `claims`（内联数组或指向 JSON 文件），不展开 `provides.claims`。"""
    manifest = load_manifest(staged_dir)
    raw_claims = manifest.get("claims")
    rules: list[dict[str, object]] = []
    if isinstance(raw_claims, str):
        claims_file = staged_dir / raw_claims
        raw_list = as_list(json.loads(claims_file.read_text(encoding="utf-8")))
        rules.extend(item for item in (as_dict(c) for c in raw_list) if item is not None)
    elif raw_claims is not None:
        rules.extend(item for item in (as_dict(c) for c in as_list(raw_claims)) if item is not None)
    return rules


def verify_claims_rule_count(
    manifest: Mapping[str, object],
    claims: Sequence[Mapping[str, object]],
    report: Mapping[str, object],
    *,
    channel: str,
) -> None:
    """核对清单顶层 `claims` 与 `provides.claims` 展开规则总数同 `plugin-check` 报告一致。"""
    plugin_id = str(manifest.get("id") or "")
    raw_reported = report.get("total_rules")
    if isinstance(raw_reported, bool) or not isinstance(raw_reported, int) or raw_reported < 0:
        msg = f"插件 {plugin_id} ({channel}) 的 plugin-check 报告缺少合法的 total_rules：{raw_reported!r}"
        raise RegistryError(msg)
    provides_claims = expand_provides_claims(manifest)
    expected = len(claims) + len(provides_claims)
    if expected != raw_reported:
        msg = (
            f"插件 {plugin_id} ({channel}) 的认领规则总数不一致："
            f"顶层 claims ({len(claims)}) + provides.claims ({len(provides_claims)}) "
            f"= {expected}，但 plugin-check 报告 total_rules={raw_reported}"
        )
        raise RegistryError(msg)


def _should_exclude_from_zip(rel_parts: tuple[str, ...]) -> bool:
    if not rel_parts:
        return True
    if any(part.startswith(".") or part == "__pycache__" for part in rel_parts):
        return True
    if rel_parts[0] in EXCLUDED_ZIP_TOP_DIRS:
        return True
    filename = rel_parts[-1]
    if len(rel_parts) == 1 and filename in EXCLUDED_ZIP_FILES:
        return True
    return any(filename.endswith(suffix) for suffix in EXCLUDED_ZIP_SUFFIXES)


def build_deterministic_zip_bytes(staged_dir: Path, channel: str) -> bytes:
    """将暂存目录打包为条目按路径字典序排列、时间戳与权限固定的确定性 `.zip` 字节流。"""
    entries: dict[str, bytes] = {}
    for file_path in sorted(staged_dir.rglob("*")):
        if file_path.is_symlink():
            msg = f"打包拒绝符号链接：{file_path}"
            raise RegistryError(msg)
        if not file_path.is_file():
            continue
        rel_parts = file_path.relative_to(staged_dir).parts
        if _should_exclude_from_zip(rel_parts):
            continue
        arcname = "/".join(rel_parts)
        entries[arcname] = file_path.read_bytes()

    channel_lock = staged_dir / "locks" / f"{channel}.json"
    if channel_lock.is_file():
        lock_obj = json.loads(channel_lock.read_text(encoding="utf-8"))
        entries["requirements.lock.json"] = (json.dumps(lock_obj, indent=2) + "\n").encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arcname in sorted(entries):
            info = zipfile.ZipInfo(filename=arcname, date_time=ZIP_FIXED_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = ZIP_UNIX_SYSTEM
            info.external_attr = ZIP_REGULAR_FILE_ATTR
            zf.writestr(info, entries[arcname])
    return buf.getvalue()


def _verify_unpacked_zip(
    zip_bytes: bytes,
    unpack_dir: Path,
    site_dir: Path,
    runtime: RuntimeEnv,
    outer_manifest: Mapping[str, object],
) -> None:
    shutil.rmtree(unpack_dir, ignore_errors=True)
    unpack_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r") as zf:
        for member in zf.infolist():
            name = member.filename
            parts = name.split("/")
            if name.startswith("/") or "\\" in name or any(seg in ("", ".", "..") for seg in parts):
                msg = f"构建出的 .zip 含非法路径条目：{name!r}"
                raise RegistryError(msg)
            dest = unpack_dir.joinpath(*parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(zf.read(member))
    inner_manifest = load_manifest(unpack_dir)
    if bool(as_list(outer_manifest.get("requires"))) and not (unpack_dir / "requirements.lock.json").is_file():
        msg = "有依赖插件的 .zip 根部缺少 requirements.lock.json"
        raise RegistryError(msg)
    _run_plugin_check(unpack_dir, site_dir, runtime, inner_manifest)


def fetch_optional_url_bytes(url: str) -> bytes | None:
    """读取远程 HTTPS/HTTP 资源字节；仅在 HTTP 404 时返回 `None`，其余网络或状态码错误原样上抛。"""
    if not url.startswith(("https://", "http://127.0.0.1:", "http://localhost:")):
        msg = f"不允许请求非 HTTPS 地址：{url}"
        raise RegistryError(msg)
    req = urllib.request.Request(url, headers={"User-Agent": "solen-plugins-ci/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return bytes(resp.read())
    except urllib.error.HTTPError as err:
        if err.code == HTTP_NOT_FOUND:
            return None
        msg = f"请求 {url} 失败（HTTP {err.code}）"
        raise RegistryError(msg) from err
    except OSError as err:
        msg = f"请求 {url} 网络错误：{err}"
        raise RegistryError(msg) from err


def diff_zip_packages(old_zip: bytes | None, new_zip: bytes, *, max_diff_lines: int = 80) -> list[str]:
    """比较新旧两个 `.zip` 包内的文件增删改，生成 Markdown 摘要行。"""
    new_files = _read_zip_entries(new_zip)
    if old_zip is None:
        lines = [f"- 首次上架，包内共 **{len(new_files)}** 个文件："]
        lines.extend(f"  - 新增 `{name}`（{len(data)} B）" for name, data in sorted(new_files.items()))
        return lines

    old_files = _read_zip_entries(old_zip)
    added = sorted(set(new_files) - set(old_files))
    removed = sorted(set(old_files) - set(new_files))
    modified = sorted(k for k in (set(old_files) & set(new_files)) if old_files[k] != new_files[k])
    unchanged = len(set(old_files) & set(new_files)) - len(modified)

    if not added and not removed and not modified:
        return [f"- 与上一发布版内容完全一致（{unchanged} 个文件未变）"]

    lines = [
        f"- 包内文件变动：新增 **{len(added)}**，修改 **{len(modified)}**，删除 **{len(removed)}**，未变 {unchanged}"
    ]
    lines.extend(f"  - 新增 `{name}`（{len(new_files[name])} B）" for name in added)
    lines.extend(f"  - 删除 `{name}`" for name in removed)
    for name in modified:
        old_data, new_data = old_files[name], new_files[name]
        lines.append(f"  - 修改 `{name}`（{len(old_data)} B → {len(new_data)} B）")
        lines.extend(_text_diff_snippet(name, old_data, new_data, max_lines=max_diff_lines))
    return lines


def _read_zip_entries(raw_zip: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(raw_zip), mode="r") as zf:
        return {name: zf.read(name) for name in sorted(zf.namelist())}


def _text_diff_snippet(name: str, old_data: bytes, new_data: bytes, *, max_lines: int) -> list[str]:
    try:
        old_lines = old_data.decode("utf-8").splitlines()
        new_lines = new_data.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return []
    diff = list(difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{name}", tofile=f"b/{name}", lineterm="", n=2))
    if not diff:
        return []
    truncated = len(diff) > max_lines
    shown = diff[:max_lines]
    block = ["    ```diff", *(f"    {line}" for line in shown)]
    if truncated:
        block.append(f"    ... 其余 {len(diff) - max_lines} 行已省略 ...")
    block.append("    ```")
    return block
