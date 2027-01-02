"""Solen 插件自动化安全、协议合规与权限增量审查器（`solen-plugin-review`）。

可独立运行于单个插件目录或整个 `plugins/` 仓库，并集成进 `scripts/check.sh`：
1. 核查 `plugin.json` 协议版本、`min_solen_version` 下限与 `provides` / `ops` 契约一致性；
2. 扫描拦截违规敏感/绕过策略词汇、零内置源插件中的第三方站点硬编码、可执行二进制、危险子进程/反射与不安全 XML 解析；
3. 对比基准 `index.json` / `index-v2.json` 检测高危权限增量（`browser-cookies`、`any-host`、新增认领域名）；
4. 校验 `locks/*.json` / `requirements.lock.json` 的来源与 SHA-256 完整性、三语 `*_i18n` 覆盖率及凭据脱敏。
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import unicodedata
import urllib.parse
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from registry import discover_plugin_dirs, load_previous_index
from registry_minisign import diff_plugin_permissions
from registry_pack import (
    SHA256_HEX_LEN,
    TARGET_TRIPLES,
    RegistryError,
    as_dict,
    as_list,
    channels_of,
    expand_provides_claims,
    load_manifest,
    read_resolved_claims,
    validate_manifest_compat,
    validate_plugin_source_tree,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

Severity = Literal["error", "high", "warning", "info"]

REQUIRED_LOCALES: frozenset[str] = frozenset({"zh-Hans", "zh-Hant", "en"})
ALLOWED_WHEEL_PREFIX = "https://files.pythonhosted.org/packages/"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
URL_RE = re.compile(r"https?://[A-Za-z0-9.\-:\[\]]+(?:/[^\s\"'<>)]*)?")

# 零内置站点协议插件（torrent / video）仅允许的标准规范、回环与 RFC 2606 保留域名
ZERO_SITE_ALLOWED_HOST_SUFFIXES: tuple[str, ...] = (
    ".example",
    ".example.com",
    ".example.org",
    ".example.net",
    ".invalid",
    ".test",
    ".localhost",
)
ZERO_SITE_ALLOWED_EXACT_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "::1",
        "torznab.com",
        "torznab.github.io",
        "www.newznab.com",
        "solenapp.org",
        "github.com",
    }
)

# 合规红线：通用绕过 DRM、限速破解、共享会员与影视采集站特征模式
POLICY_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "drm-or-vip-circumvention",
        re.compile(
            r"(?i)\b(?:bypass[-_ ]?drm|drm[-_ ]?bypass|widevine[-_ ]?crack|crack[-_ ]?vip|"
            r"vip[-_ ]?crack|shared[-_ ]?vip[-_ ]?account|decensor|uncensor)\b"
        ),
    ),
    (
        "cms-collector-endpoint",
        re.compile(r"(?i)/api\.php/provide/vod(?:/|\b)"),
    ),
)

SUPPRESSION_COMMENT_RE = re.compile(
    r"#\s*(?:(?:ruff|flake8)\s*:\s*noqa|noqa\b|type\s*:\s*ignore|(?:pyright|mypy)\s*:|pylint\s*:\s*disable)",
    re.IGNORECASE,
)

DANGEROUS_BUILTINS: frozenset[str] = frozenset({"eval", "exec", "compile", "__import__"})
DANGEROUS_BUILTIN_FQNS: frozenset[str] = frozenset({f"builtins.{name}" for name in DANGEROUS_BUILTINS}) | frozenset(
    {"importlib.__import__"}
)
DANGEROUS_OS_CALLS: frozenset[str] = frozenset(
    {"system", "popen", "execl", "execle", "execlp", "execv", "execve", "execvp", "spawnl", "spawnv"}
)
DANGEROUS_SUBPROCESS_CALLS: frozenset[str] = frozenset({"run", "Popen", "call", "check_call", "check_output"})
DANGEROUS_ASYNCIO_SUBPROCESS_CALLS: frozenset[str] = frozenset(
    {"asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec"}
)
UNSAFE_DESERIALIZE_MODULES: frozenset[str] = frozenset({"pickle", "_pickle", "marshal"})
UNSAFE_XML_MODULES: frozenset[str] = frozenset(
    {
        "xml.etree.ElementTree",
        "xml.etree.cElementTree",
        "xml.dom.minidom",
        "xml.dom.pulldom",
        "xml.sax",
        "xmlrpc.client",
    }
)
DANGEROUS_REFLECTIVE_IMPORT_EXACT: frozenset[str] = frozenset({"importlib", "importlib.util", "importlib.machinery"})
DANGEROUS_REFLECTIVE_IMPORT_TARGETS: frozenset[str] = (
    frozenset({"os", "posix", "nt", "subprocess", "builtins", "pty", "ctypes", "cffi"})
    | UNSAFE_DESERIALIZE_MODULES
    | UNSAFE_XML_MODULES
)

SENSITIVE_VAR_NAMES: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "secret_key",
        "secret_access_key",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "auth_token",
        "bearer_token",
        "private_key",
        "client_secret",
        "session_token",
        "cookie_value",
    }
)
SENSITIVE_ACCOUNT_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "secret_key",
        "secret_access_key",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "cookie",
        "cookies",
        "private_key",
    }
)
LOG_OR_ERROR_FUNCS: frozenset[str] = frozenset(
    {"fail", "PluginError", "AccountRequiredError", "print", "write", "debug", "info", "warning", "error", "exception"}
)
REDACTION_FUNC_PREFIXES: tuple[str, ...] = ("redact", "mask", "sanitize")
TEXT_SCAN_SUFFIXES: frozenset[str] = frozenset({".py", ".json", ".md", ".txt", ".yaml", ".yml"})
MIN_I18N_PROTOCOL = 2


@dataclass(frozen=True)
class ReviewFinding:
    """单条插件自动化审查发现。"""

    plugin_id: str
    severity: Severity
    code: str
    message: str
    path: str | None = None
    line: int | None = None


@dataclass(frozen=True)
class ReviewOptions:
    """审查器运行选项。"""

    prev_index: Mapping[str, object] | None = None
    prev_index_v2: Mapping[str, object] | None = None
    extra_denied_domains: tuple[str, ...] = ()
    extra_denied_terms: tuple[str, ...] = ()
    fail_on_high: bool = False


class _AuditCollector:
    """收集单个插件的审查发现，减少辅助函数参数个数。"""

    def __init__(self, plugin_id: str) -> None:
        self.plugin_id = plugin_id
        self.findings: list[ReviewFinding] = []

    def add(
        self,
        severity: Severity,
        code: str,
        message: str,
        *,
        path: str | None = None,
        line: int | None = None,
    ) -> None:
        self.findings.append(
            ReviewFinding(
                plugin_id=self.plugin_id,
                severity=severity,
                code=code,
                message=message,
                path=path,
                line=line,
            )
        )


def _check_i18n_entry(col: _AuditCollector, raw_i18n: object, field_name: str) -> None:
    i18n_obj = as_dict(raw_i18n)
    if i18n_obj is None:
        col.add(
            "error",
            "missing-i18n",
            f"缺少三语译文字段 {field_name}（须覆盖 zh-Hans / zh-Hant / en）",
            path="plugin.json",
        )
        return
    missing = sorted(REQUIRED_LOCALES - set(i18n_obj))
    if missing:
        col.add("error", "incomplete-i18n", f"{field_name} 缺少语言译文：{missing}", path="plugin.json")
    for lang, val in i18n_obj.items():
        if lang not in REQUIRED_LOCALES:
            col.add("error", "unknown-i18n-locale", f"{field_name} 包含不受支持的语言键：{lang!r}", path="plugin.json")
        elif not isinstance(val, str) or not val.strip() or any(unicodedata.category(ch) == "Cc" for ch in val):
            col.add("error", "invalid-i18n-value", f"{field_name}[{lang}] 不能为空或包含控制字符", path="plugin.json")


def _audit_postprocess_i18n(col: _AuditCollector, postprocess: Mapping[str, object] | None) -> None:
    for raw_act in as_list(postprocess.get("actions") if postprocess is not None else None):
        act = as_dict(raw_act)
        if act is None:
            continue
        aid = str(act.get("id") or "?")
        _check_i18n_entry(col, act.get("title_i18n"), f"provides.postprocess.actions[{aid}].title_i18n")
        for raw_param in as_list(act.get("params")):
            param = as_dict(raw_param)
            if param is not None:
                pkey = str(param.get("key") or "?")
                _check_i18n_entry(
                    col, param.get("label_i18n"), f"provides.postprocess.actions[{aid}].params[{pkey}].label_i18n"
                )


def _audit_instance_contract_i18n(col: _AuditCollector, cname: str, inst: Mapping[str, object] | None) -> None:
    if inst is None:
        return
    for raw_field in as_list(inst.get("fields")):
        f_obj = as_dict(raw_field)
        if f_obj is None:
            continue
        fkey = str(f_obj.get("key") or "?")
        _check_i18n_entry(col, f_obj.get("label_i18n"), f"provides.{cname}.instances.fields[{fkey}].label_i18n")
        for raw_opt in as_list(f_obj.get("options")):
            opt = as_dict(raw_opt)
            if opt is not None:
                oval = str(opt.get("value") or "?")
                _check_i18n_entry(
                    col,
                    opt.get("label_i18n"),
                    f"provides.{cname}.instances.fields[{fkey}].options[{oval}].label_i18n",
                )
    for raw_preset in as_list(inst.get("presets")):
        preset = as_dict(raw_preset)
        if preset is not None:
            pid = str(preset.get("id") or "?")
            _check_i18n_entry(col, preset.get("name_i18n"), f"provides.{cname}.instances.presets[{pid}].name_i18n")


def _audit_provides_i18n(col: _AuditCollector, provides: Mapping[str, object]) -> None:
    generic = as_dict(provides.get("generic"))
    for raw_item in as_list(generic.get("lists") if generic is not None else None):
        item = as_dict(raw_item)
        if item is not None:
            lid = str(item.get("id") or "?")
            _check_i18n_entry(col, item.get("title_i18n"), f"provides.generic.lists[{lid}].title_i18n")
    for cname in ("video", "torrent"):
        c_obj = as_dict(provides.get(cname))
        _audit_instance_contract_i18n(col, cname, as_dict(c_obj.get("instances")) if c_obj is not None else None)
    _audit_postprocess_i18n(col, as_dict(provides.get("postprocess")))


def _audit_manifest_i18n(col: _AuditCollector, manifest: Mapping[str, object]) -> None:
    raw_proto = manifest.get("protocol", 1)
    proto = raw_proto if isinstance(raw_proto, int) and not isinstance(raw_proto, bool) else 1
    if proto < MIN_I18N_PROTOCOL and "min_solen_version" not in manifest:
        return
    _check_i18n_entry(col, manifest.get("name_i18n"), "name_i18n")
    if "description" in manifest:
        _check_i18n_entry(col, manifest.get("description_i18n"), "description_i18n")
    for raw_setting in as_list(manifest.get("settings")):
        setting = as_dict(raw_setting)
        if setting is not None:
            skey = str(setting.get("key") or "?")
            _check_i18n_entry(col, setting.get("title_i18n"), f"settings[{skey}].title_i18n")
    _audit_provides_i18n(col, as_dict(manifest.get("provides")) or {})


def _is_trusted_wheel_url(url: str, filename: str) -> bool:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != "files.pythonhosted.org":
        return False
    if parsed.query or parsed.fragment or ".." in parsed.path.split("/"):
        return False
    return parsed.path.startswith("/packages/") and (not filename or parsed.path.endswith(f"/{filename}"))


def _audit_single_wheel_entry(col: _AuditCollector, entry: Mapping[str, object], loc: str, rel_path: str) -> None:
    filename = str(entry.get("filename") or "")
    url = str(entry.get("url") or "")
    sha256 = str(entry.get("sha256") or "")
    size = entry.get("size")
    if not filename.endswith(".whl") or "/" in filename or "\\" in filename:
        col.add("error", "lock-non-wheel", f"{loc} 仅允许纯文件名预编译 .whl，收到 {filename!r}", path=rel_path)
    if not _is_trusted_wheel_url(url, filename):
        col.add(
            "error",
            "lock-untrusted-source",
            f"{loc} 下载地址不在官方 PyPI 白名单前缀（{ALLOWED_WHEEL_PREFIX}）或文件名不匹配：{url!r}",
            path=rel_path,
        )
    if len(sha256) != SHA256_HEX_LEN or not HEX64_RE.fullmatch(sha256):
        col.add(
            "error", "lock-invalid-sha256", f"{loc} 缺少有效的 64 位小写 SHA-256 摘要（收到 {sha256!r}）", path=rel_path
        )
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        col.add("error", "lock-invalid-size", f"{loc} 缺少有效的正整数 size 字段", path=rel_path)


def _audit_lockfile_doc(col: _AuditCollector, plugin_dir: Path, lock_file: Path) -> None:
    rel = lock_file.relative_to(plugin_dir).as_posix()
    try:
        doc = as_dict(json.loads(lock_file.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as err:
        col.add("error", "corrupt-lockfile", f"锁包文件无法解析：{err}", path=rel)
        return
    if doc is None:
        col.add("error", "corrupt-lockfile", "锁包顶层须为 JSON 对象", path=rel)
        return
    total_entries = 0
    for bucket in ("any", *TARGET_TRIPLES):
        for idx, raw_entry in enumerate(as_list(doc.get(bucket))):
            total_entries += 1
            entry = as_dict(raw_entry)
            if entry is None:
                col.add("error", "invalid-lock-entry", f"{bucket}[{idx}] 须为对象", path=rel)
                continue
            _audit_single_wheel_entry(col, entry, f"{bucket}[{idx}]", rel)
    if total_entries == 0:
        col.add("error", "lock-empty", "声明了 requires 但锁定文件未包含任何 wheel 条目", path=rel)


def _audit_lockfiles(col: _AuditCollector, plugin_dir: Path, manifest: Mapping[str, object]) -> None:
    requires = [str(r) for r in as_list(manifest.get("requires")) if isinstance(r, str) and r.strip()]
    locks_dir = plugin_dir / "locks"
    root_lock = plugin_dir / "requirements.lock.json"

    if not requires:
        if locks_dir.exists() and any(locks_dir.glob("*.json")):
            col.add("error", "unexpected-lockfile", "清单未声明 requires，不应携带 locks/*.json 锁定文件", path="locks")
        if root_lock.exists():
            col.add(
                "error",
                "unexpected-lockfile",
                "清单未声明 requires，不应携带 requirements.lock.json",
                path="requirements.lock.json",
            )
        return

    if root_lock.exists():
        col.add(
            "error",
            "unexpected-root-lockfile",
            "源码目录应按渠道存放 locks/<channel>.json，不应直接提交根目录 requirements.lock.json",
            path="requirements.lock.json",
        )
    for ch_name in channels_of(manifest):
        ch_lock = locks_dir / f"{ch_name}.json"
        if not ch_lock.is_file():
            col.add(
                "error",
                "missing-lockfile",
                f"声明了 requires，但缺少渠道锁定文件 locks/{ch_name}.json",
                path=f"locks/{ch_name}.json",
            )
            continue
        _audit_lockfile_doc(col, plugin_dir, ch_lock)


def _merge_effective_claims(claims: Sequence[object], provides: Mapping[str, object] | None) -> list[object]:
    if not provides:
        return list(claims)
    return [*claims, *expand_provides_claims({"provides": provides})]


def _prev_scope_from_indexes(
    prev_index: Mapping[str, object] | None,
    prev_index_v2: Mapping[str, object] | None,
    plugin_id: str,
    channel: str,
) -> tuple[list[str], list[object]] | None:
    if prev_index_v2 is not None:
        for item in as_list(prev_index_v2.get("plugins")):
            p_obj = as_dict(item)
            if p_obj is not None and p_obj.get("id") == plugin_id:
                rels = [
                    r for r in (as_dict(x) for x in as_list((as_dict(p_obj.get("channels")) or {}).get(channel))) if r
                ]
                if rels:
                    latest = rels[0]
                    perms = [str(p) for p in as_list(latest.get("permissions")) if isinstance(p, str)]
                    claims = _merge_effective_claims(as_list(latest.get("claims")), as_dict(latest.get("provides")))
                    return perms, claims
    if prev_index is not None:
        for item in as_list(prev_index.get("plugins")):
            p_obj = as_dict(item)
            if p_obj is not None and p_obj.get("id") == plugin_id:
                perms = [str(p) for p in as_list(p_obj.get("permissions")) if isinstance(p, str)]
                return perms, as_list(p_obj.get("claims"))
    return None


def _safe_source_claims(
    col: _AuditCollector,
    plugin_dir: Path,
    manifest: Mapping[str, object],
) -> list[dict[str, object]]:
    raw_claims = manifest.get("claims")
    if isinstance(raw_claims, str) and not (plugin_dir / raw_claims).is_file():
        if manifest.get("build"):
            col.add(
                "info",
                "build-generated-claims-deferred",
                f"认领规则文件 {raw_claims} 由构建脚本生成，源码静态检查阶段跳过增量比对（由 registry verify 复核）",
                path="plugin.json",
            )
        else:
            col.add("error", "missing-claims-file", f"清单声明的认领文件不存在：{raw_claims}", path="plugin.json")
        return []
    return read_resolved_claims(plugin_dir)


def _audit_permission_delta(
    col: _AuditCollector,
    plugin_dir: Path,
    manifest: Mapping[str, object],
    opts: ReviewOptions,
) -> None:
    perms = [str(p) for p in as_list(manifest.get("permissions")) if isinstance(p, str)]
    provides = as_dict(manifest.get("provides")) or {}
    claims = _merge_effective_claims(_safe_source_claims(col, plugin_dir, manifest), provides)

    if opts.prev_index is not None or opts.prev_index_v2 is not None:
        for ch_name in channels_of(manifest):
            prev_scope = _prev_scope_from_indexes(opts.prev_index, opts.prev_index_v2, col.plugin_id, ch_name)
            if prev_scope is None:
                if perms:
                    col.add(
                        "high",
                        "permission-escalation",
                        f"首次上架渠道 {ch_name} 申请高危权限：{perms}，需安全审查人工确认",
                        path="plugin.json",
                    )
                continue
            delta = diff_plugin_permissions(prev_scope[0], perms, prev_scope[1], claims)
            if delta.requires_confirmation:
                details: list[str] = []
                if delta.added_permissions:
                    details.append(f"新增权限={list(delta.added_permissions)}")
                if delta.escalated_any_host:
                    details.append("新增 any_host=true")
                if delta.added_hosts:
                    details.append(f"新增认领域名={list(delta.added_hosts)}")
                col.add(
                    "high",
                    "permission-escalation",
                    f"渠道 {ch_name} 相对基线存在高危权限增量（{'；'.join(details)}）",
                    path="plugin.json",
                )
        return

    if perms:
        col.add(
            "info",
            "elevated-permission-declared",
            f"插件声明了高权限项 {perms}（升级审阅时请传入 --prev-index-v2 对比权限增量）",
            path="plugin.json",
        )


def _normalize_url_hostname(raw_url: str) -> str:
    try:
        host = urllib.parse.urlsplit(raw_url).hostname or ""
    except ValueError:
        return ""
    return host.strip().lower().strip("[]").rstrip(".")


def _collect_preset_allowed_hosts(provides: Mapping[str, object]) -> frozenset[str]:
    """收集显式声明的非空 `instances.presets[].fields` 中所有 URL 的 `hostname` 白名单。"""
    hosts: set[str] = set()
    for cname in ("video", "torrent"):
        c_obj = as_dict(provides.get(cname))
        inst = as_dict(c_obj.get("instances")) if c_obj is not None else None
        presets = as_list(inst.get("presets")) if inst is not None else []
        if not presets:
            continue
        for raw_preset in presets:
            p_obj = as_dict(raw_preset)
            p_fields = as_dict(p_obj.get("fields")) if p_obj is not None else None
            if p_fields is None:
                continue
            for raw_val in p_fields.values():
                if not isinstance(raw_val, str):
                    continue
                for match in URL_RE.finditer(raw_val):
                    if host := _normalize_url_hostname(match.group(0)):
                        hosts.add(host)
    return frozenset(hosts)


def _is_allowed_zero_site_host(host: str, preset_hosts: frozenset[str] = frozenset()) -> bool:
    lower = host.strip().lower().strip("[]").rstrip(".")
    if not lower or lower in ZERO_SITE_ALLOWED_EXACT_HOSTS or lower in preset_hosts:
        return True
    return any(lower.endswith(suffix) for suffix in ZERO_SITE_ALLOWED_HOST_SUFFIXES)


def _audit_zero_site_urls(
    col: _AuditCollector,
    line: str,
    rel: str,
    lineno: int,
    preset_hosts: frozenset[str],
) -> None:
    for match in URL_RE.finditer(line):
        host = _normalize_url_hostname(match.group(0))
        if host and not _is_allowed_zero_site_host(host, preset_hosts):
            col.add(
                "error",
                "zero-site-hardcoded-domain",
                f"零内置源连接器禁止硬编码第三方站点域名：{host}",
                path=rel,
                line=lineno,
            )


def _audit_line_compliance(
    col: _AuditCollector,
    line: str,
    loc: tuple[str, int, bool],
    opts: ReviewOptions,
    *,
    zero_site_hosts: frozenset[str] | None,
) -> None:
    rel, lineno, is_py = loc
    if is_py and SUPPRESSION_COMMENT_RE.search(line):
        col.add("error", "suppression-comment", "禁止使用静态检查抑制注释", path=rel, line=lineno)
    for code, pat in POLICY_FORBIDDEN_PATTERNS:
        if pat.search(line):
            col.add("error", f"policy-{code}", f"命中合规红线规则（{code}）", path=rel, line=lineno)
    lower_line = line.lower()
    for raw_term in opts.extra_denied_terms:
        if (term := raw_term.strip()) and term.lower() in lower_line:
            col.add("error", "denied-term", f"命中拒绝词汇规则（长度 {len(term)}）", path=rel, line=lineno)
    for raw_domain in opts.extra_denied_domains:
        if (dom := raw_domain.strip().lower()) and dom in lower_line:
            col.add("error", "denied-domain", f"命中禁用站点域名规则：{dom}", path=rel, line=lineno)
    if zero_site_hosts is not None:
        _audit_zero_site_urls(col, line, rel, lineno, zero_site_hosts)


def _audit_text_compliance(
    col: _AuditCollector,
    plugin_dir: Path,
    manifest: Mapping[str, object],
    opts: ReviewOptions,
) -> None:
    provides = as_dict(manifest.get("provides")) or {}
    is_zero_site = "torrent" in provides or "video" in provides
    zero_site_hosts = _collect_preset_allowed_hosts(provides) if is_zero_site else None

    for file_path in sorted(plugin_dir.rglob("*")):
        if not file_path.is_file() or file_path.suffix.lower() not in TEXT_SCAN_SUFFIXES:
            continue
        rel = file_path.relative_to(plugin_dir).as_posix()
        if rel.startswith(("locks/", "__pycache__/")):
            continue
        try:
            text = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        is_py = file_path.suffix.lower() == ".py"
        for lineno, line in enumerate(text.splitlines(), start=1):
            _audit_line_compliance(col, line, (rel, lineno, is_py), opts, zero_site_hosts=zero_site_hosts)


def _call_name(node: ast.Call) -> tuple[str, str]:
    """返回 `(限定调用名, 末尾函数名)`。"""
    func = node.func
    if isinstance(func, ast.Name):
        return func.id, func.id
    if isinstance(func, ast.Attribute):
        parts: list[str] = [func.attr]
        cur = func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        parts.reverse()
        return ".".join(parts), func.attr
    return "", ""


def _expr_contains_unredacted_secret(node: ast.AST) -> str | None:
    """检测表达式中是否直接引用敏感变量名（经 `redact*` / `mask*` / `sanitize*` 包裹的除外）。"""
    if isinstance(node, ast.Call):
        _, short = _call_name(node)
        if short.lower().startswith(REDACTION_FUNC_PREFIXES):
            return None
        children: list[ast.AST] = [*node.args, *(kw.value for kw in node.keywords)]
        return next((hit for ch in children if (hit := _expr_contains_unredacted_secret(ch)) is not None), None)
    if isinstance(node, ast.Name):
        return node.id if node.id.lower() in SENSITIVE_VAR_NAMES else None
    if isinstance(node, ast.Attribute):
        if node.attr.lower() in SENSITIVE_VAR_NAMES:
            return node.attr
        return _expr_contains_unredacted_secret(node.value)
    return next(
        (hit for ch in ast.iter_child_nodes(node) if (hit := _expr_contains_unredacted_secret(ch)) is not None),
        None,
    )


def _check_dict_for_account_secrets(node: ast.Dict) -> str | None:
    for k_node, v_node in zip(node.keys, node.values, strict=True):
        if not isinstance(k_node, ast.Constant) or k_node.value != "account" or not isinstance(v_node, ast.Dict):
            continue
        for ak in v_node.keys:
            if (
                isinstance(ak, ast.Constant)
                and isinstance(ak.value, str)
                and ak.value.lower() in SENSITIVE_ACCOUNT_KEYS
            ):
                return ak.value
    return None


def _check_imported_module(
    col: _AuditCollector,
    mod_name: str,
    rel: str,
    lineno: int,
    *,
    has_requires: bool,
) -> None:
    if mod_name in UNSAFE_DESERIALIZE_MODULES:
        col.add("error", "unsafe-deserialization", f"禁止导入不安全反序列化模块：{mod_name}", path=rel, line=lineno)
    elif mod_name in UNSAFE_XML_MODULES:
        col.add(
            "error",
            "unsafe-xml-parser",
            f"禁止使用未防 XXE 的 XML 模块 {mod_name}，请改用 xml.parsers.expat 并显式拒绝 DOCTYPE/ENTITY",
            path=rel,
            line=lineno,
        )
    elif mod_name in {"ctypes", "cffi"} and not has_requires:
        col.add("error", "unsafe-ffi", f"无原生锁包依赖的插件禁止导入 {mod_name}", path=rel, line=lineno)


def _audit_ast_imports(col: _AuditCollector, tree: ast.AST, rel: str, *, has_requires: bool) -> dict[str, str]:
    """审查导入语句并构建 `本地别名 -> 规范全限定名` 映射表以防范别名绕过。"""
    alias_map: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _check_imported_module(col, alias.name, rel, node.lineno, has_requires=has_requires)
                local_name = alias.asname or alias.name.split(".", 1)[0]
                alias_map[local_name] = alias.name if alias.asname else local_name
        elif isinstance(node, ast.ImportFrom) and node.module:
            _check_imported_module(col, node.module, rel, node.lineno, has_requires=has_requires)
            for alias in node.names:
                if alias.name == "*":
                    continue
                full_target = f"{node.module}.{alias.name}"
                _check_imported_module(col, full_target, rel, node.lineno, has_requires=has_requires)
                alias_map[alias.asname or alias.name] = full_target
    return alias_map


def _resolve_call_fqn(qual: str, alias_map: Mapping[str, str]) -> str:
    if not qual:
        return ""
    head, *rest = qual.split(".")
    mapped = alias_map.get(head)
    if mapped is None:
        return qual
    return ".".join([mapped, *rest])


def _check_subprocess_call(
    col: _AuditCollector,
    node: ast.Call,
    fqn: str,
    rel: str,
    *,
    flags: tuple[bool, bool],
) -> None:
    is_build_script, has_quickjs_runtime = flags
    shell_true = any(
        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords
    )
    if shell_true or fqn == "asyncio.create_subprocess_shell":
        col.add("error", "subprocess-shell-true", f"严禁以 shell 模式执行外部命令：{fqn}()", path=rel, line=node.lineno)
    elif not is_build_script and not has_quickjs_runtime:
        col.add(
            "error",
            "dangerous-subprocess",
            f"运行期插件脚本禁止拉起外部子进程：{fqn}()",
            path=rel,
            line=node.lineno,
        )


def _check_importlib_call(col: _AuditCollector, node: ast.Call, rel: str) -> None:
    if not node.args or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
        col.add(
            "error",
            "dangerous-builtin",
            "禁止以动态非常量参数调用 importlib.import_module()",
            path=rel,
            line=node.lineno,
        )
        return
    target = node.args[0].value.strip()
    top = target.split(".", 1)[0]
    if (
        target in DANGEROUS_REFLECTIVE_IMPORT_EXACT
        or target in DANGEROUS_REFLECTIVE_IMPORT_TARGETS
        or top in DANGEROUS_REFLECTIVE_IMPORT_TARGETS
    ):
        col.add(
            "error",
            "dangerous-builtin",
            f"禁止通过 importlib.import_module() 反射导入敏感模块：{target!r}",
            path=rel,
            line=node.lineno,
        )


def _audit_single_call(
    col: _AuditCollector,
    node: ast.Call,
    rel: str,
    alias_map: Mapping[str, str],
    *,
    flags: tuple[bool, bool],
) -> None:
    qual, short = _call_name(node)
    fqn = _resolve_call_fqn(qual, alias_map)
    if fqn == "importlib.import_module":
        _check_importlib_call(col, node, rel)
        return
    if (short in DANGEROUS_BUILTINS and qual == short) or fqn in DANGEROUS_BUILTIN_FQNS:
        col.add("error", "dangerous-builtin", f"禁止调用动态执行/反射函数：{fqn}()", path=rel, line=node.lineno)
        return
    if fqn.startswith("os.") and fqn.rsplit(".", 1)[-1] in DANGEROUS_OS_CALLS:
        col.add("error", "dangerous-os-exec", f"禁止直接执行系统命令：{fqn}()", path=rel, line=node.lineno)
        return
    if (
        fqn.startswith("subprocess.") and fqn.rsplit(".", 1)[-1] in DANGEROUS_SUBPROCESS_CALLS
    ) or fqn in DANGEROUS_ASYNCIO_SUBPROCESS_CALLS:
        _check_subprocess_call(col, node, fqn, rel, flags=flags)
        return
    if short in LOG_OR_ERROR_FUNCS:
        for arg in [*node.args, *(kw.value for kw in node.keywords)]:
            leaked = _expr_contains_unredacted_secret(arg)
            if leaked is not None:
                col.add(
                    "error",
                    "unredacted-secret-leak",
                    f"在 {qual}() 输出中检测到未经脱敏的敏感变量 {leaked!r}",
                    path=rel,
                    line=node.lineno,
                )
                break


def _audit_ast_calls(
    col: _AuditCollector,
    tree: ast.AST,
    rel: str,
    alias_map: Mapping[str, str],
    *,
    flags: tuple[bool, bool],
) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict):
            leaked_key = _check_dict_for_account_secrets(node.value)
            if leaked_key is not None:
                col.add(
                    "error",
                    "secret-in-account-return",
                    f"返回的 account 元数据包含敏感字段 {leaked_key!r}，禁止将凭据暴露给宿主",
                    path=rel,
                    line=node.lineno,
                )
        elif isinstance(node, ast.Call):
            _audit_single_call(col, node, rel, alias_map, flags=flags)


def _audit_python_ast(col: _AuditCollector, plugin_dir: Path, manifest: Mapping[str, object]) -> None:
    build_rel = str(manifest.get("build") or "").strip()
    runtimes = {str(r) for r in as_list(manifest.get("runtimes")) if isinstance(r, str)}
    has_quickjs = "quickjs" in runtimes
    has_requires = bool(as_list(manifest.get("requires")))

    for py_file in sorted(plugin_dir.rglob("*.py")):
        rel = py_file.relative_to(plugin_dir).as_posix()
        if rel.startswith(("tests/", "__pycache__/")):
            continue
        try:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=rel)
        except (OSError, SyntaxError, UnicodeDecodeError) as err:
            col.add("error", "python-syntax-error", f"Python 语法解析失败：{err}", path=rel)
            continue
        alias_map = _audit_ast_imports(col, tree, rel, has_requires=has_requires)
        _audit_ast_calls(col, tree, rel, alias_map, flags=(bool(build_rel) and rel == build_rel, has_quickjs))


def review_plugin_dir(plugin_dir: Path, opts: ReviewOptions | None = None) -> list[ReviewFinding]:
    """对单个插件目录执行全套协议、安全、合规、锁包与脱敏审查。"""
    active_opts = opts or ReviewOptions()
    col = _AuditCollector(plugin_dir.name)

    try:
        manifest = validate_plugin_source_tree(plugin_dir)
        validate_manifest_compat(manifest)
    except RegistryError as err:
        col.add("error", "manifest-or-tree-invalid", str(err), path="plugin.json")
        try:
            manifest = load_manifest(plugin_dir)
        except (RegistryError, OSError, json.JSONDecodeError):
            return col.findings

    col.plugin_id = str(manifest.get("id") or plugin_dir.name)
    _audit_manifest_i18n(col, manifest)
    _audit_lockfiles(col, plugin_dir, manifest)
    _audit_permission_delta(col, plugin_dir, manifest, active_opts)
    _audit_text_compliance(col, plugin_dir, manifest, active_opts)
    _audit_python_ast(col, plugin_dir, manifest)
    return col.findings


def review_repository(repo_dir: Path, opts: ReviewOptions | None = None) -> list[ReviewFinding]:
    """审查 `plugins/*/` 下全部正式上架插件。"""
    all_findings: list[ReviewFinding] = []
    for pdir in discover_plugin_dirs(repo_dir):
        all_findings.extend(review_plugin_dir(pdir, opts))
    return all_findings


def has_blocking_findings(findings: Sequence[ReviewFinding], *, fail_on_high: bool = False) -> bool:
    """判断审查结论中是否存在阻断合入的问题。"""
    blocking = {"error", "high"} if fail_on_high else {"error"}
    return any(item.severity in blocking for item in findings)


def _format_text_report(findings: Sequence[ReviewFinding], target_count: int) -> str:
    if not findings:
        return f"[通过] 共审查 {target_count} 个插件，0 条违规或告警。\n"
    lines: list[str] = []
    for item in findings:
        loc = f" ({item.path}:{item.line})" if item.path and item.line else (f" ({item.path})" if item.path else "")
        lines.append(f"[{item.severity.upper()}] {item.plugin_id}{loc} [{item.code}]: {item.message}")
    err_n = sum(1 for f in findings if f.severity == "error")
    high_n = sum(1 for f in findings if f.severity == "high")
    lines.append(f"--- 汇总：审查 {target_count} 个插件，error={err_n}, high={high_n}, total={len(findings)} ---")
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    """命令行入口：支持审查整个仓库或指定插件目录。"""
    parser = argparse.ArgumentParser(prog="plugin_review.py", description="Solen 插件自动化安全与合规审查工具")
    parser.add_argument("targets", nargs="*", help="待审查插件目录路径（留空则审查 --repo-dir/plugins/*）")
    parser.add_argument("--repo-dir", default=".", help="插件仓库根目录")
    parser.add_argument("--prev-index-file", default=None, help="基准 index.json 文件路径")
    parser.add_argument("--prev-index-v2-file", default=None, help="基准 index-v2.json 文件路径")
    parser.add_argument("--denied-domain", action="append", default=[], help="追加拒绝的第三方域名（可多次指定）")
    parser.add_argument("--denied-term", action="append", default=[], help="追加拒绝的敏感关键词（可多次指定）")
    parser.add_argument("--fail-on-high", action="store_true", help="将 high 级高危权限增量也视为非零退出")
    parser.add_argument("--json", action="store_true", dest="as_json", help="以 JSON 格式输出审查报告")

    args = parser.parse_args(list(argv) if argv is not None else None)
    prev_v1 = load_previous_index(prev_index_file=Path(args.prev_index_file) if args.prev_index_file else None)
    prev_v2 = load_previous_index(prev_index_file=Path(args.prev_index_v2_file) if args.prev_index_v2_file else None)
    opts = ReviewOptions(
        prev_index=prev_v1,
        prev_index_v2=prev_v2,
        extra_denied_domains=tuple(args.denied_domain),
        extra_denied_terms=tuple(args.denied_term),
        fail_on_high=bool(args.fail_on_high),
    )

    if args.targets:
        dirs = [Path(t).resolve() for t in args.targets]
    else:
        dirs = discover_plugin_dirs(Path(args.repo_dir).resolve())

    findings: list[ReviewFinding] = []
    for pdir in dirs:
        findings.extend(review_plugin_dir(pdir, opts))

    if args.as_json:
        payload = {
            "reviewed_plugins": [d.name for d in dirs],
            "blocking": has_blocking_findings(findings, fail_on_high=opts.fail_on_high),
            "findings": [asdict(f) for f in findings],
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(_format_text_report(findings, len(dirs)))

    return 1 if has_blocking_findings(findings, fail_on_high=opts.fail_on_high) else 0


if __name__ == "__main__":
    raise SystemExit(main())
