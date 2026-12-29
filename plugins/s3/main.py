"""Solen 官方 S3 标准对象存储只读连接器（协议第 3 版 `provides.storage`）。"""

from __future__ import annotations

import contextlib
import hashlib
import json
import mimetypes
import os
import secrets
import threading
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NoReturn

import solen_plugin
from s3_http import (
    HTTP_FORBIDDEN,
    HTTP_NOT_FOUND,
    HTTP_OK,
    HTTP_TOO_MANY_REQUESTS,
    HTTP_UNAUTHORIZED,
    HttpRequest,
    S3Transport,
    StdS3Transport,
    has_control_char,
    redact_secrets,
)
from s3_sigv4 import (
    DEFAULT_PRESIGN_EXPIRES,
    VALID_ADDRESS_STYLES,
    AddressStyle,
    S3EndpointConfig,
    presign_get_url,
    sign_headers,
)
from s3_views import LoginFormValues, i18n, render_login_view, single_line
from s3_xml import ListObjectsPage, S3ObjectEntry, parse_list_objects_v2, parse_s3_error

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

PLUGIN_ID = "s3"
MANIFEST_PATH = Path(__file__).resolve().parent / "plugin.json"
USER_AGENT = "Solen-S3-Plugin/0.1.0"
DEFAULT_STORAGE_ROOT = "root"
LIST_PAGE_SIZE = 100
MAX_CURSOR_BYTES = 256
MAX_CACHED_CURSORS = 512


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_dict(value: object) -> dict[str, object]:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else {}


def _fail_account(
    message: str,
    *,
    reason: Literal["missing", "expired", "forbidden"],
    account_id: str | None = None,
) -> NoReturn:
    raise solen_plugin.AccountRequiredError(message, reason=reason, account_id=account_id)


def normalize_endpoint_url(raw_url: str) -> str:
    """规范化 S3 Endpoint URL，拒绝内嵌凭据、非法协议与上级路径段。"""
    trimmed = raw_url.strip()
    if not trimmed or has_control_char(trimmed):
        solen_plugin.fail("other", "Endpoint URL 为空或包含非法字符")
    parsed = urllib.parse.urlsplit(trimmed)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("other", "请填写以 http:// 或 https:// 开头的有效 S3 Endpoint URL")
    if parsed.username or parsed.password:
        solen_plugin.fail("other", "请勿在 Endpoint URL 中拼接密钥，请在对应字段填写")
    try:
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("other", "Endpoint URL 端口无效", cause=err)
    default_port = 443 if scheme == "https" else 80
    host_wire = f"[{host}]" if ":" in host else host
    netloc = host_wire if (port is None or port == default_port) else f"{host_wire}:{port}"
    raw_segs = (parsed.path or "").split("/")
    if any(seg == ".." for seg in raw_segs):
        solen_plugin.fail("other", "Endpoint URL 路径不允许包含 '..'")
    clean_segs = [seg for seg in raw_segs if seg and seg != "."]
    path = ("/" + "/".join(clean_segs)) if clean_segs else ""
    return f"{scheme}://{netloc}{path}"


def normalize_bucket(raw_bucket: str) -> str:
    """校验并返回规范化 S3 桶名称。"""
    bucket = raw_bucket.strip()
    if not bucket or has_control_char(bucket) or "/" in bucket or "\\" in bucket or ".." in bucket:
        solen_plugin.fail("other", "Bucket 名称为空或包含非法字符")
    return bucket


def normalize_region(raw_region: str) -> str:
    """校验并返回 S3 区域标识（允许 Cloudflare R2 的 `auto`）。"""
    region = raw_region.strip()
    if not region or has_control_char(region) or any(ch.isspace() for ch in region) or "/" in region:
        solen_plugin.fail("other", "Region 不能为空且不能包含空格或斜杠")
    return region


def normalize_prefix(raw_prefix: str) -> str:
    """规范化可选根目录前缀（去除首尾 `/` 且禁止 `..`）。"""
    cleaned = raw_prefix.strip().strip("/")
    if not cleaned:
        return ""
    if has_control_char(cleaned):
        solen_plugin.fail("other", "根目录前缀包含非法控制字符")
    segs = [seg for seg in cleaned.split("/") if seg]
    if any(seg in {".", ".."} for seg in segs):
        solen_plugin.fail("other", "根目录前缀不允许包含 '.' 或 '..'")
    return "/".join(segs)


def normalize_address_style(raw_style: str) -> AddressStyle:
    """校验寻址风格取值。"""
    style = raw_style.strip().lower() or "auto"
    if style not in VALID_ADDRESS_STYLES:
        solen_plugin.fail("other", f"不支持的 S3 寻址风格：{raw_style!r}")
    if style == "virtual-hosted":
        return "virtual-hosted"
    if style == "path-style":
        return "path-style"
    return "auto"


@dataclass(frozen=True)
class S3AccountConfig:
    """保存在本账号隔离目录 `account.json` 中的 S3 连接凭据配置。"""

    account_id: str
    display_name: str
    endpoint: S3EndpointConfig

    @property
    def secrets(self) -> tuple[str, ...]:
        """需要从所有日志与错误中脱敏的密钥集合。"""
        return (self.endpoint.secret_access_key,) if self.endpoint.secret_access_key else ()

    def to_public_account(self) -> dict[str, object]:
        """返回给宿主的零凭据账号元数据（绝不含 Secret Access Key）。"""
        parsed = urllib.parse.urlsplit(self.endpoint.endpoint_url)
        host_label = parsed.netloc
        prefix_suffix = f"/{self.endpoint.root_prefix}" if self.endpoint.root_prefix else ""
        handle = f"s3://{self.endpoint.bucket}{prefix_suffix} ({host_label})"
        return {
            "id": self.account_id,
            "name": single_line(self.display_name or self.endpoint.bucket, 128),
            "handle": single_line(handle, 128),
        }


def _account_file(data_dir: str) -> Path:
    return Path(data_dir) / "account.json"


def _save_account_config(data_dir: str, cfg: S3AccountConfig) -> None:
    target = _account_file(data_dir)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(6)}.tmp")
    ep = cfg.endpoint
    payload = json.dumps(
        {
            "account_id": cfg.account_id,
            "display_name": cfg.display_name,
            "endpoint_url": ep.endpoint_url,
            "region": ep.region,
            "bucket": ep.bucket,
            "access_key_id": ep.access_key_id,
            "secret_access_key": ep.secret_access_key,
            "address_style": ep.address_style,
            "root_prefix": ep.root_prefix,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            wf = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        with wf:
            wf.write(payload)
            wf.flush()
            os.fsync(wf.fileno())
        tmp.replace(target)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _load_account_config(data_dir: str, expected_account_id: str | None) -> S3AccountConfig | None:
    path = _account_file(data_dir)
    if not path.is_file():
        return None
    try:
        raw = _as_dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as err:
        solen_plugin.fail("other", f"读取 S3 账号配置失败：{err}", cause=err)
    acc_id = _as_str(raw.get("account_id")).strip()
    endpoint_url = _as_str(raw.get("endpoint_url")).strip()
    bucket = _as_str(raw.get("bucket")).strip()
    access_key = _as_str(raw.get("access_key_id")).strip()
    secret_key = _as_str(raw.get("secret_access_key"))
    if not acc_id or not endpoint_url or not bucket or not access_key or not secret_key:
        return None
    if expected_account_id and acc_id != expected_account_id:
        solen_plugin.fail("changed", "S3 账号标识与本地槽位不一致，请重新连接")
    return S3AccountConfig(
        account_id=acc_id,
        display_name=_as_str(raw.get("display_name")) or bucket,
        endpoint=S3EndpointConfig(
            endpoint_url=endpoint_url,
            region=_as_str(raw.get("region")).strip() or "us-east-1",
            bucket=bucket,
            access_key_id=access_key,
            secret_access_key=secret_key,
            address_style=normalize_address_style(_as_str(raw.get("address_style")) or "auto"),
            root_prefix=normalize_prefix(_as_str(raw.get("root_prefix"))),
        ),
    )


def _join_s3_prefix(root_prefix: str, rel_path: str, *, trailing_slash: bool) -> str:
    clean_rel = rel_path.strip("/")
    if clean_rel:
        segs = clean_rel.split("/")
        if any(not seg or seg in {".", ".."} or has_control_char(seg) for seg in segs):
            solen_plugin.fail("other", "S3 路径包含非法段或控制字符")
    parts = [p for p in (root_prefix.strip("/"), clean_rel) if p]
    joined = "/".join(parts)
    if not joined:
        return ""
    return f"{joined}/" if trailing_slash else joined


def _relative_from_root(full_key: str, root_prefix: str) -> str:
    clean_root = root_prefix.strip("/")
    if clean_root and full_key.startswith(clean_root + "/"):
        return full_key[len(clean_root) + 1 :]
    return full_key.lstrip("/")


def _guess_mime(filename: str) -> str:
    mime, _ = mimetypes.guess_type(filename)
    return mime or ""


def _s3_entry_to_storage_entry(entry: S3ObjectEntry, root_prefix: str) -> dict[str, object]:
    rel_path = _relative_from_root(entry.key, root_prefix)
    out: dict[str, object] = {
        "name": single_line(entry.name, 256),
        "path": rel_path,
        "dir": entry.is_dir,
    }
    if not entry.is_dir:
        if entry.size is not None and entry.size >= 0:
            out["size"] = entry.size
        mime = _guess_mime(entry.name)
        if mime:
            out["mime"] = mime
    if entry.last_modified:
        out["mtime"] = single_line(entry.last_modified, 64)
    return out


def _fail_s3_http(status: int, body: bytes, cfg: S3AccountConfig) -> NoReturn:
    code, err_msg = parse_s3_error(body)
    safe_msg = redact_secrets(err_msg, cfg.secrets)
    detail = f"{code}: {safe_msg}" if code and safe_msg else (code or f"HTTP {status}")
    if status == HTTP_UNAUTHORIZED or code in {"InvalidAccessKeyId", "SignatureDoesNotMatch", "ExpiredToken"}:
        _fail_account(f"S3 认证失败（{detail}），请检查密钥与 Region 设置", reason="expired", account_id=cfg.account_id)
    if status == HTTP_FORBIDDEN or code == "AccessDenied":
        _fail_account(f"当前 S3 密钥无权读取该存储桶（{detail}）", reason="forbidden", account_id=cfg.account_id)
    if status == HTTP_TOO_MANY_REQUESTS or code == "SlowDown":
        solen_plugin.fail("rate_limited", "S3 请求过于频繁，请稍后重试")
    if status == HTTP_NOT_FOUND or code in {"NoSuchBucket", "NoSuchKey"}:
        solen_plugin.fail("unavailable", f"S3 存储桶或对象不存在（{detail}）")
    solen_plugin.fail("network", f"S3 存储端点返回异常（HTTP {status}，{detail}）")


@dataclass
class _LoginFlow:
    lock: threading.Lock = field(default_factory=threading.Lock)
    rev: int = 1


class S3Service:
    """S3 标准对象存储只读服务（协议第 3 版 `provides.storage`）。"""

    def __init__(self, transport_factory: Callable[[], S3Transport] = StdS3Transport) -> None:
        """注入可替换的只读 HTTP 传输层工厂。"""
        self._transport = transport_factory()
        self._lock = threading.Lock()
        self._login_flows: dict[str, _LoginFlow] = {}
        self._cursor_tokens: dict[str, str] = {}

    def _require_account(self, ctx: solen_plugin.Context) -> S3AccountConfig:
        if not ctx.account_id:
            _fail_account("请先连接 S3 对象存储桶", reason="missing")
        cfg = _load_account_config(ctx.data_dir, ctx.account_id)
        if cfg is None:
            _fail_account("本地缺少该 S3 账号凭据，请重新连接", reason="expired", account_id=ctx.account_id)
        return cfg

    def _list_objects_v2(
        self,
        cfg: S3AccountConfig,
        *,
        prefix: str,
        max_keys: int,
        continuation_token: str | None,
        ctx: solen_plugin.Context,
    ) -> ListObjectsPage:
        query_params: list[tuple[str, str]] = [
            ("delimiter", "/"),
            ("list-type", "2"),
            ("max-keys", str(max_keys)),
        ]
        if prefix:
            query_params.append(("prefix", prefix))
        if continuation_token:
            query_params.append(("continuation-token", continuation_token))

        url, headers = sign_headers(
            cfg.endpoint,
            object_key="",
            query_params=query_params,
            extra_headers={"User-Agent": USER_AGENT},
        )
        resp = self._transport.request(
            HttpRequest(
                url=url,
                method="GET",
                headers=headers,
                proxy=ctx.proxy,
                secrets=cfg.secrets,
            ),
            ctx=ctx,
        )
        if resp.status != HTTP_OK:
            _fail_s3_http(resp.status, resp.body, cfg)
        return parse_list_objects_v2(resp.body, current_prefix=prefix)

    def _encode_cursor(self, token: str) -> str:
        if len(token.encode("utf-8")) <= MAX_CURSOR_BYTES and not token.startswith("c1_"):
            return token
        alias = "c1_" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:24]
        with self._lock:
            if len(self._cursor_tokens) >= MAX_CACHED_CURSORS:
                oldest = next(iter(self._cursor_tokens))
                self._cursor_tokens.pop(oldest, None)
            self._cursor_tokens[alias] = token
        return alias

    def _decode_cursor(self, raw_cursor: str) -> str | None:
        trimmed = raw_cursor.strip()
        if not trimmed:
            return None
        if trimmed.startswith("c1_"):
            with self._lock:
                found = self._cursor_tokens.get(trimmed)
            if found is None:
                solen_plugin.fail("changed", "分页游标已过期，请刷新当前目录")
            return found
        return trimmed

    # --- login / logout ---

    def handle_login(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """处理 S3 存储桶连接配置表单与 `ListObjectsV2(max-keys=1)` 连通性校验。"""
        flow_id = _as_str(req.get("flow")).strip()
        event = _as_str(req.get("event")).strip()
        if not flow_id:
            solen_plugin.fail("other", "login 请求缺少 flow")
        if event == "cancel":
            with self._lock:
                self._login_flows.pop(flow_id, None)
            return {"cancelled": True}
        if event == "open":
            with self._lock:
                self._login_flows[flow_id] = _LoginFlow(rev=1)
            return render_login_view(1)
        if event == "submit":
            with self._lock:
                flow = self._login_flows.get(flow_id)
            if flow is None:
                solen_plugin.fail("other", "登录会话已失效，请重新打开连接界面")
            with flow.lock:
                return self._login_submit_locked(ctx, req, flow, flow_id)
        return solen_plugin.fail("other", f"未知的 login 事件：{event}")

    def _login_submit_locked(
        self,
        ctx: solen_plugin.Context,
        req: Mapping[str, object],
        flow: _LoginFlow,
        flow_id: str,
    ) -> dict[str, object]:
        action = _as_str(req.get("action")).strip()
        if action != "connect":
            solen_plugin.fail("other", f"未知的 login 动作：{action}")
        values = _as_dict(req.get("values"))
        form_vals = LoginFormValues(
            endpoint_url=_as_str(values.get("endpoint_url")).strip(),
            region=_as_str(values.get("region")).strip() or "us-east-1",
            bucket=_as_str(values.get("bucket")).strip(),
            access_key_id=_as_str(values.get("access_key_id")).strip(),
            address_style=_as_str(values.get("address_style")).strip() or "auto",
            root_prefix=_as_str(values.get("root_prefix")).strip(),
            display_name=_as_str(values.get("display_name")).strip(),
        )
        secret_key = _as_str(values.get("secret_access_key"))

        try:
            cfg = self._build_account_from_form(form_vals, secret_key)
        except solen_plugin.PluginError as err:
            flow.rev += 1
            return render_login_view(
                flow.rev,
                values=form_vals,
                error_msg=i18n(err.detail, err.detail, err.detail),
            )

        err_msg = self._verify_connectivity(cfg, ctx)
        if err_msg is not None:
            flow.rev += 1
            return render_login_view(flow.rev, values=form_vals, error_msg=err_msg)

        _save_account_config(ctx.data_dir, cfg)
        with self._lock:
            self._login_flows.pop(flow_id, None)
        return {"account": cfg.to_public_account()}

    @staticmethod
    def _build_account_from_form(vals: LoginFormValues, secret_key: str) -> S3AccountConfig:
        endpoint_url = normalize_endpoint_url(vals.endpoint_url)
        region = normalize_region(vals.region)
        bucket = normalize_bucket(vals.bucket)
        access_key = vals.access_key_id.strip()
        if not access_key or has_control_char(access_key):
            solen_plugin.fail("other", "Access Key ID 不能为空或包含非法字符")
        if not secret_key or has_control_char(secret_key):
            solen_plugin.fail("other", "Secret Access Key 不能为空或包含非法字符")
        style = normalize_address_style(vals.address_style)
        if style == "virtual-hosted" and (urllib.parse.urlsplit(endpoint_url).path or "").strip("/"):
            solen_plugin.fail("other", "Virtual-Hosted 寻址模式不支持带路径前缀的 Endpoint URL，请改用 Path-Style")
        root_prefix = normalize_prefix(vals.root_prefix)
        acc_id = hashlib.sha256(
            f"{endpoint_url}\0{region}\0{bucket}\0{root_prefix}\0{access_key}".encode()
        ).hexdigest()[:32]
        return S3AccountConfig(
            account_id=acc_id,
            display_name=vals.display_name or bucket,
            endpoint=S3EndpointConfig(
                endpoint_url=endpoint_url,
                region=region,
                bucket=bucket,
                access_key_id=access_key,
                secret_access_key=secret_key,
                address_style=style,
                root_prefix=root_prefix,
            ),
        )

    def _verify_connectivity(self, cfg: S3AccountConfig, ctx: solen_plugin.Context) -> dict[str, str] | None:
        prefix = _join_s3_prefix(cfg.endpoint.root_prefix, "", trailing_slash=True)
        try:
            self._list_objects_v2(cfg, prefix=prefix, max_keys=1, continuation_token=None, ctx=ctx)
        except solen_plugin.AccountRequiredError as err:
            safe = redact_secrets(err.detail, cfg.secrets)
            return i18n(
                f"凭据校验未通过：{safe}",
                f"憑據校驗未通過：{safe}",
                f"Credential verification failed: {safe}",
            )
        except solen_plugin.PluginError as err:
            safe = redact_secrets(err.detail, cfg.secrets)
            return i18n(
                f"无法连接该 S3 存储桶：{safe}",
                f"無法連線該 S3 儲存桶：{safe}",
                f"Could not connect to S3 bucket: {safe}",
            )
        return None

    def handle_logout(self, ctx: solen_plugin.Context, _req: Mapping[str, object]) -> dict[str, object]:
        """删除当前账号槽位的本地 S3 凭据文件。"""
        with contextlib.suppress(OSError):
            _account_file(ctx.data_dir).unlink()
        return {}

    # --- 协议第 3 版：storage.roots / storage.list / storage.resolve ---

    @staticmethod
    def _validate_root(raw_root: str) -> str:
        root_id = raw_root.strip() or DEFAULT_STORAGE_ROOT
        if root_id != DEFAULT_STORAGE_ROOT:
            solen_plugin.fail("unavailable", f"未知的 S3 存储根节点：{root_id}")
        return root_id

    def handle_storage_roots(self, ctx: solen_plugin.Context, _req: Mapping[str, object]) -> dict[str, object]:
        """返回当前已连接 S3 桶的根节点。"""
        cfg = self._require_account(ctx)
        return {
            "roots": [
                {
                    "id": DEFAULT_STORAGE_ROOT,
                    "name": single_line(cfg.display_name, 128),
                    "kind": "folder",
                }
            ]
        }

    def handle_storage_list(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """调用 S3 `ListObjectsV2` 分页列出目录前缀与对象文件。"""
        cfg = self._require_account(ctx)
        self._validate_root(_as_str(req.get("root")))
        rel_path = _as_str(req.get("path")).strip("/")
        token = self._decode_cursor(_as_str(req.get("cursor")))
        prefix = _join_s3_prefix(cfg.endpoint.root_prefix, rel_path, trailing_slash=True)
        page = self._list_objects_v2(
            cfg,
            prefix=prefix,
            max_keys=LIST_PAGE_SIZE,
            continuation_token=token,
            ctx=ctx,
        )
        out: dict[str, object] = {
            "entries": [_s3_entry_to_storage_entry(entry, cfg.endpoint.root_prefix) for entry in page.entries],
        }
        if page.next_continuation_token:
            out["next"] = self._encode_cursor(page.next_continuation_token)
        return out

    def handle_storage_resolve(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """为目标对象生成短期（3600 秒）SigV4 Query Presigned GET 直链（零长期 Secret Key 外泄）。"""
        cfg = self._require_account(ctx)
        self._validate_root(_as_str(req.get("root")))
        rel_path = _as_str(req.get("path")).strip("/")
        if not rel_path:
            solen_plugin.fail("other", "对象路径不能为空")
        object_key = _join_s3_prefix(cfg.endpoint.root_prefix, rel_path, trailing_slash=False)
        signed_url = presign_get_url(
            cfg.endpoint,
            object_key=object_key,
            expires=DEFAULT_PRESIGN_EXPIRES,
        )
        return {"url": signed_url, "headers": {}}


def create_plugin(
    transport_factory: Callable[[], S3Transport] = StdS3Transport,
) -> tuple[solen_plugin.Plugin, S3Service]:
    """装配并返回 S3 协议 3 插件实例与服务对象。"""
    app = solen_plugin.Plugin.from_manifest(MANIFEST_PATH)
    svc = S3Service(transport_factory)
    app.on_hello(lambda _ctx: None)
    app.register("login", svc.handle_login)
    app.register("logout", svc.handle_logout)
    app.register("storage.roots", svc.handle_storage_roots)
    app.register("storage.list", svc.handle_storage_list)
    app.register("storage.resolve", svc.handle_storage_resolve)
    return app, svc


plugin, service = create_plugin()


if __name__ == "__main__":
    plugin.run()
