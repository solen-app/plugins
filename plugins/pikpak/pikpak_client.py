"""PikPak 账号会话、设备码授权、单次 `refresh_token` 原子轮换与按动作 `x-captcha-token` 客户端。"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import threading
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal, NoReturn

import solen_plugin
from pikpak_http import (
    HTTP_OK_MAX,
    HTTP_OK_MIN,
    HTTP_SERVER_ERROR,
    HttpRequest,
    HttpResponse,
    PikPakTransport,
    redact_secrets,
)
from pikpak_proto import (
    ANDROID_PROFILE,
    DeviceCodeGrant,
    PikPakEntry,
    PikPakJob,
    PikPakProfile,
    PikPakRejectionError,
    TokenGrant,
    checked_pikpak_id,
    parse_entry,
    parse_job,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

OFFICIAL_USER_BASE = "https://user.mypikpak.com"
OFFICIAL_DRIVE_BASE = "https://api-drive.mypikpak.com"
OFFICIAL_WEB_BASE = "https://mypikpak.com"

DEVICE_SCOPE = "user pan offline"
DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
DEFAULT_DEVICE_EXPIRES_SEC = 300
MIN_POLL_INTERVAL_SEC = 2
SLOW_DOWN_INCREMENT_SEC = 5
ACCESS_EXPIRY_MARGIN_SEC = 120
DEFAULT_BACKOFF_SECONDS: tuple[float, ...] = (2.0, 4.0, 8.0)
SLEEP_SLICE_SECONDS = 0.1
FILES_PAGE_LIMIT = 500
TASKS_PAGE_LIMIT = 100
MAX_PAGINATION_PAGES = 200
MAX_ACCOUNT_FIELD_BYTES = 128
ELLIPSIS_BYTES = 3
ERR_CODE_AUTH_PENDING = 4050


def fail_account_required(
    message: str,
    *,
    reason: Literal["missing", "expired", "forbidden"],
    account_id: str | None = None,
    cause: BaseException | None = None,
) -> NoReturn:
    """抛出协议级 [`solen_plugin.AccountRequiredError`]。"""
    err = solen_plugin.AccountRequiredError(message, reason=reason, account_id=account_id)
    if cause is not None:
        raise err from cause
    raise err


def i18n(zh_hans: str, zh_hant: str, en: str) -> dict[str, str]:
    """构造简/繁/英三语译文字典。"""
    return {"zh-Hans": zh_hans, "zh-Hant": zh_hant, "en": en}


def single_line(text: str, max_bytes: int = MAX_ACCOUNT_FIELD_BYTES, *, fallback: str = "PikPak") -> str:
    """清洗控制字符并截断至 UTF-8 字节上限，满足宿主单行字符串约束。"""
    cleaned = "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in solen_plugin.clean_str(text))
    collapsed = " ".join(cleaned.split())
    if not collapsed:
        return fallback
    encoded = collapsed.encode("utf-8")
    if len(encoded) <= max_bytes:
        return collapsed
    if max_bytes <= ELLIPSIS_BYTES:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    cut = encoded[: max_bytes - ELLIPSIS_BYTES].decode("utf-8", errors="ignore").rstrip()
    return f"{cut}..." if cut else "..."


def _as_dict(value: object) -> dict[str, object]:
    mapped = solen_plugin.as_mapping(value)
    return dict(mapped) if mapped is not None else {}


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str) and value.strip():
        try:
            return int(value.strip())
        except ValueError:
            return default
    return default


def _validate_safe_account_id(raw_uid: str) -> str:
    uid = raw_uid.strip()
    if (
        not uid
        or len(uid.encode("utf-8")) > MAX_ACCOUNT_FIELD_BYTES
        or any(unicodedata.category(ch) == "Cc" or ch in {"/", "\\"} for ch in uid)
    ):
        solen_plugin.fail("other", "PikPak 返回的用户账号标识格式无效")
    return uid


@dataclass(frozen=True)
class PikPakEndpoints:
    """PikPak 认证、网盘与网页确认端点集合（支持离线测试注入本地地址）。"""

    user_base: str = OFFICIAL_USER_BASE
    drive_base: str = OFFICIAL_DRIVE_BASE
    web_base: str = OFFICIAL_WEB_BASE

    @classmethod
    def official(cls) -> PikPakEndpoints:
        """返回官方线上端点。"""
        return cls()

    @classmethod
    def at(cls, base_url: str) -> PikPakEndpoints:
        """将三类端点统一指向指定基础 URL（供本地集成测试使用）。"""
        clean = base_url.rstrip("/")
        return cls(user_base=clean, drive_base=clean, web_base=clean)

    def user_url(self, path: str, query: Sequence[tuple[str, str]] = ()) -> str:
        """构造认证与盾牌服务端点 URL。"""
        base = f"{self.user_base.rstrip('/')}/{path.lstrip('/')}"
        return f"{base}?{urllib.parse.urlencode(query)}" if query else base

    def drive_url(self, path: str, query: Sequence[tuple[str, str]] = ()) -> str:
        """构造网盘与离线任务端点 URL。"""
        base = f"{self.drive_base.rstrip('/')}/{path.lstrip('/')}"
        return f"{base}?{urllib.parse.urlencode(query)}" if query else base

    def qr_login_url(self, client_id: str, user_code: str) -> str:
        """构造系统浏览器与手机扫码共用的官方设备确认页地址。"""
        query = urllib.parse.urlencode(
            [
                ("client_id", client_id),
                ("scope", DEVICE_SCOPE),
                ("user_code", user_code),
                ("platform", "solen"),
            ]
        )
        return f"{self.web_base.rstrip('/')}/drive/qr-login?{query}"


@dataclass(frozen=True)
class PikPakAccountRecord:
    """保存在本账号隔离槽 `account.json` 中的私密凭据记录。"""

    user_id: str
    device_id: str
    access_grant: str
    refresh_grant: str
    access_expires_at: int

    @classmethod
    def from_token_grant(cls, grant: TokenGrant, device_id: str, *, now_unix: int | None = None) -> PikPakAccountRecord:
        """由令牌响应与固定设备号生成账号记录（预留 120 秒过期缓冲）。"""
        uid = _validate_safe_account_id(grant.user_id)
        if not grant.access_token or not grant.refresh_token:
            solen_plugin.fail("other", "PikPak 令牌响应缺少有效凭据字段")
        now_sec = int(time.time()) if now_unix is None else now_unix
        return cls(
            user_id=uid,
            device_id=device_id,
            access_grant=grant.access_token,
            refresh_grant=grant.refresh_token,
            access_expires_at=now_sec + grant.expires_in - ACCESS_EXPIRY_MARGIN_SEC,
        )

    @property
    def secret_values(self) -> tuple[str, ...]:
        """需要从所有报错与日志中剥离的敏感凭据元组。"""
        return tuple(s for s in (self.access_grant, self.refresh_grant) if s)

    def to_public_account(self) -> dict[str, object]:
        """构造返回给宿主的公开账号展示元信息（严格零敏感凭据字段）。"""
        short_id = self.user_id[:16]
        detail = i18n("官方设备授权", "官方裝置授權", "Device Authorization")
        return {
            "id": self.user_id,
            "name": single_line(f"PikPak ({short_id})"),
            "handle": single_line(self.user_id),
            "detail": detail["zh-Hans"],
            "detail_i18n": detail,
        }


def account_file_path(data_dir: str) -> Path:
    """返回当前账号隔离目录下的凭据存储文件路径。"""
    return Path(data_dir) / "account.json"


def save_account_record(data_dir: str, record: PikPakAccountRecord) -> None:
    """以 `0o600` 权限与 `fsync` + 原子替换持久化账号凭据（防止 `refresh_token` 轮换中途断电丢失）。"""
    target = account_file_path(data_dir)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(6)}.tmp")
    serialized = json.dumps(
        {
            "user_id": record.user_id,
            "device_id": record.device_id,
            "access_token": record.access_grant,
            "refresh_token": record.refresh_grant,
            "access_expires_at": record.access_expires_at,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            handle = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        with handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        tmp.replace(target)
    except OSError as err:
        with contextlib.suppress(OSError):
            tmp.unlink()
        solen_plugin.fail(
            "disk", f"保存 PikPak 登录凭据失败：{redact_secrets(str(err), record.secret_values)}", cause=err
        )
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def load_account_record(data_dir: str, expected_account_id: str | None = None) -> PikPakAccountRecord | None:
    """从当前账号隔离目录读取账号凭据；未登录时返回 `None`。"""
    path = account_file_path(data_dir)
    if not path.is_file():
        return None
    try:
        raw = _as_dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError) as err:
        solen_plugin.fail("disk", f"读取本地 PikPak 账号凭据失败：{type(err).__name__}", cause=err)
    user_id = _as_str(raw.get("user_id")).strip()
    device_id = _as_str(raw.get("device_id")).strip()
    access_val = _as_str(raw.get("access_token")).strip()
    refresh_val = _as_str(raw.get("refresh_token")).strip()
    expires_at = _as_int(raw.get("access_expires_at"), 0)
    if not user_id or not device_id or not access_val or not refresh_val:
        return None
    safe_uid = _validate_safe_account_id(user_id)
    if expected_account_id and safe_uid != expected_account_id:
        fail_account_required(
            "PikPak 账号标识与本地账号槽不一致，请重新登录",
            reason="expired",
            account_id=expected_account_id,
        )
    return PikPakAccountRecord(
        user_id=safe_uid,
        device_id=device_id,
        access_grant=access_val,
        refresh_grant=refresh_val,
        access_expires_at=expires_at,
    )


def delete_account_record(data_dir: str) -> None:
    """删除当前账号隔离目录下的凭据文件。"""
    with contextlib.suppress(OSError):
        account_file_path(data_dir).unlink()


def _decode_response_envelope(resp: HttpResponse, secret_values: Sequence[str]) -> dict[str, object]:
    """解析 PikPak 响应并检测非 2xx 或 HTTP 200 内嵌业务错误体。"""
    parsed_obj: dict[str, object] = {}
    has_json = False
    if resp.body.strip():
        try:
            raw_json: object = json.loads(resp.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raw_json = None
        mapped = solen_plugin.as_mapping(raw_json)
        if mapped is not None:
            parsed_obj = dict(mapped)
            has_json = True

    err_name = _as_str(parsed_obj.get("error")).strip()
    err_code = _as_int(parsed_obj.get("error_code"), 0)
    err_desc = redact_secrets(_as_str(parsed_obj.get("error_description")).strip(), secret_values)
    failed = err_code != 0 or bool(err_name)

    if HTTP_OK_MIN <= resp.status <= HTTP_OK_MAX and not failed:
        if not resp.body.strip():
            return {}
        if not has_json:
            solen_plugin.fail("other", "PikPak 接口返回了无法识别的非 JSON 响应体")
        return parsed_obj

    raise PikPakRejectionError(
        status=resp.status,
        name=redact_secrets(err_name, secret_values),
        code=err_code,
        description=err_desc,
    )


def _parse_token_grant(data: Mapping[str, object]) -> TokenGrant:
    access_val = _as_str(data.get("access_token")).strip()
    refresh_val = _as_str(data.get("refresh_token")).strip()
    sub = _as_str(data.get("sub")).strip()
    expires_in = _as_int(data.get("expires_in"), 7200)
    if not access_val or not refresh_val or not sub:
        solen_plugin.fail("other", "PikPak 令牌响应缺少 access_token、refresh_token 或 sub 字段")
    return TokenGrant(
        access_token=access_val,
        refresh_token=refresh_val,
        expires_in=max(60, expires_in),
        user_id=sub,
    )


@dataclass
class DeviceLoginSession:
    """进行中的单次设备授权会话状态。"""

    rev: int
    device_id: str
    profile: PikPakProfile = ANDROID_PROFILE
    device_code: str = ""
    user_code: str = ""
    verification_url: str = ""
    interval_sec: int = MIN_POLL_INTERVAL_SEC
    expires_at_mono: float = 0.0
    next_poll_mono: float = 0.0


DevicePollStatus = Literal["pending", "done", "expired", "denied"]


def request_device_code(
    transport: PikPakTransport,
    endpoints: PikPakEndpoints,
    *,
    profile: PikPakProfile = ANDROID_PROFILE,
    proxy: str = "",
    ctx: solen_plugin.Context | None = None,
) -> tuple[str, DeviceCodeGrant, str]:
    """生成 32 位随机 `device_id` 并调用 `POST /v1/auth/device/code` 获取设备授权码。"""
    device_id = secrets.token_hex(16)
    body = json.dumps({"client_id": profile.client_id, "scope": DEVICE_SCOPE}).encode("utf-8")
    headers = {
        **profile.identity_headers(device_id),
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    resp = transport.request(
        HttpRequest(
            url=endpoints.user_url("/v1/auth/device/code"),
            method="POST",
            headers=headers,
            body=body,
            proxy=proxy,
            secrets=(profile.client_cred,),
        ),
        ctx=ctx,
    )
    try:
        data = _decode_response_envelope(resp, (profile.client_cred,))
    except PikPakRejectionError as rej:
        if rej.reason == "rate_limited":
            solen_plugin.fail("rate_limited", f"申请 PikPak 设备授权码过于频繁，请稍后重试（{rej.format_message()}）")
        if rej.status >= HTTP_SERVER_ERROR:
            solen_plugin.fail("network", f"PikPak 认证服务暂时不可用（HTTP {rej.status}）")
        solen_plugin.fail("other", f"申请 PikPak 设备授权码失败：{rej.format_message()}")

    dev_code = _as_str(data.get("device_code")).strip()
    usr_code = _as_str(data.get("user_code")).strip()
    if not dev_code or not usr_code:
        solen_plugin.fail("other", "PikPak 未返回有效的 device_code 或 user_code")
    expires_in = max(5, _as_int(data.get("expires_in"), DEFAULT_DEVICE_EXPIRES_SEC))
    interval = max(MIN_POLL_INTERVAL_SEC, _as_int(data.get("interval"), 5))
    qr_url = endpoints.qr_login_url(profile.client_id, usr_code)
    return device_id, DeviceCodeGrant(dev_code, usr_code, expires_in, interval), qr_url


def _classify_device_poll_rejection(flow: DeviceLoginSession, rej: PikPakRejectionError) -> DevicePollStatus:
    if rej.name == "slow_down":
        flow.interval_sec += SLOW_DOWN_INCREMENT_SEC
        flow.next_poll_mono = time.monotonic() + float(flow.interval_sec)
        return "pending"
    if rej.name == "authorization_pending" or rej.code == ERR_CODE_AUTH_PENDING or rej.transient:
        return "pending"
    if rej.name == "expired_token":
        return "expired"
    if rej.name == "access_denied":
        return "denied"
    return solen_plugin.fail("other", f"轮询 PikPak 设备授权失败：{rej.format_message()}")


def poll_device_token(
    flow: DeviceLoginSession,
    transport: PikPakTransport,
    endpoints: PikPakEndpoints,
    *,
    proxy: str = "",
    ctx: solen_plugin.Context | None = None,
) -> tuple[DevicePollStatus, PikPakAccountRecord | None]:
    """轮询一次 `POST /v1/auth/token` 检查用户是否已在浏览器或手机端确认授权。"""
    now_mono = time.monotonic()
    if now_mono >= flow.expires_at_mono:
        return "expired", None
    if now_mono < flow.next_poll_mono:
        return "pending", None

    profile = flow.profile
    body = json.dumps(
        {
            "client_id": profile.client_id,
            "grant_type": DEVICE_GRANT_TYPE,
            "device_code": flow.device_code,
        }
    ).encode("utf-8")
    headers = {
        **profile.identity_headers(flow.device_id),
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    secret_vals = (flow.device_code, profile.client_cred)
    resp = transport.request(
        HttpRequest(
            url=endpoints.user_url("/v1/auth/token"),
            method="POST",
            headers=headers,
            body=body,
            proxy=proxy,
            secrets=secret_vals,
        ),
        ctx=ctx,
    )
    try:
        data = _decode_response_envelope(resp, secret_vals)
    except PikPakRejectionError as rej:
        return _classify_device_poll_rejection(flow, rej), None

    grant = _parse_token_grant(data)
    return "done", PikPakAccountRecord.from_token_grant(grant, flow.device_id)


@dataclass(frozen=True)
class _SentCredentials:
    device_id: str
    access_grant: str
    refresh_grant: str
    captcha_grant: str


def _sleep_cancellable(seconds: float, ctx: solen_plugin.Context | None) -> None:
    if seconds <= 0:
        if ctx is not None:
            ctx.check_cancelled()
        return
    deadline = time.monotonic() + seconds
    while True:
        if ctx is not None:
            ctx.check_cancelled()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(remaining, SLEEP_SLICE_SECONDS))


def raise_for_rejection(rej: PikPakRejectionError, account_id: str) -> NoReturn:
    """将终态 [`PikPakRejectionError`] 映射为宿主云离线引擎可精确归类的协议错误。"""
    reason = rej.reason
    if reason in {"login_expired", "access_expired"}:
        fail_account_required(
            "PikPak 登录凭据已过期或已失效，请重新登录账号",
            reason="expired",
            account_id=account_id,
            cause=rej,
        )
    if reason == "rate_limited":
        solen_plugin.fail("rate_limited", f"PikPak 接口请求过于频繁，请稍后重试（{rej.format_message()}）", cause=rej)
    if reason == "quota":
        solen_plugin.fail("other", f"PikPak 离线配额或网盘存储空间不足（{rej.format_message()}）", cause=rej)
    if rej.status >= HTTP_SERVER_ERROR:
        solen_plugin.fail("network", f"PikPak 服务暂时不可用（HTTP {rej.status}）", cause=rej)
    solen_plugin.fail("other", rej.format_message(), cause=rej)


@dataclass(frozen=True)
class _ApiCallSpec:
    method: str
    url: str
    action: str
    json_body: Mapping[str, object] | None = None


@dataclass
class PikPakAccountSession:
    """单账号共享多路复用会话：并发安全地串行轮换一次性 `refresh_token` 并按动作缓存 `x-captcha-token`。"""

    data_dir: str
    endpoints: PikPakEndpoints
    transport_factory: Callable[[], PikPakTransport]
    profile: PikPakProfile = ANDROID_PROFILE
    backoff_seconds: tuple[float, ...] = DEFAULT_BACKOFF_SECONDS
    _state_lock: threading.Lock = field(default_factory=threading.Lock)
    _refresh_gate: threading.Lock = field(default_factory=threading.Lock)
    _captcha_gate: threading.Lock = field(default_factory=threading.Lock)
    _account: PikPakAccountRecord | None = None
    _captcha_by_action: dict[str, str] = field(default_factory=dict)
    _retired: bool = False

    def retire(self) -> None:
        """作废当前内存会话（退出登录时调用）。"""
        with self._state_lock:
            self._retired = True
            self._account = None
            self._captcha_by_action.clear()

    def retire_and_delete(self) -> None:
        """原子作废当前内存会话并清理落盘凭据文件（与在途 `refresh_token` 落盘严格互斥）。"""
        with self._state_lock:
            self._retired = True
            self._account = None
            self._captcha_by_action.clear()
            delete_account_record(self.data_dir)

    def wait_inflight_refresh(self, timeout_sec: float = 1.5) -> None:
        """关停前有界等待在途单次 `refresh_token` 换取与落盘完成，防止进程退出丢失新令牌。"""
        if self._refresh_gate.acquire(timeout=max(0.0, timeout_sec)):
            self._refresh_gate.release()

    def ensure_account(self, expected_account_id: str | None) -> PikPakAccountRecord:
        """读取或校验内存中的账号记录；未登录时抛出 `AccountRequiredError(reason='missing')`。"""
        with self._state_lock:
            if self._retired:
                fail_account_required(
                    "已退出 PikPak 登录，请重新登录账号",
                    reason="expired",
                    account_id=expected_account_id,
                )
            if self._account is None:
                loaded = load_account_record(self.data_dir, expected_account_id)
                if loaded is None:
                    fail_account_required(
                        "尚未登录 PikPak 账号，请先完成授权登录",
                        reason="missing",
                        account_id=expected_account_id,
                    )
                self._account = loaded
            elif expected_account_id and self._account.user_id != expected_account_id:
                fail_account_required(
                    "PikPak 账号标识与当前请求不一致，请重新登录",
                    reason="expired",
                    account_id=expected_account_id,
                )
            return self._account

    def _snapshot_sent(self, action: str, expected_account_id: str | None) -> tuple[_SentCredentials, bool]:
        acc = self.ensure_account(expected_account_id)
        with self._state_lock:
            cap = self._captcha_by_action.get(action, "")
            expired = acc.access_expires_at <= int(time.time())
            return _SentCredentials(acc.device_id, acc.access_grant, acc.refresh_grant, cap), expired

    def _ready(
        self,
        action: str,
        *,
        expected_account_id: str | None,
        proxy: str,
        ctx: solen_plugin.Context | None,
    ) -> tuple[_SentCredentials, str]:
        sent, expired = self._snapshot_sent(action, expected_account_id)
        if expired:
            self._refresh_tokens(sent, expected_account_id=expected_account_id, proxy=proxy)
            if ctx is not None:
                ctx.check_cancelled()
            sent, _ = self._snapshot_sent(action, expected_account_id)
        acc = self.ensure_account(expected_account_id)
        return sent, acc.user_id

    def _refresh_tokens(
        self,
        stale: _SentCredentials,
        *,
        expected_account_id: str | None,
        proxy: str,
    ) -> None:
        """串行刷新单次有效的 `refresh_token`：不绑定单任务取消令牌，确保换取的新令牌必先落盘保存。"""
        with self._refresh_gate:
            acc = self.ensure_account(expected_account_id)
            if acc.access_grant != stale.access_grant:
                return
            body = json.dumps(
                {
                    "client_id": self.profile.client_id,
                    "client_secret": self.profile.client_cred,
                    "grant_type": "refresh_token",
                    "refresh_token": acc.refresh_grant,
                }
            ).encode("utf-8")
            headers = {
                **self.profile.identity_headers(acc.device_id),
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
            secrets_tuple = (*acc.secret_values, self.profile.client_cred)
            resp = self.transport_factory().request(
                HttpRequest(
                    url=self.endpoints.user_url("/v1/auth/token"),
                    method="POST",
                    headers=headers,
                    body=body,
                    proxy=proxy,
                    secrets=secrets_tuple,
                ),
                ctx=None,
            )
            try:
                data = _decode_response_envelope(resp, secrets_tuple)
            except PikPakRejectionError as rej:
                raise_for_rejection(rej, acc.user_id)

            grant = _parse_token_grant(data)
            renewed = PikPakAccountRecord.from_token_grant(grant, acc.device_id)
            # 旧 refresh_token 已在服务端作废：与 logout 互斥校验未退役后先更新内存再落盘
            with self._state_lock:
                if self._retired:
                    fail_account_required(
                        "已退出 PikPak 登录，请重新登录账号",
                        reason="expired",
                        account_id=acc.user_id,
                    )
                self._account = renewed
                save_account_record(self.data_dir, renewed)

    def _renew_captcha(
        self,
        action: str,
        stale: _SentCredentials,
        *,
        expected_account_id: str | None,
        proxy: str,
        ctx: solen_plugin.Context | None,
    ) -> None:
        """为指定动作 `<METHOD>:<path>` 串行申请并缓存新的 `x-captcha-token`。"""
        with self._captcha_gate:
            acc = self.ensure_account(expected_account_id)
            with self._state_lock:
                current = self._captcha_by_action.get(action, "")
            if current != stale.captcha_grant:
                return
            timestamp_ms = str(int(time.time() * 1000))
            body = json.dumps(
                {
                    "client_id": self.profile.client_id,
                    "action": action,
                    "device_id": acc.device_id,
                    "captcha_token": current,
                    "meta": {
                        "captcha_sign": self.profile.captcha_sign(acc.device_id, timestamp_ms),
                        "client_version": self.profile.client_version,
                        "package_name": self.profile.package_name,
                        "user_id": acc.user_id,
                        "timestamp": timestamp_ms,
                    },
                }
            ).encode("utf-8")
            headers = {
                **self.profile.identity_headers(acc.device_id),
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
            secrets_tuple = (*acc.secret_values, current, self.profile.client_cred)
            resp = self.transport_factory().request(
                HttpRequest(
                    url=self.endpoints.user_url(
                        "/v1/shield/captcha/init",
                        [("client_id", self.profile.client_id)],
                    ),
                    method="POST",
                    headers=headers,
                    body=body,
                    proxy=proxy,
                    secrets=tuple(s for s in secrets_tuple if s),
                ),
                ctx=ctx,
            )
            try:
                data = _decode_response_envelope(resp, tuple(s for s in secrets_tuple if s))
            except PikPakRejectionError as rej:
                raise_for_rejection(rej, acc.user_id)

            verify_url = _as_str(data.get("url")).strip()
            if verify_url:
                fail_account_required(
                    "PikPak 要求完成人机验证，请重新登录账号或在官网验证后重试",
                    reason="expired",
                    account_id=acc.user_id,
                )
            new_cap = _as_str(data.get("captcha_token")).strip()
            if not new_cap:
                solen_plugin.fail("other", "PikPak 盾牌接口未返回有效的 captcha_token")
            with self._state_lock:
                self._captcha_by_action[action] = new_cap

    def _send_authenticated_once(
        self,
        spec: _ApiCallSpec,
        sent: _SentCredentials,
        *,
        encoded_body: bytes | None,
        proxy: str,
        ctx: solen_plugin.Context | None,
    ) -> dict[str, object]:
        headers = {
            **self.profile.identity_headers(sent.device_id),
            "Accept": "application/json",
            "Authorization": f"Bearer {sent.access_grant}",
        }
        if encoded_body is not None:
            headers["Content-Type"] = "application/json"
        if sent.captcha_grant:
            headers["X-Captcha-Token"] = sent.captcha_grant
        secrets_tuple = tuple(
            s for s in (sent.access_grant, sent.refresh_grant, sent.captcha_grant, self.profile.client_cred) if s
        )
        resp = self.transport_factory().request(
            HttpRequest(
                url=spec.url,
                method=spec.method,
                headers=headers,
                body=encoded_body,
                proxy=proxy,
                secrets=secrets_tuple,
            ),
            ctx=ctx,
        )
        return _decode_response_envelope(resp, secrets_tuple)

    def _api_call(
        self,
        spec: _ApiCallSpec,
        *,
        expected_account_id: str | None = None,
        proxy: str = "",
        ctx: solen_plugin.Context | None = None,
    ) -> tuple[dict[str, object], str]:
        """执行带鉴权、自动单次令牌刷新、自动盾牌续签与 GET 暂时性错误退避的 PikPak 接口调用。"""
        renewed_access = False
        renewed_captcha = False
        waits = iter(self.backoff_seconds)
        encoded_body = json.dumps(dict(spec.json_body)).encode("utf-8") if spec.json_body is not None else None

        while True:
            if ctx is not None:
                ctx.check_cancelled()
            sent, user_id = self._ready(
                spec.action,
                expected_account_id=expected_account_id,
                proxy=proxy,
                ctx=ctx,
            )
            try:
                data = self._send_authenticated_once(spec, sent, encoded_body=encoded_body, proxy=proxy, ctx=ctx)
            except PikPakRejectionError as rej:
                if rej.reason == "access_expired" and not renewed_access:
                    renewed_access = True
                    self._refresh_tokens(sent, expected_account_id=expected_account_id, proxy=proxy)
                    continue
                if rej.reason == "captcha" and not renewed_captcha:
                    renewed_captcha = True
                    self._renew_captcha(
                        spec.action,
                        sent,
                        expected_account_id=expected_account_id,
                        proxy=proxy,
                        ctx=ctx,
                    )
                    continue
                if spec.method.upper() == "GET" and rej.transient and (wait_sec := next(waits, None)) is not None:
                    _sleep_cancellable(wait_sec, ctx)
                    continue
                raise
            else:
                return data, user_id

    def submit_offline(
        self,
        offload_url: str,
        *,
        expected_account_id: str | None,
        proxy: str,
        ctx: solen_plugin.Context | None,
    ) -> PikPakJob:
        """调用 `POST /drive/v1/files`（`UPLOAD_TYPE_URL`）提交离线下载任务至 My Pack。"""
        payload: dict[str, object] = {
            "kind": "drive#file",
            "upload_type": "UPLOAD_TYPE_URL",
            "url": {"url": offload_url},
            "folder_type": "DOWNLOAD",
        }
        user_id = self.ensure_account(expected_account_id).user_id
        try:
            data, user_id = self._api_call(
                _ApiCallSpec("POST", self.endpoints.drive_url("/drive/v1/files"), "POST:/drive/v1/files", payload),
                expected_account_id=expected_account_id,
                proxy=proxy,
                ctx=ctx,
            )
        except PikPakRejectionError as rej:
            raise_for_rejection(rej, user_id)

        task_obj = solen_plugin.as_mapping(data.get("task"))
        if task_obj is None:
            solen_plugin.fail("other", "PikPak 提交离线任务的响应中缺少 task 对象")
        return parse_job(task_obj)

    def get_job(
        self,
        job_id: str,
        *,
        expected_account_id: str | None,
        proxy: str,
        ctx: solen_plugin.Context | None,
    ) -> PikPakJob | None:
        """按任务编号查询云端离线任务；云端已不存在时返回 `None`。"""
        safe_id = checked_pikpak_id(job_id, "离线任务编号")
        filters = json.dumps({"id": {"in": safe_id}}, separators=(",", ":"))
        url = self.endpoints.drive_url(
            "/drive/v1/tasks",
            [("type", "offline"), ("limit", str(TASKS_PAGE_LIMIT)), ("filters", filters)],
        )
        user_id = self.ensure_account(expected_account_id).user_id
        try:
            data, user_id = self._api_call(
                _ApiCallSpec("GET", url, "GET:/drive/v1/tasks"),
                expected_account_id=expected_account_id,
                proxy=proxy,
                ctx=ctx,
            )
        except PikPakRejectionError as rej:
            if rej.reason == "not_found":
                return None
            raise_for_rejection(rej, user_id)

        found: list[PikPakJob] = []
        for raw_item in solen_plugin.as_list(data.get("tasks")):
            mapped = solen_plugin.as_mapping(raw_item)
            if mapped is not None:
                parsed = parse_job(mapped)
                if parsed.job_id != safe_id:
                    solen_plugin.fail("other", "PikPak 按编号筛选离线任务时返回了其他任务记录")
                found.append(parsed)
        return found[-1] if found else None

    def get_entry(
        self,
        entry_id: str,
        *,
        expected_account_id: str | None,
        proxy: str,
        ctx: solen_plugin.Context | None,
    ) -> PikPakEntry:
        """调用 `GET /drive/v1/files/{id}?usage=FETCH` 获取文件/目录详情及原文件 `web_content_link`。"""
        safe_id = checked_pikpak_id(entry_id, "文件编号")
        url = self.endpoints.drive_url(f"/drive/v1/files/{safe_id}", [("usage", "FETCH")])
        data, _ = self._api_call(
            _ApiCallSpec("GET", url, "GET:/drive/v1/files"),
            expected_account_id=expected_account_id,
            proxy=proxy,
            ctx=ctx,
        )
        return parse_entry(data)

    def list_children(
        self,
        folder_id: str,
        *,
        expected_account_id: str | None,
        proxy: str,
        ctx: solen_plugin.Context | None,
    ) -> list[PikPakEntry]:
        """分页列出文件夹下的全部直接子项，内置重复游标检测与最大页数保护。"""
        safe_id = checked_pikpak_id(folder_id, "目录编号")
        user_id = self.ensure_account(expected_account_id).user_id
        entries: list[PikPakEntry] = []
        page_token = ""
        seen_tokens: set[str] = set()

        for _ in range(MAX_PAGINATION_PAGES):
            url = self.endpoints.drive_url(
                "/drive/v1/files",
                [
                    ("parent_id", safe_id),
                    ("limit", str(FILES_PAGE_LIMIT)),
                    ("page_token", page_token),
                ],
            )
            try:
                data, user_id = self._api_call(
                    _ApiCallSpec("GET", url, "GET:/drive/v1/files"),
                    expected_account_id=expected_account_id,
                    proxy=proxy,
                    ctx=ctx,
                )
            except PikPakRejectionError as rej:
                if not page_token and rej.reason in {"not_found", "trashed"}:
                    return []
                raise_for_rejection(rej, user_id)

            for raw_item in solen_plugin.as_list(data.get("files")):
                mapped = solen_plugin.as_mapping(raw_item)
                if mapped is not None:
                    entries.append(parse_entry(mapped))

            next_token = _as_str(data.get("next_page_token")).strip()
            if not next_token:
                return entries
            if next_token == page_token or next_token in seen_tokens:
                solen_plugin.fail("other", "PikPak 目录分页返回了重复的 next_page_token")
            seen_tokens.add(next_token)
            page_token = next_token

        return solen_plugin.fail("other", f"PikPak 目录分页超出 {MAX_PAGINATION_PAGES} 页上限")

    def delete_tasks(
        self,
        task_ids: Sequence[str],
        *,
        delete_files: bool,
        expected_account_id: str | None,
        proxy: str,
        ctx: solen_plugin.Context | None,
    ) -> bool:
        """调用 `DELETE /drive/v1/tasks` 清理离线任务记录及可选云端文件。"""
        safe_ids = [checked_pikpak_id(tid, "离线任务编号") for tid in task_ids if tid.strip()]
        if not safe_ids:
            return True
        url = self.endpoints.drive_url(
            "/drive/v1/tasks",
            [
                ("task_ids", ",".join(safe_ids)),
                ("delete_files", "true" if delete_files else "false"),
            ],
        )
        user_id = self.ensure_account(expected_account_id).user_id
        try:
            self._api_call(
                _ApiCallSpec("DELETE", url, "DELETE:/drive/v1/tasks"),
                expected_account_id=expected_account_id,
                proxy=proxy,
                ctx=ctx,
            )
        except PikPakRejectionError as rej:
            if rej.reason == "not_found":
                return True
            raise_for_rejection(rej, user_id)
        return True
