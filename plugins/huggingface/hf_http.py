"""Hugging Face 插件纯标准库 HTTP/HTTPS 与 HTTP CONNECT / SOCKS5 代理传输层及令牌脱敏工具。"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import struct
import urllib.parse
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol

import solen_plugin
from hf_quant import ensure_public_hostname, has_control_char, parse_ascii_size

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

DEFAULT_TIMEOUT = 25.0
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_REDIRECTS = 6
STREAM_CHUNK_BYTES = 65536
MIN_PORT = 1
MAX_PORT = 65535
MIN_SECRET_REDACT_LEN = 4
ASCII_CONTROL_MIN = 32
MAX_CONNECT_HEADER_BYTES = 16384

HTTP_OK = 200
HTTP_PARTIAL_CONTENT = 206
HTTP_MOVED_PERMANENTLY = 301
HTTP_FOUND = 302
HTTP_SEE_OTHER = 303
HTTP_BAD_REQUEST = 400
HTTP_UNAUTHORIZED = 401
HTTP_FORBIDDEN = 403
HTTP_NOT_FOUND = 404
HTTP_PROXY_AUTH_REQUIRED = 407
HTTP_GONE = 410
HTTP_RANGE_NOT_SATISFIABLE = 416
HTTP_TOO_MANY_REQUESTS = 429
HTTP_SERVER_ERROR = 500
REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})

SOCKS5_VER = 0x05
SOCKS5_AUTH_NONE = 0x00
SOCKS5_AUTH_USERPASS = 0x02
SOCKS5_AUTH_NO_ACCEPTABLE = 0xFF
SOCKS5_USERPASS_VER = 0x01
SOCKS5_CMD_CONNECT = 0x01
SOCKS5_ATYP_IPV4 = 0x01
SOCKS5_ATYP_DOMAIN = 0x03
SOCKS5_ATYP_IPV6 = 0x04
SOCKS5_REP_SUCCEEDED = 0x00
IPV4_BYTES = 4
IPV6_BYTES = 16
MAX_SOCKS_CREDS_BYTES = 255
MAX_DOMAIN_BYTES = 255

_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bhf_[A-Za-z0-9]{8,}\b"),
    re.compile(r"\bapi_org_[A-Za-z0-9]{8,}\b"),
    re.compile(r"(?i)\b(Bearer|token)\s+[^\s\"',;]+"),
    re.compile(r"://[^/\s:@]+:[^/\s@]+@"),
)


def redact_secrets(text: str, secrets: Sequence[str] = ()) -> str:
    """从错误或诊断字符串中抹除所有已知令牌、Hugging Face `hf_...` 令牌及 URL 内嵌口令。"""
    cleaned = solen_plugin.clean_str(text)
    for raw_secret in secrets:
        secret = raw_secret.strip()
        if len(secret) >= MIN_SECRET_REDACT_LEN:
            cleaned = cleaned.replace(secret, "<redacted>")
            quoted = urllib.parse.quote(secret, safe="")
            if len(quoted) >= MIN_SECRET_REDACT_LEN:
                cleaned = cleaned.replace(quoted, "<redacted>")
    cleaned = _TOKEN_PATTERNS[0].sub("<redacted>", cleaned)
    cleaned = _TOKEN_PATTERNS[1].sub("<redacted>", cleaned)
    cleaned = _TOKEN_PATTERNS[2].sub(r"\1 <redacted>", cleaned)
    return _TOKEN_PATTERNS[3].sub("://<redacted>@", cleaned)


@dataclass(frozen=True)
class HttpResponse:
    """单次 HTTP 请求响应（非流式）。"""

    status: int
    headers: dict[str, str]
    body: bytes
    url: str

    def header(self, name: str) -> str:
        """按大小写不敏感方式读取响应头。"""
        return self.headers.get(name.lower(), "")

    def json_obj(self) -> object:
        """将响应字节解码为 JSON 值；非法 JSON 抛出协议 `other` 错误。"""
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as err:
            solen_plugin.fail("other", "上游服务返回了无法解析的 JSON 响应", cause=err)


def _empty_headers() -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class HttpRequest:
    """发往传输层的单次 HTTP 请求描述。"""

    url: str
    method: str = "GET"
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    body: bytes | None = None
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    follow_redirects: bool = True
    max_bytes: int = MAX_JSON_BYTES
    secrets: tuple[str, ...] = ()


@dataclass(frozen=True)
class StreamDownloadSpec:
    """流式断点续传下载参数。"""

    url: str
    dest_dir: Path
    dest_name: str
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    proxy: str = ""
    expected_size: int | None = None
    expected_sha256: str | None = None
    timeout: float = DEFAULT_TIMEOUT
    secrets: tuple[str, ...] = ()


class HfTransport(Protocol):
    """可替换的 HTTP 传输接口，隔离真实网络套接字与离线单元测试桩。"""

    def request(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送 HTTP 请求并返回有界响应体。"""
        ...

    def download_to_file(self, spec: StreamDownloadSpec, *, ctx: solen_plugin.Context) -> None:
        """支持 `.part` 续传、限速、取消与可选 SHA-256 核验的流式文件下载。"""
        ...


@dataclass(frozen=True)
class ParsedProxy:
    """经格式校验后的代理服务器坐标。"""

    scheme: str
    host: str
    port: int
    username: str
    password: str


def parse_proxy_url(proxy_url: str) -> ParsedProxy | None:
    """校验并解析宿主传入的代理 URL；空串返回 `None`。"""
    trimmed = proxy_url.strip()
    if not trimmed:
        return None
    try:
        parsed = urllib.parse.urlsplit(trimmed)
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("proxy", "代理地址或端口格式不合法", cause=err)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "socks5", "socks5h"}:
        solen_plugin.fail("proxy", f"不支持的代理协议：{scheme}")
    host = parsed.hostname or ""
    if not host or port is None or not (MIN_PORT <= port <= MAX_PORT):
        solen_plugin.fail("proxy", "代理地址缺少有效主机或端口")
    username = urllib.parse.unquote(parsed.username or "")
    password = urllib.parse.unquote(parsed.password or "")
    return ParsedProxy(scheme=scheme, host=host, port=port, username=username, password=password)


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            msg = "代理服务器在握手期间提前关闭连接"
            raise EOFError(msg)
        buf.extend(chunk)
    return bytes(buf)


def _socks5_authenticate(sock: socket.socket, proxy: ParsedProxy) -> None:
    has_creds = bool(proxy.username or proxy.password)
    methods = bytes([SOCKS5_AUTH_NONE, SOCKS5_AUTH_USERPASS]) if has_creds else bytes([SOCKS5_AUTH_NONE])
    sock.sendall(bytes([SOCKS5_VER, len(methods)]) + methods)
    ver, chosen = _recv_exact(sock, 2)
    if ver != SOCKS5_VER or chosen == SOCKS5_AUTH_NO_ACCEPTABLE:
        solen_plugin.fail("proxy", "SOCKS5 代理拒绝认证方式")
    if chosen == SOCKS5_AUTH_USERPASS:
        user_bytes = proxy.username.encode("utf-8")
        pass_bytes = proxy.password.encode("utf-8")
        if len(user_bytes) > MAX_SOCKS_CREDS_BYTES or len(pass_bytes) > MAX_SOCKS_CREDS_BYTES:
            solen_plugin.fail("proxy", "SOCKS5 代理凭据长度超出限制")
        auth_pkt = bytes([SOCKS5_USERPASS_VER, len(user_bytes)]) + user_bytes + bytes([len(pass_bytes)]) + pass_bytes
        sock.sendall(auth_pkt)
        auth_ver, status = _recv_exact(sock, 2)
        if auth_ver != SOCKS5_USERPASS_VER or status != 0x00:
            solen_plugin.fail("proxy", "SOCKS5 代理用户名或密码认证失败")
    elif chosen != SOCKS5_AUTH_NONE:
        solen_plugin.fail("proxy", f"SOCKS5 代理返回了未知的认证方式：{chosen}")


def _socks5_target_addr(target_host: str, *, remote_dns: bool) -> bytes:
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, target_host)
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, target_host)
    if not remote_dns:
        infos = socket.getaddrinfo(target_host, None, type=socket.SOCK_STREAM)
        if infos:
            family, _, _, _, sockaddr = infos[0]
            ip_str = str(sockaddr[0])
            if family == socket.AF_INET:
                return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, ip_str)
            if family == socket.AF_INET6:
                return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, ip_str)
    host_bytes = target_host.encode("idna")
    if not host_bytes or len(host_bytes) > MAX_DOMAIN_BYTES:
        solen_plugin.fail("other", f"目标主机名长度不合法：{target_host!r}")
    return bytes([SOCKS5_ATYP_DOMAIN, len(host_bytes)]) + host_bytes


def _open_socks5_socket(
    proxy: ParsedProxy,
    target_host: str,
    target_port: int,
    timeout: float,
) -> socket.socket:
    try:
        sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    except OSError as err:
        solen_plugin.fail("proxy", f"无法连接 SOCKS5 代理服务器 {proxy.host}:{proxy.port}", cause=err)
    try:
        sock.settimeout(timeout)
        _socks5_authenticate(sock, proxy)
        addr_part = _socks5_target_addr(target_host, remote_dns=proxy.scheme == "socks5h")
        req_pkt = bytes([SOCKS5_VER, SOCKS5_CMD_CONNECT, 0x00]) + addr_part + struct.pack("!H", target_port)
        sock.sendall(req_pkt)
        ver, rep, _rsv, atyp = _recv_exact(sock, 4)
        if ver != SOCKS5_VER or rep != SOCKS5_REP_SUCCEEDED:
            solen_plugin.fail("proxy", f"SOCKS5 代理连接目标主机失败（状态码 {rep}）")
        if atyp == SOCKS5_ATYP_IPV4:
            _recv_exact(sock, IPV4_BYTES + 2)
        elif atyp == SOCKS5_ATYP_IPV6:
            _recv_exact(sock, IPV6_BYTES + 2)
        elif atyp == SOCKS5_ATYP_DOMAIN:
            dlen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, dlen + 2)
        else:
            solen_plugin.fail("proxy", f"SOCKS5 代理返回了未知地址类型：{atyp}")
    except BaseException:
        sock.close()
        raise
    return sock


def _proxy_basic_auth_header(proxy: ParsedProxy) -> dict[str, str]:
    if not (proxy.username or proxy.password):
        return {}
    raw = f"{proxy.username}:{proxy.password}".encode()
    encoded = base64.b64encode(raw).decode("ascii")
    return {"Proxy-Authorization": f"Basic {encoded}"}


def _validate_target_url(url: str, *, allow_loopback_http: bool = False) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    raw_host = (parsed.hostname or "").strip()
    if scheme not in {"https", "http"} or not raw_host:
        solen_plugin.fail("unsupported", f"不支持的请求地址：{url}")
    if parsed.username or parsed.password:
        solen_plugin.fail("other", "请求地址不允许内嵌用户名或口令")

    normalized_host = raw_host.lower().rstrip(".")
    if scheme == "http":
        if allow_loopback_http and normalized_host in {"127.0.0.1", "localhost", "::1"}:
            host = normalized_host
        else:
            solen_plugin.fail("unsupported", f"禁止发送明文 HTTP 请求：{normalized_host}")
    else:
        host = ensure_public_hostname(raw_host, what="请求地址")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        solen_plugin.fail("unsupported", "请求地址端口无效", cause=err)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host, port, path


def _open_connection(
    scheme: str,
    host: str,
    port: int,
    proxy: ParsedProxy | None,
    timeout: float,
) -> tuple[http.client.HTTPConnection, str | None]:
    ssl_ctx = ssl.create_default_context() if scheme == "https" else None
    if proxy is None:
        conn: http.client.HTTPConnection = (
            http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl_ctx)
            if ssl_ctx is not None
            else http.client.HTTPConnection(host, port, timeout=timeout)
        )
        conn.connect()
        return conn, None

    if proxy.scheme in {"socks5", "socks5h"}:
        raw_sock = _open_socks5_socket(proxy, host, port, timeout)
        try:
            sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=host) if ssl_ctx is not None else raw_sock
        except BaseException:
            raw_sock.close()
            raise
        conn = (
            http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl_ctx)
            if ssl_ctx is not None
            else http.client.HTTPConnection(host, port, timeout=timeout)
        )
        conn.sock = sock
        return conn, None

    return _open_http_proxy_connection(scheme, host, port, proxy, timeout)


def _tunnel_over_tls_proxy(
    p_ssl: ssl.SSLContext,
    target_ssl: ssl.SSLContext,
    proxy: ParsedProxy,
    target_addr: tuple[str, int],
    timeout: float,
) -> ssl.SSLSocket:
    target_host, target_port = target_addr
    raw_psock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    psock = p_ssl.wrap_socket(raw_psock, server_hostname=proxy.host)
    try:
        lines = [f"CONNECT {target_host}:{target_port} HTTP/1.1", f"Host: {target_host}:{target_port}"]
        for k, v in _proxy_basic_auth_header(proxy).items():
            lines.append(f"{k}: {v}")
        psock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = psock.recv(1024)
            if not chunk or len(buf) > MAX_CONNECT_HEADER_BYTES:
                solen_plugin.fail("proxy", "HTTPS 代理 CONNECT 隧道握手响应异常")
            buf.extend(chunk)
        status_line = buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        if " 407 " in status_line:
            solen_plugin.fail("proxy", "HTTPS 代理服务器要求身份认证（407）")
        if " 200 " not in status_line:
            solen_plugin.fail("proxy", f"HTTPS 代理 CONNECT 隧道失败：{status_line}")
        return target_ssl.wrap_socket(psock, server_hostname=target_host)
    except BaseException:
        psock.close()
        raise


def _open_http_proxy_connection(
    scheme: str,
    host: str,
    port: int,
    proxy: ParsedProxy,
    timeout: float,
) -> tuple[http.client.HTTPConnection, str | None]:
    ssl_ctx = ssl.create_default_context() if scheme == "https" else None
    p_ssl = ssl.create_default_context() if proxy.scheme == "https" else None
    proxy_headers = _proxy_basic_auth_header(proxy)
    try:
        if ssl_ctx is not None:
            if p_ssl is not None:
                tunneled_sock = _tunnel_over_tls_proxy(p_ssl, ssl_ctx, proxy, (host, port), timeout)
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    host, port, timeout=timeout, context=ssl_ctx
                )
                conn.sock = tunneled_sock
            else:
                conn = http.client.HTTPSConnection(proxy.host, proxy.port, timeout=timeout, context=ssl_ctx)
                conn.set_tunnel(host, port, headers=proxy_headers)
                conn.connect()
            return conn, None
        conn = (
            http.client.HTTPSConnection(proxy.host, proxy.port, timeout=timeout, context=p_ssl)
            if p_ssl is not None
            else http.client.HTTPConnection(proxy.host, proxy.port, timeout=timeout)
        )
        conn.connect()
    except OSError as err:
        if "407" in str(err):
            solen_plugin.fail("proxy", "HTTP 代理服务器要求身份认证（407）", cause=err)
        solen_plugin.fail("proxy", f"连接 HTTP 代理服务器 {proxy.host}:{proxy.port} 失败", cause=err)
    return conn, proxy_headers.get("Proxy-Authorization")


def _check_no_https_downgrade(old_url: str, new_url: str) -> None:
    if old_url.lower().startswith("https://") and not new_url.lower().startswith("https://"):
        solen_plugin.fail("network", "禁止从 HTTPS 重定向降级至明文 HTTP")


def assert_url_has_no_secret(url: str, secret_token: str = "") -> str:
    """校验返回给宿主引擎的直链为公网 `https://` 地址且不夹带任何个人访问令牌或内网 SSRF 目标。"""
    trimmed = url.strip()
    parsed = urllib.parse.urlsplit(trimmed)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        solen_plugin.fail("network", "下载地址必须使用有效的 HTTPS 协议")
    if parsed.username or parsed.password:
        solen_plugin.fail("other", "拒绝向宿主返回内嵌凭据的下载地址")
    ensure_public_hostname(parsed.hostname, what="下载地址")
    tok = secret_token.strip()
    quoted_tok = urllib.parse.quote(tok, safe="") if tok else ""
    if tok and (tok in trimmed or (quoted_tok and quoted_tok in trimmed)):
        solen_plugin.fail("other", "拒绝向宿主返回包含访问令牌的下载地址")
    return trimmed


def build_safe_redirect(
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    expected_checksum: str | None = None,
    secret_token: str = "",
) -> dict[str, object]:
    """构造返回给宿主的零凭据 `redirect` 响应，强制校验 `https://` 且不含任何令牌或鉴权头。"""
    trimmed = assert_url_has_no_secret(url, secret_token)
    clean_headers: dict[str, str] = {}
    tok = secret_token.strip()
    quoted_tok = urllib.parse.quote(tok, safe="") if tok else ""

    for k, v in (headers or {}).items():
        if k.lower() in {"authorization", "cookie"}:
            solen_plugin.fail("other", f"拒绝向宿主返回敏感重定向请求头：{k}")
        if tok and (tok in v or (quoted_tok and quoted_tok in v)):
            solen_plugin.fail("other", "拒绝向宿主返回包含访问令牌的重定向请求头")
        clean_headers[k] = v

    payload: dict[str, object] = {"url": trimmed, "headers": clean_headers}
    if expected_checksum:
        payload["expected_checksum"] = expected_checksum
    return {"redirect": payload}


def is_same_origin(url_a: str, url_b: str) -> bool:
    """判断两个 URL 是否属于完全相同的 `(scheme, host, port)` 源。"""
    pa = urllib.parse.urlsplit(url_a)
    pb = urllib.parse.urlsplit(url_b)
    port_a = pa.port or (443 if pa.scheme.lower() == "https" else 80)
    port_b = pb.port or (443 if pb.scheme.lower() == "https" else 80)
    return (
        pa.scheme.lower() == pb.scheme.lower()
        and (pa.hostname or "").lower().rstrip(".") == (pb.hostname or "").lower().rstrip(".")
        and port_a == port_b
    )


def strip_cross_origin_sensitive_headers(
    old_url: str,
    new_url: str,
    headers: Mapping[str, str],
) -> dict[str, str]:
    """跨源跳转时剥离 `Authorization` 与 `Cookie`，防止向外部 CDN 对象存储泄漏 Hugging Face Token。"""
    if is_same_origin(old_url, new_url):
        return dict(headers)
    return {k: v for k, v in headers.items() if k.lower() not in {"authorization", "cookie"}}


def _classify_transport_exception(
    err: BaseException,
    secrets: Sequence[str],
    *,
    connect_phase: bool,
) -> solen_plugin.PluginError:
    if isinstance(err, solen_plugin.CancelledError):
        return err
    if isinstance(err, solen_plugin.PluginError):
        return solen_plugin.PluginError(
            err.kind,
            redact_secrets(err.detail, secrets),
            reason=err.reason,
            account_id=err.account_id,
        )
    msg = redact_secrets(str(err) or type(err).__name__, secrets)
    if isinstance(err, (ConnectionResetError, ssl.SSLEOFError, ssl.SSLZeroReturnError, http.client.IncompleteRead)):
        return solen_plugin.PluginError("reset", f"网络连接在传输期间被重置：{msg}")
    if isinstance(err, TimeoutError):
        if connect_phase:
            return solen_plugin.PluginError("unreachable", "连接目标服务器超时")
        return solen_plugin.PluginError("network", f"读取服务器响应超时：{msg}")
    return solen_plugin.PluginError("network", f"网络请求失败：{msg}")


@dataclass(frozen=True)
class _RoundtripSpec:
    url: str
    method: str
    headers: Mapping[str, str]
    body: bytes | None
    proxy: ParsedProxy | None
    timeout: float
    max_bytes: int
    skip_redirect_body: bool
    secrets: Sequence[str]
    allow_loopback_http: bool = False


def _read_bounded_body(
    resp: http.client.HTTPResponse,
    max_bytes: int,
    ctx: solen_plugin.Context | None,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        if ctx is not None:
            ctx.check_cancelled()
        chunk = resp.read(min(STREAM_CHUNK_BYTES, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            solen_plugin.fail("other", f"响应体大小超出安全上限（{max_bytes} 字节）")
        chunks.append(chunk)
    return b"".join(chunks)


def _execute_roundtrip(
    spec: _RoundtripSpec,
    ctx: solen_plugin.Context | None,
) -> HttpResponse:
    scheme, host, port, path = _validate_target_url(spec.url, allow_loopback_http=spec.allow_loopback_http)
    try:
        conn, proxy_auth = _open_connection(scheme, host, port, spec.proxy, spec.timeout)
    except BaseException as err:
        if ctx is not None and ctx.is_cancelled:
            raise solen_plugin.CancelledError from err
        raise _classify_transport_exception(err, spec.secrets, connect_phase=True) from err

    if ctx is not None:
        ctx.on_cancel(conn.close)

    req_target = (
        spec.url if (spec.proxy is not None and scheme == "http" and spec.proxy.scheme in {"http", "https"}) else path
    )
    wire_headers = dict(spec.headers)
    wire_headers.setdefault("Host", host if port in {80, 443} else f"{host}:{port}")
    if proxy_auth:
        wire_headers["Proxy-Authorization"] = proxy_auth

    try:
        conn.request(spec.method, req_target, body=spec.body, headers=wire_headers)
        resp = conn.getresponse()
        status = int(resp.status)
        if status == HTTP_PROXY_AUTH_REQUIRED:
            solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        if spec.method == "HEAD" or (spec.skip_redirect_body and status in REDIRECT_STATUSES):
            body = b""
        else:
            body = _read_bounded_body(resp, spec.max_bytes, ctx)
        return HttpResponse(status=status, headers=resp_headers, body=body, url=spec.url)
    except BaseException as err:
        if ctx is not None and ctx.is_cancelled:
            raise solen_plugin.CancelledError from err
        raise _classify_transport_exception(err, spec.secrets, connect_phase=False) from err
    finally:
        with contextlib.suppress(Exception):
            conn.close()


def _hash_existing_file(path: Path, ctx: solen_plugin.Context) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            ctx.check_cancelled()
            chunk = fh.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class StdHttpTransport:
    """基于 Python 标准库 `http.client` 与 `ssl` 的 HTTP/SOCKS5 传输实现。"""

    def __init__(self, *, allow_loopback_http: bool = False) -> None:
        """初始化标准库传输层；生产环境默认严禁明文 HTTP 与本地回环目标。"""
        self._allow_loopback_http = allow_loopback_http

    def request(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """执行单次（或自动跟随安全重定向的）HTTP 请求，跨源跳转自动剥离 `Authorization`。"""
        proxy = parse_proxy_url(req.proxy)
        secrets = (*req.secrets, proxy.password if proxy else "")
        cur_url = req.url
        cur_method = req.method.upper()
        cur_headers = dict(req.headers)
        cur_body = req.body

        for _ in range(MAX_REDIRECTS + 1):
            if ctx is not None:
                ctx.check_cancelled()
            resp = _execute_roundtrip(
                _RoundtripSpec(
                    url=cur_url,
                    method=cur_method,
                    headers=cur_headers,
                    body=cur_body,
                    proxy=proxy,
                    timeout=req.timeout,
                    max_bytes=req.max_bytes,
                    skip_redirect_body=req.follow_redirects,
                    secrets=secrets,
                    allow_loopback_http=self._allow_loopback_http,
                ),
                ctx,
            )
            location = resp.header("location").strip()
            if req.follow_redirects and resp.status in REDIRECT_STATUSES and location:
                next_url = urllib.parse.urljoin(cur_url, location)
                _check_no_https_downgrade(cur_url, next_url)
                cur_headers = strip_cross_origin_sensitive_headers(cur_url, next_url, cur_headers)
                if resp.status == HTTP_SEE_OTHER or (
                    resp.status in {HTTP_MOVED_PERMANENTLY, HTTP_FOUND} and cur_method == "POST"
                ):
                    cur_method = "GET"
                    cur_body = None
                    cur_headers.pop("Content-Length", None)
                    cur_headers.pop("Content-Type", None)
                cur_url = next_url
                continue
            return resp

        return solen_plugin.fail("network", "HTTP 重定向次数超出上限")

    def download_to_file(self, spec: StreamDownloadSpec, *, ctx: solen_plugin.Context) -> None:
        """流式下载单个文件至 `dest_dir / dest_name`，支持 `GET` 跟随重定向、`.part` 续传与 SHA-256 终验。"""
        _validate_dest_name(spec.dest_name)
        try:
            spec.dest_dir.mkdir(parents=True, exist_ok=True)
        except OSError as err:
            solen_plugin.fail("disk", f"无法创建下载暂存目录：{err}", cause=err)

        target = spec.dest_dir / spec.dest_name
        part = spec.dest_dir / f"{spec.dest_name}.part"
        existing = part.stat().st_size if part.is_file() else 0
        proxy = parse_proxy_url(spec.proxy)
        secrets = (*spec.secrets, proxy.password if proxy else "")

        cur_headers = dict(spec.headers)
        if existing > 0:
            cur_headers["Range"] = f"bytes={existing}-"

        self._stream_into_part(
            _StreamWriteInput(
                url=spec.url,
                headers=cur_headers,
                part_path=part,
                existing_bytes=existing,
                proxy=proxy,
                timeout=spec.timeout,
                expected_size=spec.expected_size,
                secrets=secrets,
                allow_loopback_http=self._allow_loopback_http,
            ),
            ctx,
        )
        _verify_downloaded_part(part, spec.expected_size, spec.expected_sha256, ctx)
        try:
            if target.exists() or target.is_symlink():
                target.unlink()
            part.replace(target)
        except OSError as err:
            solen_plugin.fail("disk", f"写入目标文件失败：{err}", cause=err)

    def _stream_into_part(self, inp: _StreamWriteInput, ctx: solen_plugin.Context) -> None:
        cur_url = inp.url
        cur_headers = dict(inp.headers)
        for _ in range(MAX_REDIRECTS + 1):
            ctx.check_cancelled()
            hop_inp = _StreamWriteInput(
                url=cur_url,
                headers=cur_headers,
                part_path=inp.part_path,
                existing_bytes=inp.existing_bytes,
                proxy=inp.proxy,
                timeout=inp.timeout,
                expected_size=inp.expected_size,
                secrets=inp.secrets,
                allow_loopback_http=inp.allow_loopback_http,
            )
            next_loc = self._stream_single_hop(hop_inp, ctx)
            if next_loc is None:
                return
            next_url = urllib.parse.urljoin(cur_url, next_loc)
            _check_no_https_downgrade(cur_url, next_url)
            cur_headers = strip_cross_origin_sensitive_headers(cur_url, next_url, cur_headers)
            cur_url = next_url
        solen_plugin.fail("network", "下载流 HTTP 重定向次数超出上限")

    @staticmethod
    def _stream_single_hop(inp: _StreamWriteInput, ctx: solen_plugin.Context) -> str | None:
        scheme, host, port, path = _validate_target_url(inp.url, allow_loopback_http=inp.allow_loopback_http)
        try:
            conn, proxy_auth = _open_connection(scheme, host, port, inp.proxy, inp.timeout)
        except BaseException as err:
            if ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_transport_exception(err, inp.secrets, connect_phase=True) from err

        ctx.on_cancel(conn.close)
        req_target = (
            inp.url if (inp.proxy is not None and scheme == "http" and inp.proxy.scheme in {"http", "https"}) else path
        )
        wire_headers = dict(inp.headers)
        wire_headers.setdefault("Host", host if port in {80, 443} else f"{host}:{port}")
        if proxy_auth:
            wire_headers["Proxy-Authorization"] = proxy_auth

        try:
            conn.request("GET", req_target, headers=wire_headers)
            resp = conn.getresponse()
            loc = (resp.getheader("Location") or "").strip()
            if int(resp.status) in REDIRECT_STATUSES and loc:
                return loc
            _copy_response_to_part(resp, inp, ctx)
        except BaseException as err:
            if ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_transport_exception(err, inp.secrets, connect_phase=False) from err
        finally:
            with contextlib.suppress(Exception):
                conn.close()
        return None


@dataclass(frozen=True)
class _StreamWriteInput:
    url: str
    headers: Mapping[str, str]
    part_path: Path
    existing_bytes: int
    proxy: ParsedProxy | None
    timeout: float
    expected_size: int | None
    secrets: Sequence[str]
    allow_loopback_http: bool = False


def _check_stream_status(status: int, inp: _StreamWriteInput, ctx: solen_plugin.Context) -> bool:
    if status == HTTP_PROXY_AUTH_REQUIRED:
        solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
    if status == HTTP_TOO_MANY_REQUESTS:
        solen_plugin.fail("rate_limited", "请求过于频繁（HTTP 429），请稍后重试")
    if status == HTTP_RANGE_NOT_SATISFIABLE and inp.existing_bytes > 0:
        if inp.expected_size is not None and inp.existing_bytes == inp.expected_size:
            ctx.progress(float(inp.existing_bytes), float(inp.expected_size))
            return True
        with contextlib.suppress(OSError):
            inp.part_path.unlink()
        solen_plugin.fail("network", "断点范围超出远端文件大小，已清理损坏片段，请重试")
    if status not in {HTTP_OK, HTTP_PARTIAL_CONTENT}:
        solen_plugin.fail("network", f"下载请求返回 HTTP {status}")
    return False


def _copy_response_to_part(
    resp: http.client.HTTPResponse,
    inp: _StreamWriteInput,
    ctx: solen_plugin.Context,
) -> None:
    status = int(resp.status)
    if _check_stream_status(status, inp, ctx):
        return

    resuming = status == HTTP_PARTIAL_CONTENT and inp.existing_bytes > 0
    mode = "ab" if resuming else "wb"
    done = inp.existing_bytes if resuming else 0
    raw_len = resp.getheader("Content-Length") or ""
    parsed_len = parse_ascii_size(raw_len)
    total = (done + parsed_len) if parsed_len is not None else inp.expected_size
    if done > 0:
        ctx.progress(float(done), float(total) if total is not None else None)

    try:
        with inp.part_path.open(mode) as wf:
            while True:
                ctx.check_cancelled()
                chunk = resp.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                wf.write(chunk)
                done += len(chunk)
                ctx.progress(float(done), float(total) if total is not None else None)
                ctx.throttle(len(chunk))
            wf.flush()
            os.fsync(wf.fileno())
    except OSError as err:
        if ctx.is_cancelled:
            raise solen_plugin.CancelledError from err
        solen_plugin.fail("disk", f"写入本地暂存文件失败：{err}", cause=err)


def _verify_downloaded_part(
    part_path: Path,
    expected_size: int | None,
    expected_sha256: str | None,
    ctx: solen_plugin.Context,
) -> None:
    if not part_path.is_file():
        solen_plugin.fail("disk", "下载暂存文件不存在")
    actual_size = part_path.stat().st_size
    if expected_size is not None and actual_size != expected_size:
        with contextlib.suppress(OSError):
            part_path.unlink()
        solen_plugin.fail("network", f"下载字节数不完整（预期 {expected_size} B，实际 {actual_size} B）")
    if expected_sha256:
        clean_expected = expected_sha256.removeprefix("sha256:").strip().lower()
        actual_hex = _hash_existing_file(part_path, ctx)
        if actual_hex != clean_expected:
            with contextlib.suppress(OSError):
                part_path.unlink()
            solen_plugin.fail(
                "other", f"文件 SHA-256 校验未通过（预期 {clean_expected[:12]}…，实际 {actual_hex[:12]}…）"
            )


def _validate_dest_name(name: str) -> None:
    if not name or "/" in name or "\\" in name or name in {".", ".."} or has_control_char(name):
        solen_plugin.fail("other", f"输出文件名不合法：{name!r}")
