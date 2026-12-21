"""WebDAV / OpenList 纯标准库 HTTP/HTTPS 与 HTTP CONNECT / SOCKS5 代理传输层。"""

from __future__ import annotations

import base64
import contextlib
import http.client
import os
import re
import socket
import ssl
import struct
import urllib.parse
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol

import solen_plugin

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

DEFAULT_TIMEOUT = 25.0
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_REDIRECTS = 6
STREAM_CHUNK_BYTES = 65536
MIN_PORT = 1
MAX_PORT = 65535
MIN_SECRET_REDACT_LEN = 3
ASCII_CONTROL_MIN = 32
ASCII_DEL = 0x7F
MAX_CONNECT_HEADER_BYTES = 16384

HTTP_OK = 200
HTTP_PARTIAL_CONTENT = 206
HTTP_MULTI_STATUS = 207
HTTP_MOVED_PERMANENTLY = 301
HTTP_FOUND = 302
HTTP_SEE_OTHER = 303
HTTP_UNAUTHORIZED = 401
HTTP_FORBIDDEN = 403
HTTP_NOT_FOUND = 404
HTTP_METHOD_NOT_ALLOWED = 405
HTTP_PROXY_AUTH_REQUIRED = 407
HTTP_GONE = 410
HTTP_RANGE_NOT_SATISFIABLE = 416
HTTP_TOO_MANY_REQUESTS = 429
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

_AUTH_HEADER_RE = re.compile(r"(?i)\b(Basic|Bearer|Digest)\s+[^\s\"',;]+")
_URL_CREDS_RE = re.compile(r"://[^/\s:@]+:[^/\s@]+@")


def has_control_char(text: str) -> bool:
    """判断字符串是否包含 ASCII 控制字符（含 CR/LF/NUL）。"""
    return any(ord(ch) < ASCII_CONTROL_MIN or ord(ch) == ASCII_DEL for ch in text)


def redact_secrets(text: str, secrets: Sequence[str] = ()) -> str:
    """从错误或诊断文本中抹除已知密码、鉴权头及 URL 内嵌口令。"""
    cleaned = solen_plugin.clean_str(text)
    for raw_secret in secrets:
        secret = raw_secret.strip()
        if len(secret) >= MIN_SECRET_REDACT_LEN:
            cleaned = cleaned.replace(secret, "<redacted>")
            quoted = urllib.parse.quote(secret, safe="")
            if len(quoted) >= MIN_SECRET_REDACT_LEN:
                cleaned = cleaned.replace(quoted, "<redacted>")
    cleaned = _AUTH_HEADER_RE.sub(r"\1 <redacted>", cleaned)
    return _URL_CREDS_RE.sub("://<redacted>@", cleaned)


def parse_ascii_size(raw: str | None) -> int | None:
    """解析非负 ASCII 十进制字节长度。"""
    if not raw:
        return None
    trimmed = raw.strip()
    if not trimmed.isascii() or not trimmed.isdigit():
        return None
    return int(trimmed)


def basic_auth_header(username: str, password: str) -> dict[str, str]:
    """根据用户名与密码构造 HTTP Basic 鉴权头；两者皆空时返回空字典。"""
    if not username and not password:
        return {}
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def is_same_origin(url_a: str, url_b: str) -> bool:
    """判断两个 URL 是否同源 `(scheme, host, port)`；非法端口安全返回 `False`。"""
    pa = urllib.parse.urlsplit(url_a)
    pb = urllib.parse.urlsplit(url_b)
    try:
        port_a = pa.port or (443 if pa.scheme.lower() == "https" else 80)
        port_b = pb.port or (443 if pb.scheme.lower() == "https" else 80)
    except ValueError:
        return False
    return (
        pa.scheme.lower() == pb.scheme.lower()
        and (pa.hostname or "").lower().rstrip(".") == (pb.hostname or "").lower().rstrip(".")
        and port_a == port_b
    )


def _format_host_port(host: str, port: int) -> str:
    wire_host = f"[{host}]" if ":" in host else host
    return f"{wire_host}:{port}"


def _format_host_header(scheme: str, host: str, port: int) -> str:
    wire_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    return wire_host if port == default_port else f"{wire_host}:{port}"


def strip_cross_origin_sensitive_headers(old_url: str, new_url: str, headers: Mapping[str, str]) -> dict[str, str]:
    """跨源重定向时剥离 `Authorization` 与 `Cookie`。"""
    if is_same_origin(old_url, new_url):
        return dict(headers)
    return {k: v for k, v in headers.items() if k.lower() not in {"authorization", "cookie"}}


def _empty_headers() -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class HttpResponse:
    """单次非流式 HTTP/WebDAV 响应。"""

    status: int
    headers: dict[str, str]
    body: bytes
    url: str

    def header(self, name: str) -> str:
        """大小写不敏感读取响应头。"""
        return self.headers.get(name.lower(), "")


@dataclass(frozen=True)
class HttpRequest:
    """单次 HTTP/WebDAV 请求描述。"""

    url: str
    method: str = "GET"
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    body: bytes | None = None
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    follow_redirects: bool = True
    max_bytes: int = MAX_RESPONSE_BYTES
    secrets: tuple[str, ...] = ()


@dataclass(frozen=True)
class StreamDownloadSpec:
    """插件代下流式 Range 断点续传参数。"""

    url: str
    dest_dir: Path
    dest_name: str
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    proxy: str = ""
    expected_size: int | None = None
    timeout: float = DEFAULT_TIMEOUT
    secrets: tuple[str, ...] = ()


class DavTransport(Protocol):
    """可替换的 WebDAV 传输接口，便于离线测试与真实网络隔离。"""

    def request(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送只读 HTTP/WebDAV 请求并返回有界响应体。"""
        ...

    def download_to_file(self, spec: StreamDownloadSpec, *, ctx: solen_plugin.Context) -> None:
        """流式 Range 断点续传下载并遵守限速与取消。"""
        ...


@dataclass(frozen=True)
class ParsedProxy:
    """经校验的代理地址。"""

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
    return ParsedProxy(
        scheme=scheme,
        host=host,
        port=port,
        username=urllib.parse.unquote(parsed.username or ""),
        password=urllib.parse.unquote(parsed.password or ""),
    )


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


def _open_socks5_socket(proxy: ParsedProxy, target_host: str, target_port: int, timeout: float) -> socket.socket:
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
    encoded = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode("ascii")
    return {"Proxy-Authorization": f"Basic {encoded}"}


def _validate_request_url(url: str, secrets: Sequence[str] = ()) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("unsupported", f"不支持的 WebDAV 请求地址：{redact_secrets(url, secrets)}")
    if parsed.username or parsed.password:
        solen_plugin.fail("other", "请求地址不允许内嵌用户名或密码")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        solen_plugin.fail("unsupported", "请求地址端口无效", cause=err)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host, port, path


def _tunnel_over_tls_proxy(
    p_ssl: ssl.SSLContext,
    target_ssl: ssl.SSLContext,
    proxy: ParsedProxy,
    target_addr: tuple[str, int],
    timeout: float,
) -> ssl.SSLSocket:
    target_host, target_port = target_addr
    authority = _format_host_port(target_host, target_port)
    raw_psock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    try:
        psock = p_ssl.wrap_socket(raw_psock, server_hostname=proxy.host)
    except BaseException:
        raw_psock.close()
        raise
    try:
        lines = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}"]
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
            return solen_plugin.PluginError("unreachable", "连接 WebDAV 服务器超时")
        return solen_plugin.PluginError("network", f"读取 WebDAV 服务器响应超时：{msg}")
    return solen_plugin.PluginError("network", f"网络请求失败：{msg}")


def _read_bounded_body(resp: http.client.HTTPResponse, max_bytes: int, ctx: solen_plugin.Context | None) -> bytes:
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


def _execute_roundtrip(spec: _RoundtripSpec, ctx: solen_plugin.Context | None) -> HttpResponse:
    # 严格只读边界：仅允许安全读取方法。
    if spec.method.upper() not in {"GET", "HEAD", "OPTIONS", "PROPFIND"}:
        solen_plugin.fail("unsupported", f"WebDAV 只读连接器禁止发送方法：{spec.method}")
    scheme, host, port, path = _validate_request_url(spec.url, spec.secrets)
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
    wire_headers.setdefault("Host", _format_host_header(scheme, host, port))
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


def _validate_dest_name(name: str) -> None:
    if not name or "/" in name or "\\" in name or name in {".", ".."} or has_control_char(name):
        solen_plugin.fail("other", f"输出文件名不合法：{name!r}")


def _check_stream_status(status: int, inp: _StreamWriteInput, ctx: solen_plugin.Context) -> bool:
    if status == HTTP_PROXY_AUTH_REQUIRED:
        solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
    if status == HTTP_TOO_MANY_REQUESTS:
        solen_plugin.fail("rate_limited", "请求过于频繁（HTTP 429），请稍后重试")
    if status == HTTP_UNAUTHORIZED:
        solen_plugin.fail("account_required", "WebDAV 凭据已失效，请重新登录", reason="expired")
    if status == HTTP_FORBIDDEN:
        solen_plugin.fail("account_required", "当前账号无权下载此 WebDAV 文件", reason="forbidden")
    if status in {HTTP_NOT_FOUND, HTTP_GONE}:
        solen_plugin.fail("unavailable", "远端 WebDAV 文件不存在或已被移除")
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


_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", re.IGNORECASE)


def _parse_content_range_start(header: str) -> tuple[int, int | None] | None:
    matched = _CONTENT_RANGE_RE.fullmatch(header.strip())
    if matched is None:
        return None
    start = int(matched.group(1))
    total_raw = matched.group(3)
    total = int(total_raw) if total_raw.isdigit() else None
    return start, total


def _copy_response_to_part(resp: http.client.HTTPResponse, inp: _StreamWriteInput, ctx: solen_plugin.Context) -> None:
    status = int(resp.status)
    if _check_stream_status(status, inp, ctx):
        return
    resuming = status == HTTP_PARTIAL_CONTENT and inp.existing_bytes > 0
    range_total: int | None = None
    if resuming:
        parsed_range = _parse_content_range_start(resp.getheader("Content-Range") or "")
        if parsed_range is None or parsed_range[0] != inp.existing_bytes:
            solen_plugin.fail("network", "服务器返回的 206 Content-Range 起始偏移与本地断点不符，拒绝拼接")
        range_total = parsed_range[1]
    mode = "ab" if resuming else "wb"
    done = inp.existing_bytes if resuming else 0
    parsed_len = parse_ascii_size(resp.getheader("Content-Length"))
    total = (
        range_total
        if range_total is not None
        else ((done + parsed_len) if parsed_len is not None else inp.expected_size)
    )
    if done > 0:
        ctx.progress(float(done), float(total) if total is not None else None)

    written = 0
    try:
        with inp.part_path.open(mode) as wf:
            while True:
                ctx.check_cancelled()
                chunk = resp.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                wf.write(chunk)
                written += len(chunk)
                done += len(chunk)
                ctx.progress(float(done), float(total) if total is not None else None)
                ctx.throttle(len(chunk))
            wf.flush()
            os.fsync(wf.fileno())
    except OSError as err:
        if ctx.is_cancelled:
            raise solen_plugin.CancelledError from err
        solen_plugin.fail("disk", f"写入本地暂存文件失败：{err}", cause=err)
    if parsed_len is not None and written < parsed_len:
        solen_plugin.fail("network", f"连接提前关闭，已保留断点（本次预期 {parsed_len} B，实际收到 {written} B）")


class StdDavTransport:
    """基于 Python 标准库 `http.client` 与 `ssl` 的 WebDAV 只读传输层。"""

    def request(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送只读 HTTP/WebDAV 请求，跨源跳转自动剥离 `Authorization` 与 `Cookie`。"""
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
                ),
                ctx,
            )
            location = resp.header("location").strip()
            if req.follow_redirects and resp.status in REDIRECT_STATUSES and location:
                next_url = urllib.parse.urljoin(cur_url, location)
                cur_headers = strip_cross_origin_sensitive_headers(cur_url, next_url, cur_headers)
                if resp.status == HTTP_SEE_OTHER:
                    cur_method = "GET"
                    cur_body = None
                cur_url = next_url
                continue
            return resp
        return solen_plugin.fail("network", "HTTP 重定向次数超出上限")

    def download_to_file(self, spec: StreamDownloadSpec, *, ctx: solen_plugin.Context) -> None:
        """流式下载单个文件至 `dest_dir / dest_name`，支持 `.part` Range 断点续传与限速。"""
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

        cur_url = spec.url
        cur_headers = dict(spec.headers)
        if existing > 0:
            cur_headers["Range"] = f"bytes={existing}-"

        for _ in range(MAX_REDIRECTS + 1):
            ctx.check_cancelled()
            hop = _StreamWriteInput(
                url=cur_url,
                headers=cur_headers,
                part_path=part,
                existing_bytes=existing,
                proxy=proxy,
                timeout=spec.timeout,
                expected_size=spec.expected_size,
                secrets=secrets,
            )
            next_loc = self._stream_single_hop(hop, ctx)
            if next_loc is None:
                break
            next_url = urllib.parse.urljoin(cur_url, next_loc)
            cur_headers = strip_cross_origin_sensitive_headers(cur_url, next_url, cur_headers)
            cur_url = next_url
        else:
            solen_plugin.fail("network", "下载流 HTTP 重定向次数超出上限")

        if not part.is_file():
            solen_plugin.fail("disk", "下载暂存文件不存在")
        actual_size = part.stat().st_size
        if spec.expected_size is not None and actual_size != spec.expected_size:
            if actual_size > spec.expected_size:
                with contextlib.suppress(OSError):
                    part.unlink()
            solen_plugin.fail("network", f"下载字节数不完整（预期 {spec.expected_size} B，实际 {actual_size} B）")
        try:
            if target.exists() or target.is_symlink():
                target.unlink()
            part.replace(target)
        except OSError as err:
            solen_plugin.fail("disk", f"写入目标文件失败：{err}", cause=err)

    @staticmethod
    def _stream_single_hop(inp: _StreamWriteInput, ctx: solen_plugin.Context) -> str | None:
        scheme, host, port, path = _validate_request_url(inp.url, inp.secrets)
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
        wire_headers.setdefault("Host", _format_host_header(scheme, host, port))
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
