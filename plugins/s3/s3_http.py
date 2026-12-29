"""S3 只读连接器纯标准库 HTTP/HTTPS 与代理传输层（仅允许 `GET` / `HEAD`，全量脱敏凭据）。"""

from __future__ import annotations

import base64
import contextlib
import http.client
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

DEFAULT_TIMEOUT = 25.0
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
STREAM_CHUNK_BYTES = 65536
MIN_PORT = 1
MAX_PORT = 65535
MIN_SECRET_REDACT_LEN = 3
ASCII_CONTROL_MIN = 32
ASCII_DEL = 0x7F
MAX_CONNECT_HEADER_BYTES = 16384

HTTP_OK = 200
HTTP_MOVED_PERMANENTLY = 301
HTTP_TEMPORARY_REDIRECT = 307
HTTP_UNAUTHORIZED = 401
HTTP_FORBIDDEN = 403
HTTP_NOT_FOUND = 404
HTTP_PROXY_AUTH_REQUIRED = 407
HTTP_TOO_MANY_REQUESTS = 429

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

_AUTH_RE = re.compile(r"(?i)\b(AWS4-HMAC-SHA256|Basic|Bearer)\s+[^\r\n\"']+")
_SIG_QUERY_RE = re.compile(r"(?i)(X-Amz-(?:Signature|Credential|Security-Token)=)[^&\s\"']+")
_URL_CREDS_RE = re.compile(r"://[^/\s:@]+:[^/\s@]+@")


def has_control_char(text: str) -> bool:
    """判断字符串是否包含 ASCII 控制字符（含 CR/LF/NUL）。"""
    return any(ord(ch) < ASCII_CONTROL_MIN or ord(ch) == ASCII_DEL for ch in text)


def redact_secrets(text: str, secrets: Sequence[str] = ()) -> str:
    """从错误或诊断文本中抹除已知 Secret Key、签名头、签名查询串与 URL 口令。"""
    cleaned = solen_plugin.clean_str(text)
    for raw_secret in secrets:
        secret = raw_secret.strip()
        if len(secret) >= MIN_SECRET_REDACT_LEN:
            cleaned = cleaned.replace(secret, "<redacted>")
            quoted = urllib.parse.quote(secret, safe="")
            if len(quoted) >= MIN_SECRET_REDACT_LEN:
                cleaned = cleaned.replace(quoted, "<redacted>")
    cleaned = _AUTH_RE.sub(r"\1 <redacted>", cleaned)
    cleaned = _SIG_QUERY_RE.sub(r"\1<redacted>", cleaned)
    return _URL_CREDS_RE.sub("://<redacted>@", cleaned)


def _empty_headers() -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class HttpResponse:
    """单次 S3 只读 HTTP 响应。"""

    status: int
    headers: dict[str, str]
    body: bytes
    url: str

    def header(self, name: str) -> str:
        """大小写不敏感读取响应头。"""
        return self.headers.get(name.lower(), "")


@dataclass(frozen=True)
class HttpRequest:
    """单次 S3 只读 HTTP 请求描述。"""

    url: str
    method: str = "GET"
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = MAX_RESPONSE_BYTES
    secrets: tuple[str, ...] = ()


class S3Transport(Protocol):
    """可替换的 S3 只读传输协议，便于离线单测。"""

    def request(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送只读 `GET` / `HEAD` 请求并返回有界响应体。"""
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
    """校验并解析代理地址；空串返回 `None`。"""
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


def _format_host_port(host: str, port: int) -> str:
    wire_host = f"[{host}]" if ":" in host else host
    return f"{wire_host}:{port}"


def _format_host_header(scheme: str, host: str, port: int) -> str:
    wire_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    return wire_host if port == default_port else f"{wire_host}:{port}"


def _proxy_basic_auth_header(proxy: ParsedProxy) -> dict[str, str]:
    if not (proxy.username or proxy.password):
        return {}
    encoded = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode("ascii")
    return {"Proxy-Authorization": f"Basic {encoded}"}


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            msg = "代理服务器提前关闭连接"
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
        u_bytes = proxy.username.encode("utf-8")
        p_bytes = proxy.password.encode("utf-8")
        if len(u_bytes) > MAX_SOCKS_CREDS_BYTES or len(p_bytes) > MAX_SOCKS_CREDS_BYTES:
            solen_plugin.fail("proxy", "SOCKS5 代理凭据长度超限")
        sock.sendall(bytes([SOCKS5_USERPASS_VER, len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes)
        auth_ver, status = _recv_exact(sock, 2)
        if auth_ver != SOCKS5_USERPASS_VER or status != 0x00:
            solen_plugin.fail("proxy", "SOCKS5 代理认证失败")
    elif chosen != SOCKS5_AUTH_NONE:
        solen_plugin.fail("proxy", f"SOCKS5 代理返回未知认证方式：{chosen}")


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
        solen_plugin.fail("proxy", f"无法连接 SOCKS5 代理 {proxy.host}:{proxy.port}", cause=err)
    try:
        sock.settimeout(timeout)
        _socks5_authenticate(sock, proxy)
        addr_part = _socks5_target_addr(target_host, remote_dns=proxy.scheme == "socks5h")
        sock.sendall(bytes([SOCKS5_VER, SOCKS5_CMD_CONNECT, 0x00]) + addr_part + struct.pack("!H", target_port))
        ver, rep, _rsv, atyp = _recv_exact(sock, 4)
        if ver != SOCKS5_VER or rep != SOCKS5_REP_SUCCEEDED:
            solen_plugin.fail("proxy", f"SOCKS5 代理连接目标失败（状态码 {rep}）")
        if atyp == SOCKS5_ATYP_IPV4:
            _recv_exact(sock, IPV4_BYTES + 2)
        elif atyp == SOCKS5_ATYP_IPV6:
            _recv_exact(sock, IPV6_BYTES + 2)
        elif atyp == SOCKS5_ATYP_DOMAIN:
            dlen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, dlen + 2)
        else:
            solen_plugin.fail("proxy", f"SOCKS5 代理返回未知地址类型：{atyp}")
    except BaseException:
        sock.close()
        raise
    return sock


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
            solen_plugin.fail("proxy", "HTTPS 代理要求认证（407）")
        if " 200 " not in status_line:
            solen_plugin.fail("proxy", f"HTTPS 代理 CONNECT 隧道失败：{status_line}")
        return target_ssl.wrap_socket(psock, server_hostname=target_host)
    except BaseException:
        psock.close()
        raise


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

    p_ssl = ssl.create_default_context() if proxy.scheme == "https" else None
    proxy_headers = _proxy_basic_auth_header(proxy)
    try:
        if ssl_ctx is not None:
            if p_ssl is not None:
                tunneled = _tunnel_over_tls_proxy(p_ssl, ssl_ctx, proxy, (host, port), timeout)
                conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl_ctx)
                conn.sock = tunneled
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
            solen_plugin.fail("proxy", "HTTP 代理要求身份认证（407）", cause=err)
        solen_plugin.fail("proxy", f"连接 HTTP 代理 {proxy.host}:{proxy.port} 失败", cause=err)
    return conn, proxy_headers.get("Proxy-Authorization")


def _validate_url(url: str, secrets: Sequence[str]) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("unsupported", f"不支持的 S3 请求地址：{redact_secrets(url, secrets)}")
    if parsed.username or parsed.password:
        solen_plugin.fail("other", "请求地址不允许内嵌凭据")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        solen_plugin.fail("unsupported", "请求地址端口无效", cause=err)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host, port, path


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
            solen_plugin.fail("other", f"S3 响应体超出安全上限（{max_bytes} 字节）")
        chunks.append(chunk)
    return b"".join(chunks)


def _classify_exception(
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
        return solen_plugin.PluginError("reset", f"S3 网络连接被重置：{msg}")
    if isinstance(err, TimeoutError):
        if connect_phase:
            return solen_plugin.PluginError("unreachable", "连接 S3 存储端点超时")
        return solen_plugin.PluginError("network", f"读取 S3 响应超时：{msg}")
    return solen_plugin.PluginError("network", f"S3 网络请求失败：{msg}")


class StdS3Transport:
    """基于 Python 标准库 `http.client` 与 `ssl` 的 S3 只读传输层。"""

    def request(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送单次只读 `GET` / `HEAD` 请求（S3 SigV4 不盲目自动跨源跳转，避免泄漏签名头）。"""
        method = req.method.upper()
        if method not in {"GET", "HEAD"}:
            solen_plugin.fail("unsupported", f"S3 只读连接器禁止发送方法：{req.method}")
        proxy = parse_proxy_url(req.proxy)
        secrets = (*req.secrets, proxy.password if proxy else "")
        scheme, host, port, path = _validate_url(req.url, secrets)
        try:
            conn, proxy_auth = _open_connection(scheme, host, port, proxy, req.timeout)
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_exception(err, secrets, connect_phase=True) from err

        if ctx is not None:
            ctx.on_cancel(conn.close)
        req_target = req.url if (proxy is not None and scheme == "http" and proxy.scheme in {"http", "https"}) else path
        wire_headers = dict(req.headers)
        wire_headers.setdefault("Host", _format_host_header(scheme, host, port))
        if proxy_auth:
            wire_headers["Proxy-Authorization"] = proxy_auth

        try:
            conn.request(method, req_target, headers=wire_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            if status == HTTP_PROXY_AUTH_REQUIRED:
                solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            body = b"" if method == "HEAD" else _read_bounded_body(resp, req.max_bytes, ctx)
            return HttpResponse(status=status, headers=resp_headers, body=body, url=req.url)
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_exception(err, secrets, connect_phase=False) from err
        finally:
            with contextlib.suppress(Exception):
                conn.close()
