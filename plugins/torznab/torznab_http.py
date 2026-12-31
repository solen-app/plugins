"""Torznab 只读连接器纯标准库 HTTP/HTTPS 与代理传输层（仅允许 `GET`，全量脱敏 `apikey`）。"""

from __future__ import annotations

import base64
import contextlib
import functools
import http.client
import ipaddress
import re
import socket
import ssl
import struct
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol

import solen_plugin

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

DEFAULT_TIMEOUT = 20.0
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_REDIRECTS = 3
STREAM_CHUNK_BYTES = 65536
MIN_PORT = 1
MAX_PORT = 65535
MIN_SECRET_REDACT_LEN = 3
ASCII_CONTROL_MIN = 32
ASCII_DEL = 0x7F
MAX_CONNECT_HEADER_BYTES = 16384

HTTP_OK = 200
HTTP_UNAUTHORIZED = 401
HTTP_FORBIDDEN = 403
HTTP_NOT_FOUND = 404
HTTP_PROXY_AUTH_REQUIRED = 407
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

_APIKEY_QUERY_RE = re.compile(
    r"(?i)((?:api_?key|access_?token|token|passkey|key|auth|secret|password|passwd|pwd)=)[^&\s\"']+"
)
_AUTH_RE = re.compile(r"(?i)\b(Basic|Bearer|Token)\s+[^\s\"',;]+")
_URL_CREDS_RE = re.compile(r"://[^/\s:@]+:[^/\s@]+@")
_ALWAYS_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
    }
)
_ALWAYS_BLOCKED_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)


def has_control_char(text: str) -> bool:
    """判断字符串是否包含任何 Unicode 控制字符（与宿主 `char::is_control()` 一致）。"""
    return any(unicodedata.category(ch) == "Cc" for ch in text)


def clean_single_line_utf8(raw: object, max_bytes: int) -> str:
    """去除 Unicode 控制字符并折叠为单行文本，严格按 UTF-8 字节数安全截断。"""
    if raw is None or isinstance(raw, bool):
        return ""
    cleaned = "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in solen_plugin.clean_str(str(raw)))
    collapsed = " ".join(cleaned.split())
    encoded = collapsed.encode("utf-8")
    if len(encoded) <= max_bytes:
        return collapsed
    return encoded[:max_bytes].decode("utf-8", errors="ignore").rstrip()


def redact_secrets(text: str, secret_values: Sequence[str] = ()) -> str:
    """脱敏报错与日志中的 Torznab API Key、查询参数口令与 Authorization 头。"""
    cleaned = solen_plugin.clean_str(text)
    for raw in secret_values:
        item = raw.strip()
        if len(item) >= MIN_SECRET_REDACT_LEN:
            cleaned = cleaned.replace(item, "<redacted>")
            quoted = urllib.parse.quote(item, safe="")
            if len(quoted) >= MIN_SECRET_REDACT_LEN:
                cleaned = cleaned.replace(quoted, "<redacted>")
    cleaned = _APIKEY_QUERY_RE.sub(r"\1<redacted>", cleaned)
    cleaned = _AUTH_RE.sub(r"\1 <redacted>", cleaned)
    return _URL_CREDS_RE.sub("://<redacted>@", cleaned)


def _empty_headers() -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class HttpResponse:
    """单次 Torznab GET 响应。"""

    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class HttpRequest:
    """单次 Torznab 只读 GET 请求。"""

    url: str
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = MAX_RESPONSE_BYTES
    secrets: tuple[str, ...] = ()


class TorznabTransport(Protocol):
    """可替换的 Torznab 传输层接口，便于离线单测。"""

    def get(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送只读 `GET` 请求并返回有界 XML 响应体。"""
        ...


@dataclass(frozen=True)
class ParsedProxy:
    """经校验的代理配置。"""

    scheme: str
    host: str
    port: int
    username: str
    password: str


def parse_proxy_url(proxy_url: str) -> ParsedProxy | None:
    """校验并解析代理 URL。"""
    trimmed = proxy_url.strip()
    if not trimmed:
        return None
    try:
        parsed = urllib.parse.urlsplit(trimmed)
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("proxy", "代理地址或端口格式无效", cause=err)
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


def _proxy_basic_auth(proxy: ParsedProxy) -> dict[str, str]:
    if not (proxy.username or proxy.password):
        return {}
    encoded = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode("ascii")
    return {"Proxy-Authorization": f"Basic {encoded}"}


def _is_same_origin(url_a: str, url_b: str) -> bool:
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


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            msg = "代理连接提前关闭"
            raise EOFError(msg)
        buf.extend(chunk)
    return bytes(buf)


def _socks5_addr(host: str, *, remote_dns: bool) -> bytes:
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, host)
    with contextlib.suppress(OSError):
        return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, host)
    if not remote_dns:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        if infos:
            fam, _, _, _, sockaddr = infos[0]
            ip_s = str(sockaddr[0])
            if fam == socket.AF_INET:
                return bytes([SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, ip_s)
            if fam == socket.AF_INET6:
                return bytes([SOCKS5_ATYP_IPV6]) + socket.inet_pton(socket.AF_INET6, ip_s)
    h_bytes = host.encode("idna")
    if not h_bytes or len(h_bytes) > MAX_DOMAIN_BYTES:
        solen_plugin.fail("other", f"目标主机名非法：{host!r}")
    return bytes([SOCKS5_ATYP_DOMAIN, len(h_bytes)]) + h_bytes


def _socks5_auth(sock: socket.socket, proxy: ParsedProxy) -> None:
    has_creds = bool(proxy.username or proxy.password)
    methods = bytes([SOCKS5_AUTH_NONE, SOCKS5_AUTH_USERPASS]) if has_creds else bytes([SOCKS5_AUTH_NONE])
    sock.sendall(bytes([SOCKS5_VER, len(methods)]) + methods)
    ver, chosen = _recv_exact(sock, 2)
    if ver != SOCKS5_VER or chosen == SOCKS5_AUTH_NO_ACCEPTABLE:
        solen_plugin.fail("proxy", "SOCKS5 代理拒绝认证方式")
    if chosen == SOCKS5_AUTH_USERPASS:
        u_b = proxy.username.encode("utf-8")
        p_b = proxy.password.encode("utf-8")
        if len(u_b) > MAX_SOCKS_CREDS_BYTES or len(p_b) > MAX_SOCKS_CREDS_BYTES:
            solen_plugin.fail("proxy", "SOCKS5 凭据超长")
        sock.sendall(bytes([SOCKS5_USERPASS_VER, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
        a_ver, st = _recv_exact(sock, 2)
        if a_ver != SOCKS5_USERPASS_VER or st != 0x00:
            solen_plugin.fail("proxy", "SOCKS5 代理认证失败")
    elif chosen != SOCKS5_AUTH_NONE:
        solen_plugin.fail("proxy", f"SOCKS5 代理返回未知认证方式：{chosen}")


def _socks5_consume_bind(sock: socket.socket, atyp: int) -> None:
    if atyp == SOCKS5_ATYP_IPV4:
        _recv_exact(sock, IPV4_BYTES + 2)
    elif atyp == SOCKS5_ATYP_IPV6:
        _recv_exact(sock, IPV6_BYTES + 2)
    elif atyp == SOCKS5_ATYP_DOMAIN:
        dlen = _recv_exact(sock, 1)[0]
        _recv_exact(sock, dlen + 2)
    else:
        solen_plugin.fail("proxy", f"SOCKS5 代理返回未知地址类型：{atyp}")


def _open_socks5(proxy: ParsedProxy, target_host: str, target_port: int, timeout: float) -> socket.socket:
    try:
        sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    except OSError as err:
        solen_plugin.fail("proxy", f"无法连接 SOCKS5 代理 {proxy.host}:{proxy.port}", cause=err)
    try:
        sock.settimeout(timeout)
        _socks5_auth(sock, proxy)
        addr_part = _socks5_addr(target_host, remote_dns=proxy.scheme == "socks5h")
        sock.sendall(bytes([SOCKS5_VER, SOCKS5_CMD_CONNECT, 0x00]) + addr_part + struct.pack("!H", target_port))
        ver2, rep, _rsv, atyp = _recv_exact(sock, 4)
        if ver2 != SOCKS5_VER or rep != SOCKS5_REP_SUCCEEDED:
            solen_plugin.fail("proxy", f"SOCKS5 代理连接目标失败（状态码 {rep}）")
        _socks5_consume_bind(sock, atyp)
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
    host, port = target_addr
    authority = _format_host_port(host, port)
    raw_ps = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    try:
        ps = p_ssl.wrap_socket(raw_ps, server_hostname=proxy.host)
    except BaseException:
        raw_ps.close()
        raise
    try:
        lines = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}"]
        for k, v in _proxy_basic_auth(proxy).items():
            lines.append(f"{k}: {v}")
        ps.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = ps.recv(1024)
            if not chunk or len(buf) > MAX_CONNECT_HEADER_BYTES:
                solen_plugin.fail("proxy", "HTTPS 代理 CONNECT 响应异常")
            buf.extend(chunk)
        st_line = buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        if " 407 " in st_line:
            solen_plugin.fail("proxy", "HTTPS 代理要求认证（407）")
        if " 200 " not in st_line:
            solen_plugin.fail("proxy", f"HTTPS 代理 CONNECT 失败：{st_line}")
        return target_ssl.wrap_socket(ps, server_hostname=host)
    except BaseException:
        ps.close()
        raise


def _open_http_proxy_conn(
    scheme: str,
    host: str,
    port: int,
    proxy: ParsedProxy,
    timeout: float,
) -> tuple[http.client.HTTPConnection, str | None]:
    ssl_ctx = ssl.create_default_context() if scheme == "https" else None
    p_ssl = ssl.create_default_context() if proxy.scheme == "https" else None
    proxy_headers = _proxy_basic_auth(proxy)
    try:
        if ssl_ctx is not None:
            if p_ssl is not None:
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    host, port, timeout=timeout, context=ssl_ctx
                )
                conn.sock = _tunnel_over_tls_proxy(p_ssl, ssl_ctx, proxy, (host, port), timeout)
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
            solen_plugin.fail("proxy", "HTTP 代理要求认证（407）", cause=err)
        solen_plugin.fail("proxy", f"连接 HTTP 代理 {proxy.host}:{proxy.port} 失败", cause=err)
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
        raw_sock = _open_socks5(proxy, host, port, timeout)
        try:
            wrapped = ssl_ctx.wrap_socket(raw_sock, server_hostname=host) if ssl_ctx is not None else raw_sock
        except BaseException:
            raw_sock.close()
            raise
        conn = (
            http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl_ctx)
            if ssl_ctx is not None
            else http.client.HTTPConnection(host, port, timeout=timeout)
        )
        conn.sock = wrapped
        return conn, None
    return _open_http_proxy_conn(scheme, host, port, proxy, timeout)


def _validate_url(url: str, secret_values: Sequence[str]) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("unsupported", f"不支持的 Torznab 地址：{redact_secrets(url, secret_values)}")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        solen_plugin.fail("other", "Torznab 接口地址禁止内嵌用户名或密码")
    canon_host = host.lower().strip("[]").rstrip(".")
    if canon_host in _ALWAYS_BLOCKED_METADATA_HOSTS:
        solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
    with contextlib.suppress(ValueError):
        ip_obj = ipaddress.ip_address(canon_host.split("%", 1)[0])
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if ip_obj in _ALWAYS_BLOCKED_METADATA_IPS or ip_obj.is_link_local:
            solen_plugin.fail("blocked", "拒绝访问云元数据或链路本地保留地址")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        solen_plugin.fail("unsupported", "Torznab 接口端口无效", cause=err)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host, port, path


def _classify_err(err: BaseException, secret_values: Sequence[str], *, connect_phase: bool) -> solen_plugin.PluginError:
    if isinstance(err, solen_plugin.CancelledError):
        return err
    if isinstance(err, solen_plugin.PluginError):
        return solen_plugin.PluginError(
            err.kind,
            redact_secrets(err.detail, secret_values),
            reason=err.reason,
            account_id=err.account_id,
        )
    msg = redact_secrets(str(err) or type(err).__name__, secret_values)
    if isinstance(err, (ConnectionResetError, ssl.SSLEOFError, ssl.SSLZeroReturnError, http.client.IncompleteRead)):
        return solen_plugin.PluginError("reset", f"Torznab 连接被重置：{msg}")
    if isinstance(err, TimeoutError):
        if connect_phase:
            return solen_plugin.PluginError("unreachable", "连接 Torznab 实例超时")
        return solen_plugin.PluginError("network", f"读取 Torznab 响应超时：{msg}")
    return solen_plugin.PluginError("network", f"Torznab 网络请求失败：{msg}")


def _read_bounded(resp: http.client.HTTPResponse, max_bytes: int, ctx: solen_plugin.Context | None) -> bytes:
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
            solen_plugin.fail("other", f"Torznab 响应超出安全上限（{max_bytes} 字节）")
        chunks.append(chunk)
    return b"".join(chunks)


@dataclass(frozen=True)
class _GetHop:
    url: str
    headers: Mapping[str, str]
    proxy: ParsedProxy | None
    timeout: float
    max_bytes: int
    secret_values: Sequence[str]


class StdTorznabTransport:
    """基于 Python 标准库 `http.client` 与 `ssl` 的 Torznab 只读 GET 传输实现。"""

    def get(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送只读 GET 请求；仅允许同源重定向，防止跨源泄露 API Key。"""
        proxy = parse_proxy_url(req.proxy)
        secret_values = (
            *req.secrets,
            proxy.username if proxy else "",
            proxy.password if proxy else "",
        )
        cur_url = req.url
        cur_headers = dict(req.headers)

        for _ in range(MAX_REDIRECTS + 1):
            if ctx is not None:
                ctx.check_cancelled()
            hop = _GetHop(cur_url, cur_headers, proxy, req.timeout, req.max_bytes, secret_values)
            resp = self._single_get(hop, ctx)
            loc = resp.headers.get("location", "").strip()
            if resp.status in REDIRECT_STATUSES and loc:
                next_url = urllib.parse.urljoin(cur_url, loc)
                if not _is_same_origin(cur_url, next_url):
                    solen_plugin.fail("blocked", "拒绝跨源重定向以保护 Torznab API Key 安全")
                cur_url = next_url
                continue
            return resp
        return solen_plugin.fail("network", "Torznab HTTP 重定向次数超出上限")

    @staticmethod
    def _single_get(hop: _GetHop, ctx: solen_plugin.Context | None) -> HttpResponse:
        scheme, host, port, path = _validate_url(hop.url, hop.secret_values)
        try:
            conn, proxy_auth = _open_connection(scheme, host, port, hop.proxy, hop.timeout)
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_err(err, hop.secret_values, connect_phase=True) from err

        if ctx is not None:
            sock = conn.sock
            if isinstance(sock, socket.socket):
                ctx.on_cancel(functools.partial(_shutdown_torznab_sock, sock))
        req_target = (
            hop.url if (hop.proxy is not None and scheme == "http" and hop.proxy.scheme in {"http", "https"}) else path
        )
        wire_headers = dict(hop.headers)
        wire_headers.setdefault("Host", _format_host_header(scheme, host, port))
        if proxy_auth:
            wire_headers["Proxy-Authorization"] = proxy_auth

        try:
            conn.request("GET", req_target, headers=wire_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            if status == HTTP_PROXY_AUTH_REQUIRED:
                solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            body = b"" if status in REDIRECT_STATUSES else _read_bounded(resp, hop.max_bytes, ctx)
            return HttpResponse(status=status, headers=resp_headers, body=body)
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_err(err, hop.secret_values, connect_phase=False) from err
        finally:
            with contextlib.suppress(Exception):
                conn.close()


def _shutdown_torznab_sock(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
