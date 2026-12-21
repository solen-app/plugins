"""Gallery / Podcast 插件纯标准库 HTTPS 与 HTTP CONNECT / SOCKS5 代理传输层（防 SSRF）。"""

from __future__ import annotations

import base64
import contextlib
import http.client
import ipaddress
import json
import socket
import ssl
import struct
import urllib.parse
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol

import solen_plugin

if TYPE_CHECKING:
    from collections.abc import Mapping

DEFAULT_TIMEOUT = 25.0
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_REDIRECTS = 6
STREAM_CHUNK_BYTES = 65536
MIN_PORT = 1
MAX_PORT = 65535
ASCII_CONTROL_MIN = 32
ASCII_DEL = 0x7F
MAX_CONNECT_HEADER_BYTES = 16384

HTTP_OK = 200
HTTP_NOT_FOUND = 404
HTTP_PROXY_AUTH_REQUIRED = 407
HTTP_GONE = 410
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


def has_control_char(text: str) -> bool:
    """判断字符串是否包含 ASCII 控制字符。"""
    return any(ord(ch) < ASCII_CONTROL_MIN or ord(ch) == ASCII_DEL for ch in text)


def ensure_public_hostname(raw_host: str, *, allow_loopback: bool = False) -> str:
    """拦截私网、回环、链路本地与保留地址，防止 SSRF。"""
    host = raw_host.strip().lower().rstrip(".")
    if not host or has_control_char(host):
        solen_plugin.fail("unsupported", f"目标主机名不合法：{raw_host!r}")
    if host in {"localhost", "127.0.0.1", "::1"}:
        if allow_loopback:
            return host
        solen_plugin.fail("unsupported", f"拒绝访问本地回环主机：{host}")
    if host.endswith((".local", ".internal", ".localhost")):
        solen_plugin.fail("unsupported", f"拒绝访问内网保留域名：{host}")
    with contextlib.suppress(ValueError):
        addr = ipaddress.ip_address(host)
        if not addr.is_global:
            solen_plugin.fail("unsupported", f"拒绝访问非公网 IP 地址：{host}")
    return host


def _empty_headers() -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class HttpResponse:
    """单次有界 HTTP 响应。"""

    status: int
    headers: dict[str, str]
    body: bytes
    url: str

    def header(self, name: str) -> str:
        """大小写不敏感读取响应头。"""
        return self.headers.get(name.lower(), "")

    def json_obj(self) -> object:
        """解析 UTF-8 JSON 响应体。"""
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as err:
            solen_plugin.fail("other", "上游返回了无法解析的 JSON 数据", cause=err)


@dataclass(frozen=True)
class HttpRequest:
    """单次只读 GET 请求描述。"""

    url: str
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = MAX_RESPONSE_BYTES


class GalleryTransport(Protocol):
    """可替换的只读 HTTP 传输接口。"""

    def get(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """执行只读 GET 请求并返回有界响应。"""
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
    """解析宿主传入的代理地址；空串返回 `None`。"""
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
        u_b = proxy.username.encode("utf-8")
        p_b = proxy.password.encode("utf-8")
        if len(u_b) > MAX_SOCKS_CREDS_BYTES or len(p_b) > MAX_SOCKS_CREDS_BYTES:
            solen_plugin.fail("proxy", "SOCKS5 代理凭据长度超出限制")
        sock.sendall(bytes([SOCKS5_USERPASS_VER, len(u_b)]) + u_b + bytes([len(p_b)]) + p_b)
        auth_ver, status = _recv_exact(sock, 2)
        if auth_ver != SOCKS5_USERPASS_VER or status != 0x00:
            solen_plugin.fail("proxy", "SOCKS5 代理认证失败")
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
        sock.sendall(bytes([SOCKS5_VER, SOCKS5_CMD_CONNECT, 0x00]) + addr_part + struct.pack("!H", target_port))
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


def _proxy_auth_headers(proxy: ParsedProxy) -> dict[str, str]:
    if not (proxy.username or proxy.password):
        return {}
    encoded = base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode("ascii")
    return {"Proxy-Authorization": f"Basic {encoded}"}


def _validate_url(url: str, *, allow_loopback_http: bool) -> tuple[str, str, int, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    raw_host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not raw_host:
        solen_plugin.fail("unsupported", f"不支持的地址：{url}")
    if parsed.username or parsed.password:
        solen_plugin.fail("other", "不允许在地址中内嵌用户名或密码")
    host = ensure_public_hostname(raw_host, allow_loopback=allow_loopback_http)
    if scheme == "http" and not (allow_loopback_http and host in {"127.0.0.1", "localhost", "::1"}):
        solen_plugin.fail("unsupported", f"仅允许 HTTPS 公开地址（拒绝明文 HTTP：{host}）")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        solen_plugin.fail("unsupported", "地址端口无效", cause=err)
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
    p_ssl = ssl.create_default_context() if proxy.scheme == "https" else None
    p_headers = _proxy_auth_headers(proxy)
    try:
        if ssl_ctx is not None:
            conn = http.client.HTTPSConnection(proxy.host, proxy.port, timeout=timeout, context=ssl_ctx)
            conn.set_tunnel(host, port, headers=p_headers)
            conn.connect()
            return conn, None
        conn = (
            http.client.HTTPSConnection(proxy.host, proxy.port, timeout=timeout, context=p_ssl)
            if p_ssl is not None
            else http.client.HTTPConnection(proxy.host, proxy.port, timeout=timeout)
        )
        conn.connect()
    except OSError as err:
        solen_plugin.fail("proxy", f"连接代理服务器 {proxy.host}:{proxy.port} 失败", cause=err)
    return conn, p_headers.get("Proxy-Authorization")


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
            solen_plugin.fail("other", f"响应体大小超出安全上限（{max_bytes} 字节）")
        chunks.append(chunk)
    return b"".join(chunks)


class StdGalleryTransport:
    """纯标准库只读 HTTPS 传输层（支持 HTTP/SOCKS5 代理，拦截私网 SSRF 与 HTTPS 降级）。"""

    def __init__(self, *, allow_loopback_http: bool = False) -> None:
        """生产默认禁用明文 HTTP 与本地回环地址。"""
        self._allow_loopback_http = allow_loopback_http

    def get(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """执行只读 GET 请求并跟随安全重定向。"""
        proxy = parse_proxy_url(req.proxy)
        cur_url = req.url
        for _ in range(MAX_REDIRECTS + 1):
            if ctx is not None:
                ctx.check_cancelled()
            resp = self._single_get(cur_url, req, proxy, ctx)
            loc = resp.header("location").strip()
            if resp.status in REDIRECT_STATUSES and loc:
                next_url = urllib.parse.urljoin(cur_url, loc)
                if cur_url.lower().startswith("https://") and not next_url.lower().startswith("https://"):
                    solen_plugin.fail("network", "禁止从 HTTPS 重定向降级至明文 HTTP")
                cur_url = next_url
                continue
            return resp
        return solen_plugin.fail("network", "HTTP 重定向次数超出上限")

    def _single_get(
        self,
        url: str,
        req: HttpRequest,
        proxy: ParsedProxy | None,
        ctx: solen_plugin.Context | None,
    ) -> HttpResponse:
        scheme, host, port, path = _validate_url(url, allow_loopback_http=self._allow_loopback_http)
        try:
            conn, proxy_auth = _open_connection(scheme, host, port, proxy, req.timeout)
        except solen_plugin.PluginError:
            raise
        except OSError as err:
            solen_plugin.fail("network", f"连接目标服务器失败：{err}", cause=err)
        if ctx is not None:
            ctx.on_cancel(conn.close)
        req_target = url if (proxy is not None and scheme == "http" and proxy.scheme in {"http", "https"}) else path
        wire_headers = dict(req.headers)
        wire_headers.setdefault("Host", host if port in {80, 443} else f"{host}:{port}")
        if proxy_auth:
            wire_headers["Proxy-Authorization"] = proxy_auth
        try:
            conn.request("GET", req_target, headers=wire_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            if status == HTTP_PROXY_AUTH_REQUIRED:
                solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            body = b"" if status in REDIRECT_STATUSES else _read_bounded(resp, req.max_bytes, ctx)
            return HttpResponse(status=status, headers=resp_headers, body=body, url=url)
        except solen_plugin.PluginError:
            raise
        except OSError as err:
            solen_plugin.fail("network", f"读取响应失败：{err}", cause=err)
        finally:
            with contextlib.suppress(Exception):
                conn.close()
