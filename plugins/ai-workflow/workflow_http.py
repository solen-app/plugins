"""AI 媒体工作流连接器纯标准库 HTTP/HTTPS 传输层（支持流式 multipart、流式落盘、局域网绕代理与凭据脱敏）。"""

from __future__ import annotations

import base64
import contextlib
import http.client
import ipaddress
import os
import re
import secrets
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

DEFAULT_TIMEOUT = 60.0
MAX_RESPONSE_BYTES = 32 * 1024 * 1024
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

_AUTH_RE = re.compile(r"(?i)\b(Bearer|Basic|Token)\s+[^\s\"',;]+")
_KEY_QUERY_RE = re.compile(r"(?i)((?:api_?key|token|auth)=)[^&\s\"']+")
_URL_CREDS_RE = re.compile(r"://[^/\s:@]+:[^/\s@]+@")


def has_control_char(text: str) -> bool:
    """判断字符串是否包含 ASCII 控制字符。"""
    return any(ord(ch) < ASCII_CONTROL_MIN or ord(ch) == ASCII_DEL for ch in text)


def redact_secrets(text: str, secret_values: Sequence[str] = ()) -> str:
    """从日志与报错信息中脱敏 Bearer Token、API Key 及 URL 凭据。"""
    cleaned = solen_plugin.clean_str(text)
    for raw in secret_values:
        item = raw.strip()
        if len(item) >= MIN_SECRET_REDACT_LEN:
            cleaned = cleaned.replace(item, "<redacted>")
            quoted = urllib.parse.quote(item, safe="")
            if len(quoted) >= MIN_SECRET_REDACT_LEN:
                cleaned = cleaned.replace(quoted, "<redacted>")
    cleaned = _AUTH_RE.sub(r"\1 <redacted>", cleaned)
    cleaned = _KEY_QUERY_RE.sub(r"\1<redacted>", cleaned)
    return _URL_CREDS_RE.sub("://<redacted>@", cleaned)


def is_local_or_lan_host(host: str) -> bool:
    """判断目标主机是否为本机回环或私网局域网地址。"""
    lower = host.strip().lower().strip("[]").rstrip(".")
    if not lower:
        return False
    if lower in {"localhost", "localhost.localdomain"} or lower.endswith((".local", ".lan", ".home.arpa")):
        return True
    try:
        addr = ipaddress.ip_address(lower)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private or addr.is_link_local


def effective_proxy_for(url: str, host_proxy: str, *, bypass_local: bool) -> str:
    """按配置决定目标 URL 是否使用宿主代理（本机/局域网推理服务可自动直连）。"""
    trimmed = host_proxy.strip()
    if not trimmed:
        return ""
    if bypass_local:
        host = urllib.parse.urlsplit(url).hostname or ""
        if is_local_or_lan_host(host):
            return ""
    return trimmed


def normalize_service_url(raw_url: str, *, label: str) -> str:
    """规范化后端推理服务基础地址，拒绝内嵌凭据、非 HTTP(S) 协议与控制字符。"""
    trimmed = raw_url.strip()
    if not trimmed or has_control_char(trimmed):
        solen_plugin.fail("other", f"{label}为空或包含非法字符")
    parsed = urllib.parse.urlsplit(trimmed)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip()
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("other", f"{label}须以 http:// 或 https:// 开头")
    if parsed.username or parsed.password:
        solen_plugin.fail("other", f"请勿在{label}中拼接认证凭据，请通过插件密钥设置填写")
    try:
        port = parsed.port
    except ValueError as err:
        solen_plugin.fail("other", f"{label}端口格式无效", cause=err)
    default_port = 443 if scheme == "https" else 80
    wire_host = f"[{host}]" if ":" in host else host
    netloc = wire_host if (port is None or port == default_port) else f"{wire_host}:{port}"
    raw_segs = (parsed.path or "").split("/")
    if any(seg == ".." for seg in raw_segs):
        solen_plugin.fail("other", f"{label}路径不允许包含 '..'")
    clean_path = "/".join(seg for seg in raw_segs if seg and seg != ".")
    return f"{scheme}://{netloc}/{clean_path}".rstrip("/")


def _empty_headers() -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class HttpResponse:
    """单次有界 HTTP 响应。"""

    status: int
    headers: dict[str, str]
    body: bytes

    def header(self, name: str) -> str:
        """大小写不敏感读取响应头。"""
        return self.headers.get(name.lower(), "")


@dataclass(frozen=True)
class HttpRequest:
    """单次普通 HTTP 请求描述。"""

    url: str
    method: str = "GET"
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    body: bytes | None = None
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = MAX_RESPONSE_BYTES
    secrets: tuple[str, ...] = ()


@dataclass(frozen=True)
class MultipartUploadSpec:
    """基于本地只读源文件的 multipart/form-data 流式上传请求。"""

    url: str
    file_field: str
    file_path: Path
    filename: str
    content_type: str
    fields: tuple[tuple[str, str], ...] = ()
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    max_bytes: int = MAX_RESPONSE_BYTES
    secrets: tuple[str, ...] = ()


@dataclass(frozen=True)
class DownloadFileSpec:
    """流式写出到沙盒临时目录文件的下载请求。"""

    url: str
    dest_path: Path
    headers: Mapping[str, str] = field(default_factory=_empty_headers)
    proxy: str = ""
    timeout: float = DEFAULT_TIMEOUT
    secrets: tuple[str, ...] = ()


class WorkflowTransport(Protocol):
    """可替换的后处理网络传输层，便于离线测试与真实推理服务对接。"""

    def request(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送 JSON / GET / POST 请求并返回有界响应。"""
        ...

    def upload_multipart(self, spec: MultipartUploadSpec, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """以只读方式流式读取 `spec.file_path` 并发起 `multipart/form-data` 上传。"""
        ...

    def download_file(self, spec: DownloadFileSpec, *, ctx: solen_plugin.Context | None = None) -> int:
        """流式下载成品并原子写入 `spec.dest_path`，返回写入字节数。"""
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


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            msg = "代理连接提前关闭"
            raise EOFError(msg)
        buf.extend(chunk)
    return bytes(buf)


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
            solen_plugin.fail("proxy", "HTTP 代理要求身份认证（407）", cause=err)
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
        solen_plugin.fail("unsupported", f"不支持的推理服务地址：{redact_secrets(url, secret_values)}")
    if parsed.username or parsed.password:
        solen_plugin.fail("other", "服务地址禁止内嵌凭据")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        solen_plugin.fail("unsupported", "服务地址端口无效", cause=err)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host, port, path


def _classify_err(
    err: BaseException,
    secret_values: Sequence[str],
    *,
    connect_phase: bool,
) -> solen_plugin.PluginError:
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
        return solen_plugin.PluginError("reset", f"与推理服务的连接被重置：{msg}")
    if isinstance(err, TimeoutError):
        if connect_phase:
            return solen_plugin.PluginError("unreachable", "连接推理服务超时，请确认服务已启动且地址正确")
        return solen_plugin.PluginError("network", f"等待推理服务响应超时：{msg}")
    return solen_plugin.PluginError("network", f"推理服务请求失败：{msg}")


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
            solen_plugin.fail("other", f"推理服务响应体超出安全上限（{max_bytes} 字节）")
        chunks.append(chunk)
    return b"".join(chunks)


def _escape_disp_value(raw: str) -> str:
    return raw.replace("\\", "_").replace('"', "_").replace("\r", "").replace("\n", "")


def _build_multipart_envelope(spec: MultipartUploadSpec) -> tuple[str, bytes, bytes, int]:
    boundary = f"SolenBoundary{secrets.token_hex(12)}"
    prefix_parts = [
        f'--{boundary}\r\nContent-Disposition: form-data; name="{_escape_disp_value(k)}"\r\n\r\n{v}\r\n'.encode()
        for k, v in spec.fields
    ]
    file_header = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{_escape_disp_value(spec.file_field)}"; '
        f'filename="{_escape_disp_value(spec.filename)}"\r\n'
        f"Content-Type: {spec.content_type}\r\n\r\n"
    ).encode()
    prefix_bytes = b"".join(prefix_parts) + file_header
    suffix_bytes = f"\r\n--{boundary}--\r\n".encode("ascii")
    try:
        file_size = spec.file_path.stat().st_size
    except OSError as err:
        solen_plugin.fail("disk", f"无法读取只读输入文件信息：{err}", cause=err)
    return boundary, prefix_bytes, suffix_bytes, len(prefix_bytes) + file_size + len(suffix_bytes)


def _open_checked_conn(
    url: str,
    proxy: ParsedProxy | None,
    timeout: float,
    secret_values: Sequence[str],
    ctx: solen_plugin.Context | None,
) -> tuple[http.client.HTTPConnection, str, str, str | None]:
    scheme, host, port, path = _validate_url(url, secret_values)
    try:
        conn, proxy_auth = _open_connection(scheme, host, port, proxy, timeout)
    except BaseException as err:
        if ctx is not None and ctx.is_cancelled:
            raise solen_plugin.CancelledError from err
        raise _classify_err(err, secret_values, connect_phase=True) from err
    if ctx is not None:
        ctx.on_cancel(conn.close)
    req_target = url if (proxy is not None and scheme == "http" and proxy.scheme in {"http", "https"}) else path
    return conn, req_target, _format_host_header(scheme, host, port), proxy_auth


def _stream_file_to_conn(
    conn: http.client.HTTPConnection,
    file_path: Path,
    ctx: solen_plugin.Context | None,
) -> None:
    with file_path.open("rb") as rf:
        while True:
            if ctx is not None:
                ctx.check_cancelled()
            chunk = rf.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            conn.send(chunk)


def _write_resp_atomically(
    resp: http.client.HTTPResponse,
    dest_path: Path,
    ctx: solen_plugin.Context | None,
) -> int:
    tmp_path = dest_path.with_name(f".{dest_path.name}.{secrets.token_hex(6)}.tmp")
    written = 0
    try:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with tmp_path.open("wb") as wf:
            while True:
                if ctx is not None:
                    ctx.check_cancelled()
                chunk = resp.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                wf.write(chunk)
                written += len(chunk)
            wf.flush()
            os.fsync(wf.fileno())
        if written == 0:
            solen_plugin.fail("other", "推理服务返回了空成品文件（0 字节）")
        tmp_path.replace(dest_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise
    return written


class StdWorkflowTransport:
    """基于 Python 标准库 `http.client` 与 `ssl` 的推理工作流传输实现。"""

    def request(self, req: HttpRequest, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """发送普通 HTTP 请求并返回有界响应。"""
        method = req.method.upper()
        if method not in {"GET", "POST"}:
            solen_plugin.fail("unsupported", f"不允许的 HTTP 方法：{req.method}")
        proxy = parse_proxy_url(req.proxy)
        secret_values = (*req.secrets, proxy.password if proxy else "")
        conn, req_target, host_hdr, proxy_auth = _open_checked_conn(req.url, proxy, req.timeout, secret_values, ctx)
        wire_headers = dict(req.headers)
        wire_headers.setdefault("Host", host_hdr)
        if proxy_auth:
            wire_headers["Proxy-Authorization"] = proxy_auth

        try:
            conn.request(method, req_target, body=req.body, headers=wire_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            if status == HTTP_PROXY_AUTH_REQUIRED:
                solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            body = _read_bounded(resp, req.max_bytes, ctx)
            return HttpResponse(status=status, headers=resp_headers, body=body)
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_err(err, secret_values, connect_phase=False) from err
        finally:
            with contextlib.suppress(Exception):
                conn.close()

    def upload_multipart(self, spec: MultipartUploadSpec, *, ctx: solen_plugin.Context | None = None) -> HttpResponse:
        """流式只读上传 `spec.file_path`，绝不将大视频整文件读入内存，也绝不修改源文件。"""
        proxy = parse_proxy_url(spec.proxy)
        secret_values = (*spec.secrets, proxy.password if proxy else "")
        boundary, prefix_bytes, suffix_bytes, total_len = _build_multipart_envelope(spec)
        conn, req_target, host_hdr, proxy_auth = _open_checked_conn(spec.url, proxy, spec.timeout, secret_values, ctx)
        wire_headers = dict(spec.headers)
        wire_headers.setdefault("Host", host_hdr)
        wire_headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        wire_headers["Content-Length"] = str(total_len)
        if proxy_auth:
            wire_headers["Proxy-Authorization"] = proxy_auth

        try:
            conn.putrequest("POST", req_target, skip_host=True)
            for k, v in wire_headers.items():
                conn.putheader(k, v)
            conn.endheaders()
            conn.send(prefix_bytes)
            _stream_file_to_conn(conn, spec.file_path, ctx)
            conn.send(suffix_bytes)

            resp = conn.getresponse()
            status = int(resp.status)
            if status == HTTP_PROXY_AUTH_REQUIRED:
                solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            body = _read_bounded(resp, spec.max_bytes, ctx)
            return HttpResponse(status=status, headers=resp_headers, body=body)
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_err(err, secret_values, connect_phase=False) from err
        finally:
            with contextlib.suppress(Exception):
                conn.close()

    def download_file(self, spec: DownloadFileSpec, *, ctx: solen_plugin.Context | None = None) -> int:
        """流式下载远程成品并通过同目录临时文件 `fsync` + `replace` 原子落盘。"""
        proxy = parse_proxy_url(spec.proxy)
        secret_values = (*spec.secrets, proxy.password if proxy else "")
        conn, req_target, host_hdr, proxy_auth = _open_checked_conn(spec.url, proxy, spec.timeout, secret_values, ctx)
        wire_headers = dict(spec.headers)
        wire_headers.setdefault("Host", host_hdr)
        if proxy_auth:
            wire_headers["Proxy-Authorization"] = proxy_auth

        try:
            conn.request("GET", req_target, headers=wire_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            if status == HTTP_PROXY_AUTH_REQUIRED:
                solen_plugin.fail("proxy", "代理服务器要求身份认证（407）")
            if status != HTTP_OK:
                solen_plugin.fail("network", f"取回处理成品失败（HTTP {status}）")
            written = _write_resp_atomically(resp, spec.dest_path, ctx)
        except BaseException as err:
            if ctx is not None and ctx.is_cancelled:
                raise solen_plugin.CancelledError from err
            raise _classify_err(err, secret_values, connect_phase=False) from err
        finally:
            with contextlib.suppress(Exception):
                conn.close()
        return written
