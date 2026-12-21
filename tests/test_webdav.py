"""WebDAV / OpenList 协议第 2 版插件离线单元与本地真实 HTTP 服务端集成测试。"""

from __future__ import annotations

import base64
import http.server
import json
import os
import queue
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from plugin_loader import load_plugin_module
from registry_pack import as_dict, as_list

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    import solen_plugin

dav_mod: Any = load_plugin_module("webdav", "main")
dav_xml: Any = load_plugin_module("webdav", "dav_xml")
dav_http: Any = load_plugin_module("webdav", "dav_http")

EXPECTED_PROTOCOL_V2 = 2
EXPECTED_UI_V2 = 2
EXPECTED_STAGED_COUNT = 2
SHUTDOWN_REQ_ID = 9999
TEST_USER = "alice"
TEST_CREDENTIAL = "fixture-key-987"
TEST_AUTH = "Basic " + base64.b64encode(f"{TEST_USER}:{TEST_CREDENTIAL}".encode()).decode("ascii")


def _obj(value: object) -> dict[str, object]:
    return as_dict(value) or {}


def _items(value: object) -> list[dict[str, object]]:
    return [_obj(item) for item in as_list(value)]


class _PipeSession:
    def __init__(self, app: solen_plugin.Plugin) -> None:
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        self._req_r = os.fdopen(in_r, "r", encoding="utf-8", buffering=1)
        self._req_w = os.fdopen(in_w, "w", encoding="utf-8", buffering=1)
        self._rep_r = os.fdopen(out_r, "r", encoding="utf-8", buffering=1)
        self._rep_w = os.fdopen(out_w, "w", encoding="utf-8", buffering=1)
        self._messages: queue.Queue[dict[str, object] | None] = queue.Queue()
        self._t_srv = threading.Thread(target=self._serve, args=(app,), daemon=True)
        self._t_rd = threading.Thread(target=self._read, daemon=True)
        self._t_srv.start()
        self._t_rd.start()

    def _serve(self, app: solen_plugin.Plugin) -> None:
        try:
            app.serve_streams(self._req_r, self._rep_w, exit_on_abort=False)
        finally:
            self._rep_w.close()
            self._req_r.close()

    def _read(self) -> None:
        try:
            for line in self._rep_r:
                if line.strip():
                    self._messages.put(_obj(json.loads(line)))
        finally:
            self._messages.put(None)
            self._rep_r.close()

    def call(self, frame: Mapping[str, object]) -> dict[str, object]:
        self._req_w.write(json.dumps(dict(frame), ensure_ascii=True) + "\n")
        self._req_w.flush()
        target_id = frame["id"]
        while True:
            msg = self._messages.get(timeout=10.0)
            assert msg is not None, "插件响应管道意外关闭"
            if msg.get("id") == target_id and ("ok" in msg or "error" in msg):
                return msg

    def close(self) -> None:
        if not self._req_w.closed:
            self._req_w.close()
        self._t_srv.join(timeout=3.0)
        self._t_rd.join(timeout=3.0)


def _run_session(
    requests: list[Mapping[str, object]],
    tmp_path: Path,
    *,
    role: str = "account",
    account_id: str | None = None,
    data_dir: Path | None = None,
) -> list[dict[str, object]]:
    actual_data = data_dir or (tmp_path / "data")
    cache_dir = tmp_path / "cache"
    actual_data.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    hello: dict[str, object] = {
        "id": 0,
        "op": "hello",
        "protocol": 2,
        "ui_versions": [1, 2],
        "session": {"mode": "multiplex", "scope": "account", "role": role, "account_id": account_id},
        "runtimes": {"python": "python3"},
        "data_dir": str(actual_data),
        "cache_dir": str(cache_dir),
        "settings": {},
        "proxy": "",
        "speed_limit": None,
    }
    app, _ = dav_mod.create_plugin()
    pipe = _PipeSession(app)
    try:
        ack = pipe.call(hello)
        assert ack["id"] == 0, ack
        assert "ok" in ack, ack
        results = [pipe.call(req) for req in requests]
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
        return results
    finally:
        pipe.close()


class _FakeDavHandler(http.server.BaseHTTPRequestHandler):
    root_xml: bytes = b""
    movies_xml: bytes = b""
    file_a: bytes = b""
    cdn_base: str = ""
    received_ranges: list[str]

    def _require_auth(self) -> bool:
        if self.headers.get("Authorization") != TEST_AUTH:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="dav"')
            self.end_headers()
            return False
        return True

    def do_PROPFIND(self) -> None:
        if not self._require_auth():
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            self.rfile.read(length)
        body = self.movies_xml if self.path.rstrip("/") == "/dav/movies" else self.root_xml
        self.send_response(207)
        self.send_header("Content-Type", "application/xml; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:
        if not self._require_auth():
            return
        if self.path == "/dav/movies/clip.mp4":
            self.send_response(302)
            self.send_header("Location", f"{self.cdn_base}/presigned/clip.mp4?sign=temp123")
            self.end_headers()
            return
        if self.path == "/dav/readme.pdf":
            self.send_response(200)
            self.send_header("Content-Length", str(len(self.file_a)))
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self) -> None:
        if not self._require_auth():
            return
        if self.path != "/dav/readme.pdf":
            self.send_response(404)
            self.end_headers()
            return
        rng = self.headers.get("Range") or ""
        self.received_ranges.append(rng)
        if rng.startswith("bytes="):
            start = int(rng.removeprefix("bytes=").split("-", 1)[0])
            chunk = self.file_a[start:]
            self.send_response(206)
            self.send_header("Content-Range", f"bytes {start}-{len(self.file_a) - 1}/{len(self.file_a)}")
            self.send_header("Content-Length", str(len(chunk)))
            self.end_headers()
            self.wfile.write(chunk)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.file_a)))
        self.end_headers()
        self.wfile.write(self.file_a)


def _make_dav_handler(
    *,
    root_xml: bytes,
    movies_xml: bytes,
    file_a: bytes,
    cdn_base: str,
    received_ranges: list[str],
) -> type[http.server.BaseHTTPRequestHandler]:
    return type(
        "BoundDavHandler",
        (_FakeDavHandler,),
        {
            "root_xml": root_xml,
            "movies_xml": movies_xml,
            "file_a": file_a,
            "cdn_base": cdn_base,
            "received_ranges": received_ranges,
        },
    )


@pytest.fixture
def dav_server() -> Iterator[tuple[str, str, list[str]]]:
    """启动本地真实 WebDAV 服务端 + 独立端口的预签名直链 CDN 服务端。"""
    file_a = b"A" * 4096
    file_b = b"B" * 2048
    received_ranges: list[str] = []

    class CdnHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(file_b)))
            self.end_headers()
            self.wfile.write(file_b)

    cdn_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CdnHandler)
    cdn_base = f"http://127.0.0.1:{cdn_srv.server_address[1]}"
    threading.Thread(target=cdn_srv.serve_forever, daemon=True).start()

    root_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<D:multistatus xmlns:D="DAV:">'
        "<D:response><D:href>/dav/</D:href><D:propstat><D:prop>"
        "<D:resourcetype><D:collection/></D:resourcetype>"
        "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/dav/movies/</D:href><D:propstat><D:prop>"
        "<D:displayname>movies</D:displayname><D:resourcetype><D:collection/></D:resourcetype>"
        "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "<D:response><D:href>/dav/readme.pdf</D:href><D:propstat><D:prop>"
        "<D:displayname>readme.pdf</D:displayname><D:resourcetype/>"
        f"<D:getcontentlength>{len(file_a)}</D:getcontentlength>"
        '<D:getetag>"etag-a"</D:getetag>'
        "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
        "</D:multistatus>"
    ).encode()
    movies_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<d:multistatus xmlns:d="DAV:">'
        "<d:response><d:href>/dav/movies/</d:href><d:propstat><d:prop>"
        "<d:resourcetype><d:collection/></d:resourcetype>"
        "</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        "<d:response><d:href>/dav/movies/clip.mp4</d:href><d:propstat><d:prop>"
        "<d:displayname>clip.mp4</d:displayname><d:resourcetype/>"
        f"<d:getcontentlength>{len(file_b)}</d:getcontentlength>"
        "</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        "</d:multistatus>"
    ).encode()

    handler_cls = _make_dav_handler(
        root_xml=root_xml,
        movies_xml=movies_xml,
        file_a=file_a,
        cdn_base=cdn_base,
        received_ranges=received_ranges,
    )
    dav_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    dav_base = f"http://127.0.0.1:{dav_srv.server_address[1]}/dav"
    threading.Thread(target=dav_srv.serve_forever, daemon=True).start()
    try:
        yield dav_base, cdn_base, received_ranges
    finally:
        dav_srv.shutdown()
        dav_srv.server_close()
        cdn_srv.shutdown()
        cdn_srv.server_close()


def test_manifest_and_xxe_rejection() -> None:
    manifest = _obj(json.loads(Path(dav_mod.MANIFEST_PATH).read_text(encoding="utf-8")))
    assert manifest["protocol"] == EXPECTED_PROTOCOL_V2
    assert manifest["id"] == "webdav"
    assert manifest["name"] == "WebDAV / OpenList"
    assert manifest["version"] == "0.1.0"
    assert manifest["min_solen_version"] == "0.7.2"
    assert "requires" not in manifest
    assert _obj(manifest["ui"])["version"] == EXPECTED_UI_V2
    assert manifest["session"] == {"mode": "multiplex", "scope": "account"}

    # 显式拒绝含 DOCTYPE / ENTITY 的 XXE 载荷
    xxe_payloads = [
        b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><D:multistatus/>',
        b'<?xml version="1.0"?><!doctype a><D:multistatus/>',
        b'<?xml version="1.0"?><!ENTITY lol "lol"><D:multistatus/>',
    ]
    for payload in xxe_payloads:
        with pytest.raises(dav_xml.solen_plugin.PluginError) as exc_info:
            dav_xml.parse_multistatus(payload, base_path="/dav", current_rel="")
        assert exc_info.value.kind == "other"
        assert "DOCTYPE" in exc_info.value.detail

    # 只读边界：拒绝非安全 HTTP 方法
    transport = dav_http.StdDavTransport()
    with pytest.raises(dav_http.solen_plugin.PluginError) as exc_write:
        transport.request(dav_http.HttpRequest(url="http://127.0.0.1:9/dav/x", method="DELETE"))
    assert exc_write.value.kind == "unsupported"


def test_login_cross_folder_browse_resolve_and_range_resume(
    dav_server: tuple[str, str, list[str]],
    tmp_path: Path,
) -> None:
    dav_base, cdn_base, received_ranges = dav_server
    data_dir = tmp_path / "acct_data"

    # 1. 登录失败重试 + 正确凭据成功返回零密码 account
    login_replies = _run_session(
        [
            {"id": 1, "op": "login", "flow": "l1", "event": "open", "proxy": ""},
            {
                "id": 2,
                "op": "login",
                "flow": "l1",
                "rev": 1,
                "event": "submit",
                "action": "connect",
                "values": {
                    "server_url": dav_base,
                    "display_name": "My NAS",
                    "username": TEST_USER,
                    "password": "wrong-password",
                },
            },
            {
                "id": 3,
                "op": "login",
                "flow": "l1",
                "rev": 2,
                "event": "submit",
                "action": "connect",
                "values": {
                    "server_url": dav_base,
                    "display_name": "My NAS",
                    "username": TEST_USER,
                    "password": TEST_CREDENTIAL,
                },
            },
        ],
        tmp_path,
        role="login",
        data_dir=data_dir,
    )
    assert "view" in _obj(login_replies[1]["ok"])
    account = _obj(_obj(login_replies[2]["ok"])["account"])
    account_id = str(account["id"])
    assert account["name"] == "My NAS"
    assert TEST_CREDENTIAL not in json.dumps(account)

    # 2. browse 根目录 -> 进入 movies 拿到 clip.mp4 ID -> 同一会话跨目录暂存并导出 2 条 entries
    probe_replies = _run_session(
        [
            {"id": 1, "op": "browse", "flow": "b1", "event": "open", "entry": "files", "account_id": account_id},
        ],
        tmp_path,
        account_id=account_id,
        data_dir=data_dir,
    )
    root_view = _obj(_obj(probe_replies[0]["ok"])["view"])
    nav_block = _items(root_view["blocks"])[0]
    movies_dir_id = str(_items(nav_block["items"])[0]["id"])
    files_block = next(b for b in _items(root_view["blocks"]) if b.get("type") == "multi_list")
    readme_item_id = str(_items(files_block["items"])[0]["id"])

    movies_probe = _run_session(
        [
            {"id": 1, "op": "browse", "flow": "b1m", "event": "open", "entry": "files", "account_id": account_id},
            {
                "id": 2,
                "op": "browse",
                "flow": "b1m",
                "rev": 1,
                "event": "submit",
                "action": "open_dir",
                "values": {"folder": movies_dir_id},
            },
        ],
        tmp_path,
        account_id=account_id,
        data_dir=data_dir,
    )
    movies_view = _obj(_obj(movies_probe[1]["ok"])["view"])
    movies_files = next(b for b in _items(movies_view["blocks"]) if b.get("type") == "multi_list")
    clip_item_id = str(_items(movies_files["items"])[0]["id"])

    browse_replies = _run_session(
        [
            {"id": 1, "op": "browse", "flow": "b2", "event": "open", "entry": "files", "account_id": account_id},
            {
                "id": 2,
                "op": "browse",
                "flow": "b2",
                "rev": 1,
                "event": "submit",
                "action": "stage_files",
                "values": {"files": [readme_item_id]},
            },
            {
                "id": 3,
                "op": "browse",
                "flow": "b2",
                "rev": 2,
                "event": "submit",
                "action": "open_dir",
                "values": {"folder": movies_dir_id},
            },
            {
                "id": 4,
                "op": "browse",
                "flow": "b2",
                "rev": 3,
                "event": "submit",
                "action": "import_files",
                "values": {"files": [clip_item_id]},
            },
        ],
        tmp_path,
        account_id=account_id,
        data_dir=data_dir,
    )
    exported = _items(_obj(browse_replies[3]["ok"])["entries"])
    assert len(exported) == EXPECTED_STAGED_COUNT
    by_id = {str(item["id"]): item for item in exported}
    assert sorted(by_id) == ["movies/clip.mp4", "readme.pdf"]
    assert TEST_CREDENTIAL not in json.dumps(exported)

    # 3. resolve：clip.mp4 返回无凭据 302 预签名直链 (auto)；readme.pdf 返回 plugin 代下 (零密码)
    resolve_replies = _run_session(
        [
            {
                "id": 10,
                "op": "resolve",
                "url": str(by_id["movies/clip.mp4"]["url"]),
                "account_id": account_id,
                "proxy": "",
            },
            {
                "id": 11,
                "op": "resolve",
                "url": str(by_id["readme.pdf"]["url"]),
                "account_id": account_id,
                "proxy": "",
            },
        ],
        tmp_path,
        account_id=account_id,
        data_dir=data_dir,
    )
    clip_fmt = _items(_obj(_obj(resolve_replies[0]["ok"])["media"])["formats"])[0]
    assert clip_fmt["download"] == "auto"
    assert str(clip_fmt["url"]).startswith(f"{cdn_base}/presigned/clip.mp4")
    assert TEST_CREDENTIAL not in json.dumps(resolve_replies[0])

    pdf_fmt = _items(_obj(_obj(resolve_replies[1]["ok"])["media"])["formats"])[0]
    assert pdf_fmt["download"] == "plugin"
    assert pdf_fmt["url"] == by_id["readme.pdf"]["url"]
    assert TEST_CREDENTIAL not in json.dumps(resolve_replies[1])

    # 4. download：预置 1024 字节 .part 验证真实 HTTP Range 断点续传与落盘
    dl_dir = tmp_path / "dl"
    dl_dir.mkdir()
    (dl_dir / "readme.pdf.part").write_bytes(b"A" * 1024)
    dl_replies = _run_session(
        [
            {
                "id": 20,
                "op": "download",
                "url": str(by_id["readme.pdf"]["url"]),
                "media_id": "readme.pdf",
                "account_id": account_id,
                "format": {"id": "original", "size": 4096},
                "dir": str(dl_dir),
                "name": "readme.pdf",
                "proxy": "",
            }
        ],
        tmp_path,
        account_id=account_id,
        data_dir=data_dir,
    )
    assert dl_replies == [{"id": 20, "ok": {}}]
    assert (dl_dir / "readme.pdf").read_bytes() == b"A" * 4096
    assert "bytes=1024-" in received_ranges
