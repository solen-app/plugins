"""Torznab 零内置站点标准协议连接器离线单测、XXE 防护与 `index-v2.json` 多版本宿主兼容测试。"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import json
import os
import queue
import socket
import threading
import time
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from plugin_loader import load_plugin_module
from registry import PublishOptions, build_and_publish_index
from registry_minisign import HostCompatProfile, select_compatible_release
from registry_pack import (
    BuiltChannel,
    RegistryError,
    as_dict,
    as_list,
    build_deterministic_zip_bytes,
    compute_wheels_summary,
    validate_manifest_compat,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping

    import solen_plugin

tz_mod: Any = load_plugin_module("torznab", "main")
tz_xml: Any = load_plugin_module("torznab", "torznab_xml")
tz_http: Any = load_plugin_module("torznab", "torznab_http")

EXPECTED_PROTOCOL_V3 = 3
EXPECTED_SEARCH_COUNT = 2
EXPECTED_BLENDER_SEEDERS = 350
EXPECTED_BLENDER_LEECHERS = 18
EXPECTED_BLENDER_FILES = 12
EXPECTED_ISO_SEEDERS = 120
EXPECTED_ISO_LEECHERS = 25
EXPECTED_ISO_FILES = 3
SHUTDOWN_REQ_ID = 9999
TEST_API_KEY = "tz-secret-key-abc123"
SAMPLE_HEX_A = "0123456789abcdef0123456789abcdef01234567"
SAMPLE_HEX_B = "fedcba9876543210fedcba9876543210fedcba98"
SAMPLE_BASE32_B = base64.b32encode(bytes.fromhex(SAMPLE_HEX_B)).decode("ascii")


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
            assert msg is not None, "Torznab 插件响应管道意外关闭"
            if msg.get("id") == target_id and ("ok" in msg or "error" in msg):
                return msg

    def close(self) -> None:
        if not self._req_w.closed:
            self._req_w.close()
        self._t_srv.join(timeout=3.0)
        self._t_rd.join(timeout=3.0)


def test_manifest_infohash_normalization_and_xxe_guards() -> None:
    manifest = _obj(json.loads(Path(tz_mod.MANIFEST_PATH).read_text(encoding="utf-8")))
    assert validate_manifest_compat(manifest) == (EXPECTED_PROTOCOL_V3, "0.9.0", None, False)
    assert manifest["id"] == "torznab"
    assert manifest["min_solen_version"] == "0.9.0"
    assert manifest["ops"] == ["torrent.search", "torrent.validate_instance"]
    torrent_spec = _obj(_obj(manifest["provides"])["torrent"])
    assert torrent_spec["search"] is True
    assert torrent_spec["files"] is False
    assert _obj(torrent_spec["instances"])["import"] == "lines"

    # 40 位十六进制与 32 位 Base32 BTIH 自动转 40 位小写十六进制
    assert tz_xml.normalize_infohash(SAMPLE_HEX_A.upper()) == SAMPLE_HEX_A
    assert tz_xml.normalize_infohash(f"urn:btih:{SAMPLE_BASE32_B}") == SAMPLE_HEX_B
    assert tz_xml.normalize_infohash(SAMPLE_BASE32_B.lower()) == SAMPLE_HEX_B
    assert tz_xml.extract_infohash_from_magnet(f"magnet:?xt=urn:btih:{SAMPLE_BASE32_B}&dn=Ubuntu") == SAMPLE_HEX_B
    assert tz_xml.normalize_infohash("not-a-valid-hash") is None

    # RFC 2822 与 ISO 8601 发布时间统一转为 UTC ISO 8601
    assert tz_xml.parse_pub_date_iso("Mon, 28 Dec 2026 14:30:00 +0800") == "2026-12-28T06:30:00Z"
    assert tz_xml.parse_pub_date_iso("2026-12-28T06:30:00Z") == "2026-12-28T06:30:00Z"

    # XXE 与超深嵌套防膨胀攻击拦截
    xxe_payloads = [
        b'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rss/>',
        b'<?xml version="1.0"?><!ENTITY a "aaaa"><caps/>',
    ]
    for payload in xxe_payloads:
        with pytest.raises(tz_xml.solen_plugin.PluginError) as exc_info:
            tz_xml.parse_search_feed(payload)
        assert exc_info.value.kind == "other"
        assert "DOCTYPE" in exc_info.value.detail

    deep_xml = (b"<a>" * 80) + (b"</a>" * 80)
    with pytest.raises(tz_xml.solen_plugin.PluginError, match="嵌套深度"):
        tz_xml.parse_search_feed(deep_xml)


def _make_torznab_handler() -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            qs = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
            if parsed.path == "/redirect-evil":
                self.send_response(302)
                self.send_header("Location", "https://other-host.example/leak")
                self.end_headers()
                return
            if qs.get("apikey") != TEST_API_KEY:
                self._send_xml(200, '<error code="100" description="Incorrect user credentials"/>')
                return

            mode = qs.get("t", "")
            if mode == "caps":
                self._send_xml(
                    200,
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<caps><server title="Self-Hosted Prowlarr Example"/>'
                    '<limits default="50" max="100"/>'
                    '<searching><search available="yes" supportedParams="q"/></searching>'
                    "</caps>",
                )
                return

            if mode == "search":
                offset = int(qs.get("offset", "0"))
                if offset == 0:
                    xml = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<rss version="2.0" xmlns:torznab="http://torznab.com/schemas/2015/feed">'
                        "<channel>"
                        '<torznab:response offset="0" total="4"/>'
                        "<item>"
                        "<title>Open Source ISO 24.04 LTS</title>"
                        "<pubDate>Mon, 28 Dec 2026 12:00:00 +0000</pubDate>"
                        f'<torznab:attr name="infohash" value="{SAMPLE_HEX_A.upper()}"/>'
                        '<torznab:attr name="size" value="5368709120"/>'
                        '<torznab:attr name="seeders" value="120"/>'
                        '<torznab:attr name="peers" value="145"/>'
                        '<torznab:attr name="files" value="3"/>'
                        "</item>"
                        "<item>"
                        "<title>Open Source ISO 24.04 LTS (Duplicate Lower Seeds)</title>"
                        f'<torznab:attr name="infohash" value="{SAMPLE_HEX_A}"/>'
                        '<torznab:attr name="size" value="5368709120"/>'
                        '<torznab:attr name="seeders" value="5"/>'
                        '<torznab:attr name="leechers" value="2"/>'
                        "</item>"
                        "<item>"
                        "<title>Blender Open Movie 4K</title>"
                        "<pubDate>Sun, 27 Dec 2026 08:00:00 +0000</pubDate>"
                        f'<enclosure url="magnet:?xt=urn:btih:{SAMPLE_BASE32_B}&amp;dn=Blender" length="2147483648"/>'
                        '<torznab:attr name="seeders" value="350"/>'
                        '<torznab:attr name="leechers" value="18"/>'
                        '<torznab:attr name="files" value="12"/>'
                        "</item>"
                        "</channel></rss>"
                    )
                else:
                    xml = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<rss version="2.0" xmlns:torznab="http://torznab.com/schemas/2015/feed">'
                        "<channel>"
                        f'<torznab:response offset="{offset}" total="4"/>'
                        "<item>"
                        "<title>Page 2 Dataset</title>"
                        f'<torznab:attr name="infohash" value="{SAMPLE_HEX_B}"/>'
                        '<torznab:attr name="size" value="1048576"/>'
                        '<torznab:attr name="seeders" value="10"/>'
                        '<torznab:attr name="leechers" value="1"/>'
                        "</item>"
                        "</channel></rss>"
                    )
                self._send_xml(200, xml)
                return

            self._send_xml(404, "<error code='404' description='not found'/>")

        def _send_xml(self, status: int, xml: str) -> None:
            raw = xml.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/xml; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    return Handler


@pytest.fixture
def torznab_server() -> Iterator[str]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_torznab_handler())
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield base_url
    finally:
        srv.shutdown()
        srv.server_close()


def test_torznab_validate_search_dedupe_sort_and_pagination(torznab_server: str, tmp_path: Path) -> None:
    api_url = f"{torznab_server}/api"
    app, _ = tz_mod.create_plugin()
    pipe = _PipeSession(app)
    try:
        ack = pipe.call(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "contracts": {"torrent": [1]},
                "runtimes": {"python": "python3"},
                "data_dir": str(tmp_path / "data"),
                "cache_dir": str(tmp_path / "cache"),
                "settings": {},
                "proxy": "",
            }
        )
        assert "ok" in ack

        # 1. 错误 API Key 校验返回 ok: False 且不泄露密钥
        bad_val = _obj(
            pipe.call(
                {
                    "id": 1,
                    "op": "torrent.validate_instance",
                    "fields": {"api": api_url, "name": "", "api_key": "wrong-key-secret"},
                }
            )["ok"]
        )
        assert bad_val["ok"] is False
        assert "wrong-key-secret" not in json.dumps(bad_val)

        # 2. 跨源重定向被拒绝以保护 apikey
        redir_val = _obj(
            pipe.call(
                {
                    "id": 2,
                    "op": "torrent.validate_instance",
                    "fields": {"api": f"{torznab_server}/redirect-evil", "name": "", "api_key": TEST_API_KEY},
                }
            )["ok"]
        )
        assert redir_val["ok"] is False
        assert TEST_API_KEY not in json.dumps(redir_val)

        # 3. 正确实例校验提取 <server title="..."/>
        good_val = _obj(
            pipe.call(
                {
                    "id": 3,
                    "op": "torrent.validate_instance",
                    "fields": {"api": api_url, "name": "", "api_key": TEST_API_KEY},
                }
            )["ok"]
        )
        assert good_val == {"ok": True, "name": "Self-Hosted Prowlarr Example"}

        # 4. 搜索去重、Base32->Hex、peers-seeders=leechers、按 seeders 排序与 offset 分页游标
        search_p1 = _obj(
            pipe.call(
                {
                    "id": 4,
                    "op": "torrent.search",
                    "instance": {"fields": {"api": api_url, "api_key": TEST_API_KEY}},
                    "q": "open source",
                    "category": "movie",
                    "sort": "seeders",
                }
            )["ok"]
        )
        torrents = _items(search_p1["torrents"])
        assert len(torrents) == EXPECTED_SEARCH_COUNT
        # Blender (350 seeders, Base32 -> hex) 排第一；ISO (120 seeders, 去重保留高种数) 排第二
        assert torrents[0]["infohash"] == SAMPLE_HEX_B
        assert torrents[0]["seeders"] == EXPECTED_BLENDER_SEEDERS
        assert torrents[0]["leechers"] == EXPECTED_BLENDER_LEECHERS
        assert torrents[0]["files_count"] == EXPECTED_BLENDER_FILES
        assert torrents[0]["published_at"] == "2026-12-27T08:00:00Z"

        assert torrents[1]["infohash"] == SAMPLE_HEX_A
        assert torrents[1]["seeders"] == EXPECTED_ISO_SEEDERS
        assert torrents[1]["leechers"] == EXPECTED_ISO_LEECHERS
        assert torrents[1]["files_count"] == EXPECTED_ISO_FILES
        assert torrents[1]["published_at"] == "2026-12-28T12:00:00Z"
        assert search_p1["next"] == "3"

        # 5. 按游标翻第 2 页
        search_p2 = _obj(
            pipe.call(
                {
                    "id": 5,
                    "op": "torrent.search",
                    "instance": {"fields": {"api": api_url, "api_key": TEST_API_KEY}},
                    "q": "open source",
                    "cursor": search_p1["next"],
                }
            )["ok"]
        )
        assert len(_items(search_p2["torrents"])) == 1
        assert "next" not in search_p2

        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_index_v2_torznab_stratification_keeps_older_hosts_safe(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    dst_tz = repo / "plugins" / "torznab"
    dst_tz.mkdir(parents=True)
    src_dir = Path(tz_mod.MANIFEST_PATH).parent
    for fname in ("plugin.json", "main.py", "torznab_xml.py", "torznab_http.py", "README.md"):
        (dst_tz / fname).write_bytes((src_dir / fname).read_bytes())

    manifest = _obj(json.loads((dst_tz / "plugin.json").read_text(encoding="utf-8")))
    zip_bytes = build_deterministic_zip_bytes(dst_tz, "stable")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    zip_path = artifacts / "torznab-stable-0.1.0.zip"
    zip_path.write_bytes(zip_bytes)
    built = BuiltChannel(
        plugin_id="torznab",
        channel="stable",
        prerelease=False,
        manifest_version="0.1.0",
        published_version="0.1.0",
        package_version=None,
        tag="torznab-stable-0.1.0",
        asset_name="torznab-stable-0.1.0.zip",
        zip_path=zip_path,
        size=len(zip_bytes),
        sha256=hashlib.sha256(zip_bytes).hexdigest(),
        wheels=compute_wheels_summary(None),
        claims=[],
        isolated=True,
        isolation="隔离",
        total_rules=0,
        ask_rules=0,
        tested_urls=0,
        protocol=3,
        min_solen_version="0.9.0",
        ui_version=None,
        legacy_compatible=False,
        ops=["torrent.search", "torrent.validate_instance"],
        runtimes=["python"],
        permissions=[],
        name=str(manifest["name"]),
        provides=_obj(manifest["provides"]),
    )
    (artifacts / "torznab-stable.meta.json").write_text(json.dumps(built.to_json_dict()), encoding="utf-8")

    out_v1 = tmp_path / "dist" / "index.json"
    out_v2 = tmp_path / "dist" / "index-v2.json"
    v1_doc = build_and_publish_index(
        PublishOptions(
            repo_dir=repo,
            repository="solen-app/plugins",
            commit="a" * 40,
            artifacts_dir=artifacts,
            out_index=out_v1,
            out_index_v2=out_v2,
            prev_index=None,
            prev_index_v2=None,
            upload=False,
            now_ts=1796600000,
        )
    )
    v2_doc = json.loads(out_v2.read_text(encoding="utf-8"))

    # 0.6.x 旧索引绝不含 torznab
    assert as_list(v1_doc["plugins"]) == []
    # 0.7.12 与 0.8.2 宿主宽容跳过 0.9.0，不报错；0.9.0 宿主精准选中 0.1.0
    assert (
        select_compatible_release(
            v2_doc, "torznab", "stable", HostCompatProfile(solen_version="0.7.12", max_protocol=3)
        )
        is None
    )
    assert (
        select_compatible_release(v2_doc, "torznab", "stable", HostCompatProfile(solen_version="0.8.2", max_protocol=3))
        is None
    )
    picked = select_compatible_release(
        v2_doc, "torznab", "stable", HostCompatProfile(solen_version="0.9.0", max_protocol=3)
    )
    assert picked is not None
    assert picked["version"] == "0.1.0"
    assert picked["min_solen_version"] == "0.9.0"

    # 即使手工将候选 min_solen_version 写低，op 级版本门控仍保护旧宿主
    tampered_v2: dict[str, object] = {
        "version": 2,
        "plugins": [
            {
                "id": "tampered",
                "channels": {
                    "stable": [
                        {
                            "version": "0.1.0",
                            "protocol": 3,
                            "min_solen_version": "0.7.12",
                            "ops": ["postprocess.run"],
                            "runtimes": ["python"],
                            "permissions": [],
                        }
                    ]
                },
            }
        ],
    }
    assert (
        select_compatible_release(
            tampered_v2, "tampered", "stable", HostCompatProfile(solen_version="0.8.0", max_protocol=3)
        )
        is None
    )
    assert (
        select_compatible_release(
            tampered_v2, "tampered", "stable", HostCompatProfile(solen_version="0.8.1", max_protocol=3)
        )
        is not None
    )


def test_torznab_url_embedded_secret_redaction_and_pubdate_overflow(tmp_path: Path) -> None:
    # 1. URL 中内嵌的 apikey 在 validate_instance 与 search 报错中都必须被脱敏
    fixture_url_val = "EMBEDDED_URL_VALUE_999"

    class _LeakTransport:
        def get(self, _req: object, *, ctx: object = None) -> object:
            _ = ctx
            return tz_http.HttpResponse(
                status=200,
                headers={},
                body=f'<error code="201" description="bad query {fixture_url_val}"/>'.encode(),
            )

    app, _ = tz_mod.create_plugin(transport_factory=_LeakTransport)
    pipe = _PipeSession(app)
    try:
        pipe.call(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "contracts": {"torrent": [1]},
                "runtimes": {"python": "python3"},
                "data_dir": str(tmp_path / "data"),
                "cache_dir": str(tmp_path / "cache"),
                "settings": {},
                "proxy": "",
            }
        )
        val_res = _obj(
            pipe.call(
                {
                    "id": 1,
                    "op": "torrent.validate_instance",
                    "fields": {
                        "api": f"http://prowlarr.example/api?apikey={fixture_url_val}",
                        "name": "",
                        "api_key": "",
                    },
                }
            )["ok"]
        )
        assert val_res["ok"] is False
        assert fixture_url_val not in json.dumps(val_res)

        search_res = pipe.call(
            {
                "id": 2,
                "op": "torrent.search",
                "instance": {"fields": {"api": f"http://prowlarr.example/api?apikey={fixture_url_val}", "api_key": ""}},
                "q": "ubuntu",
            }
        )
        assert "error" in search_res
        assert fixture_url_val not in json.dumps(search_res)
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()

    # 2. 极端年份/溢出 pubDate 优雅返回 None
    assert tz_xml.parse_pub_date_iso("9999-12-31T23:59:59-12:00") is None

    # 3. provides.torrent 与 postprocess 扩展名静态校验回归
    bad_torrent_manifest: dict[str, object] = {
        "protocol": 3,
        "id": "bad-tz",
        "min_solen_version": "0.9.0",
        "name": "Bad",
        "version": "0.1.0",
        "author": "test",
        "entry": "main.py",
        "ops": ["torrent.search"],
        "runtimes": ["python"],
        "provides": {"torrent": {"version": 1, "search": False, "files": False}},
    }
    with pytest.raises(RegistryError, match="不能同时为 false"):
        validate_manifest_compat(bad_torrent_manifest)

    bad_pp_ext_manifest: dict[str, object] = {
        "protocol": 3,
        "id": "bad-pp",
        "min_solen_version": "0.8.1",
        "name": "Bad PP",
        "version": "0.1.0",
        "author": "test",
        "entry": "main.py",
        "ops": ["postprocess.run"],
        "runtimes": ["python"],
        "provides": {
            "postprocess": {
                "version": 1,
                "actions": [{"id": "run", "title": "Run", "output_ext": "exe"}],
            }
        },
    }
    with pytest.raises(RegistryError, match="可执行或脚本扩展名"):
        validate_manifest_compat(bad_pp_ext_manifest)


def test_torznab_utf8_byte_truncation_and_control_char_sanitization() -> None:
    """验证超长中文服务器标题与含控制字符的 RSS 条目标题经清洗截断后严格符合宿主 UTF-8 字节上限。"""
    max_server_name_bytes = 128
    max_item_title_bytes = 512
    long_cjk = "超长中文索引服务器标题" * 10
    cleaned_server = tz_http.clean_single_line_utf8(long_cjk, max_server_name_bytes)
    assert len(cleaned_server.encode("utf-8")) <= max_server_name_bytes
    assert not tz_http.has_control_char(cleaned_server)

    dirty_rss = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<rss version="2.0" xmlns:torznab="http://torznab.com/schemas/2015/feed"><channel>'
        b"<item><title>" + ("高清合集\t\n\x85" * 80).encode("utf-8") + b"</title>"
        b'<torznab:attr name="infohash" value="' + (b"a" * 40) + b'"/>'
        b'<torznab:attr name="size" value="1024"/></item></channel></rss>'
    )
    feed = tz_xml.parse_search_feed(dirty_rss)
    assert len(feed.items) == 1
    assert len(feed.items[0].name.encode("utf-8")) <= max_item_title_bytes
    assert not tz_http.has_control_char(feed.items[0].name)


def test_torznab_ssrf_and_dns_rebinding_block(monkeypatch: pytest.MonkeyPatch) -> None:
    """回归 Torznab SSRF/NAT64/非规范 IPv4 与公网域名 DNS 重绑定拦截。"""
    transport = tz_http.StdTorznabTransport()

    for bad_url in (
        "http://169.254.43518/api",
        "http://2852039166/api",
        "http://[64:ff9b::a9fe:a9fe]/api",
        "http://[2002:a9fe:a9fe::1]/api",
        "http://198.18.1/api",
    ):
        with pytest.raises(tz_http.solen_plugin.PluginError) as exc_info:
            transport.get(tz_http.HttpRequest(url=bad_url))
        assert exc_info.value.kind == "blocked"

    def _rebind_dns(host: object, port: object, *_extra: object) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        p = int(port) if isinstance(port, int) else 80
        ip = "169.254.169.254" if "meta" in str(host) else "127.0.0.1"
        return [(2, 1, 6, "", (ip, p))]

    monkeypatch.setattr(tz_http.socket, "getaddrinfo", _rebind_dns)
    for host in ("evil-meta.example", "evil-local.example"):
        with pytest.raises(tz_http.solen_plugin.PluginError) as dns_exc:
            transport.get(tz_http.HttpRequest(url=f"https://{host}/api"))
        assert dns_exc.value.kind == "blocked"


def test_torznab_cancellable_tls_handshake() -> None:
    """回归 Torznab TLS 握手挂起期间触发取消回调须立即中断，绝不卡满 20s。"""
    transport = tz_http.StdTorznabTransport()
    max_cancel_elapsed = 2.0
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    stalled_port = srv.getsockname()[1]
    accepted: list[socket.socket] = []
    registered = threading.Event()
    cancelled = threading.Event()
    done = threading.Event()
    callbacks: list[Callable[[], None]] = []

    def _accept_and_stall() -> None:
        with contextlib.suppress(OSError):
            client, _ = srv.accept()
            accepted.append(client)
            done.wait(timeout=5.0)

    class _FakeCancelCtx:
        @property
        def is_cancelled(self) -> bool:
            return cancelled.is_set()

        def check_cancelled(self) -> None:
            if cancelled.is_set():
                raise tz_http.solen_plugin.CancelledError

        def on_cancel(self, cb: Callable[[], None]) -> None:
            callbacks.append(cb)
            registered.set()

    def _trigger_cancel() -> None:
        registered.wait(timeout=max_cancel_elapsed)
        cancelled.set()
        for cb in callbacks:
            cb()

    srv_thread = threading.Thread(target=_accept_and_stall, daemon=True)
    srv_thread.start()
    threading.Thread(target=_trigger_cancel, daemon=True).start()
    started = time.monotonic()
    try:
        with pytest.raises(tz_http.solen_plugin.CancelledError):
            transport.get(
                tz_http.HttpRequest(url=f"https://127.0.0.1:{stalled_port}/api", timeout=20.0),
                ctx=_FakeCancelCtx(),
            )
        assert (time.monotonic() - started) < max_cancel_elapsed
    finally:
        done.set()
        srv.close()
        srv_thread.join(timeout=1.0)
        for c in accepted:
            c.close()


def test_torznab_multiplex_proxy_override_and_secret_redaction(tmp_path: Path) -> None:
    """回归 multiplex 下单请求 proxy 覆盖进程默认代理、URL 内嵌 password 脱敏、畸形 IPv6 容错与取消透传。"""
    seen_proxies: list[str] = []
    raise_cancel = False

    class _InspectTransport:
        def get(self, req: object, *, ctx: object = None) -> object:
            _ = ctx
            seen_proxies.append(str(getattr(req, "proxy", "")))
            if raise_cancel:
                raise tz_http.solen_plugin.CancelledError
            return tz_http.HttpResponse(
                status=200,
                headers={},
                body=b'<error code="201" description="bad MY_PASS_999 and Bearer+sec999"/>',
            )

    app, _ = tz_mod.create_plugin(transport_factory=_InspectTransport)
    pipe = _PipeSession(app)
    try:
        pipe.call(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "session": {"mode": "multiplex", "scope": "plugin"},
                "contracts": {"torrent": [1]},
                "runtimes": {"python": "python3"},
                "data_dir": str(tmp_path / "data"),
                "cache_dir": str(tmp_path / "cache"),
                "proxy": "http://127.0.0.1:7890",
            }
        )
        malformed = _obj(
            pipe.call({"id": 1, "op": "torrent.validate_instance", "fields": {"api": "http://[::1:9696/api"}})["ok"]
        )
        assert malformed["ok"] is False

        failed_pw = _obj(
            pipe.call(
                {
                    "id": 2,
                    "op": "torrent.validate_instance",
                    "fields": {"api": "http://127.0.0.1:9696/api?password=MY_PASS_999", "api_key": "Bearer sec999"},
                    "proxy": "",
                }
            )["ok"]
        )
        assert failed_pw["ok"] is False
        assert "MY_PASS_999" not in str(failed_pw["reason"])
        assert "sec999" not in str(failed_pw["reason"])
        assert seen_proxies[-1] == ""

        raise_cancel = True
        cancel_res = pipe.call(
            {"id": 3, "op": "torrent.validate_instance", "fields": {"api": "https://idx.example/api"}}
        )
        assert _obj(cancel_res["error"])["kind"] == "cancelled"
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()
