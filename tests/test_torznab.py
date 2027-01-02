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
tz_src: Any = load_plugin_module("torznab", "torznab_sources")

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

    # 40 位十六进制与 32 位 Base32 BTIH 自动转 40 位小写十六进制，且拒绝全 0 无效占位哈希
    assert tz_xml.normalize_infohash(SAMPLE_HEX_A.upper()) == SAMPLE_HEX_A
    assert tz_xml.normalize_infohash(f"urn:btih:{SAMPLE_BASE32_B}") == SAMPLE_HEX_B
    assert tz_xml.normalize_infohash(SAMPLE_BASE32_B.lower()) == SAMPLE_HEX_B
    assert tz_xml.extract_infohash_from_magnet(f"magnet:?xt=urn:btih:{SAMPLE_BASE32_B}&dn=Ubuntu") == SAMPLE_HEX_B
    assert tz_xml.normalize_infohash("0" * 40) is None
    assert tz_xml.normalize_infohash("A" * 32) is None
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
    for fname in ("plugin.json", "main.py", "torznab_sources.py", "torznab_xml.py", "torznab_http.py", "README.md"):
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


def _mock_json_driver_response(req: object) -> object:
    url = str(getattr(req, "url", ""))
    method = str(getattr(req, "method", "GET"))
    raw_body = getattr(req, "body", None)
    body_bytes = raw_body if isinstance(raw_body, bytes) else b"{}"

    if "api.knaben.org" in url:
        assert method == "POST"
        assert _obj(json.loads(body_bytes.decode("utf-8")))["hide_unsafe"] is False
        payload: object = {
            "hits": [
                {
                    "title": "Ubuntu 24.04 Desktop amd64",
                    "hash": SAMPLE_HEX_A.upper(),
                    "bytes": 5120000000,
                    "seeders": 420,
                    "peers": 37,
                    "date": "2026-10-05T14:20:00+00:00",
                }
            ],
            "total": {"relation": "eq", "value": 120},
        }
    elif "torrents-csv.com" in url:
        payload = {
            "torrents": [
                {
                    "name": "Arch Linux 2026.12",
                    "infohash": SAMPLE_HEX_B,
                    "size_bytes": 987654321,
                    "seeders": 88,
                    "leechers": 9,
                    "created_unix": 1735689600,
                }
            ],
            "next": "cursor_tok_2",
        }
    elif "apibay.org" in url:
        payload = (
            [
                {
                    "id": "0",
                    "name": "No results returned",
                    "info_hash": "0000000000000000000000000000000000000000",
                    "leechers": "0",
                    "seeders": "0",
                    "num_files": "0",
                    "size": "0",
                    "added": "0",
                }
            ]
            if "emptyquery" in url
            else [
                {
                    "id": "101",
                    "name": "Big Buck Bunny 4K Remaster",
                    "info_hash": SAMPLE_HEX_A,
                    "leechers": "14",
                    "seeders": "210",
                    "num_files": "5",
                    "size": "4294967296",
                    "added": "1735689600",
                }
            ]
        )
    elif "bangumi.moe" in url:
        assert method == "POST"
        payload = {
            "torrents": [
                {
                    "title": "[Bangumi] Movie BDRip",
                    "infoHash": "3f5d0fdb0c02a4ac40aeb706d6db4c4364829161",
                    "size": "10.4 GB",
                    "seeders": 55,
                    "leechers": 6,
                    "publish_time": "2026-12-25T13:15:10.354Z",
                }
            ],
            "page_count": 2,
        }
    elif "yts.mx" in url:
        assert "query_term=" in url
        payload = {
            "status": "ok",
            "data": {
                "movie_count": 1,
                "movies": [
                    {
                        "title_long": "The Matrix (1999)",
                        "torrents": [
                            {
                                "hash": SAMPLE_HEX_A.upper(),
                                "quality": "1080p",
                                "type": "bluray",
                                "size_bytes": 2147483648,
                                "seeds": 500,
                                "peers": 40,
                                "date_uploaded_unix": 1700000000,
                            },
                            {
                                "hash": SAMPLE_HEX_B.upper(),
                                "quality": "2160p",
                                "type": "web",
                                "size_bytes": 6442450944,
                                "seeds": 300,
                                "peers": 22,
                                "date_uploaded_unix": 1700003600,
                            },
                        ],
                    }
                ],
            },
        }
    else:
        assert "imdb_id=0944947" in url
        payload = {
            "torrents_count": 1,
            "torrents": [
                {
                    "filename": "Show.S01E01.1080p.mkv",
                    "hash": SAMPLE_HEX_A,
                    "size_bytes": 1073741824,
                    "seeds": 95,
                    "peers": 12,
                    "date_released_unix": 1700000000,
                }
            ],
        }
    return tz_http.HttpResponse(status=200, headers={}, body=json.dumps(payload).encode("utf-8"))


def test_builtin_json_drivers_offline_end_to_end(tmp_path: Path) -> None:
    """覆盖 Knaben、Torrents-CSV、ApiBay（正常与全 0 空结果）、Bangumi.moe、YTS 与 EZTV。"""
    recorded_urls: list[str] = []
    expected_knaben_leechers = 37
    expected_apibay_files = 5
    expected_10_4_gb = int(10.4 * (1024**3))
    expected_yts_count = 2

    class _JsonMockTransport:
        def get(self, req: object, *, ctx: object = None) -> object:
            _ = ctx
            recorded_urls.append(str(getattr(req, "url", "")))
            return _mock_json_driver_response(req)

    app, _ = tz_mod.create_plugin(transport_factory=_JsonMockTransport)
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

        r_kn = _obj(
            pipe.call(
                {
                    "id": 10,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "knaben", "api": "https://api.knaben.org/v1"}},
                    "q": "ubuntu",
                }
            )["ok"]
        )
        assert _items(r_kn["torrents"])[0]["infohash"] == SAMPLE_HEX_A
        assert _items(r_kn["torrents"])[0]["leechers"] == expected_knaben_leechers
        assert r_kn["next"] == "1"

        r_tcsv = _obj(
            pipe.call(
                {
                    "id": 11,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "torrents_csv", "api": "https://torrents-csv.com/service/search"}},
                    "q": "arch",
                    "cursor": "prev_tok_1",
                }
            )["ok"]
        )
        assert "after=prev_tok_1" in recorded_urls[-1]
        assert _items(r_tcsv["torrents"])[0]["infohash"] == SAMPLE_HEX_B
        assert r_tcsv["next"] == "cursor_tok_2"

        r_ab_empty = _obj(
            pipe.call(
                {
                    "id": 12,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "apibay", "api": "https://apibay.org/q.php"}},
                    "q": "emptyquery",
                }
            )["ok"]
        )
        assert _items(r_ab_empty["torrents"]) == []

        r_ab_ok = _obj(
            pipe.call(
                {
                    "id": 13,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "apibay", "api": "https://apibay.org/q.php"}},
                    "q": "bunny",
                }
            )["ok"]
        )
        assert _items(r_ab_ok["torrents"])[0]["files_count"] == expected_apibay_files
        assert _items(r_ab_ok["torrents"])[0]["published_at"] == "2025-01-01T00:00:00Z"

        r_bg = _obj(
            pipe.call(
                {
                    "id": 14,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "bangumi_moe", "api": "https://bangumi.moe/api/v2/torrent/search"}},
                    "q": "conan",
                }
            )["ok"]
        )
        assert _items(r_bg["torrents"])[0]["size"] == expected_10_4_gb
        assert r_bg["next"] == "50"

        r_yts = _obj(
            pipe.call(
                {
                    "id": 15,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "yts", "api": "https://yts.mx/api/v2/list_movies.json"}},
                    "q": "matrix",
                }
            )["ok"]
        )
        yts_items = _items(r_yts["torrents"])
        assert len(yts_items) == expected_yts_count
        assert yts_items[0]["name"] == "The Matrix (1999) [1080p bluray YTS]"
        assert yts_items[1]["name"] == "The Matrix (1999) [2160p web YTS]"

        req_count_before = len(recorded_urls)
        r_eztv_skip = _obj(
            pipe.call(
                {
                    "id": 16,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "eztv", "api": "https://eztv.example/api/get-torrents"}},
                    "q": "ordinary keyword",
                }
            )["ok"]
        )
        assert _items(r_eztv_skip["torrents"]) == []
        assert len(recorded_urls) == req_count_before

        r_eztv_hit = _obj(
            pipe.call(
                {
                    "id": 17,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "eztv", "api": "https://eztv.example/api/get-torrents"}},
                    "q": "tt0944947",
                }
            )["ok"]
        )
        assert len(_items(r_eztv_hit["torrents"])) == 1
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_builtin_rss_drivers_nyaa_dmhy_and_mikan_offline(tmp_path: Path) -> None:
    """覆盖 Nyaa/Sukebei `<nyaa:infoHash>` + `'1.5 GiB'`、DMHY Base32 磁力链及 Mikan `.torrent` 哈希提取。"""
    sample_hex_c = "867eaf3b9aeb5f721b163d5eaca52712f55d9943"
    sample_hex_d = "3f5d0fdb0c02a4ac40aeb706d6db4c4364829161"
    expected_1_5_gib = int(1.5 * (1024**3))
    expected_nyaa_seeders = 640
    expected_nyaa_leechers = 31
    expected_mikan_size = 10415295488

    class _RssMockTransport:
        def get(self, req: object, *, ctx: object = None) -> object:
            _ = ctx
            url = str(getattr(req, "url", ""))
            if "nyaa.si" in url:
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<rss xmlns:nyaa="https://nyaa.si/xmlns/nyaa" version="2.0"><channel>'
                    "<title>Nyaa Search</title><item>"
                    "<title>[SubsPlease] Frieren - 28 (1080p)</title>"
                    "<pubDate>Fri, 01 Jan 2027 12:33:18 -0000</pubDate>"
                    f"<nyaa:infoHash>{sample_hex_c.upper()}</nyaa:infoHash>"
                    f"<nyaa:seeders>{expected_nyaa_seeders}</nyaa:seeders>"
                    f"<nyaa:leechers>{expected_nyaa_leechers}</nyaa:leechers>"
                    "<nyaa:size>1.5 GiB</nyaa:size>"
                    "</item></channel></rss>"
                )
            elif "share.dmhy.org" in url:
                assert "keyword=" in url
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
                    "<title>DMHY</title><item><title>[VCB-Studio] Detective Conan [1080p]</title>"
                    "<pubDate>Fri, 25 Dec 2026 21:15:12 +0800</pubDate>"
                    "<description><![CDATA[Movie | 9.5 GiB | BDRip]]></description>"
                    f'<enclosure url="magnet:?xt=urn:btih:{SAMPLE_BASE32_B}&amp;dn=Conan" length="1"/>'
                    "</item></channel></rss>"
                )
            else:
                assert "searchstr=" in url
                xml = (
                    '<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
                    "<title>Mikan Search</title><item><title>[Mikan] Anime Episode 01</title>"
                    f"<link>https://mikanani.me/Home/Episode/{sample_hex_d}</link>"
                    '<torrent xmlns="https://mikanani.me/0.1/">'
                    f"<contentLength>{expected_mikan_size}</contentLength>"
                    "<pubDate>2026-12-25T21:15:00</pubDate></torrent>"
                    f'<enclosure url="https://mikanani.me/Download/20261225/{sample_hex_d}.torrent"'
                    f' length="{expected_mikan_size}"/>'
                    "</item></channel></rss>"
                )
            return tz_http.HttpResponse(status=200, headers={}, body=xml.encode("utf-8"))

    app, _ = tz_mod.create_plugin(transport_factory=_RssMockTransport)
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

        r_nyaa = _obj(
            pipe.call(
                {
                    "id": 1,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "rss", "api": "https://sukebei.nyaa.si/?page=rss"}},
                    "q": "frieren",
                }
            )["ok"]
        )
        nyaa_item = _items(r_nyaa["torrents"])[0]
        assert nyaa_item["infohash"] == sample_hex_c
        assert nyaa_item["size"] == expected_1_5_gib
        assert nyaa_item["seeders"] == expected_nyaa_seeders
        assert nyaa_item["leechers"] == expected_nyaa_leechers

        r_dmhy = _obj(
            pipe.call(
                {
                    "id": 2,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "rss", "api": "https://share.dmhy.org/topics/rss/rss.xml"}},
                    "q": "conan",
                }
            )["ok"]
        )
        dmhy_item = _items(r_dmhy["torrents"])[0]
        assert dmhy_item["infohash"] == SAMPLE_HEX_B
        assert dmhy_item["size"] == int(9.5 * (1024**3))

        r_mikan = _obj(
            pipe.call(
                {
                    "id": 3,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "rss", "api": "https://mikanani.me/RSS/Search"}},
                    "q": "anime",
                }
            )["ok"]
        )
        mikan_item = _items(r_mikan["torrents"])[0]
        assert mikan_item["infohash"] == sample_hex_d
        assert mikan_item["size"] == expected_mikan_size
        assert mikan_item["published_at"] == "2026-12-25T21:15:00Z"

        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_jackett_normalization_rss_json_probe_and_auth_error_diagnosis(tmp_path: Path) -> None:
    """验证 Jackett 裸 :9117 与 /results/torznab 规范化、带 ?apikey= 脱敏及 <error code='100'/> 诊断。"""
    seen_urls: list[str] = []
    inline_key = "JACKETT_INLINE_SECRET_777"

    class _ProbeTransport:
        def get(self, req: object, *, ctx: object = None) -> object:
            _ = ctx
            url = str(getattr(req, "url", ""))
            seen_urls.append(url)
            if "badkey" in url:
                return tz_http.HttpResponse(
                    status=200,
                    headers={},
                    body=b'<error code="100" description="Invalid API Key"/>',
                )
            if "rss.example" in url:
                return tz_http.HttpResponse(
                    status=200,
                    headers={},
                    body=b'<rss version="2.0"><channel><title>Custom Anime RSS</title></channel></rss>',
                )
            if "knaben" in url:
                return tz_http.HttpResponse(status=200, headers={}, body=b'{"hits":[]}')
            return tz_http.HttpResponse(
                status=200,
                headers={},
                body=b'<caps><server title="Jackett All"/></caps>',
            )

    app, _ = tz_mod.create_plugin(transport_factory=_ProbeTransport)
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

        # 1. Jackett 裸 :9117 主机自动补齐 /api/v2.0/indexers/all/results/torznab/api
        v1 = _obj(
            pipe.call(
                {
                    "id": 1,
                    "op": "torrent.validate_instance",
                    "fields": {"api": f"http://127.0.0.1:9117?apikey={inline_key}"},
                }
            )["ok"]
        )
        assert v1 == {"ok": True, "name": "Jackett All"}
        assert "/api/v2.0/indexers/all/results/torznab/api?" in seen_urls[-1]

        # 2. Jackett /results/torznab（末尾无 /api）自动补齐 /api
        v2 = _obj(
            pipe.call(
                {
                    "id": 2,
                    "op": "torrent.validate_instance",
                    "fields": {
                        "api": f"http://127.0.0.1:9117/api/v2.0/indexers/nyaasi/results/torznab?apikey={inline_key}"
                    },
                }
            )["ok"]
        )
        assert v2["ok"] is True
        assert "/api/v2.0/indexers/nyaasi/results/torznab/api?" in seen_urls[-1]

        # 3. Torznab XML <error code="100" description="Invalid API Key"/> 精准返回 API Key 错误原因且不泄露密钥
        v_bad = _obj(
            pipe.call(
                {
                    "id": 3,
                    "op": "torrent.validate_instance",
                    "fields": {"api": f"http://127.0.0.1:9117/badkey/results/torznab?apikey={inline_key}"},
                }
            )["ok"]
        )
        assert v_bad["ok"] is False
        assert "API Key" in str(v_bad["reason"])
        assert "code=100" in str(v_bad["reason"])
        assert inline_key not in json.dumps(v_bad)

        # 4. RSS 与 JSON 源 validate_instance 轻量探活
        v_rss = _obj(
            pipe.call(
                {
                    "id": 4,
                    "op": "torrent.validate_instance",
                    "fields": {"kind": "auto", "api": "https://rss.example/feed.xml"},
                }
            )["ok"]
        )
        assert v_rss == {"ok": True, "name": "Custom Anime RSS"}

        v_json = _obj(
            pipe.call(
                {
                    "id": 5,
                    "op": "torrent.validate_instance",
                    "fields": {"kind": "auto", "api": "https://api.knaben.org/v1"},
                }
            )["ok"]
        )
        assert v_json == {"ok": True, "name": "Knaben"}

        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_tun_fake_ip_dual_stack_proxy_compat_and_empty_proxy_shell(monkeypatch: pytest.MonkeyPatch) -> None:
    """验证 IPv4/IPv6 Fake-IP（含 2001::/32、fc00::/18、2001:2::/48）、多记录择优、显式代理免误杀与空壳代理串直连。"""
    # 1. 空壳系统代理串安全视作无代理直连（返回 None）
    for empty_shell in (
        "",
        "   ",
        "direct",
        "DIRECT://",
        "none",
        "off",
        "http://",
        "https://",
        "socks5://",
        "socks5h://",
        "http://:",
        "https://:0",
        "socks5://:0",
    ):
        assert tz_http.parse_proxy_url(empty_shell) is None

    # 真正错误的代理串仍须报错
    for invalid_proxy in ("ftp://127.0.0.1:7890", "http://127.0.0.1", "http://127.0.0.1:99999"):
        with pytest.raises(tz_http.solen_plugin.PluginError) as p_err:
            tz_http.parse_proxy_url(invalid_proxy)
        assert p_err.value.kind == "proxy"

    # 2. Fake-IP 识别与字面量 Fake-IP 阻断（含 NAT64、6to4、IPv4-mapped 与 Teredo 封装的 198.18.0.0/15）
    for fake_ip in (
        "198.18.0.1",
        "198.19.255.254",
        "fc00::1",
        "2001::1",
        "2001::dead:beef",
        "2001:2::88",
        "64:ff9b::c612:1",
        "2002:c612:1::1",
        "::ffff:198.18.0.1",
        "2001:0:c612:1::1",
    ):
        assert tz_http.is_tun_fake_ip(fake_ip) is True
        assert tz_http.is_explicit_local_host(fake_ip) is False
    for non_fake in ("fd00:ec2::254", "2002:a9fe:a9fe::1", "127.0.0.1", "104.21.2.3"):
        assert tz_http.is_tun_fake_ip(non_fake) is False

    transport = tz_http.StdTorznabTransport()
    for literal_fake_url in (
        "http://198.18.0.1/api",
        "http://[2001::1]/api",
        "http://[fc00::1]/api",
        "http://[64:ff9b::c612:1]/api",
        "http://[2002:c612:1::1]/api",
        "http://[::ffff:198.18.0.1]/api",
    ):
        with pytest.raises(tz_http.solen_plugin.PluginError) as lit_exc:
            transport.get(tz_http.HttpRequest(url=literal_fake_url))
        assert lit_exc.value.kind == "blocked"

    # 3. 多 DNS 记录择优：伴随 2001:: 与 :: 未指定记录时不误杀，且真实公网 > IPv4 Fake-IP > IPv6 Fake-IP
    mixed_infos = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::", 443, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001::dead:beef", 443, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.0.25", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
    ]
    selected = tz_http.select_dialable_addrinfos(mixed_infos, allow_local=False, allow_fake_ip=True)
    assert [item[4][0] for item in selected] == ["93.184.216.34", "198.18.0.25", "2001::dead:beef"]

    # 单条 IPv6 2001::/32、fc00::/18、2001:2::/48 Fake-IP 记录也允许拨号（不被 Teredo 解包误杀）
    for v6_fake in ("2001::1", "fc00::1234", "2001:2::99"):
        v6_only = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (v6_fake, 443, 0, 0))]
        picked_v6 = tz_http.select_dialable_addrinfos(v6_only, allow_local=False, allow_fake_ip=True)
        assert len(picked_v6) == 1
        assert picked_v6[0][4][0] == v6_fake

    # 4. 显式 SOCKS5 / HTTP 代理在本机 DNS 返回 Fake-IP (2001::1 / 198.18.0.9) 时不被误杀，且 SOCKS5 发送原始域名
    def _fake_tun_dns(host: object, port: object, *_extra: object, **_kw: object) -> list[tuple[object, ...]]:
        p = int(port) if isinstance(port, int) else 0
        if str(host) == "127.0.0.1":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001::1", p, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.0.9", p)),
        ]

    monkeypatch.setattr(tz_http.socket, "getaddrinfo", _fake_tun_dns)
    tz_http.preflight_proxy_target_host("nyaa.si", None)
    socks_addr = tz_http.build_socks5_target_addr("nyaa.si", remote_dns=False, allow_local=False)
    assert socks_addr[0] == tz_http.SOCKS5_ATYP_DOMAIN
    assert b"nyaa.si" in socks_addr


def test_huge_number_overflow_guards_do_not_crash_or_bypass_redaction(tmp_path: Path) -> None:
    """回归超大体积字符串（1e300 * GiB -> inf）与超大整数时间戳（10**400）绝不抛出 OverflowError。"""
    huge_gib = "1" + ("0" * 300) + " GiB"
    huge_digits = "9" * 6000
    huge_int = 10**400

    assert tz_xml.parse_human_size(huge_gib) == 0
    assert tz_xml.parse_human_size(huge_digits) == 0
    assert tz_xml.parse_human_size(huge_int) == 0
    assert tz_xml.parse_unix_timestamp_iso(huge_int) is None
    assert tz_xml.parse_unix_timestamp_iso(str(huge_int)) is None

    fixture_val = "OVERFLOW_GUARD_VAL_888"

    class _OverflowPayloadTransport:
        def get(self, req: object, *, ctx: object = None) -> object:
            _ = ctx
            url = str(getattr(req, "url", ""))
            if "over5000digits" in url:
                mal_digits = b'{"torrents":[{"created_unix":' + (b"9" * 5000) + b"}]}"
                return tz_http.HttpResponse(status=200, headers={}, body=mal_digits)
            if "deepnest" in url:
                mal_nest = (b"[" * 1500) + (b"]" * 1500)
                return tz_http.HttpResponse(status=200, headers={}, body=mal_nest)
            if "torrents-csv" in url:
                raw_json = (
                    '{"torrents":[{"name":"Huge TS","infohash":"'
                    + SAMPLE_HEX_A
                    + '","size_bytes":'
                    + ("9" * 500)
                    + ',"seeders":10,"leechers":1,"created_unix":'
                    + ("1" + "0" * 400)
                    + '}],"next":null}'
                )
                return tz_http.HttpResponse(status=200, headers={}, body=raw_json.encode("utf-8"))
            rss = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<rss xmlns:nyaa="https://nyaa.si/xmlns/nyaa" version="2.0"><channel>'
                "<item><title>Huge Size Item</title>"
                f"<nyaa:infoHash>{SAMPLE_HEX_B}</nyaa:infoHash>"
                f"<nyaa:size>{huge_gib}</nyaa:size>"
                f"<nyaa:seeders>{huge_digits}</nyaa:seeders>"
                "</item></channel></rss>"
            )
            return tz_http.HttpResponse(status=200, headers={}, body=rss.encode("utf-8"))

    app, _ = tz_mod.create_plugin(transport_factory=_OverflowPayloadTransport)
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
        res_json = pipe.call(
            {
                "id": 1,
                "op": "torrent.search",
                "instance": {
                    "fields": {
                        "kind": "torrents_csv",
                        "api": f"https://torrents-csv.com/service/search?apikey={fixture_val}",
                    }
                },
                "q": "ubuntu",
            }
        )
        assert fixture_val not in json.dumps(res_json)
        item_json = _items(_obj(res_json["ok"])["torrents"])[0]
        assert item_json["size"] == 0
        assert "published_at" not in item_json

        res_xml = pipe.call(
            {
                "id": 2,
                "op": "torrent.search",
                "instance": {"fields": {"kind": "rss", "api": f"https://nyaa.si/?page=rss&apikey={fixture_val}"}},
                "q": "frieren",
            }
        )
        assert fixture_val not in json.dumps(res_xml)
        item_xml = _items(_obj(res_xml["ok"])["torrents"])[0]
        assert item_xml["size"] == 0
        assert item_xml["seeders"] == 0

        # 超过 4300 位整数字面量（裸 ValueError）与 1500 层超深嵌套（RecursionError）均优雅转为业务错误且不泄露密钥
        for req_id, path_tag in ((3, "over5000digits"), (4, "deepnest")):
            mal_url = f"https://torrents-csv.com/{path_tag}/service/search?apikey={fixture_val}"
            mal_search = pipe.call(
                {
                    "id": req_id,
                    "op": "torrent.search",
                    "instance": {"fields": {"kind": "torrents_csv", "api": mal_url}},
                    "q": "ubuntu",
                }
            )
            assert _obj(mal_search["error"])["kind"] == "other"
            assert fixture_val not in json.dumps(mal_search)

            mal_probe = _obj(
                pipe.call(
                    {
                        "id": req_id + 10,
                        "op": "torrent.validate_instance",
                        "fields": {"kind": "torrents_csv", "api": mal_url},
                    }
                )["ok"]
            )
            assert mal_probe["ok"] is False
            assert fixture_val not in json.dumps(mal_probe)

        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()
