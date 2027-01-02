"""通用影视接口（`vod-api`）零内置站点协议连接器离线单测、双格式解析、SSRF 与安全回归测试。"""

from __future__ import annotations

import contextlib
import hashlib
import http.server
import ipaddress
import json
import os
import queue
import socket
import threading
import time
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from plugin_loader import load_plugin_module
from plugin_review import review_plugin_dir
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

vod_mod: Any = load_plugin_module("vod-api", "main")
vod_parser: Any = load_plugin_module("vod-api", "vod_parser")
vod_http: Any = load_plugin_module("vod-api", "vod_http")

EXPECTED_PROTOCOL_V3 = 3
EXPECTED_MIN_CATEGORIES = 6
EXPECTED_ADULT_CATEGORIES = 7
EXPECTED_DETAIL_LINES = 2
EXPECTED_EPISODES_COUNT = 2
EXPECTED_YEAR_2026 = 2026
EXPECTED_YEAR_2025 = 2025
EXPECTED_EPISODES_TOTAL = 24
EXPECTED_MAX_EP_ID_BYTES = 256
SHUTDOWN_REQ_ID = 9999
TEST_API_KEY = "vod-secret-token-xyz987"
LONG_STREAM_URL = (
    "https://cdn.example.org/hls/2026/ultra-long-signed-path/"
    + "segment-signature-" * 14
    + "index.m3u8?exp=1893456000&sig=abcdef0123456789"
)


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

    def send(self, frame: Mapping[str, object]) -> None:
        self._req_w.write(json.dumps(dict(frame), ensure_ascii=True) + "\n")
        self._req_w.flush()

    def recv(self, *, timeout: float = 10.0) -> dict[str, object]:
        msg = self._messages.get(timeout=timeout)
        assert msg is not None, "vod-api 插件响应管道意外关闭"
        return msg

    def call(self, frame: Mapping[str, object]) -> dict[str, object]:
        self.send(frame)
        target_id = frame["id"]
        while True:
            msg = self.recv(timeout=10.0)
            if msg.get("id") == target_id and ("ok" in msg or "error" in msg):
                return msg

    def close(self) -> None:
        if not self._req_w.closed:
            self._req_w.close()
        self._t_srv.join(timeout=3.0)
        self._t_rd.join(timeout=3.0)


def test_manifest_compliance_xxe_and_parser_guards() -> None:
    plugin_dir = Path(vod_mod.MANIFEST_PATH).parent
    manifest = _obj(json.loads((plugin_dir / "plugin.json").read_text(encoding="utf-8")))
    assert validate_manifest_compat(manifest) == (EXPECTED_PROTOCOL_V3, "0.9.0", None, False)
    assert manifest["id"] == "vod-api"
    assert manifest["version"] == "0.2.1"
    assert manifest["badge"] == "VOD"
    assert manifest["icon"] == "icon.png"
    assert manifest["min_solen_version"] == "0.9.0"
    assert manifest["session"] == {"mode": "multiplex", "scope": "plugin"}
    assert manifest["ops"] == [
        "video.categories",
        "video.search",
        "video.browse",
        "video.detail",
        "video.resolve",
        "video.validate_instance",
    ]
    video_spec = _obj(_obj(manifest["provides"])["video"])
    assert video_spec["search"] is True
    assert video_spec["browse"] is True
    inst_spec = _obj(video_spec["instances"])
    assert inst_spec["import"] == "lines"
    field_keys = [str(_obj(f)["key"]) for f in as_list(inst_spec["fields"])]
    assert field_keys == ["api", "name", "api_key", "adult"]

    # 自动化安全与零内置站点合规审查零 error/high
    findings = review_plugin_dir(plugin_dir)
    severe = [f for f in findings if f.severity in {"error", "high"}]
    assert severe == [], f"vod-api 审查发现高危或错误项：{severe}"

    # XXE 与 Billion Laughs / 超深嵌套 XML 防护
    xxe_payloads = [
        b'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rss/>',
        b'<?xml version="1.0"?><!ENTITY lol "lol"><rss><list/></rss>',
    ]
    for payload in xxe_payloads:
        with pytest.raises(vod_parser.solen_plugin.PluginError) as exc_info:
            vod_parser.parse_catalog_response(payload)
        assert exc_info.value.kind == "other"
        assert "DOCTYPE" in exc_info.value.detail

    deep_xml = (b"<rss>" * 70) + (b"</rss>" * 70)
    with pytest.raises(vod_parser.solen_plugin.PluginError, match="嵌套深度"):
        vod_parser.parse_catalog_response(deep_xml)

    # 海报放行无凭据公网 http:// 与 https://，严格拦截私网、回环、云元数据与含凭据地址
    assert vod_parser.normalize_poster_url("https://cdn.example/p.jpg") == "https://cdn.example/p.jpg"
    assert vod_parser.normalize_poster_url("http://cdn.example/p.jpg") == "http://cdn.example/p.jpg"
    assert vod_parser.normalize_poster_url("//cdn.example/p.jpg") == "https://cdn.example/p.jpg"
    assert (
        vod_parser.normalize_poster_url("/img/poster.jpg", base_url="https://catalog.example/vod")
        == "https://catalog.example/img/poster.jpg"
    )
    assert vod_parser.normalize_poster_url("http://127.0.0.1/p.jpg") is None
    assert vod_parser.normalize_poster_url("http://169.254.169.254/p.jpg") is None
    assert vod_parser.normalize_poster_url("http://192.168.1.2/p.jpg") is None
    assert vod_parser.normalize_poster_url("https://localhost/p.jpg") is None
    assert vod_parser.normalize_poster_url("https://user:pass@cdn.example/p.jpg") is None
    assert vod_parser.normalize_poster_url("http://user:pass@cdn.example/p.jpg") is None

    # HTML 简介清洗
    cleaned = vod_parser.clean_html_summary("<p>第一段&amp;剧情</p><script>alert(1)</script><br/><div>第二段</div>")
    assert cleaned == "第一段&剧情\n第二段"

    # SSRF 非公网与危险协议拦截
    assert vod_http.validate_stream_url("https://cdn.example.org/hls/index.m3u8") == (
        "https://cdn.example.org/hls/index.m3u8"
    )
    for bad_url in (
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://cdn.example/video.mp4",
        "https://user:pass@cdn.example/index.m3u8",
        "http://127.0.0.1:8080/internal.m3u8",
        "http://169.254.169.254/latest/meta-data/index.m3u8",
        "http://192.168.1.10/stream.m3u8",
        "http://10.0.0.2/stream.m3u8",
        "http://[::1]/stream.m3u8",
        "http://[::ffff:127.0.0.1]/stream.m3u8",
        "http://metadata.google.internal/a.m3u8",
    ):
        with pytest.raises(vod_http.solen_plugin.PluginError):
            vod_http.validate_stream_url(bad_url, allowed_local_host="catalog.example")

    # 自建本地实例同主机流允许播放，但云元数据永不允许
    assert (
        vod_http.validate_stream_url("http://127.0.0.1:9000/live.m3u8", allowed_local_host="127.0.0.1")
        == "http://127.0.0.1:9000/live.m3u8"
    )
    with pytest.raises(vod_http.solen_plugin.PluginError):
        vod_http.validate_stream_url("http://169.254.169.254/a.m3u8", allowed_local_host="169.254.169.254")


def _json_list_payload() -> dict[str, object]:
    return {
        "code": 1,
        "msg": "ok",
        "site_name": "示例开放片库",
        "page": 1,
        "pagecount": 2,
        "limit": 2,
        "total": 3,
        "class": [
            {"type_id": 1, "type_pid": 0, "type_name": "电影"},
            {"type_id": 6, "type_pid": 1, "type_name": "科幻片"},
            {"type_id": 2, "type_pid": 0, "type_name": "连续剧"},
            {"type_id": 13, "type_pid": 2, "type_name": "国产剧"},
            {"type_id": 4, "type_pid": 0, "type_name": "动漫"},
            {"type_id": 5, "type_pid": 0, "type_name": "纪录片"},
            {"type_id": 99, "type_pid": 0, "type_name": "伦理片"},
        ],
        "list": [{"vod_id": 101, "vod_name": "星际漫游", "type_id": 6, "type_name": "科幻片"}],
    }


def _json_search_payload(pg: int) -> dict[str, object]:
    return {
        "code": 1,
        "page": pg,
        "pagecount": 1,
        "total": 2,
        "limit": 20,
        "list": [
            {
                "vod_id": 101,
                "vod_name": "星际漫游",
                "type_id": 6,
                "type_name": "科幻片",
                "vod_year": "2026",
                "vod_area": "中国大陆",
                "vod_lang": "国语",
                "vod_pic": "https://cdn.example/posters/101.jpg",
                "vod_remarks": "HD中字",
                "vod_douban_score": "8.9",
                "vod_score": "7.1",
                "vod_douban_id": 36123456,
                "vod_blurb": "<p>跨星系探索<b>纪实</b></p>",
                "vod_sub": "IMDb tt1234567",
            },
            {
                "vod_id": 999,
                "vod_name": "隐藏成人条目",
                "type_id": 99,
                "type_name": "伦理片",
                "vod_year": "2026",
            },
        ],
    }


def _json_browse_payload(pg: int, tid: str) -> dict[str, object]:
    if pg == 1:
        return {
            "code": 1,
            "page": 1,
            "pagecount": 2,
            "total": 3,
            "limit": 2,
            "list": [
                {
                    "vod_id": 101,
                    "vod_name": "星际漫游",
                    "type_id": 6,
                    "type_name": "科幻片" if tid in {"", "1", "6"} else "电影",
                    "vod_year": "2026",
                    "vod_area": "美国",
                    "vod_lang": "英语",
                    "vod_pic": "https://cdn.example/posters/101.jpg",
                    "vod_remarks": "4K中字",
                    "vod_douban_score": "0.0",
                    "vod_score": "8.4",
                    "vod_douban_id": 0,
                    "vod_content": "<p>硬科幻&nbsp;史诗</p>",
                },
                {
                    "vod_id": 102,
                    "vod_name": "深海回声",
                    "type_id": 13,
                    "type_name": "国产剧",
                    "vod_year": "2025",
                    "vod_area": "中国大陆",
                    "vod_pic": "http://cdn.example/posters/102.jpg",
                    "vod_remarks": "全24集",
                    "vod_douban_score": "0.0",
                    "vod_score": "0.0",
                },
            ],
        }
    return {
        "code": 1,
        "page": 2,
        "pagecount": 2,
        "total": 3,
        "limit": 2,
        "list": [
            {
                "vod_id": 103,
                "vod_name": "极地观测站",
                "type_id": 5,
                "type_name": "纪录片",
                "vod_year": "2026",
                "vod_pic": "https://cdn.example/posters/103.jpg",
            }
        ],
    }


def _json_detail_payload(ids: str) -> dict[str, object]:
    if ids == "200":
        return {
            "code": 1,
            "list": [
                {
                    "vod_id": 200,
                    "vod_name": "超长直链测试片",
                    "type_id": 6,
                    "type_name": "科幻片",
                    "vod_play_from": "longm3u8",
                    "vod_play_url": f"正片${LONG_STREAM_URL}",
                }
            ],
        }
    return {
        "code": 1,
        "list": [
            {
                "vod_id": 101,
                "vod_name": "星际漫游",
                "type_id": 6,
                "type_name": "科幻片",
                "vod_year": "2026",
                "vod_area": "美国",
                "vod_lang": "英语",
                "vod_pic": "https://cdn.example/posters/101.jpg",
                "vod_remarks": "更新至2集",
                "vod_douban_score": "8.9",
                "vod_douban_id": 36123456,
                "vod_content": "<p>第一行</p><p>第二行</p>",
                "vod_play_from": "webshare$$$fastmp4$$$hls1080m3u8",
                "vod_play_url": (
                    "第1集$https://share.example/player/101.html#第2集$https://share.example/player/102.html"
                    "$$$"
                    "第1集$https://cdn.example/v/ep1.mp4#第2集$https://cdn.example/v/ep2.mp4"
                    "$$$"
                    "第1集$https://cdn.example/hls/ep1/index.m3u8?token=ok"
                    "#第2集$https://cdn.example/hls/ep2/index.m3u8"
                ),
            }
        ],
    }


def _xml_payload(ac: str) -> str:
    if ac == "list":
        return (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<rss version="5.1" title="XML 开放目录">'
            "<class>"
            '<ty id="1">电影</ty>'
            '<ty id="2">日漫番剧</ty>'
            '<ty id="3">综艺晚会</ty>'
            "</class>"
            '<list page="1" pagecount="1" pagesize="20" recordcount="1">'
            "<video><id>501</id><tid>2</tid><name><![CDATA[星辰物语]]></name><type>日漫番剧</type></video>"
            "</list>"
            "</rss>"
        )
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<rss version="5.1">'
        '<list page="1" pagecount="1" pagesize="20" recordcount="1">'
        "<video>"
        "<id>501</id>"
        "<tid>2</tid>"
        "<name><![CDATA[星辰物语]]></name>"
        "<type>日漫番剧</type>"
        "<pic>https://cdn.example/posters/501.jpg</pic>"
        "<year>2026</year>"
        "<area>日本</area>"
        "<lang>日语</lang>"
        "<note>全12集</note>"
        "<des><![CDATA[<p>动画<b>简介</b></p>]]></des>"
        "<dl>"
        '<dd flag="webplay"><![CDATA[第1话$https://web.example/watch/1.html]]></dd>'
        '<dd flag="xmlm3u8"><![CDATA[第1话$https://cdn.example/anime/1.m3u8#第2话$https://cdn.example/anime/2.m3u8]]></dd>'
        "</dl>"
        "</video>"
        "</list>"
        "</rss>"
    )


class _MockVodHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        qs = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))

        if parsed.path == "/redirect-evil":
            self.send_response(302)
            self.send_header("Location", "https://evil-other.example/steal")
            self.end_headers()
            return
        if parsed.path == "/json-auth" and qs.get("apikey") != TEST_API_KEY:
            self._send_json(401, {"code": 401, "msg": "unauthorized"})
            return
        if parsed.path in {"/json", "/json-auth"}:
            self._dispatch_json(qs, fallback_only=False)
            return
        if parsed.path == "/json-detail-only":
            self._dispatch_json(qs, fallback_only=True)
            return
        if parsed.path == "/xml":
            self._send_xml(200, _xml_payload(qs.get("ac", "")))
            return
        self._send_json(404, {"code": 404, "msg": "not found"})

    def _dispatch_json(self, qs: dict[str, str], *, fallback_only: bool) -> None:
        ac = qs.get("ac", "")
        if ac == "list":
            self._send_json(200, _json_list_payload())
            return
        if ac == "videolist" and fallback_only:
            self._send_json(404, {"code": 404, "msg": "videolist unsupported"})
            return
        if ac not in {"videolist", "detail"}:
            self._send_json(400, {"code": 0, "msg": "bad ac"})
            return
        if qs.get("ids"):
            self._send_json(200, _json_detail_payload(qs["ids"]))
            return
        pg = int(qs.get("pg", "1"))
        if qs.get("wd"):
            self._send_json(200, _json_search_payload(pg))
            return
        self._send_json(200, _json_browse_payload(pg, qs.get("t", "")))

    def _send_json(self, status: int, data: Mapping[str, object]) -> None:
        raw = json.dumps(dict(data), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_xml(self, status: int, xml: str) -> None:
        raw = xml.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/xml; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def vod_server() -> Iterator[str]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockVodHandler)
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield base_url
    finally:
        srv.shutdown()
        srv.server_close()


def _hello(pipe: _PipeSession, tmp_path: Path) -> None:
    ack = pipe.call(
        {
            "id": 0,
            "op": "hello",
            "protocol": 3,
            "contracts": {"video": [1]},
            "session": {"mode": "multiplex", "role": "worker"},
            "runtimes": {"python": "python3"},
            "data_dir": str(tmp_path / "data"),
            "cache_dir": str(tmp_path / "cache"),
            "settings": {},
            "proxy": "",
        }
    )
    assert "ok" in ack
    assert _obj(ack["ok"])["session"] == "multiplex"


def test_vod_api_json_validate_categories_browse_and_search(vod_server: str, tmp_path: Path) -> None:
    api_url = f"{vod_server}/json-auth"
    app, _ = vod_mod.create_plugin()
    pipe = _PipeSession(app)
    try:
        _hello(pipe, tmp_path)

        bad_val = _obj(
            pipe.call(
                {
                    "id": 1,
                    "op": "video.validate_instance",
                    "fields": {"api": api_url, "name": "", "api_key": "wrong-vod-secret", "adult": False},
                }
            )["ok"]
        )
        assert bad_val["ok"] is False
        assert "wrong-vod-secret" not in json.dumps(bad_val)

        redir_val = _obj(
            pipe.call(
                {
                    "id": 2,
                    "op": "video.validate_instance",
                    "fields": {"api": f"{vod_server}/redirect-evil", "name": "", "api_key": TEST_API_KEY},
                }
            )["ok"]
        )
        assert redir_val["ok"] is False
        assert TEST_API_KEY not in json.dumps(redir_val)

        good_val = _obj(
            pipe.call(
                {
                    "id": 3,
                    "op": "video.validate_instance",
                    "fields": {"api": api_url, "name": "", "api_key": TEST_API_KEY, "adult": False},
                }
            )["ok"]
        )
        assert good_val == {"ok": True, "name": "示例开放片库"}

        inst_default = {"fields": {"api": api_url, "api_key": TEST_API_KEY, "adult": False}}
        cats_ok = _obj(pipe.call({"id": 4, "op": "video.categories", "instance": inst_default})["ok"])
        assert "filters" not in cats_ok
        cats = _items(cats_ok["categories"])
        assert len(cats) == EXPECTED_MIN_CATEGORIES
        by_id = {str(c["id"]): c for c in cats}
        assert by_id["1"] == {"id": "1", "label": "电影", "kind": "movie"}
        assert by_id["6"] == {"id": "6", "label": "科幻片", "kind": "movie", "parent_id": "1"}
        assert by_id["2"] == {"id": "2", "label": "连续剧", "kind": "series"}
        assert by_id["13"] == {"id": "13", "label": "国产剧", "kind": "series", "parent_id": "2"}
        assert "99" not in by_id

        inst_adult = {"fields": {"api": api_url, "api_key": TEST_API_KEY, "adult": True}}
        cats_adult = _items(
            _obj(pipe.call({"id": 5, "op": "video.categories", "instance": inst_adult})["ok"])["categories"]
        )
        assert len(cats_adult) == EXPECTED_ADULT_CATEGORIES

        browse_p1 = _obj(
            pipe.call(
                {
                    "id": 6,
                    "op": "video.browse",
                    "instance": inst_default,
                    "category": "movie",
                    "year": "2026",
                }
            )["ok"]
        )
        w1 = _items(browse_p1["works"])[0]
        assert (w1["id"], w1["kind"], w1["year"], w1["rating"]) == ("101", "科幻片", EXPECTED_YEAR_2026, "8.4")
        assert w1["poster"] == "https://cdn.example/posters/101.jpg"
        assert w1["summary"] == "硬科幻 史诗"
        assert browse_p1["next"] == "2"

        browse_all = _obj(pipe.call({"id": 7, "op": "video.browse", "instance": inst_default})["ok"])
        w2 = _items(browse_all["works"])[1]
        assert (w2["id"], w2["year"], w2["episodes_total"]) == ("102", EXPECTED_YEAR_2025, EXPECTED_EPISODES_TOTAL)
        assert w2["poster"] == "http://cdn.example/posters/102.jpg"
        assert "rating" not in w2

        browse_p2 = _obj(
            pipe.call({"id": 8, "op": "video.browse", "instance": inst_default, "cursor": browse_p1["next"]})["ok"]
        )
        assert len(_items(browse_p2["works"])) == 1
        assert "next" not in browse_p2

        search_res = _obj(pipe.call({"id": 9, "op": "video.search", "instance": inst_default, "q": "星际"})["ok"])
        s_works = _items(search_res["works"])
        assert len(s_works) == 1
        assert s_works[0]["rating"] == "8.9"
        assert s_works[0]["identities"] == {"douban": "36123456", "imdb": "tt1234567"}
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_vod_api_json_detail_resolve_and_long_url_ref(vod_server: str, tmp_path: Path) -> None:
    inst_default = {"fields": {"api": f"{vod_server}/json-auth", "api_key": TEST_API_KEY, "adult": False}}
    app, _ = vod_mod.create_plugin()
    pipe = _PipeSession(app)
    try:
        _hello(pipe, tmp_path)

        detail_res = _obj(pipe.call({"id": 10, "op": "video.detail", "instance": inst_default, "work_id": "101"})["ok"])
        assert _obj(detail_res["work"])["summary"] == "第一行\n第二行"
        lines = _items(detail_res["lines"])
        assert len(lines) == EXPECTED_DETAIL_LINES
        assert (lines[0]["id"], lines[0]["format"], lines[0]["quality"]) == ("hls1080m3u8", "m3u8", "1080P")
        assert len(_items(lines[0]["episodes"])) == EXPECTED_EPISODES_COUNT
        assert (lines[1]["id"], lines[1]["format"]) == ("fastmp4", "mp4")

        hls_ep_id = str(_items(lines[0]["episodes"])[0]["id"])
        assert hls_ep_id.startswith("u:h:")
        assert len(hls_ep_id.encode("utf-8")) <= EXPECTED_MAX_EP_ID_BYTES
        resolved_hls = _obj(
            pipe.call({"id": 11, "op": "video.resolve", "instance": inst_default, "episode_id": hls_ep_id})["ok"]
        )
        assert resolved_hls["url"] == "https://cdn.example/hls/ep1/index.m3u8?token=ok"
        assert resolved_hls["kind"] == "hls"

        mp4_ep_id = str(_items(lines[1]["episodes"])[1]["id"])
        resolved_mp4 = _obj(
            pipe.call({"id": 12, "op": "video.resolve", "instance": inst_default, "episode_id": mp4_ep_id})["ok"]
        )
        assert resolved_mp4["url"] == "https://cdn.example/v/ep2.mp4"
        assert resolved_mp4["kind"] == "file"

        long_detail = _obj(
            pipe.call({"id": 13, "op": "video.detail", "instance": inst_default, "work_id": "200"})["ok"]
        )
        long_ep_id = str(_items(_items(long_detail["lines"])[0]["episodes"])[0]["id"])
        assert long_ep_id.startswith("r:200:")
        assert len(long_ep_id.encode("utf-8")) <= EXPECTED_MAX_EP_ID_BYTES
        resolved_long = _obj(
            pipe.call({"id": 14, "op": "video.resolve", "instance": inst_default, "episode_id": long_ep_id})["ok"]
        )
        assert resolved_long["url"] == LONG_STREAM_URL
        assert resolved_long["kind"] == "hls"
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_vod_api_xml_format_and_videolist_fallback(vod_server: str, tmp_path: Path) -> None:
    app, _ = vod_mod.create_plugin()
    pipe = _PipeSession(app)
    try:
        _hello(pipe, tmp_path)

        # 1. XML 双格式自动识别：validate / categories / browse / detail / resolve 全链路
        xml_inst = {"fields": {"api": f"{vod_server}/xml", "name": "", "api_key": "", "adult": False}}
        xml_val = _obj(pipe.call({"id": 1, "op": "video.validate_instance", "fields": xml_inst["fields"]})["ok"])
        assert xml_val == {"ok": True, "name": "XML 开放目录"}

        xml_cats = _items(
            _obj(pipe.call({"id": 2, "op": "video.categories", "instance": xml_inst})["ok"])["categories"]
        )
        assert {str(c["id"]): c["kind"] for c in xml_cats} == {"1": "movie", "2": "anime", "3": "variety"}

        xml_detail = _obj(pipe.call({"id": 3, "op": "video.detail", "instance": xml_inst, "work_id": "501"})["ok"])
        assert _obj(xml_detail["work"])["summary"] == "动画简介"
        xml_lines = _items(xml_detail["lines"])
        # 纯网页 webplay 线路已被剔除，仅保留 xmlm3u8
        assert len(xml_lines) == 1
        assert xml_lines[0]["id"] == "xmlm3u8"
        assert xml_lines[0]["format"] == "m3u8"
        ep_id = str(_items(xml_lines[0]["episodes"])[0]["id"])
        xml_res = _obj(pipe.call({"id": 4, "op": "video.resolve", "instance": xml_inst, "episode_id": ep_id})["ok"])
        assert xml_res["url"] == "https://cdn.example/anime/1.m3u8"
        assert xml_res["kind"] == "hls"

        # 2. 不支持 ac=videolist 时自动平滑回退 ac=detail
        fb_inst = {"fields": {"api": f"{vod_server}/json-detail-only", "name": "", "api_key": "", "adult": False}}
        fb_browse = _obj(pipe.call({"id": 5, "op": "video.browse", "instance": fb_inst})["ok"])
        assert len(_items(fb_browse["works"])) == EXPECTED_EPISODES_COUNT
        assert _items(fb_browse["works"])[0]["poster"] == "https://cdn.example/posters/101.jpg"

        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_index_v2_vod_api_stratification_keeps_older_hosts_safe(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    dst = repo / "plugins" / "vod-api"
    dst.mkdir(parents=True)
    src_dir = Path(vod_mod.MANIFEST_PATH).parent
    for fname in ("plugin.json", "main.py", "vod_parser.py", "vod_http.py", "icon.png", "README.md"):
        (dst / fname).write_bytes((src_dir / fname).read_bytes())

    manifest = _obj(json.loads((dst / "plugin.json").read_text(encoding="utf-8")))
    zip_bytes = build_deterministic_zip_bytes(dst, "stable")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    zip_path = artifacts / "vod-api-stable-0.2.1.zip"
    zip_path.write_bytes(zip_bytes)
    built = BuiltChannel(
        plugin_id="vod-api",
        channel="stable",
        prerelease=False,
        manifest_version="0.2.1",
        published_version="0.2.1",
        package_version=None,
        tag="vod-api-stable-0.2.1",
        asset_name="vod-api-stable-0.2.1.zip",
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
        ops=[str(op) for op in as_list(manifest["ops"])],
        runtimes=["python"],
        permissions=[],
        name=str(manifest["name"]),
        provides=_obj(manifest["provides"]),
    )
    (artifacts / "vod-api-stable.meta.json").write_text(json.dumps(built.to_json_dict()), encoding="utf-8")

    out_v1 = tmp_path / "dist" / "index.json"
    out_v2 = tmp_path / "dist" / "index-v2.json"
    v1_doc = build_and_publish_index(
        PublishOptions(
            repo_dir=repo,
            repository="solen-app/plugins",
            commit="b" * 40,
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

    # 0.6.x 旧索引绝不含 vod-api；0.7.12 / 0.8.2 跳过 0.9.0；0.9.0 精准命中
    assert as_list(v1_doc["plugins"]) == []
    assert (
        select_compatible_release(
            v2_doc, "vod-api", "stable", HostCompatProfile(solen_version="0.7.12", max_protocol=3)
        )
        is None
    )
    assert (
        select_compatible_release(v2_doc, "vod-api", "stable", HostCompatProfile(solen_version="0.8.2", max_protocol=3))
        is None
    )
    picked = select_compatible_release(
        v2_doc, "vod-api", "stable", HostCompatProfile(solen_version="0.9.0", max_protocol=3)
    )
    assert picked is not None
    assert picked["version"] == "0.2.1"
    assert picked["min_solen_version"] == "0.9.0"

    # registry_pack 校验 required 非布尔时拒绝
    bad_manifest = json.loads(json.dumps(manifest))
    bad_manifest["provides"]["video"]["instances"]["fields"][0]["required"] = "yes"
    with pytest.raises(RegistryError, match="required 须为布尔值"):
        validate_manifest_compat(bad_manifest)


def test_vod_api_security_and_contract_edge_regressions(tmp_path: Path) -> None:
    # 1. SSRF 深度绕过拦截：非规范 IPv4、CGNAT、IPv4-mapped 元数据、AWS IPv6 元数据与 DNS 重绑定
    for bypass_url in (
        "http://127.1/a.m3u8",
        "http://0x7f.0.0.1/a.m3u8",
        "http://0177.0.0.1/a.m3u8",
        "http://169.254.43518/latest/meta-data/",
        "http://2130706433/a.m3u8",
        "http://[::ffff:100.100.100.200]/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://100.64.0.1/internal.m3u8",
        "https://foo bar.example/a.m3u8",
        "https://cdn.example:99999/a.m3u8",
    ):
        with pytest.raises(vod_http.solen_plugin.PluginError):
            vod_http.validate_stream_url(bypass_url, allowed_local_host="catalog.example", resolve_dns=False)

    def _rebind_dns(_host: str) -> list[str]:
        return ["169.254.169.254"]

    with pytest.raises(vod_http.solen_plugin.PluginError):
        vod_http.validate_stream_url(
            "https://rebind.example/stream.m3u8",
            allowed_local_host="catalog.example",
            dns_resolver=_rebind_dns,
        )

    # Clash / Surge TUN Fake-IP (198.18.0.0/15)：公网域名 DNS 解析命中放行，字面量 IP 直连仍阻断
    def _fake_ip_dns(_host: str) -> list[str]:
        return ["198.18.0.42"]

    assert (
        vod_http.validate_stream_url(
            "https://cdn.public-vod.example/play/index.m3u8",
            allowed_local_host="catalog.example",
            dns_resolver=_fake_ip_dns,
        )
        == "https://cdn.public-vod.example/play/index.m3u8"
    )
    with pytest.raises(vod_http.solen_plugin.PluginError):
        vod_http.validate_stream_url(
            "http://198.18.0.42/play/index.m3u8",
            allowed_local_host="catalog.example",
            resolve_dns=False,
        )

    # 2. 分类关键词优先级与父子继承：剧情片/喜剧片/欧美电影/电影->欧美 均精准映射为 movie
    cat_doc = json.dumps(
        {
            "code": 1,
            "class": [
                {"type_id": 1, "type_pid": 0, "type_name": "电影"},
                {"type_id": 11, "type_pid": 1, "type_name": "剧情片"},
                {"type_id": 12, "type_pid": 1, "type_name": "喜剧片"},
                {"type_id": 13, "type_pid": 1, "type_name": "欧美电影"},
                {"type_id": 14, "type_pid": 1, "type_name": "欧美"},
                {"type_id": 2, "type_pid": 0, "type_name": "连续剧"},
                {"type_id": 21, "type_pid": 2, "type_name": "欧美"},
            ],
            "list": [],
        }
    ).encode("utf-8")
    parsed_cats = {c.id: c.kind for c in vod_parser.parse_catalog_response(cat_doc).categories}
    assert parsed_cats == {
        "1": "movie",
        "11": "movie",
        "12": "movie",
        "13": "movie",
        "14": "movie",
        "2": "series",
        "21": "series",
    }

    # 3. 重复线路名碰撞（m3u8 / m3u8-3 / m3u8）、C1 控制字符 \u0085、超大 episodes_total 与非法端口海报
    edge_doc = json.dumps(
        {
            "code": 1,
            "list": [
                {
                    "vod_id": "urn:vod:301",
                    "vod_name": "边缘&#133;标题",
                    "type_id": 1,
                    "type_name": "电影",
                    "vod_pic": "https://cdn.example:99999/bad.jpg",
                    "vod_total": 999999999999,
                    "vod_play_from": "m3u8$$$m3u8-3$$$m3u8",
                    "vod_play_url": (
                        f"正片$https://cdn.example/1.m3u8$$$正片$https://cdn.example/2.m3u8$$$正片${LONG_STREAM_URL}"
                    ),
                }
            ],
        }
    ).encode("utf-8")
    edge_page = vod_parser.parse_catalog_response(b" \xef\xbb\xbf" + edge_doc)
    edge_work = edge_page.works[0]
    assert "\u0085" not in edge_work.title
    assert edge_work.poster is None
    assert edge_work.episodes_total is None
    edge_lines = vod_parser.parse_play_lines(edge_work)
    assert len({line.id for line in edge_lines}) == len(edge_lines)

    # 4. 错误码伴随空 list: [] 拒绝 + validate_instance 超长/多行失败 reason 截断清洗
    #    + 多 api_key 缓存隔离 + 含冒号 work_id 的 r: 回源解析与非 ASCII 索引拒绝
    class _EdgeTransport:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def get(self, req: object, *, ctx: object = None) -> object:
            _ = ctx
            url = str(getattr(req, "url", ""))
            self.calls.append(url)
            if "err-empty" in url:
                return vod_http.HttpResponse(
                    status=200,
                    headers={},
                    body=json.dumps({"code": 401, "msg": "invalid\n" + "x" * 400, "list": []}).encode("utf-8"),
                )
            if "ids=urn%3Avod%3A301" in url:
                return vod_http.HttpResponse(status=200, headers={}, body=edge_doc)
            if "keyA" in url:
                return vod_http.HttpResponse(
                    status=200,
                    headers={},
                    body=json.dumps({"code": 1, "class": [{"type_id": 1, "type_pid": 0, "type_name": "电影"}]}).encode(
                        "utf-8"
                    ),
                )
            return vod_http.HttpResponse(
                status=200,
                headers={},
                body=json.dumps({"code": 1, "class": [{"type_id": 2, "type_pid": 0, "type_name": "动漫"}]}).encode(
                    "utf-8"
                ),
            )

    transport = _EdgeTransport()
    app, _ = vod_mod.create_plugin(transport_factory=lambda: transport)
    pipe = _PipeSession(app)
    try:
        _hello(pipe, tmp_path)
        bad_res = _obj(
            pipe.call(
                {
                    "id": 1,
                    "op": "video.validate_instance",
                    "fields": {"api": "https://catalog.example/err-empty", "api_key": ""},
                }
            )["ok"]
        )
        assert bad_res["ok"] is False
        reason = str(bad_res["reason"])
        assert "\n" not in reason
        assert len(reason.encode("utf-8")) <= EXPECTED_MAX_EP_ID_BYTES

        # 不同 api_key 同 URL 不串分类缓存
        inst_a = {"fields": {"api": "https://catalog.example/vod", "api_key": "keyA"}}
        inst_b = {"fields": {"api": "https://catalog.example/vod", "api_key": "keyB"}}
        cats_a = _items(_obj(pipe.call({"id": 2, "op": "video.categories", "instance": inst_a})["ok"])["categories"])
        cats_b = _items(_obj(pipe.call({"id": 3, "op": "video.categories", "instance": inst_b})["ok"])["categories"])
        assert cats_a[0]["id"] == "1"
        assert cats_b[0]["id"] == "2"

        # 含冒号 work_id 的 r: 引用回源解析成功；非 ASCII 数字索引返回结构化错误
        resolved_colon = _obj(
            pipe.call({"id": 4, "op": "video.resolve", "instance": inst_a, "episode_id": "r:urn:vod:301:2:0"})["ok"]
        )
        assert resolved_colon["url"] == LONG_STREAM_URL
        bad_idx = pipe.call({"id": 5, "op": "video.resolve", "instance": inst_a, "episode_id": "r:101:²:0"})
        assert "error" in bad_idx
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_vod_api_parent_tree_orphan_adult_cascade_and_readable_kind(tmp_path: Path) -> None:
    """验证父子两级分类 `parent_id` 透传、孤儿/自环清理、成人父分类级联过滤、无伪造 `filters` 与 `kind` 人类可读化。"""
    json_cats_doc = json.dumps(
        {
            "code": 1,
            "class": [
                {"type_id": 1, "type_pid": None, "type_name": "电影"},
                {"type_id": None, "type_pid": 0, "type_name": None},
                {"type_id": 6, "type_pid": 1, "type_name": "动作片"},
                {"type_id": 7, "type_pid": 7, "type_name": "自环分类"},
                {"type_id": 8, "type_pid": 999, "type_name": "孤儿分类"},
                {"type_id": 20, "type_pid": 21, "type_name": "互环甲"},
                {"type_id": 21, "type_pid": 20, "type_name": "互环乙"},
                {"type_id": 22, "type_pid": 20, "type_name": "挂环子类"},
                {"type_id": 90, "type_pid": 0, "type_name": "伦理片"},
                {"type_id": 91, "type_pid": 90, "type_name": "港台"},
                {"type_id": 92, "type_pid": 91, "type_name": "经典"},
            ],
            "list": [
                {"vod_id": 501, "vod_name": "正常电影", "type_id": 1, "type_name": "电影", "vod_class": "动作片"},
                {"vod_id": 502, "vod_name": "隐藏伦理片", "type_id": 1, "type_name": "电影", "vod_class": "伦理,情色"},
            ],
        },
        ensure_ascii=False,
    ).encode("utf-8")

    xml_cats_doc = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<rss version="5.1">'
        "<class>"
        '<ty id="2" pid="0">连续剧</ty>'
        '<ty id="13" pid="2">国产剧</ty>'
        '<ty id="14" pid="888">孤儿子类</ty>'
        '<ty id="90" pid="0">成人专区</ty>'
        '<ty id="91" pid="90">精选</ty>'
        "</class>"
        '<list page="1" pagecount="1"><video>'
        "<id>701</id><tid>13</tid><name>XML分类测试</name><type>other</type><vod_class>古装剧</vod_class>"
        "</video></list>"
        "</rss>"
    ).encode()

    class _TreeTransport:
        def get(self, req: object, *, ctx: object = None) -> object:
            _ = ctx
            url = str(getattr(req, "url", ""))
            if "/xml" in url:
                return vod_http.HttpResponse(status=200, headers={}, body=xml_cats_doc)
            return vod_http.HttpResponse(status=200, headers={}, body=json_cats_doc)

    app, _ = vod_mod.create_plugin(transport_factory=_TreeTransport)
    pipe = _PipeSession(app)
    try:
        _hello(pipe, tmp_path)

        # 1. JSON：默认隐藏成人父分类及其全部子孙分类；孤儿 pid 与自环 pid 均不输出 parent_id；不伪造 filters
        inst_json = {"fields": {"api": "https://catalog.example/json", "adult": False}}
        json_ok = _obj(pipe.call({"id": 1, "op": "video.categories", "instance": inst_json})["ok"])
        assert "filters" not in json_ok
        json_by_id = {str(c["id"]): c for c in _items(json_ok["categories"])}
        assert set(json_by_id) == {"1", "6", "7", "8", "20", "21", "22"}
        assert json_by_id["1"] == {"id": "1", "label": "电影", "kind": "movie"}
        assert json_by_id["6"] == {"id": "6", "label": "动作片", "kind": "movie", "parent_id": "1"}
        assert json_by_id["7"] == {"id": "7", "label": "自环分类", "kind": "other"}
        assert json_by_id["8"] == {"id": "8", "label": "孤儿分类", "kind": "other"}
        assert "parent_id" not in json_by_id["1"]
        assert "parent_id" not in json_by_id["7"]
        assert "parent_id" not in json_by_id["8"]
        # 多节点互环（20 <-> 21）双方不输出 parent_id，挂在环上的子类（22 -> 20）安全形成无环森林
        assert "parent_id" not in json_by_id["20"]
        assert "parent_id" not in json_by_id["21"]
        assert json_by_id["22"]["parent_id"] == "20"

        # 1.5 adult=False 时 vod_class 含成人关键词的作品同样被过滤
        json_browse = _obj(pipe.call({"id": 15, "op": "video.browse", "instance": inst_json})["ok"])
        assert [w["id"] for w in _items(json_browse["works"])] == ["501"]

        # 2. 开启 adult=True 后，成人父分类与各级子分类全部保留并正确透传 parent_id
        inst_json_adult = {"fields": {"api": "https://catalog.example/json", "adult": True}}
        adult_ok = _obj(pipe.call({"id": 2, "op": "video.categories", "instance": inst_json_adult})["ok"])
        assert "filters" not in adult_ok
        adult_by_id = {str(c["id"]): c for c in _items(adult_ok["categories"])}
        assert adult_by_id["90"] == {"id": "90", "label": "伦理片", "kind": "movie"}
        assert adult_by_id["91"]["parent_id"] == "90"
        assert adult_by_id["92"]["parent_id"] == "91"

        # 3. XML 双格式同样透传有效 parent_id、清理孤儿 pid 并级联过滤成人子分类
        inst_xml = {"fields": {"api": "https://catalog.example/xml", "adult": False}}
        xml_ok = _obj(pipe.call({"id": 3, "op": "video.categories", "instance": inst_xml})["ok"])
        assert "filters" not in xml_ok
        xml_by_id = {str(c["id"]): c for c in _items(xml_ok["categories"])}
        assert set(xml_by_id) == {"2", "13", "14"}
        assert xml_by_id["13"] == {"id": "13", "label": "国产剧", "kind": "series", "parent_id": "2"}
        assert "parent_id" not in xml_by_id["14"]

        xml_browse = _obj(pipe.call({"id": 4, "op": "video.browse", "instance": inst_xml})["ok"])
        assert _items(xml_browse["works"])[0]["kind"] == "古装剧"

        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()

    # 4. work_to_wire 人类可读 kind 优先顺序与裸英文兜底
    work_vod_class = vod_parser.parse_catalog_response(
        json.dumps(
            {
                "code": 1,
                "list": [
                    {"vod_id": 1, "vod_name": "甲", "type_id": 1, "type_name": "电影", "vod_class": "动作片"},
                    {"vod_id": 2, "vod_name": "乙", "type_id": 1, "type_name": "电影", "vod_class": "动作,科幻"},
                    {"vod_id": 3, "vod_name": "丙", "type_id": 2, "type_name": "国产剧", "vod_class": "other"},
                    {"vod_id": 4, "vod_name": "丁", "type_id": 99, "type_name": "movie", "vod_class": ""},
                    {"vod_id": 5, "vod_name": "戊", "type_id": 99, "type_name": "other", "vod_total": 24},
                    {"vod_id": 6, "vod_name": "己", "type_id": 99, "type_name": "other", "vod_remarks": "更新至8集"},
                    {"vod_id": 7, "vod_name": "庚", "type_id": 99, "type_name": "other", "vod_remarks": "HD中字"},
                    {"vod_id": 8, "vod_name": "辛", "type_id": 99, "type_name": ""},
                    {"vod_id": 9, "vod_name": "壬", "type_id": 2, "type_name": "国产剧", "vod_class": "2025"},
                    {"vod_id": 10, "vod_name": "癸", "type_id": 1, "type_name": "动作片", "vod_class": "--"},
                    {"vod_id": 11, "vod_name": "子", "type_id": 99, "type_name": "TV Show", "vod_class": ""},
                    {
                        "vod_id": 12,
                        "vod_name": "丑",
                        "type_id": 1,
                        "type_name": "动作片",
                        "vod_class": "动作 科幻 悬疑",
                    },
                    {
                        "vod_id": 13,
                        "vod_name": "寅",
                        "type_id": 1,
                        "type_name": "动作片",
                        "vod_area": "美国",
                        "vod_class": "美国,2024,冒险",
                    },
                    {"vod_id": 14, "vod_name": "卯", "type_id": 99, "type_name": "other", "vod_remarks": "HD普通话"},
                    {"vod_id": 15, "vod_name": "辰", "type_id": 99, "type_name": "other", "vod_remarks": "敬请期待"},
                ],
            },
            ensure_ascii=False,
        ).encode("utf-8")
    ).works
    wire_kinds = [vod_parser.work_to_wire(w)["kind"] for w in work_vod_class]
    assert wire_kinds == [
        "动作片",
        "动作",
        "国产剧",
        "电影",
        "剧集",
        "剧集",
        "电影",
        "电影",
        "国产剧",
        "动作片",
        "剧集",
        "动作",
        "冒险",
        "电影",
        "电影",
    ]
    for label in wire_kinds:
        assert str(label).lower() not in {"other", "movie", "series", "tv show"}


EXPECTED_SINGLE_HTTP_CALLS = 3
SLOW_REQ_ID = 100
CANCEL_REQ_ID = 200
MAX_CANCEL_SECONDS = 2.0


class _CountingMultiplexTransport:
    def __init__(self, slow_release: threading.Event) -> None:
        self._slow_release = slow_release
        self._lock = threading.Lock()
        self.recorded_urls: list[str] = []

    def get(self, req: object, *, ctx: solen_plugin.Context | None = None) -> object:
        url = str(getattr(req, "url", ""))
        with self._lock:
            self.recorded_urls.append(url)
        if "slow-source" in url:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if ctx is not None and ctx.is_cancelled:
                    raise vod_http.solen_plugin.CancelledError
                if self._slow_release.wait(0.02):
                    break
        if "wd=" in url:
            body = json.dumps(_json_search_payload(1), ensure_ascii=False).encode("utf-8")
        elif "ids=" in url:
            body = json.dumps(_json_detail_payload("101"), ensure_ascii=False).encode("utf-8")
        else:
            body = json.dumps(_json_browse_payload(1, "6"), ensure_ascii=False).encode("utf-8")
        return vod_http.HttpResponse(status=200, headers={}, body=body, final_url=url)


def test_vod_api_single_http_per_op_and_multiplex_concurrency(tmp_path: Path) -> None:
    """验证 0.2.0 单次 browse/search/detail 严格仅发 1 次 HTTP，且 multiplex 并发与取消互不阻塞。"""
    slow_release = threading.Event()
    transport = _CountingMultiplexTransport(slow_release)
    app, _ = vod_mod.create_plugin(transport_factory=lambda: transport)
    pipe = _PipeSession(app)
    try:
        _hello(pipe, tmp_path)

        inst = {"fields": {"api": "https://catalog.example//vod", "adult": False}}
        pipe.call({"id": 1, "op": "video.browse", "instance": inst, "category": "6"})
        pipe.call({"id": 2, "op": "video.search", "instance": inst, "q": "星际"})
        pipe.call({"id": 3, "op": "video.detail", "instance": inst, "work_id": "101"})
        assert len(transport.recorded_urls) == EXPECTED_SINGLE_HTTP_CALLS
        assert all("ac=list" not in u for u in transport.recorded_urls)
        assert all("//vod" not in u.split("://", 1)[1] for u in transport.recorded_urls)

        slow_inst = {"fields": {"api": "https://slow-source.example/vod", "adult": False}}
        fast_inst = {"fields": {"api": "https://fast-source.example/vod", "adult": False}}
        pipe.send({"id": SLOW_REQ_ID, "op": "video.search", "instance": slow_inst, "q": "星际"})
        fast_ids = list(range(101, 107))
        for fid in fast_ids:
            pipe.send({"id": fid, "op": "video.search", "instance": fast_inst, "q": "星际"})

        fast_done: set[int] = set()
        while len(fast_done) < len(fast_ids):
            msg = pipe.recv(timeout=5.0)
            raw_id = msg.get("id")
            mid = raw_id if isinstance(raw_id, int) else -1
            assert mid in fast_ids, f"快源尚未完成前不应收到非快源终态：{msg}"
            assert "ok" in msg
            fast_done.add(mid)

        t0 = time.monotonic()
        pipe.send({"id": CANCEL_REQ_ID, "op": "cancel", "target_id": SLOW_REQ_ID})
        seen_ids: dict[int, dict[str, object]] = {}
        while SLOW_REQ_ID not in seen_ids or CANCEL_REQ_ID not in seen_ids:
            msg = pipe.recv(timeout=3.0)
            raw_id = msg.get("id")
            mid = raw_id if isinstance(raw_id, int) else -1
            seen_ids[mid] = msg
        assert time.monotonic() - t0 < MAX_CANCEL_SECONDS
        assert "ok" in seen_ids[CANCEL_REQ_ID]
        assert _obj(seen_ids[SLOW_REQ_ID]["error"])["kind"] == "cancelled"

        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        slow_release.set()
        pipe.close()


class _FakeCancelCtx:
    def __init__(self) -> None:
        self._cancelled = False
        self._callbacks: list[Callable[[], None]] = []

    @property
    def is_cancelled(self) -> bool:
        return self._cancelled

    def check_cancelled(self) -> None:
        if self._cancelled:
            raise vod_http.solen_plugin.CancelledError

    def on_cancel(self, cb: Callable[[], None]) -> None:
        if self._cancelled:
            cb()
        else:
            self._callbacks.append(cb)

    def cancel(self) -> None:
        self._cancelled = True
        for cb in list(self._callbacks):
            cb()


class _ColdAdultCascadeTransport:
    def get(self, req: object, *, ctx: solen_plugin.Context | None = None) -> object:
        _ = ctx
        url = str(getattr(req, "url", ""))
        if "ac=list" in url:
            body = json.dumps(
                {
                    "class": [
                        {"type_id": 1, "type_pid": 0, "type_name": "电影"},
                        {"type_id": 88, "type_pid": 0, "type_name": "伦理片"},
                        {"type_id": 89, "type_pid": 88, "type_name": "日本"},
                    ],
                    "list": [],
                },
                ensure_ascii=False,
            ).encode("utf-8")
        else:
            body = json.dumps(
                {
                    "page": 1,
                    "pagecount": 1,
                    "list": [
                        {"vod_id": 1, "vod_name": "星际探索", "type_id": 1, "type_name": "电影"},
                        {"vod_id": 2, "vod_name": "深夜物语", "type_id": 89, "type_name": "日本"},
                    ],
                },
                ensure_ascii=False,
            ).encode("utf-8")
        return vod_http.HttpResponse(status=200, headers={}, body=body, final_url=url)


def test_tls_handshake_cancel_empty_userinfo_and_cold_adult_cascade(tmp_path: Path) -> None:
    """回归覆盖：HTTPS TLS 握手协作取消立即中断、空密码 userinfo 海报拦截、冷进程成人父子级联过滤。"""
    assert vod_parser.normalize_poster_url("http://:@cdn.example/p.jpg") is None
    assert vod_parser.normalize_poster_url("https://@cdn.example/p.jpg") is None

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = int(srv.getsockname()[1])
    accepted: list[socket.socket] = []

    def _accept_and_stall() -> None:
        with contextlib.suppress(OSError):
            peer, _ = srv.accept()
            accepted.append(peer)

    t_srv = threading.Thread(target=_accept_and_stall, daemon=True)
    t_srv.start()
    fake_ctx = _FakeCancelCtx()
    timer = threading.Timer(0.12, fake_ctx.cancel)
    timer.start()
    t0 = time.monotonic()
    try:
        with pytest.raises(vod_http.solen_plugin.CancelledError):
            vod_http.StdVodTransport().get(
                vod_http.HttpRequest(url=f"https://127.0.0.1:{port}/api", timeout=8.0),
                ctx=cast("solen_plugin.Context", fake_ctx),
            )
    finally:
        timer.cancel()
        for peer in accepted:
            with contextlib.suppress(OSError):
                peer.close()
        srv.close()
        t_srv.join(timeout=1.0)
    assert time.monotonic() - t0 < MAX_CANCEL_SECONDS

    inst = {"fields": {"api": "https://mixed-catalog.example/vod", "adult": False}}
    app1, _ = vod_mod.create_plugin(transport_factory=_ColdAdultCascadeTransport)
    pipe1 = _PipeSession(app1)
    try:
        _hello(pipe1, tmp_path)
        pipe1.call({"id": 1, "op": "video.categories", "instance": inst})
        pipe1.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe1.close()

    app2, _ = vod_mod.create_plugin(transport_factory=_ColdAdultCascadeTransport)
    pipe2 = _PipeSession(app2)
    try:
        _hello(pipe2, tmp_path)
        search_res = _obj(pipe2.call({"id": 2, "op": "video.search", "instance": inst, "q": "物语"})["ok"])
        ids = [str(w["id"]) for w in _items(search_res["works"])]
        assert ids == ["1"]
        pipe2.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe2.close()


class _ParentFallbackTransport:
    def __init__(self) -> None:
        self.requested_t: list[str] = []

    def get(self, req: object, *, ctx: solen_plugin.Context | None = None) -> object:
        _ = ctx
        url = str(getattr(req, "url", ""))
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        ac = (qs.get("ac") or [""])[0]
        tid = (qs.get("t") or [""])[0]
        pg = int((qs.get("pg") or ["1"])[0])
        if ac == "list":
            payload: dict[str, object] = {
                "code": 1,
                "class": [
                    {"type_id": 2, "type_pid": 0, "type_name": "剧集"},
                    {"type_id": 20, "type_pid": 2, "type_name": "国产剧"},
                    {"type_id": 21, "type_pid": 2, "type_name": "韩剧"},
                    {"type_id": 22, "type_pid": 2, "type_name": "空壳子类"},
                    {"type_id": 23, "type_pid": 2, "type_name": "伦理剧"},
                ],
                "list": [],
            }
        else:
            self.requested_t.append(f"{tid}:p{pg}")
            if tid == "2":
                payload = {"code": 1, "page": pg, "pagecount": 0, "total": 0, "list": []}
            elif tid == "20":
                payload = {
                    "code": 1,
                    "page": pg,
                    "pagecount": 2,
                    "total": 40,
                    "list": [
                        {"vod_id": f"c20-{pg}-1", "vod_name": "国产剧甲", "type_id": 20, "type_name": "国产剧"},
                        {"vod_id": f"c20-{pg}-2", "vod_name": "国产剧乙", "type_id": 20, "type_name": "国产剧"},
                    ],
                }
            elif tid == "21":
                payload = {
                    "code": 1,
                    "page": pg,
                    "pagecount": 1,
                    "total": 1,
                    "list": [
                        {"vod_id": f"c21-{pg}-1", "vod_name": "韩剧甲", "type_id": 21, "type_name": "韩剧"},
                    ],
                }
            elif tid == "23":
                payload = {
                    "code": 1,
                    "page": pg,
                    "pagecount": 1,
                    "total": 1,
                    "list": [
                        {"vod_id": "adult-1", "vod_name": "成人内容", "type_id": 23, "type_name": "伦理剧"},
                    ],
                }
            else:
                payload = {"code": 1, "page": pg, "pagecount": 0, "total": 0, "list": []}
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        return vod_http.HttpResponse(status=200, headers={}, body=body, final_url=url)


def test_html_landing_page_error_and_parent_category_child_aggregation(tmp_path: Path) -> None:
    """验证停站 HTML 网页报可读错误，以及空父分类自动聚合可见子分类且叶子空分类如实返回空。"""
    for html_doc in (
        b"<!DOCTYPE html><html lang='en'><head><title>Parked</title></head><body>Notice</body></html>",
        b"<!-- 123456 -->\n <!doctype HTML>\n<html><body>Challenge</body></html>",
        b"<html lang='zh'><body>Maintenance</body></html>",
    ):
        with pytest.raises(vod_parser.solen_plugin.PluginError) as exc_info:
            vod_parser.parse_catalog_response(html_doc)
        assert exc_info.value.kind == "other"
        assert "返回了网页而非视频目录接口" in exc_info.value.detail

    transport = _ParentFallbackTransport()
    app, _ = vod_mod.create_plugin(transport_factory=lambda: transport)
    pipe = _PipeSession(app)
    try:
        _hello(pipe, tmp_path)
        inst = {"fields": {"api": "https://parent-agg.example/vod", "adult": False}}
        # 冷缓存直接请求空父分类 t=2：应按需读取分类表并并发聚合可见子分类（跳过成人子类 23）
        res = _obj(pipe.call({"id": 1, "op": "video.browse", "instance": inst, "category": "2"})["ok"])
        work_ids = [str(w["id"]) for w in _items(res["works"])]
        assert work_ids == ["c20-1-1", "c21-1-1", "c20-1-2"]
        assert res.get("next") == "2"
        assert all(not tag.startswith("23:") for tag in transport.requested_t)

        # 第 2 页聚合：仅保留 pagecount >= 2 的子类 20，已耗尽子类 21 不重复回卷
        page2_res = _obj(
            pipe.call({"id": 20, "op": "video.browse", "instance": inst, "category": "2", "cursor": "2"})["ok"]
        )
        page2_ids = [str(w["id"]) for w in _items(page2_res["works"])]
        assert page2_ids == ["c20-2-1", "c20-2-2"]
        assert "next" not in page2_res

        # 叶子空分类 t=22：不触发子分类聚合，如实返回空
        before_count = len(transport.requested_t)
        leaf_res = _obj(pipe.call({"id": 2, "op": "video.browse", "instance": inst, "category": "22"})["ok"])
        assert _items(leaf_res["works"]) == []
        assert "next" not in leaf_res
        assert len(transport.requested_t) == before_count + 1

        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_public_same_host_ssrf_block_and_cms_dirty_fields_sanitization() -> None:
    """验证公网域名同主机不再跨端口放行私网/NAT64 IP，并清洗采集站脏备注、假高分与乱码分类。"""

    def _local_dns(_host: str) -> list[str]:
        return ["127.0.0.1"]

    with pytest.raises(vod_http.solen_plugin.PluginError):
        vod_http.validate_stream_url(
            "http://evil.example:6379/secret.m3u8",
            allowed_local_host="evil.example",
            dns_resolver=_local_dns,
        )
    with pytest.raises(vod_http.solen_plugin.PluginError):
        vod_http.validate_stream_url(
            "http://[64:ff9b::a9fe:a9fe]/a.m3u8",
            allowed_local_host="catalog.example",
            resolve_dns=False,
        )
    # 显式私网实例仅放行精确同 (scheme, host, port)，跨端口拒绝
    assert (
        vod_http.validate_stream_url(
            "http://192.168.1.50:8096/v.m3u8",
            allowed_local_host="192.168.1.50",
            allowed_local_origin=("http", "192.168.1.50", 8096),
            resolve_dns=False,
        )
        == "http://192.168.1.50:8096/v.m3u8"
    )
    with pytest.raises(vod_http.solen_plugin.PluginError):
        vod_http.validate_stream_url(
            "http://192.168.1.50:6379/v.m3u8",
            allowed_local_host="192.168.1.50",
            allowed_local_origin=("http", "192.168.1.50", 8096),
            resolve_dns=False,
        )

    page = vod_parser.parse_catalog_response(
        json.dumps(
            {
                "code": 1,
                "list": [
                    {
                        "vod_id": 1,
                        "vod_name": "无声的回响.",
                        "type_id": 6,
                        "type_name": "动作片",
                        "vod_class": "35wanghongtoutiao",
                        "vod_remarks": "1",
                        "vod_douban_score": "0.0",
                        "vod_score": "10.0",
                    }
                ],
            },
            ensure_ascii=False,
        ).encode("utf-8")
    )
    wire = vod_parser.work_to_wire(page.works[0])
    assert wire["title"] == "无声的回响"
    assert wire["kind"] == "动作片"
    assert "update_badge" not in wire
    assert "rating" not in wire


def test_vod_api_review_hardening_proxy_ssrf_whatwg_host_cancel_and_redaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """回归代理路径目标 SSRF 拦截、非规范 IPv4 阻断、跨端口升级拦截、WHATWG 海报主机、单请求 proxy 与取消透传。"""
    transport = vod_http.StdVodTransport()

    # 1. 非规范 IPv4（169.254.43518 / 198.18.1 / 0xc6120001）与字面量 Fake-IP 无论直连或走代理均须被拦截
    for bad_url, proxy in (
        ("http://169.254.43518/latest/meta-data/", "http://127.0.0.1:7890"),
        ("http://198.18.1/vod", ""),
        ("http://0xc6120001/vod", ""),
        ("http://198.18.0.1/vod", ""),
        ("http://instance-data/latest/meta-data/", "socks5h://127.0.0.1:1080"),
    ):
        with pytest.raises(vod_http.solen_plugin.PluginError) as exc_info:
            transport.get(vod_http.HttpRequest(url=bad_url, proxy=proxy))
        assert exc_info.value.kind == "blocked"

    # 2. 代理模式下公网域名 DNS 重绑定指向 127.0.0.1 或 169.254.169.254 须在连接代理前阻断
    def _rebind_getaddrinfo(
        host: object,
        port: object,
        *_extra: object,
    ) -> list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[str, int]]]:
        p = int(port) if isinstance(port, int) else 80
        if str(host) == "rebind.attacker.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", p))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]

    monkeypatch.setattr(vod_http.socket, "getaddrinfo", _rebind_getaddrinfo)
    for proxy_url in ("http://127.0.0.1:7890", "socks5://127.0.0.1:1080", "socks5h://127.0.0.1:1080"):
        with pytest.raises(vod_http.solen_plugin.PluginError) as rebind_exc:
            transport.get(vod_http.HttpRequest(url="http://rebind.attacker.example/vod", proxy=proxy_url))
        assert rebind_exc.value.kind == "blocked"
    monkeypatch.undo()

    # 3. http -> https 升级仅允许 80->443 或同端口，跨端口重定向拒绝
    assert vod_http.is_safe_redirect(
        "http://catalog.example/vod",
        "https://catalog.example/vod",
        has_secrets=False,
    )
    assert not vod_http.is_safe_redirect(
        "http://192.168.1.50:8080/vod",
        "https://192.168.1.50:6379/vod",
        has_secrets=False,
    )

    # 4. 单段/空用户名/空密码 userinfo 与 + 编码含空格密钥全量脱敏
    for cred_url in (
        "ftp://my_secret_token_123@files.example/vod",
        "ftp://:my_secret_pass_123@files.example/vod",
        "ftp://my_secret_user_123:@files.example/vod",
    ):
        redacted = vod_http.redact_secrets(cred_url)
        assert "my_secret" not in redacted
    assert "secret123" not in vod_http.redact_secrets("bad Bearer+secret123", ("Bearer secret123",))

    # 5. 畸形方括号 URL / base_url 与 WHATWG 纯数字/十六进制末段海报主机绝不崩溃或透传非法海报
    assert vod_parser.normalize_poster_url("https://cdn[1].example/p.jpg") is None
    assert vod_parser.normalize_poster_url("/p.jpg", base_url="https://[::1:8080/vod") is None
    assert vod_http.safe_urljoin("https://catalog.example/vod", "//bad[host/evil") is None
    assert vod_parser.normalize_poster_url("https://img.server.01/p.jpg") is None
    assert vod_parser.normalize_poster_url("https://cdn.0x10/p.jpg") is None

    # 6. multiplex 单请求 proxy 覆盖进程默认代理，且 validate_instance 收到 CancelledError 如实上抛
    seen_proxies: list[str] = []
    should_cancel = False

    class _ProxyCancelTransport:
        def get(self, req: object, *, ctx: object = None) -> object:
            _ = ctx
            seen_proxies.append(str(getattr(req, "proxy", "")))
            if should_cancel:
                raise vod_http.solen_plugin.CancelledError
            return vod_http.HttpResponse(
                status=200,
                headers={},
                body=b'{"code": 1, "class": [{"type_id": 1, "type_name": "Movie"}]}',
            )

    app, _ = vod_mod.create_plugin(transport_factory=_ProxyCancelTransport)
    pipe = _PipeSession(app)
    try:
        pipe.call(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "session": {"mode": "multiplex", "scope": "plugin"},
                "contracts": {"video": [1]},
                "runtimes": {"python": "python3"},
                "data_dir": str(tmp_path / "data"),
                "cache_dir": str(tmp_path / "cache"),
                "proxy": "http://127.0.0.1:7890",
            }
        )
        # 空 userinfo 与畸形 IPv6 优雅返回 ok=False，绝不抛未捕获 ValueError
        for req_id, invalid_api in enumerate(("https://:@catalog.example/vod", "http://[::1:8080/vod"), start=10):
            res = _obj(
                pipe.call(
                    {
                        "id": req_id,
                        "op": "video.validate_instance",
                        "fields": {"api": invalid_api},
                    }
                )["ok"]
            )
            assert res["ok"] is False

        # 单请求显式 NO_PROXY (proxy="") 必须覆盖进程级 hello proxy
        ok_res = _obj(
            pipe.call(
                {
                    "id": 20,
                    "op": "video.validate_instance",
                    "fields": {"api": "http://127.0.0.1:8080/vod"},
                    "proxy": "",
                }
            )["ok"]
        )
        assert ok_res["ok"] is True
        assert seen_proxies[-1] == ""

        # CancelledError 必须返回协议级 cancelled 错误，不能被吞成 {"ok": False}
        should_cancel = True
        cancelled_wire = pipe.call(
            {
                "id": 21,
                "op": "video.validate_instance",
                "fields": {"api": "https://catalog.example/vod"},
            }
        )
        assert _obj(cancelled_wire["error"])["kind"] == "cancelled"

        # 非法端口本地实例搭配内联 episode_id 绝不退回无端口校验放行跨端口本地地址
        cross_port_ep = pipe.call(
            {
                "id": 22,
                "op": "video.resolve",
                "instance": {"fields": {"api": "http://127.0.0.1:99999/vod"}},
                "episode_id": "u:h:aHR0cDovLzEyNy4wLjAuMTo2Mzc5L3NlY3JldC5tM3U4",
            }
        )
        assert _obj(cross_port_ep["error"])["kind"] == "blocked"
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_vod_api_ipv6_fake_ip_multi_record_selection_and_empty_proxy_shell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """回归 Mac/Linux 代理 TUN IPv4/IPv6 Fake-IP、多 DNS 记录择优不连坐及空壳代理串直连回退。"""
    # 1. 空壳代理串安全回退为 None，显式填错的非空畸形代理仍清晰报 proxy 错误
    for empty_shell in (
        "",
        "   ",
        "http://",
        "https://",
        "socks5://",
        "socks5h://",
        "http:///",
        "http://:",
        "http://:0",
        "http://:0/",
        "https://:0",
        "socks5://:0",
        "socks5h://:0",
    ):
        assert vod_http.parse_proxy_url(empty_shell) is None

    for malformed_proxy in (
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1:99999",
        "http://user:pass@:0",
        "ftp://127.0.0.1:8080",
        "not-a-valid-proxy",
    ):
        with pytest.raises(vod_http.solen_plugin.PluginError) as proxy_exc:
            vod_http.parse_proxy_url(malformed_proxy)
        assert proxy_exc.value.kind == "proxy"

    def _static_dns(records: list[str]) -> Callable[[str], list[str]]:
        def _resolver(_host: str) -> list[str]:
            return records

        return _resolver

    # 2. 公网域名 DNS 返回 IPv6 Fake-IP（2001::/32、fc00::/18、2001:2::/48）或多记录（公网 IPv4 + 保留 IPv6）放行
    for dns_records in (
        ["2001::1"],
        ["fc00::1234"],
        ["2001:2::88"],
        ["fdfe:dcba:9876::2"],
        ["2001::1", "93.184.216.34"],
        ["93.184.216.34", "fd12:3456:789a::1"],
    ):
        assert (
            vod_http.validate_stream_url(
                "https://cdn.public-vod.example/play/index.m3u8",
                allowed_local_host="catalog.example",
                dns_resolver=_static_dns(dns_records),
            )
            == "https://cdn.public-vod.example/play/index.m3u8"
        )

    # 裸 IPv6 Fake-IP 字面量与 AWS IPv6 元数据 fd00:ec2::254 及多记录夹带 127.0.0.1/RFC1918 重绑定仍严格阻断
    for bad_literal in (
        "http://[2001::1]/play/index.m3u8",
        "http://[fc00::1234]/play/index.m3u8",
        "http://[2001:2::1]/play/index.m3u8",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[fec0::1]/play/index.m3u8",
        "http://0.0.0.1/play/index.m3u8",
    ):
        with pytest.raises(vod_http.solen_plugin.PluginError) as lit_exc:
            vod_http.validate_stream_url(bad_literal, allowed_local_host="catalog.example", resolve_dns=False)
        assert lit_exc.value.kind == "blocked"

    for rebind_records in (
        ["2001::1", "127.0.0.1"],
        ["93.184.216.34", "192.168.1.1"],
        ["93.184.216.34", "0.0.0.1"],
        ["93.184.216.34", "fec0::1"],
        ["93.184.216.34", "169.254.169.254"],
        ["2001::1", "fd00:ec2::254"],
        ["fd12:3456:789a::1"],
    ):
        with pytest.raises(vod_http.solen_plugin.PluginError) as rb_exc:
            vod_http.validate_stream_url(
                "https://rebind.public-vod.example/play/index.m3u8",
                allowed_local_host="catalog.example",
                dns_resolver=_static_dns(rebind_records),
            )
        assert rb_exc.value.kind == "blocked"

    # 3. 实际建连多记录择优（优先真实公网 IPv4，跳过非全局保留 IPv6，且代理预检不被本机 2001:: Fake-IP 误杀）
    raw_infos = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd12:3456::9", 443, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001::1", 443, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.0.9", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
    ]
    selected = vod_http.select_dial_addrinfos(raw_infos, allow_local=False, allow_fake_ip=True)
    assert [str(item[4][0]) for item in selected] == ["93.184.216.34", "198.18.0.9", "2001::1"]

    def _mac_fake_ipv6_dns(
        _host: object,
        port: object,
        *_extra: object,
        **_kwargs: object,
    ) -> list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]]:
        p = int(port) if isinstance(port, int) else 443
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001::abcd", p, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p)),
        ]

    monkeypatch.setattr(vod_http.socket, "getaddrinfo", _mac_fake_ipv6_dns)
    vod_http.preflight_proxy_target_host("api.public-vod.example", None)
    socks_wire = vod_http.encode_socks5_addr("api.public-vod.example", remote_dns=False, allow_local=False)
    assert socks_wire == bytes([vod_http.SOCKS5_ATYP_IPV4]) + socket.inet_pton(socket.AF_INET, "93.184.216.34")

    def _ula_only_vod_dns(
        *_args: object,
        **_kwargs: object,
    ) -> list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]]:
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd12:3456:789a::1", 443, 0, 0))]

    monkeypatch.setattr(vod_http.socket, "getaddrinfo", _ula_only_vod_dns)
    with pytest.raises(vod_http.solen_plugin.PluginError) as ula_proxy_exc:
        vod_http.preflight_proxy_target_host("rebind-ula.public-vod.example", None)
    assert ula_proxy_exc.value.kind == "blocked"


def test_vod_api_ipv6_transition_prefixes_and_strict_local_origin_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """回归 RFC 8215 NAT64 / SIIT / IPv4-compatible 过渡封装、封装态 Fake-IP 拒绝与自建局域网正向白名单。"""
    for valid_local in (
        "127.0.0.1",
        "[::1]",
        "10.0.0.8",
        "172.16.5.4",
        "192.168.1.20",
        "100.64.10.2",
        "[fd12:3456:789a::1]",
        "emby.local",
    ):
        assert vod_http.is_explicit_local_host(valid_local) is True

    ipv4_unspec = str(ipaddress.IPv4Address(0))
    for forbidden_local in (
        ipv4_unspec,
        "0.0.0.1",
        "255.255.255.255",
        "224.0.0.1",
        "100.100.100.200",
        "169.254.169.254",
        "198.18.0.1",
        "[::]",
        "[fec0::1]",
        "[fd00:ec2::254]",
        "[fc00::1]",
        "[fdfe:dcba:9876::1]",
        "[2001::1]",
        "[::ffff:127.0.0.1]",
        "[::ffff:192.168.1.1]",
        "[::ffff:0:192.168.1.1]",
        "[::127.0.0.1]",
        "[64:ff9b::c0a8:101]",
        "[64:ff9b:1::c0a8:101]",
        "[2002:c0a8:101::]",
    ):
        assert vod_http.is_explicit_local_host(forbidden_local) is False

    transport = vod_http.StdVodTransport()
    for blocked_api_url in (
        "http://0.0.0.1/api.php",
        "http://[fec0::1]/api.php",
        "http://[64:ff9b:1::a9fe:a9fe]/latest/meta-data/",
        "http://[64:ff9b:1:a9fe:a9fe::]/latest/meta-data/",
        "http://[64:ff9b:1:117f:0808:0801:0808:0808]/api.php",
        "http://[64:ff9b:1:110a:0808:0801:0808:0808]/api.php",
        "http://[::ffff:0:169.254.169.254]/latest/meta-data/",
        "http://[::169.254.169.254]/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/api.php",
    ):
        with pytest.raises(vod_http.solen_plugin.PluginError) as api_exc:
            transport.get(vod_http.HttpRequest(url=blocked_api_url))
        assert api_exc.value.kind == "blocked"
        with pytest.raises(vod_http.solen_plugin.PluginError) as stream_exc:
            vod_http.validate_stream_url(blocked_api_url, allowed_local_host="emby.local", resolve_dns=False)
        assert stream_exc.value.kind == "blocked"

    # AAAA 过渡封装的元数据或 198.18.0.0/15（单独或与公网 IPv4 混排）一律硬拦截，不享受 Fake-IP 豁免
    for encapsulated_rebind in (
        ["93.184.216.34", "64:ff9b:1::a9fe:a9fe"],
        ["93.184.216.34", "64:ff9b:1:a9fe:a9fe::"],
        ["93.184.216.34", "64:ff9b:1:117f:0808:0801:0808:0808"],
        ["93.184.216.34", "64:ff9b:1:110a:0808:0801:0808:0808"],
        ["64:ff9b:1:117f:0808:0801:0808:0808"],
        ["64:ff9b:1:110a:0808:0801:0808:0808"],
        ["93.184.216.34", "::ffff:0:169.254.169.254"],
        ["93.184.216.34", "::169.254.169.254"],
        ["64:ff9b::c612:1"],
        ["64:ff9b:1::c612:1"],
        ["::ffff:198.18.0.1"],
        ["::ffff:0:198.18.0.1"],
        ["::198.18.0.1"],
        ["2002:c612:1::"],
        ["93.184.216.34", "64:ff9b::c612:1"],
        ["93.184.216.34", "::ffff:198.18.0.1"],
        ["93.184.216.34", "2002:c612:1::"],
    ):

        def _enc_resolver(_host: str, recs: list[str] = encapsulated_rebind) -> list[str]:
            return recs

        with pytest.raises(vod_http.solen_plugin.PluginError) as enc_exc:
            vod_http.validate_stream_url(
                "https://cdn.public-vod.example/play/index.m3u8",
                dns_resolver=_enc_resolver,
            )
        assert enc_exc.value.kind == "blocked"
        infos = [
            (
                socket.AF_INET6 if ":" in ip_s else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (ip_s, 443, 0, 0) if ":" in ip_s else (ip_s, 443),
            )
            for ip_s in encapsulated_rebind
        ]
        with pytest.raises(vod_http.solen_plugin.PluginError) as dial_exc:
            vod_http.select_dial_addrinfos(infos, allow_local=False, allow_fake_ip=True)
        assert dial_exc.value.kind == "blocked"

    # 即便 allow_local=True（如 emby.local），解析到 0.0.0.1 / fec0::1 / 多播 / 广播 / 过渡封装地址仍硬阻断
    for bad_local_ip in ("0.0.0.1", ipv4_unspec, "255.255.255.255", "224.0.0.1", "fec0::1", "::ffff:127.0.0.1"):
        fam = socket.AF_INET6 if ":" in bad_local_ip else socket.AF_INET
        sa: tuple[object, ...] = (bad_local_ip, 8096, 0, 0) if ":" in bad_local_ip else (bad_local_ip, 8096)
        single_entry: list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]] = [
            (fam, socket.SOCK_STREAM, 6, "", sa)
        ]
        with pytest.raises(vod_http.solen_plugin.PluginError) as loc_exc:
            vod_http.select_dial_addrinfos(single_entry, allow_local=True, allow_fake_ip=True)
        assert loc_exc.value.kind == "blocked"

        def _bad_local_dns(
            *_a: object,
            _items: list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]] = single_entry,
            **_kw: object,
        ) -> list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]]:
            return _items

        monkeypatch.setattr(vod_http.socket, "getaddrinfo", _bad_local_dns)
        with pytest.raises(vod_http.solen_plugin.PluginError) as p_loc_exc:
            vod_http.preflight_proxy_target_host("emby.local", None)
        assert p_loc_exc.value.kind == "blocked"
