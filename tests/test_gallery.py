"""图文与播客合集（`plugins/gallery`）协议第 2 版离线单元与本地 HTTP 集成测试。"""

from __future__ import annotations

import http.server
import io
import json
import threading
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from plugin_loader import load_plugin_module
from registry_pack import as_dict, as_list

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

gal_mod: Any = load_plugin_module("gallery", "main")
gal_feeds: Any = load_plugin_module("gallery", "gallery_feeds")
gal_http: Any = load_plugin_module("gallery", "gallery_http")

EXPECTED_PROTOCOL_V2 = 2
EXPECTED_UI_V2 = 2
TOTAL_COMMONS_ITEMS = 120
FIRST_PAGE_COUNT = 60
EXPECTED_RSS_COUNT = 2
EXPECTED_JSON_FEED_COUNT = 2
EXPECTED_MULTI_BATCH_COUNT = 2


def _obj(value: object) -> dict[str, object]:
    return as_dict(value) or {}


def _items(value: object) -> list[dict[str, object]]:
    return [_obj(item) for item in as_list(value)]


def _run_stateless(
    requests: list[Mapping[str, object]],
    tmp_path: Path,
    *,
    commons_api_url: str,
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
        "session": {"mode": "stateless"},
        "runtimes": {"python": "python3"},
        "data_dir": str(actual_data),
        "cache_dir": str(cache_dir),
        "settings": {},
        "proxy": "",
    }
    app, _ = gal_mod.create_plugin(
        lambda: gal_http.StdGalleryTransport(allow_loopback_http=True),
        commons_api_url=commons_api_url,
        allow_loopback_http=True,
    )
    raw_in = "".join(json.dumps(frame) + "\n" for frame in [hello, *requests])
    out = io.StringIO()
    app.serve_streams(io.StringIO(raw_in), out, exit_on_abort=False)
    finals = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    assert finals[0]["id"] == 0, finals[0]
    assert "ok" in finals[0], finals[0]
    return finals[1:]


class _FakeGalleryHandler(http.server.BaseHTTPRequestHandler):
    base_url: str = ""

    def _send_bytes(self, body: bytes, content_type: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        params = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/api.php":
            self._serve_commons_api(params)
            return
        if parsed.path == "/podcast.xml":
            b = self.base_url
            rss = (
                '<?xml version="1.0" encoding="utf-8"?>'
                "<rss version='2.0'><channel><title>Solen Tech Cast</title>"
                f"<item><title>Ep 1</title><enclosure url='{b}/ep1.mp3' length='1024' type='audio/mpeg'/></item>"
                f"<item><title>Ep 1 Dup</title><enclosure url='{b}/ep1.mp3' length='1024' type='audio/mpeg'/></item>"
                f"<item><title>Ep 2</title><enclosure url='{b}/ep2.mp3' length='2048' type='audio/mpeg'/></item>"
                "</channel></rss>"
            ).encode()
            self._send_bytes(rss, "application/rss+xml")
            return
        if parsed.path == "/feed.json":
            jf = json.dumps(
                {
                    "version": "https://jsonfeed.org/version/1.1",
                    "title": "Design Gallery",
                    "items": [
                        {
                            "id": "1",
                            "title": "Poster A",
                            "attachments": [
                                {"url": f"{self.base_url}/poster_a.png", "mime_type": "image/png", "size_in_bytes": 500}
                            ],
                        },
                        {
                            "id": "2",
                            "title": "Handbook",
                            "attachments": [
                                {
                                    "url": f"{self.base_url}/book.pdf",
                                    "mime_type": "application/pdf",
                                    "size_in_bytes": 900,
                                }
                            ],
                        },
                    ],
                }
            ).encode()
            self._send_bytes(jf, "application/feed+json")
            return
        self.send_response(404)
        self.end_headers()

    def _serve_commons_api(self, params: dict[str, list[str]]) -> None:
        titles = params.get("titles", [""])[0]
        if titles.startswith("File:"):
            fname = titles.removeprefix("File:")
            payload = {
                "query": {
                    "pages": {
                        "1": {
                            "title": f"File:{fname}",
                            "imageinfo": [
                                {"url": f"{self.base_url}/files/{fname}", "size": 4096, "mime": "image/jpeg"}
                            ],
                        }
                    }
                }
            }
            self._send_bytes(json.dumps(payload).encode(), "application/json")
            return
        cursor = params.get("gcmcontinue", [""])[0]
        start = FIRST_PAGE_COUNT if cursor == "page2" else 0
        end = TOTAL_COMMONS_ITEMS if cursor == "page2" else FIRST_PAGE_COUNT
        pages: dict[str, object] = {}
        for idx in range(start + 1, end + 1):
            ext = "mp3" if idx % 10 == 0 else "jpg"
            mime = "audio/mpeg" if ext == "mp3" else "image/jpeg"
            pages[str(idx)] = {
                "title": f"File:Astro_{idx:03d}.{ext}",
                "imageinfo": [
                    {
                        "url": f"{self.base_url}/media/astro_{idx:03d}.{ext}",
                        "size": 1000 + idx,
                        "mime": mime,
                        "timestamp": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        resp: dict[str, object] = {"query": {"pages": pages}}
        if not cursor:
            resp["continue"] = {"gcmcontinue": "page2"}
        self._send_bytes(json.dumps(resp).encode(), "application/json")


@pytest.fixture
def gallery_server() -> Iterator[str]:
    class BoundGalleryHandler(_FakeGalleryHandler):
        pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BoundGalleryHandler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    BoundGalleryHandler.base_url = base
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield base
    finally:
        srv.shutdown()
        srv.server_close()


def test_manifest_xxe_and_ssrf_protection() -> None:
    manifest = _obj(json.loads(Path(gal_mod.MANIFEST_PATH).read_text(encoding="utf-8")))
    assert manifest["protocol"] == EXPECTED_PROTOCOL_V2
    assert manifest["id"] == "gallery"
    assert manifest["version"] == "0.1.0"
    assert manifest["min_solen_version"] == "0.7.2"
    assert "requires" not in manifest
    assert _obj(manifest["ui"])["version"] == EXPECTED_UI_V2

    # 防 XXE
    xxe = b'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY a "b">]><rss><channel/></rss>'
    with pytest.raises(gal_feeds.solen_plugin.PluginError) as exc_xxe:
        gal_feeds.parse_rss_or_atom(xxe)
    assert exc_xxe.value.kind == "other"

    # 生产传输层拦截本地回环与内网 SSRF
    prod = gal_http.StdGalleryTransport(allow_loopback_http=False)
    for blocked in ("http://127.0.0.1/feed.xml", "https://127.0.0.1/feed.xml", "https://192.168.1.1/feed.xml"):
        with pytest.raises(gal_http.solen_plugin.PluginError) as exc_ssrf:
            prod.get(gal_http.HttpRequest(url=blocked))
        assert exc_ssrf.value.kind == "unsupported"


def test_resolve_expands_commons_rss_and_json_feed_with_dedup(gallery_server: str, tmp_path: Path) -> None:
    api_url = f"{gallery_server}/api.php"
    data_dir = tmp_path / "data"
    replies = _run_stateless(
        [
            {"id": 1, "op": "resolve", "url": "https://commons.wikimedia.org/wiki/Category:Astronomy", "proxy": ""},
            {"id": 2, "op": "resolve", "url": f"{gallery_server}/podcast.xml", "proxy": ""},
            {"id": 3, "op": "resolve", "url": f"{gallery_server}/feed.json", "proxy": ""},
            {"id": 4, "op": "resolve", "url": "https://commons.wikimedia.org/wiki/File:Nebula.jpg", "proxy": ""},
        ],
        tmp_path,
        commons_api_url=api_url,
        data_dir=data_dir,
    )
    commons_entries = _items(_obj(replies[0]["ok"])["entries"])
    assert len(commons_entries) == TOTAL_COMMONS_ITEMS
    assert len({str(e["id"]) for e in commons_entries}) == TOTAL_COMMONS_ITEMS

    rss_entries = _items(_obj(replies[1]["ok"])["entries"])
    assert len(rss_entries) == EXPECTED_RSS_COUNT

    json_entries = _items(_obj(replies[2]["ok"])["entries"])
    assert len(json_entries) == EXPECTED_JSON_FEED_COUNT

    # 单条回流 resolve 返回宿主直下 auto 媒体（非视频显式 video=none, audio=none）
    first_entry = json_entries[0]
    [item_reply] = _run_stateless(
        [
            {
                "id": 5,
                "op": "resolve",
                "url": str(first_entry["url"]),
                "expected_id": str(first_entry["id"]),
                "proxy": "",
            }
        ],
        tmp_path,
        commons_api_url=api_url,
        data_dir=data_dir,
    )
    fmt = _items(_obj(_obj(item_reply["ok"])["media"])["formats"])[0]
    assert fmt["download"] == "auto"
    assert fmt["video"] == "none"
    assert fmt["audio"] == "none"
    assert fmt["url"] == f"{gallery_server}/poster_a.png"

    file_media = _obj(_obj(replies[3]["ok"])["media"])
    assert file_media["title"] == "Nebula.jpg"


def test_browse_filter_reconciles_selection_by_stable_id_and_multi_batch_export(
    gallery_server: str,
    tmp_path: Path,
) -> None:
    api_url = f"{gallery_server}/api.php"
    data_dir = tmp_path / "data"
    replies = _run_stateless(
        [
            {"id": 1, "op": "browse", "flow": "g1", "event": "open", "entry": "collections", "proxy": ""},
            {
                "id": 2,
                "op": "browse",
                "flow": "g1",
                "rev": 1,
                "event": "submit",
                "action": "open_source",
                "values": {"source_url": "Category:Astronomy"},
            },
        ],
        tmp_path,
        commons_api_url=api_url,
        data_dir=data_dir,
    )
    view1 = _obj(_obj(replies[1]["ok"])["view"])
    list1 = next(b for b in _items(view1["blocks"]) if b.get("type") == "multi_list")
    assert list1["more"] is True
    first_batch = _items(list1["items"])
    img_item = next(item for item in first_batch if "JPG" in str(item["detail"]))
    aud_item = next(item for item in first_batch if "MP3" in str(item["detail"]))
    img_id = str(img_item["id"])
    aud_id = str(aud_item["id"])

    # 同一会话内：切换筛选到 audio 时只保留 aud_id（剔除不匹配的 img_id），再暂存、翻页加载第 2 批并跨批导出
    flow_replies = _run_stateless(
        [
            {"id": 1, "op": "browse", "flow": "g2", "event": "open", "entry": "collections", "proxy": ""},
            {
                "id": 2,
                "op": "browse",
                "flow": "g2",
                "rev": 1,
                "event": "submit",
                "action": "open_source",
                "values": {"source_url": "Category:Astronomy"},
            },
            {
                "id": 3,
                "op": "browse",
                "flow": "g2",
                "rev": 2,
                "event": "submit",
                "action": "apply_filter",
                "values": {"kind": "audio", "keyword": "", "items": [img_id, aud_id]},
            },
            {
                "id": 4,
                "op": "browse",
                "flow": "g2",
                "rev": 3,
                "event": "submit",
                "action": "stage_items",
                "values": {"items": [aud_id]},
            },
            {"id": 5, "op": "browse", "flow": "g2", "rev": 4, "event": "extend", "key": "items"},
        ],
        tmp_path,
        commons_api_url=api_url,
        data_dir=data_dir,
    )
    filtered_view = _obj(_obj(flow_replies[2]["ok"])["view"])
    filtered_list = next(b for b in _items(filtered_view["blocks"]) if b.get("type") == "multi_list")
    # 切换筛选后按稳定 ID 核对：仅保留 aud_id，不按序号误选 img_id
    assert filtered_list["value"] == [aud_id]

    appended = _obj(_obj(flow_replies[4]["ok"])["append"])
    page2_items = _items(appended["items"])
    assert len(page2_items) > 0
    page2_id = str(page2_items[0]["id"])

    # 验证跨批暂存 + 最终导出
    export_replies = _run_stateless(
        [
            {"id": 1, "op": "browse", "flow": "g3", "event": "open", "entry": "collections", "proxy": ""},
            {
                "id": 2,
                "op": "browse",
                "flow": "g3",
                "rev": 1,
                "event": "submit",
                "action": "open_source",
                "values": {"source_url": "Category:Astronomy"},
            },
            {
                "id": 3,
                "op": "browse",
                "flow": "g3",
                "rev": 2,
                "event": "submit",
                "action": "stage_items",
                "values": {"items": [aud_id]},
            },
            {"id": 4, "op": "browse", "flow": "g3", "rev": 3, "event": "extend", "key": "items"},
            {
                "id": 5,
                "op": "browse",
                "flow": "g3",
                "rev": 3,
                "event": "submit",
                "action": "import_items",
                "values": {"items": [page2_id]},
            },
        ],
        tmp_path,
        commons_api_url=api_url,
        data_dir=data_dir,
    )
    exported = _items(_obj(export_replies[4]["ok"])["entries"])
    assert len(exported) == EXPECTED_MULTI_BATCH_COUNT
    assert {str(e["id"]) for e in exported} == {aud_id, page2_id}
