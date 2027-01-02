"""图文与播客合集（`plugins/gallery`）协议第 2 版离线单元与本地 HTTP 集成测试。"""

from __future__ import annotations

import http.server
import io
import json
import socket
import threading
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from plugin_loader import load_plugin_module
from plugin_ui_preview import validate_claims_resolve_url
from registry_pack import as_dict, as_list, validate_manifest_compat

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

gal_mod: Any = load_plugin_module("gallery", "main")
gal_feeds: Any = load_plugin_module("gallery", "gallery_feeds")
gal_http: Any = load_plugin_module("gallery", "gallery_http")

EXPECTED_PROTOCOL_V3 = 3
TOTAL_COMMONS_ITEMS = 120
FIRST_PAGE_COUNT = 60
EXPECTED_RSS_COUNT = 2
EXPECTED_JSON_FEED_COUNT = 2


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
        "protocol": 3,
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
            if fname == "RateLimited.svg":
                self.send_response(gal_http.HTTP_TOO_MANY_REQUESTS)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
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
    assert validate_manifest_compat(manifest) == (EXPECTED_PROTOCOL_V3, "0.7.12", None, False)
    assert manifest["protocol"] == EXPECTED_PROTOCOL_V3
    assert manifest["id"] == "gallery"
    assert manifest["version"] == "0.2.2"
    assert manifest["min_solen_version"] == "0.7.12"
    desc_i18n = _obj(manifest["description_i18n"])
    assert "Wikimedia Commons categories and files" in str(desc_i18n["en"])
    assert "requires" not in manifest
    assert "ui" not in manifest
    provides = _obj(manifest["provides"])
    assert set(provides) == {"claims"}

    # 防 XXE
    xxe = b'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY a "b">]><rss><channel/></rss>'
    with pytest.raises(gal_feeds.solen_plugin.PluginError) as exc_xxe:
        gal_feeds.parse_rss_or_atom(xxe)
    assert exc_xxe.value.kind == "other"

    # 生产传输层拦截本地回环、内网保留域名与非公网 IP，归类为 other（避免协议 3 误当作不支持格式）
    prod = gal_http.StdGalleryTransport(allow_loopback_http=False)
    for blocked in (
        "http://127.0.0.1/feed.xml",
        "https://127.0.0.1/feed.xml",
        "https://192.168.1.1/feed.xml",
        "https://nas.local/feed.xml",
    ):
        with pytest.raises(gal_http.solen_plugin.PluginError) as exc_ssrf:
            prod.get(gal_http.HttpRequest(url=blocked))
        assert exc_ssrf.value.kind == "other"

    # 公网明文 HTTP 仍归类为 unsupported
    with pytest.raises(gal_http.solen_plugin.PluginError) as exc_http:
        prod.get(gal_http.HttpRequest(url="http://example.com/feed.xml"))
    assert exc_http.value.kind == "unsupported"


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


def test_claims_resolve_url_expands_collections_and_single_file(
    gallery_server: str,
    tmp_path: Path,
) -> None:
    api_url = f"{gallery_server}/api.php"
    data_dir = tmp_path / "data"
    replies = _run_stateless(
        [
            {
                "id": 1,
                "op": "claims.resolve_url",
                "url": "https://commons.wikimedia.org/wiki/Category:Astronomy",
                "proxy": "",
            },
            {"id": 2, "op": "claims.resolve_url", "url": f"{gallery_server}/podcast.xml", "proxy": ""},
            {"id": 3, "op": "claims.resolve_url", "url": f"{gallery_server}/feed.json", "proxy": ""},
            {
                "id": 4,
                "op": "claims.resolve_url",
                "url": "https://commons.wikimedia.org/wiki/File:Nebula.jpg",
                "proxy": "",
            },
        ],
        tmp_path,
        commons_api_url=api_url,
        data_dir=data_dir,
    )
    for rep in replies:
        validate_claims_resolve_url(_obj(rep["ok"]))

    commons_dl = _items(_obj(replies[0]["ok"])["download"])
    assert len(commons_dl) == TOTAL_COMMONS_ITEMS
    assert len({str(item["id"]) for item in commons_dl}) == TOTAL_COMMONS_ITEMS

    rss_dl = _items(_obj(replies[1]["ok"])["download"])
    assert len(rss_dl) == EXPECTED_RSS_COUNT
    assert str(rss_dl[0]["url"]) == f"{gallery_server}/ep1.mp3"

    json_dl = _items(_obj(replies[2]["ok"])["download"])
    assert len(json_dl) == EXPECTED_JSON_FEED_COUNT
    assert str(json_dl[0]["url"]) == f"{gallery_server}/poster_a.png"

    single_dl = _items(_obj(replies[3]["ok"])["download"])
    assert len(single_dl) == 1
    assert single_dl[0]["title"] == "Nebula.jpg"
    assert str(single_dl[0]["url"]) == f"{gallery_server}/files/Nebula.jpg"


def test_dns_non_global_ip_returns_other_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def _fake_rebind_getaddrinfo(
        _host: str,
        port: int,
        *_args: object,
        **_kwargs: object,
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.8", port))]

    monkeypatch.setattr(gal_http.socket, "getaddrinfo", _fake_rebind_getaddrinfo)

    prod = gal_http.StdGalleryTransport(allow_loopback_http=False)
    with pytest.raises(gal_http.solen_plugin.PluginError) as exc:
        prod.get(gal_http.HttpRequest(url="https://commons.wikimedia.org/w/api.php"))
    assert exc.value.kind == "other"
    assert "10.0.0.8" in exc.value.detail

    # 端到端协议 3 claims.resolve_url 必须上抛 other，避免被宿主当作 unsupported 静默退回普通链接
    data_dir = tmp_path / "data"
    cache_dir = tmp_path / "cache"
    data_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    app, _ = gal_mod.create_plugin(
        lambda: gal_http.StdGalleryTransport(allow_loopback_http=False),
        allow_loopback_http=False,
    )
    frames = [
        {
            "id": 0,
            "op": "hello",
            "protocol": 3,
            "ui_versions": [1, 2],
            "session": {"mode": "stateless"},
            "runtimes": {"python": "python3"},
            "data_dir": str(data_dir),
            "cache_dir": str(cache_dir),
            "settings": {},
            "proxy": "",
        },
        {
            "id": 1,
            "op": "claims.resolve_url",
            "url": "https://commons.wikimedia.org/wiki/File:Commons-logo.svg",
            "proxy": "",
        },
    ]
    out = io.StringIO()
    app.serve_streams(io.StringIO("".join(json.dumps(f) + "\n" for f in frames)), out, exit_on_abort=False)
    replies = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    err = _obj(replies[1]["error"])
    assert err["kind"] == "other"
    assert "10.0.0.8" in str(err["message"])


def test_gallery_tun_fake_ip_ipv4_ipv6_multi_record_and_empty_proxy_shell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """回归 Linux 198.18.0.0/15 与 Mac 2001::/32 / fc00::/18 Fake-IP 放行、多记录择优及空壳代理兼容。"""
    for empty_shell in ("", "   ", "http://", "https://", "http://:", "http://:0", "socks5://:0", "socks5h://:0"):
        assert gal_http.parse_proxy_url(empty_shell) is None
    for bad_proxy in ("http://127.0.0.1", "http://127.0.0.1:0", "ftp://127.0.0.1:8080", "bad"):
        with pytest.raises(gal_http.solen_plugin.PluginError) as p_exc:
            gal_http.parse_proxy_url(bad_proxy)
        assert p_exc.value.kind == "proxy"

    # 裸 Fake-IP 字面量与云元数据主机仍必须拦截并返回 other
    for bare_fake in (
        "https://198.18.128.13/w/api.php",
        "https://[2001::1]/w/api.php",
        "https://[fc00::1]/w/api.php",
        "https://[fd00:ec2::254]/latest/",
        "https://[64:ff9b:1::a9fe:a9fe]/latest/meta-data/",
        "https://[64:ff9b:1:a9fe:a9fe::]/latest/meta-data/",
        "https://[64:ff9b:1:117f:0808:0801:0808:0808]/w/api.php",
        "https://[64:ff9b:1:110a:0808:0801:0808:0808]/w/api.php",
        "https://[::ffff:0:169.254.169.254]/latest/meta-data/",
        "https://[::169.254.169.254]/latest/meta-data/",
        "https://[fec0::1]/w/api.php",
        "https://0.0.0.1/w/api.php",
        "https://metadata.google.internal/computeMetadata/v1/",
    ):
        with pytest.raises(gal_http.solen_plugin.PluginError) as bare_exc:
            gal_http.StdGalleryTransport(allow_loopback_http=False).get(gal_http.HttpRequest(url=bare_fake))
        assert bare_exc.value.kind == "other"

    # 域名解析命中 198.18.128.13 / 2001::1 及伴随保留 IPv6 时择优通过（公网 IP > IPv4 Fake-IP > IPv6 Fake-IP）
    mixed_infos = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd12:3456::1", 443, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001::2", 443, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.128.13", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("208.80.154.224", 443)),
    ]

    def _mixed_dns(*_args: object, **_kwargs: object) -> list[tuple[object, ...]]:
        return list(mixed_infos)

    monkeypatch.setattr(gal_http.socket, "getaddrinfo", _mixed_dns)
    chosen = gal_http.resolve_verified_addrinfos("commons.wikimedia.org", 443, allow_loopback=False)
    assert [str(item[4][0]) for item in chosen] == ["208.80.154.224", "198.18.128.13", "2001::2"]

    # 仅返回 Linux TUN Fake-IP 198.18.128.13 时同样放行
    def _single_fake_dns(*_args: object, **_kwargs: object) -> list[tuple[object, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.128.13", 443))]

    monkeypatch.setattr(gal_http.socket, "getaddrinfo", _single_fake_dns)
    only_fake = gal_http.resolve_verified_addrinfos("commons.wikimedia.org", 443, allow_loopback=False)
    assert len(only_fake) == 1
    assert str(only_fake[0][4][0]) == "198.18.128.13"
    gal_http.preflight_proxy_target("commons.wikimedia.org", allow_loopback=False)

    # 多记录夹带 127.0.0.1 或 169.254.169.254 重绑定时一票拦截
    def _rebind_mixed_dns(*_args: object, **_kwargs: object) -> list[tuple[object, ...]]:
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001::2", 443, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
        ]

    monkeypatch.setattr(gal_http.socket, "getaddrinfo", _rebind_mixed_dns)
    with pytest.raises(gal_http.solen_plugin.PluginError) as rb_exc:
        gal_http.resolve_verified_addrinfos("commons.wikimedia.org", 443, allow_loopback=False)
    assert rb_exc.value.kind == "other"

    def _ula_only_gal_dns(*_args: object, **_kwargs: object) -> list[tuple[object, ...]]:
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd12:3456:789a::1", 443, 0, 0))]

    monkeypatch.setattr(gal_http.socket, "getaddrinfo", _ula_only_gal_dns)
    with pytest.raises(gal_http.solen_plugin.PluginError) as ula_gal_exc:
        gal_http.preflight_proxy_target("commons.wikimedia.org", allow_loopback=False)
    assert ula_gal_exc.value.kind == "other"

    for enc_gal_v6 in (
        "64:ff9b:1::a9fe:a9fe",
        "64:ff9b:1:117f:0808:0801:0808:0808",
        "64:ff9b:1:110a:0808:0801:0808:0808",
        "::ffff:0:169.254.169.254",
        "::169.254.169.254",
        "64:ff9b::c612:1",
        "::ffff:198.18.0.1",
        "2002:c612:1::",
    ):

        def _enc_gal_dns(*_a: object, _ip: str = enc_gal_v6, **_kw: object) -> list[tuple[object, ...]]:
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("208.80.154.224", 443)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (_ip, 443, 0, 0)),
            ]

        monkeypatch.setattr(gal_http.socket, "getaddrinfo", _enc_gal_dns)
        with pytest.raises(gal_http.solen_plugin.PluginError) as enc_gal_exc:
            gal_http.resolve_verified_addrinfos("commons.wikimedia.org", 443, allow_loopback=False)
        assert enc_gal_exc.value.kind == "other"
        with pytest.raises(gal_http.solen_plugin.PluginError) as enc_gal_p_exc:
            gal_http.preflight_proxy_target("commons.wikimedia.org", allow_loopback=False)
        assert enc_gal_p_exc.value.kind == "other"


def test_commons_single_file_rate_limited_429(gallery_server: str, tmp_path: Path) -> None:
    api_url = f"{gallery_server}/api.php"
    replies = _run_stateless(
        [
            {
                "id": 1,
                "op": "claims.resolve_url",
                "url": "https://commons.wikimedia.org/wiki/File:RateLimited.svg",
                "proxy": "",
            },
            {
                "id": 2,
                "op": "resolve",
                "url": "https://commons.wikimedia.org/wiki/File:RateLimited.svg",
                "proxy": "",
            },
        ],
        tmp_path,
        commons_api_url=api_url,
    )
    for rep in replies:
        err = _obj(rep["error"])
        assert err["kind"] == "rate_limited"
        assert "频繁" in str(err["message"])
