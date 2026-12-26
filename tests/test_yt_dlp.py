"""yt-dlp 插件与示例插件单元测试：对本地 HTTP 服务运行真实 yt-dlp，不访问外网。"""

from __future__ import annotations

import http.server
import importlib
import io
import json
import os
import socket
import ssl
import struct
import sys
import threading
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

import pytest

from plugin_loader import load_plugin_module
from registry_pack import as_dict, as_list

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    import solen_plugin

ytdlp_plugin: Any = load_plugin_module("yt-dlp", "main")
example_plugin: Any = load_plugin_module("example", "main")

YOUTUBE = "https://www.youtube.com/watch?v=V8dKO3snMG8"
EXPIRES = 4102444800
SAMPLE_REQ_ID = 7
EXPECTED_LINE_OPTIONS = 2
EXPECTED_PLAYLIST_ENTRIES = 2


class Warns(Protocol):
    """yt-dlp 警告日志接口。"""

    def warning(self, message: str, *, only_once: bool = False) -> None:
        """记录警告。"""
        ...


@pytest.fixture
def site(tmp_path: Path) -> Iterator[str]:
    """本地测试网页：`/video.html` 内嵌 `/clip.mp4`，`/empty.html` 无媒体。"""
    (tmp_path / "video.html").write_text(
        '<html><head><title>本地视频</title></head><body><video src="/clip.mp4"></video></body></html>',
        encoding="utf-8",
    )
    (tmp_path / "empty.html").write_text("<html><body>没有视频</body></html>", encoding="utf-8")
    (tmp_path / "clip.mp4").write_bytes(b"\x00\x00\x00\x18ftypisom" + bytes(64))
    handler = partial(http.server.SimpleHTTPRequestHandler, directory=str(tmp_path))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _obj(value: object) -> dict[str, object]:
    """提取字符串键字典，非字典时返回空字典。"""
    return as_dict(value) or {}


def fake_qjs(tmp_path: Path) -> str:
    """返回可用的 QuickJS-NG 路径；未提供环境变量时在临时目录生成自检桩脚本。"""
    env_qjs = os.environ.get("SOLEN_RUNTIME_QUICKJS")
    if env_qjs and Path(env_qjs).is_file():
        return env_qjs
    for candidate in (
        Path(__file__).resolve().parent.parent.parent / "solen/third_party/runtime/dist/qjs",
        Path(__file__).resolve().parent.parent.parent / "hs-dlx/third_party/runtime/dist/qjs",
    ):
        if candidate.is_file():
            return str(candidate)
    stub = tmp_path / "qjs"
    stub.write_text(
        '#!/bin/sh\n[ "$1" = --help ] && echo "QuickJS-ng version 0.18.0" || echo 42\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return str(stub)


def run_session(
    requests: list[Mapping[str, object]],
    tmp_path: Path,
    *,
    settings: Mapping[str, object] | None = None,
    data_dir: Path | None = None,
) -> list[dict[str, object]]:
    """发送 `hello` 与 `requests`，返回除 `hello` 响应外的全部输出行（含 `stage` 与 `progress`）。"""
    actual_data = data_dir or (tmp_path / "data")
    actual_data.mkdir(parents=True, exist_ok=True)
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    hello: dict[str, object] = {
        "id": 0,
        "op": "hello",
        "protocol": 1,
        "runtimes": {"python": sys.executable, "quickjs": fake_qjs(tmp_path)},
        "data_dir": str(actual_data),
        "cache_dir": str(cache_dir),
        "settings": dict(settings or {}),
    }
    all_lines = "".join(json.dumps(item) + "\n" for item in [hello, *requests])
    replies = io.StringIO()
    ytdlp_plugin.plugin.serve_streams(io.StringIO(all_lines), replies, exit_on_abort=False)
    parsed = [json.loads(line) for line in replies.getvalue().splitlines()]
    assert parsed[0]["id"] == 0
    assert "ok" in parsed[0], parsed[0]
    return parsed[1:]


def run_replies(
    requests: list[Mapping[str, object]],
    tmp_path: Path,
    *,
    settings: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    """同 `run_session`，过滤掉中间 `stage` / `progress` 通知，只留最终响应。"""
    return [
        line
        for line in run_session(requests, tmp_path, settings=settings)
        if "stage" not in line and "progress" not in line
    ]


def test_example_plugin_serves_resolve_redirect_list_claim_options_and_download(
    site: str,
    tmp_path: Path,
) -> None:
    hello = {
        "id": 0,
        "op": "hello",
        "protocol": 1,
        "runtimes": {"python": sys.executable},
        "data_dir": str(tmp_path / "ex-data"),
        "cache_dir": str(tmp_path / "ex-cache"),
        "settings": {"line": "main"},
    }
    out_dir = tmp_path / "ex-dl"
    out_dir.mkdir()
    reqs: list[dict[str, object]] = [
        {"id": 1, "op": "claim", "url": "https://ask.example.test/allow/9"},
        {"id": 2, "op": "options", "key": "line"},
        {"id": 3, "op": "resolve", "url": "https://example.test/jump/1?to=https://cdn.example.test/a.m3u8"},
        {"id": 4, "op": "resolve", "url": "https://example.test/list/s1"},
        {
            "id": 5,
            "op": "download",
            "url": f"https://example.test/v/1?by=plugin&src={site}/clip.mp4",
            "format": {"id": "mp4-720"},
            "dir": str(out_dir),
            "name": "out.mp4",
        },
    ]
    buf_out = io.StringIO()
    raw_in = "".join(json.dumps(x) + "\n" for x in [hello, *reqs])
    example_plugin.plugin.serve_streams(io.StringIO(raw_in), buf_out, exit_on_abort=False)
    finals = [
        json.loads(line)
        for line in buf_out.getvalue().splitlines()
        if "stage" not in json.loads(line) and "progress" not in json.loads(line)
    ]
    assert finals[0]["ok"]["id"] == "example"
    assert finals[1]["ok"] == {"claim": "claim"}
    assert len(finals[2]["ok"]["options"]) == EXPECTED_LINE_OPTIONS
    assert finals[3]["ok"]["redirect"]["url"] == "https://cdn.example.test/a.m3u8"
    assert len(finals[4]["ok"]["entries"]) == EXPECTED_PLAYLIST_ENTRIES
    assert finals[5] == {"id": 5, "ok": {}}
    assert (out_dir / "out.mp4").is_file()


def test_hello_verifies_environment_and_isolates_yt_dlp_plugins(tmp_path: Path) -> None:
    data_dir = tmp_path / "plugin_data"
    custom_plugins = data_dir / "plugins"
    custom_plugins.mkdir(parents=True)
    replies = io.StringIO()
    hello = {
        "id": 0,
        "op": "hello",
        "protocol": 1,
        "runtimes": {"python": sys.executable, "quickjs": fake_qjs(tmp_path)},
        "data_dir": str(data_dir),
        "cache_dir": str(tmp_path / "cache"),
        "settings": {},
    }
    ytdlp_plugin.plugin.serve_streams(io.StringIO(json.dumps(hello) + "\n"), replies, exit_on_abort=False)
    [ack_env] = [json.loads(line) for line in replies.getvalue().splitlines()]
    ack = _obj(ack_env["ok"])
    assert ack["id"] == "yt-dlp"
    assert ack["version"] == "1.0.4"
    assert set(as_list(ack["ops"])) == {"resolve", "download", "claim", "options"}
    assert isinstance(ack.get("package_version"), str)

    yt_globals = importlib.import_module("yt_dlp.globals")
    assert yt_globals.plugin_dirs.value == [str(custom_plugins)]


def test_a_page_with_a_video_resolves_to_protocol_v1_media(site: str, tmp_path: Path) -> None:
    cookies = [
        {
            "domain": "127.0.0.1",
            "include_subdomains": False,
            "path": "/",
            "secure": False,
            "expires": None,
            "name": "session",
            "value": "abc",
        }
    ]
    req = {
        "id": SAMPLE_REQ_ID,
        "op": "resolve",
        "url": f"{site}/video.html",
        "proxy": "",
        "cookies": cookies,
        "site": "127.0.0.1",
        "expected_id": "video",
    }
    [reply] = run_replies([req], tmp_path)
    assert reply["id"] == SAMPLE_REQ_ID
    ok = _obj(reply["ok"])
    media = _obj(ok["media"])
    [fmt] = [_obj(item) for item in as_list(media["formats"])]
    assert fmt["url"] == f"{site}/clip.mp4"
    assert fmt["protocol"] == "http"
    assert fmt["download"] == "auto"
    assert fmt["cookie"] == "session=abc"


def test_a_page_without_a_video_is_unsupported_and_worker_stays_alive(site: str, tmp_path: Path) -> None:
    replies = run_replies(
        [
            {"id": 1, "op": "resolve", "url": f"{site}/empty.html", "proxy": "", "cookies": [], "expected_id": "x"},
            {"id": 2, "op": "resolve", "url": f"{site}/video.html", "proxy": "", "cookies": [], "expected_id": "x"},
        ],
        tmp_path,
    )
    assert [r["id"] for r in replies] == [1, 2]
    assert _obj(replies[0]["error"])["kind"] == "unsupported"
    assert "ok" in replies[1]


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:9/page.html",
        "http://jable.tv/videos/x/",
    ],
)
def test_unclaimed_url_without_expected_id_is_rejected_without_network(url: str, tmp_path: Path) -> None:
    [reply] = run_replies([{"id": 1, "op": "resolve", "url": url, "proxy": "", "cookies": []}], tmp_path)
    assert _obj(reply["error"])["kind"] == "unsupported"


def test_claim_and_drm_sites_work_without_network(tmp_path: Path) -> None:
    assert ytdlp_plugin.claim_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ") == "claim"
    assert ytdlp_plugin.claim_url("https://example.com/page.html") == "none"
    assert ytdlp_plugin.claim_url("https://jable.tv/videos/x/") == "none"
    assert ytdlp_plugin.claim_url("https://open.spotify.com/track/x") == "drm"

    replies = run_replies(
        [
            {"id": 1, "op": "claim", "url": "https://www.youtube.com/watch?v=dQw4w9WgXcQ"},
            {"id": 2, "op": "claim", "url": "https://open.spotify.com/track/x"},
            {"id": 3, "op": "claim", "url": "https://example.com/page.html"},
            {"id": 4, "op": "resolve", "url": "http://open.spotify.com/track/x", "proxy": "", "cookies": []},
        ],
        tmp_path,
    )
    assert replies[:3] == [
        {"id": 1, "ok": {"claim": "claim"}},
        {"id": 2, "ok": {"claim": "drm"}},
        {"id": 3, "ok": {"claim": "none"}},
    ]
    assert _obj(replies[3]["error"])["kind"] == "drm"


def test_unexpected_exception_becomes_other_and_worker_continues(site: str, tmp_path: Path) -> None:
    calls = 0
    real = ytdlp_plugin.on_resolve

    def flaky(ctx: solen_plugin.Context, req: Mapping[str, object]) -> Mapping[str, object]:
        nonlocal calls
        calls += 1
        if calls == 1:
            msg = "模拟站点结构变更"
            raise TypeError(msg)
        res: Mapping[str, object] = real(ctx, req)
        return res

    ytdlp_plugin.plugin.register("resolve", flaky)
    try:
        replies = run_replies(
            [
                {"id": 1, "op": "resolve", "url": f"{site}/video.html", "proxy": "", "cookies": [], "expected_id": "x"},
                {"id": 2, "op": "resolve", "url": f"{site}/video.html", "proxy": "", "cookies": [], "expected_id": "x"},
            ],
            tmp_path,
        )
    finally:
        ytdlp_plugin.plugin.register("resolve", real)
    err = _obj(replies[0]["error"])
    assert err["kind"] == "other"
    assert "TypeError" in str(err["message"])
    assert "ok" in replies[1]


def test_stage_and_browser_cookie_errors(site: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))

    page: dict[str, object] = {
        "id": 1,
        "op": "resolve",
        "url": f"{site}/video.html",
        "proxy": "",
        "cookies": [],
        "expected_id": "v",
    }
    stuck: dict[str, object] = {"id": 2, "op": "resolve", "url": YOUTUBE, "proxy": "", "cookies": []}
    lines = run_session([page, stuck], tmp_path, settings={"browser": "firefox"})
    assert [(line["id"], line.get("stage"), sorted(line)) for line in lines] == [
        (1, "resolving", ["id", "stage"]),
        (1, None, ["id", "ok"]),
        (2, "cookies", ["id", "stage"]),
        (2, None, ["error", "id"]),
    ]
    err = _obj(lines[3]["error"])
    assert (err["kind"], err["reason"]) == ("cookies", "missing")

    cookies_mod = importlib.import_module("yt_dlp.cookies")
    profiles: list[str | None] = []

    def keyless(_browser: str, profile: str | None, logger: Warns, **_options: object) -> object:
        profiles.append(profile)
        logger.warning("cannot decrypt v10 cookies: no key found", only_once=True)
        return cookies_mod.YoutubeDLCookieJar()

    monkeypatch.setattr(cookies_mod, "extract_cookies_from_browser", keyless)
    profile_dir = str(tmp_path / "Chrome" / "Profile 2")
    [reply] = run_replies([stuck], tmp_path, settings={"browser": f"chrome:{profile_dir}"})
    assert profiles == [profile_dir]
    err = _obj(reply["error"])
    assert err["kind"] == "cookies"
    assert err["reason"] == {"darwin": "keychain", "win32": "encrypted"}.get(sys.platform, "keyring")


def test_site_cookies_scoping_and_integer_expiry() -> None:
    cookies_mod = importlib.import_module("yt_dlp.cookies")
    jar = cookies_mod.YoutubeDLCookieJar()
    jar.load(
        io.StringIO(
            "# Netscape HTTP Cookie File\n"
            f".bilibili.com\tTRUE\t/\tTRUE\t{EXPIRES}\tSESSDATA\tabc\n"
            "api.bilibili.com\tFALSE\t/x/\tFALSE\t0\tbuvid\tdef\n"
            "notbilibili.com\tFALSE\t/\tFALSE\t0\tlookalike\tno\n"
        )
    )
    for cookie in jar:
        if cookie.name == "SESSDATA":
            cookie.expires = EXPIRES + 0.5
    handed = {item["name"]: item for item in ytdlp_plugin.site_cookies(jar, "bilibili.com")}
    assert sorted(handed) == ["SESSDATA", "buvid"]
    assert handed["SESSDATA"]["expires"] == EXPIRES
    assert isinstance(handed["SESSDATA"]["expires"], int)
    assert ytdlp_plugin.site_cookies(jar, "") == []


@pytest.mark.parametrize("on_the_video", [False, True])
def test_hls_extras_mark_download_by_plugin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, on_the_video: bool
) -> None:
    yt_dlp = importlib.import_module("yt_dlp")
    hls = {"url": "https://e.test/v.m3u8", "protocol": "m3u8_native", "ext": "mp4"}
    extracted: dict[str, object] = {
        "id": "x",
        "title": "t",
        "formats": [
            {**hls, "format_id": "keyed", "tbr": 1, "hls_aes": {"key": "0x" + "00" * 16}},
            {**hls, "format_id": "plain", "tbr": 2},
            {**hls, "format_id": "listed", "tbr": 3, "hls_media_playlist_data": "#EXTM3U\n"},
        ],
    }
    if on_the_video:
        extracted["extra_param_to_segment_url"] = "token=1"

    def extract_info(self: object, url: str, *, download: bool) -> object:
        assert url == YOUTUBE
        return yt_dlp.YoutubeDL.process_ie_result(self, dict(extracted), download=download)

    monkeypatch.setattr(yt_dlp.YoutubeDL, "extract_info", extract_info)
    [reply] = run_replies(
        [{"id": 1, "op": "resolve", "url": YOUTUBE, "proxy": "", "cookies": [], "expected_id": "x"}],
        tmp_path,
    )
    media = _obj(_obj(reply["ok"])["media"])
    formats = [_obj(item) for item in as_list(media["formats"])]
    marks = {str(fmt["id"]): str(fmt["download"]) for fmt in formats}
    assert marks == {
        "plain": "plugin" if on_the_video else "auto",
        "keyed": "plugin",
        "listed": "plugin",
    }


def test_download_saves_file_and_reports_progress_and_detects_changed_format(site: str, tmp_path: Path) -> None:
    [reply] = run_replies(
        [{"id": 1, "op": "resolve", "url": f"{site}/video.html", "proxy": "", "cookies": [], "expected_id": "v"}],
        tmp_path,
    )
    media = _obj(_obj(reply["ok"])["media"])
    [fmt] = [_obj(item) for item in as_list(media["formats"])]
    wanted = ytdlp_plugin.key_of(fmt)

    folder = tmp_path / "下载 100% $HOME"
    folder.mkdir()
    lines = run_session(
        [
            {
                "id": 2,
                "op": "download",
                "url": f"{site}/video.html",
                "format": wanted,
                "dir": str(folder),
                "name": "video.mp4",
                "proxy": "",
                "cookies": [],
            }
        ],
        tmp_path,
    )
    assert lines[-1] == {"id": 2, "ok": {}}
    assert any("progress" in line for line in lines)
    assert (folder / "video.mp4").read_bytes() == (tmp_path / "clip.mp4").read_bytes()

    [changed] = run_replies(
        [
            {
                "id": 3,
                "op": "download",
                "url": f"{site}/video.html",
                "format": {**wanted, "ext": "webm"},
                "dir": str(folder),
                "name": "other.mp4",
                "proxy": "",
                "cookies": [],
            }
        ],
        tmp_path,
    )
    assert _obj(changed["error"])["kind"] == "changed"
    assert not (folder / "other.mp4").exists()

    [missing_dir] = run_replies(
        [
            {
                "id": 4,
                "op": "download",
                "url": f"{site}/video.html",
                "format": wanted,
                "dir": str(tmp_path / "no-such-folder"),
                "name": "video.mp4",
                "proxy": "",
                "cookies": [],
            }
        ],
        tmp_path,
    )
    assert _obj(missing_dir["error"])["kind"] == "disk"

    assert ytdlp_plugin.key_of({"format_id": "1", "height": -1, "filesize": -1})["height"] is None
    assert ytdlp_plugin.key_of({"format_id": "1", "height": -1, "filesize": -1})["size"] is None


def test_unsafe_names_and_extensions_are_rejected(tmp_path: Path) -> None:
    assert ytdlp_plugin.safe_ext("mp4") == "mp4"
    for bad_ext in ("exe", "bat", "part", "json", "../x", "", None):
        assert ytdlp_plugin.safe_ext(bad_ext) is None
    for bad_name in ("$HOME.mp4", "~x.mp4", "a/b.mp4", ".."):
        [reply] = run_replies(
            [
                {
                    "id": 1,
                    "op": "download",
                    "url": "http://127.0.0.1:9/",
                    "format": {"id": "0"},
                    "dir": str(tmp_path),
                    "name": bad_name,
                }
            ],
            tmp_path,
        )
        assert "error" in reply


def answer_once(how: str) -> int:
    """监听一次性连接以模拟 RST、TLS 中断与非 TLS 响应。"""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve() -> None:
        with listener:
            connection, _ = listener.accept()
            connection.recv(4096)
            if how == "reset":
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            elif how == "plain":
                connection.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            connection.close()

    threading.Thread(target=serve, daemon=True).start()
    return int(listener.getsockname()[1])


def report_error(error: BaseException) -> BaseException:
    """模拟 yt-dlp `report_error` 将底层异常包装为 `DownloadError`。"""
    utils = importlib.import_module("yt_dlp.utils")
    try:
        raise error
    except (utils.YoutubeDLError, OSError) as caught:
        wrapped: BaseException = utils.DownloadError(str(caught), sys.exc_info())
    return wrapped


@pytest.mark.parametrize(
    ("scheme", "how", "kind"),
    [("http", "reset", "reset"), ("https", "close", "reset"), ("https", "plain", "network")],
)
def test_connection_cut_off_classification(scheme: str, how: str, kind: str) -> None:
    yt_dlp = importlib.import_module("yt_dlp")
    utils = importlib.import_module("yt_dlp.utils")
    port = answer_once(how)
    with yt_dlp.YoutubeDL({"quiet": True, "retries": 0, "proxy": ""}) as ydl:
        try:
            ydl.urlopen(f"{scheme}://127.0.0.1:{port}/")
        except utils.YoutubeDLError as error:
            refused = error
        else:
            pytest.fail("预期连接失败")
    assert ytdlp_plugin.classify(report_error(utils.ExtractorError("x", cause=refused)))[0] == kind


def test_error_classification_across_http_proxy_timeout_and_disk() -> None:
    networking = importlib.import_module("yt_dlp.networking")
    utils = importlib.import_module("yt_dlp.utils")
    requests_mod = importlib.import_module("requests")
    urllib3 = importlib.import_module("urllib3")

    connect = urllib3.exceptions.ConnectTimeoutError(None, "Connection timed out")
    timed_out = requests_mod.exceptions.ConnectTimeout(
        urllib3.exceptions.MaxRetryError(None, "https://blocked.example/", reason=connect)
    )
    err = utils.ExtractorError("x", cause=networking.exceptions.TransportError(cause=timed_out))
    assert ytdlp_plugin.classify(report_error(err)) == ("unreachable", "建立连接超时")

    over_proxy = utils.ExtractorError(
        "x",
        cause=networking.exceptions.TransportError(
            cause=RuntimeError("Failed to connect to a.com port 443 over proxy 127.0.0.1: Could not connect")
        ),
    )
    assert ytdlp_plugin.classify(report_error(over_proxy))[0] == "proxy"

    untrusted = networking.exceptions.CertificateVerifyError(cause=ssl.SSLCertVerificationError("bad"))
    assert ytdlp_plugin.classify(report_error(utils.ExtractorError("x", cause=untrusted)))[0] == "network"

    for status, expected in (
        (412, "blocked"),
        (403, "blocked"),
        (401, "login"),
        (404, "unavailable"),
        (429, "rate_limited"),
        (407, "proxy"),
        (503, "network"),
    ):
        resp = networking.Response(io.BytesIO(b""), "http://x/", {}, status=status)
        http_err = networking.exceptions.HTTPError(resp)
        wrapped = utils.ExtractorError(f"HTTP {status}", cause=http_err, expected=True)
        assert ytdlp_plugin.classify(report_error(wrapped))[0] == expected
        dl_expected = expected if status in {429, 407} else "network"
        assert ytdlp_plugin.classify(report_error(http_err), downloading=True)[0] == dl_expected

    full = OSError(28, "No space left on device")
    assert ytdlp_plugin.classify(report_error(full))[0] == "disk"


def test_browser_and_profile_options_enumerate_order_corrupt_and_denied(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
    monkeypatch.setenv("XDG_CONFIG_HOME", "")

    cr_root = ytdlp_plugin.browser_data_dirs("chromium")[0]
    for sub in ("Default", "Profile 1", "Profile 2", "Profile 9"):
        (cr_root / sub).mkdir(parents=True)
    (cr_root / "Local State").write_text(
        json.dumps(
            {
                "profile": {
                    "info_cache": {
                        "Default": {"name": "个人", "user_name": "a@example.com"},
                        "Profile 2": {"name": "工作", "user_name": ""},
                        "Profile 9": {"user_name": "c@example.com"},
                        "Profile 1": {"name": "旧的"},
                        "MissingDir": {"name": "不存在"},
                    },
                    "profiles_order": ["Profile 2", "Default", "Gone"],
                }
            }
        ),
        encoding="utf-8",
    )
    cr_profiles = ytdlp_plugin.chromium_profiles(cr_root)
    assert [(p.name, label, acc) for p, label, acc in cr_profiles] == [
        ("Profile 2", "工作", None),
        ("Default", "个人", "a@example.com"),
        ("Profile 1", "旧的", None),
        ("Profile 9", "Profile 9", "c@example.com"),
    ]

    ff_dir = ytdlp_plugin.browser_data_dirs("firefox")[0]
    ff_dir.mkdir(parents=True)
    ff_root = ff_dir.parent if ff_dir.name == "Profiles" else ff_dir
    rel_prof = ff_root / "Profiles/a.default"
    rel_prof.mkdir(parents=True, exist_ok=True)
    abs_prof = tmp_path / "ext_ff_work"
    abs_prof.mkdir()
    (ff_root / "profiles.ini").write_text(
        "[Install123]\nDefault=Profiles/a.default\n\n"
        "[Profile1]\nName=默认\nIsRelative=1\nPath=Profiles/a.default\n\n"
        f"[Profile0]\nName=外部\nIsRelative=0\nPath={abs_prof}\n\n"
        "[Profile2]\nName=已删\nIsRelative=1\nPath=Profiles/gone\n",
        encoding="utf-8",
    )
    ff_profiles = ytdlp_plugin.firefox_profiles(ff_dir)
    assert ff_profiles == [(rel_prof, "默认", None), (abs_prof, "外部", None)]

    viv_root = ytdlp_plugin.browser_data_dirs("vivaldi")[0]
    (viv_root / "Default").mkdir(parents=True)
    (viv_root / "Local State").write_text(
        json.dumps({"profile": {"info_cache": {"Default": {"name": "主资料", "user_name": "v@example.com"}}}}),
        encoding="utf-8",
    )
    if sys.platform != "win32":
        edge_root = ytdlp_plugin.browser_data_dirs("edge")[0]
        edge_root.mkdir(parents=True)
        (edge_root / "Local State").write_text("{corrupted-json", encoding="utf-8")

    replies = run_replies(
        [
            {"id": 1, "op": "options", "key": "browser"},
            {"id": 2, "op": "options", "key": "unknown"},
        ],
        tmp_path,
    )
    assert _obj(replies[1]["error"])["kind"] == "unsupported"
    opts = [_obj(item) for item in as_list(_obj(replies[0]["ok"])["options"])]
    by_val = {str(item["value"]): item for item in opts}
    assert by_val[""]["label"] == "不读取"
    assert by_val[""]["enabled"] is True
    assert by_val[f"vivaldi:{viv_root / 'Default'}"]["label"] == "Vivaldi（v@example.com）"
    assert by_val[f"chromium:{cr_root / 'Profile 2'}"]["label"] == "Chromium · 工作"
    assert by_val[f"chromium:{cr_root / 'Default'}"]["label"] == "Chromium · 个人 · a@example.com"
    assert by_val[f"firefox:{rel_prof}"]["label"] == "Firefox · 默认"
    if sys.platform != "win32":
        assert by_val["edge"]["enabled"] is False
        assert "无法读取 Edge 的用户资料" in str(by_val["edge"]["reason"])


@pytest.mark.skipif(sys.platform == "win32", reason="Unix 目录权限拒绝测试")
def test_browser_options_report_disabled_when_directory_access_denied(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", "")
    whale_root = ytdlp_plugin.browser_data_dirs("whale")[0]
    whale_root.mkdir(parents=True)
    whale_root.chmod(0o000)
    try:
        probe_err = ytdlp_plugin.browser_access_denied("whale")
        if probe_err is not None:
            [denied_reply] = run_replies([{"id": 3, "op": "options", "key": "browser"}], tmp_path)
            denied_list = [_obj(i) for i in as_list(_obj(denied_reply["ok"])["options"])]
            denied_opts = {str(item["value"]): item for item in denied_list}
            assert denied_opts["whale"]["enabled"] is False
            assert denied_opts["whale"]["reason"]
    finally:
        whale_root.chmod(0o755)


def test_request_cookies_use_memory_jar_and_skip_browser_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """宿主传入非空 cookies 时直接构造内存 YoutubeDLCookieJar，不触碰浏览器磁盘也不落盘。"""
    received_cookies: list[str] = []
    video_bytes = b"\x00\x00\x00\x18ftypisom" + bytes(64)

    class AuthHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            cookie_hdr = self.headers.get("Cookie", "")
            received_cookies.append(cookie_hdr)
            if "sid=ext-token" not in cookie_hdr:
                self.send_response(401)
                self.end_headers()
                return
            if self.path == "/video.html":
                body = b'<html><head><title>Auth</title></head><body><video src="/clip.mp4"></video></body></html>'
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/clip.mp4":
                self.send_response(200)
                self.send_header("Content-Type", "video/mp4")
                self.send_header("Content-Length", str(len(video_bytes)))
                self.end_headers()
                self.wfile.write(video_bytes)
                return
            self.send_response(404)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), AuthHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        # 指向无浏览器目录的 HOME，若误走 browser-cookies 回退会触发 cookies/missing 错误
        monkeypatch.setenv("HOME", str(tmp_path / "empty-home"))
        monkeypatch.setenv("APPDATA", str(tmp_path / "empty-home"))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "empty-home"))
        cookies = [
            {
                "domain": "127.0.0.1",
                "include_subdomains": False,
                "path": "/",
                "secure": False,
                "expires": None,
                "name": "sid",
                "value": "ext-token",
            }
        ]
        jar = ytdlp_plugin.build_memory_cookiejar(cookies)
        assert jar is not None
        assert getattr(jar, "filename", "sentinel") is None
        # 空域名、非法域名与清洗后为空的名称必须全部被过滤，绝不构造跨站 Cookie 或屏蔽回退
        assert (
            ytdlp_plugin.build_memory_cookiejar(
                [
                    {
                        "domain": "",
                        "include_subdomains": False,
                        "path": "/",
                        "secure": False,
                        "name": "sid",
                        "value": "x",
                    },
                    {
                        "domain": ".",
                        "include_subdomains": False,
                        "path": "/",
                        "secure": False,
                        "name": "sid",
                        "value": "x",
                    },
                    {"domain": "example.com", "include_subdomains": True, "path": "/", "name": "\r\n", "value": "x"},
                ]
            )
            is None
        )
        norm_jar = ytdlp_plugin.build_memory_cookiejar(
            [{"domain": "..example.com", "include_subdomains": True, "path": "/", "name": "sid", "value": "ok"}]
        )
        assert norm_jar is not None
        assert norm_jar.get_cookie_header("https://sub.example.com/v") == "sid=ok"

        lines = run_session(
            [
                {
                    "id": 1,
                    "op": "resolve",
                    "url": f"{base}/video.html",
                    "proxy": "",
                    "cookies": cookies,
                    "site": "127.0.0.1",
                    "expected_id": "auth",
                }
            ],
            tmp_path,
            settings={"browser": "firefox"},
        )
        assert all(line.get("stage") != "cookies" for line in lines)
        reply = lines[-1]
        assert "ok" in reply, reply
        media = _obj(_obj(reply["ok"])["media"])
        [fmt] = [_obj(item) for item in as_list(media["formats"])]
        assert fmt["cookie"] == "sid=ext-token"

        out_dir = tmp_path / "dl"
        out_dir.mkdir()
        dl_replies = run_replies(
            [
                {
                    "id": 2,
                    "op": "download",
                    "url": f"{base}/video.html",
                    "format": ytdlp_plugin.key_of(fmt),
                    "dir": str(out_dir),
                    "name": "auth.mp4",
                    "proxy": "",
                    "cookies": cookies,
                    "site": "127.0.0.1",
                }
            ],
            tmp_path,
            settings={"browser": "firefox"},
        )
        assert dl_replies == [{"id": 2, "ok": {}}]
        assert (out_dir / "auth.mp4").read_bytes() == video_bytes
        assert any("sid=ext-token" in hdr for hdr in received_cookies)
    finally:
        server.shutdown()
        server.server_close()


def test_dash_format_forwards_non_drm_manifest_url_with_scoped_cookies() -> None:
    jar = ytdlp_plugin.build_memory_cookiejar(
        [
            {
                "domain": "cdn.example.test",
                "include_subdomains": False,
                "path": "/",
                "secure": True,
                "expires": None,
                "name": "media_tok",
                "value": "m1",
            },
            {
                "domain": "mpd.example.test",
                "include_subdomains": False,
                "path": "/",
                "secure": True,
                "expires": None,
                "name": "mpd_tok",
                "value": "d2",
            },
            {
                "domain": "example.test",
                "include_subdomains": True,
                "path": "/",
                "secure": True,
                "expires": None,
                "name": "sub_secret",
                "value": "leaked_if_confused",
            },
        ]
    )
    assert jar is not None

    clean_dash = ytdlp_plugin.format_of(
        {
            "format_id": "v1080",
            "url": "https://cdn.example.test/seg/init.mp4",
            "manifest_url": "https://mpd.example.test/live/stream.mpd",
            "protocol": "http_dash_segments",
            "ext": "mp4",
            "vcodec": "avc1.640028",
            "acodec": "none",
            "height": 1080,
        },
        jar,
        video_extras={},
    )
    assert clean_dash["protocol"] == "dash"
    # 保持 download="plugin" 确保 0.7.x 老宿主零回归，新宿主按 manifest_url 自动接管
    assert clean_dash["download"] == "plugin"
    assert clean_dash["manifest_url"] == "https://mpd.example.test/live/stream.mpd"
    assert clean_dash["cookie"] == "media_tok=m1; sub_secret=leaked_if_confused"
    assert clean_dash["manifest_cookie"] == "mpd_tok=d2; sub_secret=leaked_if_confused"

    # DRM、impersonate（含空串表示任意指纹）、额外参数、非 DASH 协议、畸形/混淆 URL 均不透传 manifest_url
    for blocked in (
        {"has_drm": True, "manifest_url": "https://mpd.example.test/drm.mpd"},
        {"has_drm": "maybe", "manifest_url": "https://mpd.example.test/maybe.mpd"},
        {"_has_drm": True, "manifest_url": "https://mpd.example.test/internal-drm.mpd"},
        {"impersonate": "chrome", "manifest_url": "https://mpd.example.test/imp.mpd"},
        {"impersonate": "", "manifest_url": "https://mpd.example.test/imp-any.mpd"},
        {"extra_param_to_segment_url": "sig=1", "manifest_url": "https://mpd.example.test/extra.mpd"},
        {"protocol": "m3u8_native", "manifest_url": "https://mpd.example.test/hls.m3u8"},
        {"manifest_url": "data:application/dash+xml;base64,PG1wZC8+"},
        {"manifest_url": "https://evil.test\\@mpd.example.test/stream.mpd"},
        {"manifest_url": "https://[::1/a.mpd"},
        {"manifest_url": "https://"},
        {"manifest_url": "https://mpd.example.test\r\n/live/a.mpd"},
        {"manifest_url": "https://user:pass@mpd.example.test/live/a.mpd"},
    ):
        item = ytdlp_plugin.format_of(
            {
                "format_id": "v1",
                "url": "https://cdn.example.test/v.mp4",
                "protocol": "http_dash_segments",
                "ext": "mp4",
                **blocked,
            },
            jar,
            video_extras={},
        )
        assert item["manifest_url"] is None, f"should block {blocked}"
        assert item["manifest_cookie"] is None, f"should not leak cookie for {blocked}"
        if blocked.get("protocol", "http_dash_segments") == "http_dash_segments":
            assert item["download"] == "plugin"

    # 视频顶层 _has_drm 与 impersonate 同样阻断所有子格式的 manifest_url 透传
    seen = ytdlp_plugin.HlsExtrasSeen()
    for top_flags in ({"_has_drm": True}, {"impersonate": "chrome"}, {"impersonate": ""}):
        out = ytdlp_plugin.to_resolve_output(
            {
                "id": "vid-top",
                "title": "Top Blocked",
                "extractor_key": "Demo",
                **top_flags,
                "formats": [
                    {
                        "format_id": "137",
                        "url": "https://cdn.example.test/v.mp4",
                        "manifest_url": "https://mpd.example.test/live/stream.mpd",
                        "protocol": "http_dash_segments",
                        "ext": "mp4",
                    }
                ],
            },
            jar,
            [],
            seen,
            [],
        )
        fmt_out = out["media"]["formats"][0]
        assert fmt_out["manifest_url"] is None, f"top-level {top_flags} must block manifest_url"
        assert fmt_out["manifest_cookie"] is None
        assert fmt_out["download"] == "plugin"


def test_resolve_output_extracts_manual_and_original_auto_subtitles() -> None:
    jar = ytdlp_plugin.build_memory_cookiejar(
        [
            {
                "domain": "subs.example.test",
                "include_subdomains": False,
                "path": "/",
                "secure": True,
                "expires": None,
                "name": "sub_auth",
                "value": "s1",
            },
        ]
    )
    assert jar is not None
    seen = ytdlp_plugin.HlsExtrasSeen()
    out = ytdlp_plugin.to_resolve_output(
        {
            "id": "B1r1grQiLdk",
            "title": "Crash Course Linguistics #3",
            "extractor_key": "Youtube",
            "formats": [
                {
                    "format_id": "137",
                    "url": "https://cdn.example.test/v.mp4",
                    "protocol": "https",
                    "ext": "mp4",
                    "vcodec": "avc1.640028",
                    "acodec": "none",
                    "height": 1080,
                }
            ],
            "subtitles": {
                None: [{"ext": "srt", "url": "https://subs.example.test/none.srt"}],
                "-orig": [{"ext": "srt", "url": "https://subs.example.test/empty.srt"}],
                "live_chat": [{"ext": "json", "url": "https://subs.example.test/chat.json"}],
                "en": [
                    {"ext": "json3", "url": "https://subs.example.test/en.json3", "name": "English"},
                    {"ext": "vtt", "url": "https://subs.example.test/en.vtt", "name": "English"},
                    {
                        "ext": "srt",
                        "url": "https://subs.example.test/en.srt",
                        "name": "English",
                        "http_headers": {
                            "Referer": "https://www.youtube.com/",
                            " Cookie ": "leak=1",
                            "X-None": None,
                        },
                    },
                ],
                "EN": [
                    {"ext": "srt", "url": "https://subs.example.test/en-dup.srt", "name": "Duplicate"},
                ],
                "ja": [
                    {"ext": "ass", "url": "https://other.example.test/ja.ass", "name": "Japanese"},
                ],
                "bad": [
                    {"ext": "srt", "url": "file:///etc/passwd"},
                    {"ext": "vtt", "url": "https://subs.example.test/hls.m3u8"},
                    {"ext": "vtt", "protocol": "m3u8_native", "url": "https://subs.example.test/pl"},
                    {"ext": "vtt", "protocol": ["m3u8_native"], "url": "https://subs.example.test/bad-proto"},
                    {
                        "ext": "vtt",
                        "url": "https://subs.example.test/init.vtt",
                        "fragments": [{"path": "seg1.vtt"}],
                    },
                ],
            },
            "automatic_captions": {
                # 已有人工 en，自动 en-orig / en 应跳过
                "en": [
                    {
                        "ext": "vtt",
                        "protocol": "m3u8_native",
                        "url": "https://manifest.example.test/api/manifest/en",
                    }
                ],
                "en-orig": [
                    {"ext": "vtt", "url": "https://subs.example.test/en-orig.vtt", "name": "English (Original)"}
                ],
                # 带 tlang= / TLANG= 的机翻衍生轨应跳过
                "zh-Hans": [
                    {
                        "ext": "vtt",
                        "url": "https://subs.example.test/timedtext?v=1&lang=en&TLANG=zh-Hans",
                        "name": "Chinese (Simplified)",
                    }
                ],
                # 无人工同语种且非机翻的原始自动字幕保留，且 fr-orig 与 fr 去重为 1 条
                "fr-orig": [{"ext": "vtt", "url": "https://subs.example.test/fr.vtt", "name": "French (Original)"}],
                "fr": [{"ext": "vtt", "url": "https://subs.example.test/fr.vtt", "name": "French"}],
            },
        },
        jar,
        [],
        seen,
        [],
    )
    subs = out["media"]["subtitles"]
    assert [(s["language"], s["auto"], s["ext"]) for s in subs] == [
        ("en", False, "srt"),
        ("ja", False, "ass"),
        ("fr-orig", True, "vtt"),
    ]
    assert subs[0]["name"] == "English"
    assert subs[0]["headers"] == {"Referer": "https://www.youtube.com/"}
    assert subs[0]["cookie"] == "sub_auth=s1"
    assert subs[1]["cookie"] is None
    assert subs[2]["auto"] is True
