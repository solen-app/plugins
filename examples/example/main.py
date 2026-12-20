"""协议第 1 版最小完整示例插件。"""

from __future__ import annotations

import urllib.parse
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING

from solen_plugin import Context, Plugin, as_list, as_mapping, fail

if TYPE_CHECKING:
    from collections.abc import Mapping

MIN_PATH_PARTS = 2
HTTP_PARTIAL_CONTENT = 206

plugin = Plugin.from_manifest(Path(__file__).with_name("plugin.json"))


@plugin.on_hello
def hello(_ctx: Context) -> str | None:
    """启动自检。"""
    return None


@plugin.on("claim")
def claim(_ctx: Context, req: Mapping[str, object]) -> Mapping[str, object]:
    """不联网判断网址归属。"""
    url = str(req.get("url") or "")
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if host == "drm.example.test":
        return {"claim": "drm"}
    if host == "ask.example.test":
        return {"claim": "claim" if parsed.path.startswith("/allow/") else "none"}
    if (host == "example.test" or host.endswith(".example.test")) and parsed.path.startswith(
        ("/v/", "/live/", "/jump/", "/list/")
    ):
        return {"claim": "claim"}
    return {"claim": "none"}


@plugin.on("options")
def options(_ctx: Context, req: Mapping[str, object]) -> Mapping[str, object]:
    """返回动态设置项的可选项。"""
    key = str(req.get("key") or "")
    if key != "line":
        fail("unsupported", f"未知设置项：{key}")
    return {
        "options": [
            {"value": "main", "label": "主线路", "enabled": True, "reason": None},
            {"value": "backup", "label": "备用线路", "enabled": True, "reason": None},
        ]
    }


def _resolve_jump(query: dict[str, list[str]]) -> dict[str, object]:
    target = query.get("to", [""])[0]
    if not target:
        fail("unavailable", "缺少重定向目标地址")
    headers: dict[str, str] = {}
    for raw_header in query.get("header", []):
        if ":" in raw_header:
            h_name, h_val = raw_header.split(":", 1)
            headers[h_name.strip()] = h_val.strip()
    return {"redirect": {"url": target, "headers": headers}}


def _resolve_media(
    url: str,
    item_id: str,
    query: dict[str, list[str]],
    req: Mapping[str, object],
) -> dict[str, object]:
    if query.get("login") == ["1"]:
        has_session = any(
            (entry := as_mapping(c)) is not None and entry.get("name") == "sid" for c in as_list(req.get("cookies"))
        )
        if not has_session:
            fail("login", "需要登录后才能访问该视频")
    base = query.get("src", ["https://cdn.example.test/media.mp4"])[0]
    download_mode = "plugin" if query.get("by") == ["plugin"] else "auto"
    title = query.get("title", [f"示例视频 {item_id}"])[0]
    return {
        "media": {
            "id": item_id,
            "title": title,
            "page_url": url,
            "duration": 10.0,
            "formats": [
                {
                    "id": "mp4-720",
                    "url": base,
                    "protocol": "http",
                    "ext": "mp4",
                    "video": "avc1.4d401f",
                    "audio": "mp4a.40.2",
                    "width": 1280,
                    "height": 720,
                    "fps": 30.0,
                    "bitrate": 1500.0,
                    "download": download_mode,
                }
            ],
        }
    }


@plugin.on("resolve")
def resolve(ctx: Context, req: Mapping[str, object]) -> Mapping[str, object]:
    """解析单个媒体、直播流、播放列表或重定向目标。"""
    url = str(req.get("url") or "")
    parsed = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qs(parsed.query)
    parts = [seg for seg in parsed.path.split("/") if seg]
    if len(parts) < MIN_PATH_PARTS:
        fail("unsupported", f"不支持的路径：{parsed.path}")

    kind, item_id = parts[0], parts[1]
    ctx.stage("resolving")

    if kind == "jump":
        return _resolve_jump(query)
    if kind == "list":
        return {
            "entries": [
                {"url": "https://example.test/v/1", "id": "1", "title": "第一集", "duration": 30.0},
                {"url": "https://example.test/v/2", "id": "2", "title": "第二集", "duration": 45.0},
            ]
        }
    if kind == "live":
        src = query.get("src", ["https://cdn.example.test/live.m3u8"])[0]
        return {
            "media": {
                "id": item_id,
                "title": query.get("title", [f"示例直播 {item_id}"])[0],
                "live": "live",
                "formats": [
                    {
                        "id": "hls-720",
                        "url": src,
                        "protocol": "hls",
                        "ext": "mp4",
                        "video": "avc1.4d401f",
                        "audio": "mp4a.40.2",
                        "height": 720,
                        "bitrate": 2500.0,
                    }
                ],
            }
        }
    if kind not in ("v", "allow"):
        fail("unsupported", f"不支持的路径：{parsed.path}")
    return _resolve_media(url, item_id, query, req)


def _pick_format_url(resolved: Mapping[str, object], req: Mapping[str, object]) -> str:
    media = as_mapping(resolved.get("media"))
    if media is None:
        fail("other", "未能解析出媒体格式")
    wanted = as_mapping(req.get("format"))
    wanted_id = wanted.get("id") if wanted is not None else None
    chosen_url: str | None = None
    for raw_fmt in as_list(media.get("formats")):
        fmt = as_mapping(raw_fmt)
        if fmt is not None and fmt.get("id") == wanted_id:
            chosen_url = str(fmt.get("url") or "")
            break
    if not chosen_url:
        fail("changed", f"未找到格式 {wanted_id!r}")
    if not chosen_url.startswith(("http://", "https://")):
        fail("unsupported", f"不支持的协议：{chosen_url}")
    return chosen_url


@plugin.on("download")
def download(ctx: Context, req: Mapping[str, object]) -> Mapping[str, object]:
    """将 `by=plugin` 标记的示例格式经标准库下载到目标目录（支持 `.part` 续传）。"""
    chosen_url = _pick_format_url(resolve(ctx, req), req)
    out_dir = Path(str(req.get("dir") or "."))
    name = str(req.get("name") or "")
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        fail("other", f"非法输出文件名：{name!r}")
    target = out_dir / name
    part = out_dir / f"{name}.part"
    existing = part.stat().st_size if part.is_file() else 0

    headers: dict[str, str] = {"Range": f"bytes={existing}-"} if existing > 0 else {}
    http_req = urllib.request.Request(chosen_url, headers=headers)
    with urllib.request.urlopen(http_req, timeout=20) as resp:
        status = getattr(resp, "status", 200)
        mode = "ab" if status == HTTP_PARTIAL_CONTENT and existing > 0 else "wb"
        done = existing if mode == "ab" else 0
        raw_len = resp.headers.get("Content-Length")
        total = (done + int(raw_len)) if raw_len and raw_len.isdigit() else None
        with part.open(mode) as out_file:
            while True:
                chunk = resp.read(16384)
                if not chunk:
                    break
                out_file.write(chunk)
                done += len(chunk)
                ctx.progress(float(done), float(total) if total is not None else None)
    part.replace(target)
    return {}


if __name__ == "__main__":
    plugin.run()
