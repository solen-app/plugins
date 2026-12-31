"""通用视频目录标准 JSON / XML 双格式安全解析、一二级分类映射与多线路直链优选。

纯 Python 标准库实现：
- 根据响应体首非空字符自动识别 JSON（`{`）与 XML（`<`）；
- XML 解析采用 `xml.parsers.expat` 显式拒绝 `<!DOCTYPE` / `<!ENTITY` 与超深嵌套，防范 XXE 与实体膨胀攻击；
- 支持一二级分类（`type_id` / `type_pid` / `type_name`）语义映射与成人分类过滤；
- 清洗 HTML 简介、校验无凭据 `https://` 海报地址、提取豆瓣/IMDb/TMDB 标识与评分；
- 按 `$$$` / `#` / `$` 拆分多线路与分集，智能识别并优先排序 `.m3u8` / `.mp4` 媒体直链线路，自动剔除干扰网页播放线路。
"""

from __future__ import annotations

import html
import json
import math
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from xml.parsers import expat

import solen_plugin
from vod_http import is_public_poster_host, safe_urljoin, safe_urlsplit

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from solen_plugin import VideoCategoryKind, VideoLineFormat

MAX_BODY_BYTES = 10 * 1024 * 1024
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 80000
MIN_VALID_YEAR = 1888
MAX_VALID_YEAR = 2100
MAX_ID_BYTES = 220
MAX_TITLE_BYTES = 256
MAX_U32 = 4_294_967_295
MAX_CAT_ID_BYTES = 128
MAX_CAT_LABEL_BYTES = 64
MAX_KIND_BYTES = 64
MAX_META_BYTES = 64
MAX_RATING_BYTES = 24
MAX_BADGE_BYTES = 48
MAX_SUMMARY_BYTES = 4096
MAX_LINE_ID_BYTES = 128
MAX_LINE_NAME_BYTES = 128
MAX_EP_NAME_BYTES = 128
MAX_LINES_PER_WORK = 32
MAX_EPISODES_PER_LINE = 5000
MIN_POSITIVE_SCORE = 0.01
MIN_CREDIBLE_FALLBACK_SCORE = 3.6
MAX_RATING_SCORE = 100.0
MIN_TITLE_DOT_TRIM_LEN = 2
MAX_BARE_DIGIT_REMARK_LEN = 3
MIN_ASCII_JUNK_SLUG_LEN = 6
HLS_PRIORITY = 0
MP4_PRIORITY = 1
OTHER_PRIORITY = 2

_FORBIDDEN_XML_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)\b", re.IGNORECASE)
_HTML_PAGE_RE = re.compile(rb"^(?:<!--.*?-->\s*)*(?:<!\s*doctype\s+html\b|<html\b)", re.IGNORECASE | re.DOTALL)
_SCRIPT_STYLE_RE = re.compile(r"(?is)<(?:script|style)\b[^>]*>.*?</(?:script|style)>")
_BLOCK_TAG_RE = re.compile(r"(?i)<\s*(?:br\s*/?|/?(?:p|div|li|tr|h[1-6]|blockquote))\b[^>]*>")
_ANY_TAG_RE = re.compile(r"<[^>]+>")
_MULTI_SPACE_RE = re.compile(r"[ \t\f\v\u00a0\u3000]+")
_YEAR_RE = re.compile(r"\b((?:18|19|20|21)\d{2})\b")
_IMDB_RE = re.compile(r"\b(tt\d{5,10})\b", re.IGNORECASE)
_TOTAL_EPS_RE = re.compile(r"(?:全|共)\s*(\d{1,4})\s*[集话話期]")
_DIGITS_RE = re.compile(r"^\d+$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_VALID_HOST_RE = re.compile(r"^[a-z0-9._:-]+$")
_VOD_CLASS_SPLIT_RE = re.compile(r"[\s,，、/|;；]+")
_ENGLISH_KEY_NORM_RE = re.compile(r"[\s_/-]+")
_MEANINGFUL_TEXT_RE = re.compile(r"[A-Za-z\u4e00-\u9fff]")
_SERIES_BADGE_RE = re.compile(
    r"(?:(?:第|全|共|更新至?|连载至?|連載至?|至)\s*\d*\s*[集话話期]|\d+\s*[集话話期]|更新至|ep\.?\s*\d+)",
    re.IGNORECASE,
)

_DIRECT_VIDEO_EXTS: frozenset[str] = frozenset({".mp4", ".mkv", ".flv", ".webm", ".mov", ".m4v", ".ts"})
_HTML_PAGE_EXTS: frozenset[str] = frozenset({".html", ".htm", ".php", ".asp", ".aspx", ".jsp"})

_QUALITY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(?<![a-z0-9])4k(?![a-z0-9])|(?<!\d)2160p?(?!\d)|\buhd\b"), "4K"),
    (re.compile(r"(?i)(?<!\d)1080p?(?!\d)|\bfhd\b|蓝光|藍光|超清"), "1080P"),
    (re.compile(r"(?i)(?<!\d)720p?(?!\d)|\bhd\b|高清"), "720P"),
)

_ADULT_KEYWORDS: tuple[str, ...] = (
    "伦理",
    "倫理",
    "福利",
    "情色",
    "三级",
    "三級",
    "成人",
    "里番",
    "裏番",
    "色情",
    "午夜",
    "写真",
    "寫真",
    "无码",
    "無碼",
    "有码",
    "有碼",
    "中文字幕av",
    "女优",
    "女優",
    "麻豆",
    "adult",
    "erotic",
    "nsfw",
    "hentai",
    "jav",
    "18+",
)
_DOC_KEYWORDS: tuple[str, ...] = ("纪录", "紀錄", "纪实", "紀實", "探索", "历史片", "documentary", "doc")
_VARIETY_KEYWORDS: tuple[str, ...] = ("综艺", "綜藝", "真人秀", "晚会", "晚會", "脱口秀", "脫口秀", "访谈", "variety")
_ANIME_KEYWORDS: tuple[str, ...] = ("动漫", "動漫", "动画", "動畫", "番剧", "番劇", "国漫", "國漫", "日漫", "anime")
_SERIES_STRONG_KEYWORDS: tuple[str, ...] = (
    "连续剧",
    "連續劇",
    "电视剧",
    "電視劇",
    "剧集",
    "劇集",
    "短剧",
    "短劇",
    "国产剧",
    "國產劇",
    "大陆剧",
    "大陸劇",
    "内地剧",
    "內地劇",
    "港台剧",
    "港臺劇",
    "港剧",
    "港劇",
    "台剧",
    "臺劇",
    "台湾剧",
    "台灣劇",
    "日韩剧",
    "日韓劇",
    "日剧",
    "日劇",
    "韩剧",
    "韓劇",
    "欧美剧",
    "歐美劇",
    "美剧",
    "美劇",
    "英剧",
    "英劇",
    "泰剧",
    "泰劇",
    "海外剧",
    "海外劇",
    "网剧",
    "網劇",
    "series",
    "drama",
    "tv",
)
_SERIES_WEAK_KEYWORDS: tuple[str, ...] = (
    "国产",
    "國產",
    "港台",
    "港臺",
    "日韩",
    "日韓",
    "欧美",
    "歐美",
    "海外",
    "剧",
    "劇",
)
_MOVIE_KEYWORDS: tuple[str, ...] = (
    "电影",
    "電影",
    "影片",
    "动作",
    "動作",
    "喜剧",
    "喜劇",
    "爱情",
    "愛情",
    "科幻",
    "恐怖",
    "惊悚",
    "驚悚",
    "剧情",
    "劇情",
    "战争",
    "戰爭",
    "悬疑",
    "懸疑",
    "犯罪",
    "奇幻",
    "冒险",
    "冒險",
    "灾难",
    "災難",
    "武侠",
    "武俠",
    "古装",
    "古裝",
    "理论",
    "片",
    "movie",
    "film",
)

KIND_DISPLAY_LABELS: dict[VideoCategoryKind, str] = {
    "movie": "电影",
    "series": "剧集",
    "anime": "动漫",
    "variety": "综艺",
    "doc": "纪录片",
    "other": "影视",
}

SEMANTIC_CATEGORY_KINDS: dict[str, VideoCategoryKind] = {
    "movie": "movie",
    "series": "series",
    "anime": "anime",
    "doc": "doc",
    "variety": "variety",
    "other": "other",
}

_ENGLISH_KIND_ALIASES: dict[str, VideoCategoryKind] = {
    "movie": "movie",
    "movies": "movie",
    "film": "movie",
    "films": "movie",
    "series": "series",
    "tv": "series",
    "tvshow": "series",
    "tvseries": "series",
    "drama": "series",
    "dramas": "series",
    "episode": "series",
    "episodes": "series",
    "anime": "anime",
    "animation": "anime",
    "cartoon": "anime",
    "doc": "doc",
    "docs": "doc",
    "documentary": "doc",
    "variety": "variety",
    "varietyshow": "variety",
    "show": "variety",
    "other": "other",
    "others": "other",
    "unknown": "other",
    "none": "other",
    "null": "other",
    "na": "other",
}

_PLACEHOLDER_KIND_LABELS: frozenset[str] = frozenset(
    {"暂无", "暫無", "未知", "其他", "其它", "无", "無", "默认", "默認"}
)


@dataclass(frozen=True)
class RawCategory:
    """从 JSON 或 XML 中解析出的单条原始分类。"""

    id: str
    pid: str
    name: str
    kind: VideoCategoryKind
    is_adult: bool


@dataclass(frozen=True)
class ParsedEpisode:
    """单条线路中解析出的单集信息。"""

    name: str
    url: str
    stream_format: VideoLineFormat | None


@dataclass(frozen=True)
class ParsedLine:
    """单条播放线路及其已清洗分集列表。"""

    id: str
    name: str
    format: VideoLineFormat | None
    quality: str | None
    episodes: tuple[ParsedEpisode, ...]
    priority: int


@dataclass(frozen=True)
class RawWork:
    """单部影视作品的规范化内部表示。"""

    id: str
    title: str
    type_id: str
    type_name: str
    vod_class: str = ""
    year: int | None = None
    region: str | None = None
    language: str | None = None
    poster: str | None = None
    summary: str | None = None
    episodes_total: int | None = None
    rating: str | None = None
    update_badge: str | None = None
    douban_id: str | None = None
    imdb_id: str | None = None
    tmdb_id: str | None = None
    play_from: str = ""
    play_url: str = ""
    play_note: str = "$$$"
    xml_lines: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class CatalogPage:
    """标准 JSON / XML 视频目录响应的统一解析结果。"""

    categories: tuple[RawCategory, ...]
    works: tuple[RawWork, ...]
    page: int
    pagecount: int
    total: int | None
    limit: int | None
    site_name: str = ""
    has_list_field: bool = False
    has_class_field: bool = False
    is_xml: bool = False


@dataclass
class _XmlNode:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    text_parts: list[str] = field(default_factory=list)
    children: list[_XmlNode] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "".join(self.text_parts)


def truncate_utf8(text: str, max_bytes: int) -> str:
    """按 UTF-8 字节上限安全截断字符串，保证不截断多字节字符。"""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore").rstrip()


def clean_single_line(raw: object, max_bytes: int) -> str:
    """清洗为不含控制字符的单行文本并按字节上限截断。"""
    if raw is None or isinstance(raw, bool):
        return ""
    text = html.unescape(str(raw))
    text = _CTRL_RE.sub(" ", text)
    text = _MULTI_SPACE_RE.sub(" ", text).strip()
    if not text:
        return ""
    return truncate_utf8(solen_plugin.clean_str(text), max_bytes)


def clean_html_summary(raw: object) -> str | None:
    """清洗作品简介中的 HTML 标签与实体，输出规范多行纯文本。"""
    if raw is None or isinstance(raw, bool):
        return None
    text = str(raw).strip()
    if not text:
        return None
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _SCRIPT_STYLE_RE.sub("", text)
    text = _BLOCK_TAG_RE.sub("\n", text)
    text = _ANY_TAG_RE.sub("", text)
    text = html.unescape(text)
    cleaned_lines: list[str] = []
    for raw_line in text.split("\n"):
        no_ctrl = _CTRL_RE.sub(" ", raw_line)
        compact = _MULTI_SPACE_RE.sub(" ", no_ctrl).strip()
        if compact:
            cleaned_lines.append(compact)
    joined = "\n".join(cleaned_lines).strip()
    if not joined:
        return None
    return truncate_utf8(solen_plugin.clean_str(joined), MAX_SUMMARY_BYTES)


def is_adult_label(label: str) -> bool:
    """判断分类名或标签是否属于成人/伦理类内容。"""
    lowered = label.strip().lower()
    if not lowered:
        return False
    return any(kw in lowered for kw in _ADULT_KEYWORDS)


_KIND_STRONG_RULES: tuple[tuple[tuple[str, ...], VideoCategoryKind], ...] = (
    (_DOC_KEYWORDS, "doc"),
    (_VARIETY_KEYWORDS, "variety"),
    (_ANIME_KEYWORDS, "anime"),
    (_SERIES_STRONG_KEYWORDS, "series"),
    (_MOVIE_KEYWORDS, "movie"),
)


def _classify_strong(name: str) -> VideoCategoryKind | None:
    lowered = name.strip().lower()
    if not lowered:
        return None
    for keywords, kind in _KIND_STRONG_RULES:
        if any(kw in lowered for kw in keywords):
            return kind
    return None


def _classify_weak(name: str) -> VideoCategoryKind | None:
    lowered = name.strip().lower()
    if not lowered:
        return None
    if any(kw in lowered for kw in _SERIES_WEAK_KEYWORDS):
        return "series"
    return None


def classify_category_name(name: str) -> VideoCategoryKind | None:
    """根据单个分类名称关键词推断标准 `VideoCategoryKind`，无法明确匹配时返回 `None`。"""
    return _classify_strong(name) or _classify_weak(name)


def _infer_lineage_kind(lineage_names: Sequence[str]) -> VideoCategoryKind:
    for name in lineage_names:
        strong = _classify_strong(name)
        if strong is not None:
            return strong
    for name in lineage_names:
        weak = _classify_weak(name)
        if weak is not None:
            return weak
    return "other"


def _resolve_categories(raw_entries: Sequence[tuple[object, object, object]]) -> tuple[RawCategory, ...]:
    """将原始 `(type_id, type_pid, type_name)` 序列解析为带父子继承关系的标准分类。"""
    deduped: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    name_by_id: dict[str, str] = {}
    pid_by_id: dict[str, str] = {}
    for raw_id, raw_pid, raw_name in raw_entries:
        cid = clean_single_line(raw_id, MAX_CAT_ID_BYTES)
        cname = clean_single_line(raw_name, MAX_CAT_LABEL_BYTES)
        cpid = clean_single_line(raw_pid, MAX_CAT_ID_BYTES) or "0"
        if not cid or not cname or cid in seen:
            continue
        seen.add(cid)
        name_by_id[cid] = cname
        pid_by_id[cid] = cpid
        deduped.append((cid, cpid, cname))

    result: list[RawCategory] = []
    for cid, cpid, cname in deduped:
        lineage_names: list[str] = [cname]
        visited: set[str] = {cid}
        cursor = cpid
        while cursor and cursor != "0" and cursor not in visited:
            visited.add(cursor)
            ancestor_name = name_by_id.get(cursor, "")
            if not ancestor_name:
                break
            lineage_names.append(ancestor_name)
            cursor = pid_by_id.get(cursor, "0")

        adult = any(is_adult_label(name) for name in lineage_names)
        final_kind = _infer_lineage_kind(lineage_names)
        result.append(RawCategory(id=cid, pid=cpid, name=cname, kind=final_kind, is_adult=adult))
    return tuple(result)


def _is_valid_url_authority(parsed: urllib.parse.SplitResult) -> bool:
    host = (parsed.hostname or "").strip().lower().strip("[]")
    if not host or not _VALID_HOST_RE.fullmatch(host):
        return False
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        return False
    try:
        _ = parsed.port
    except ValueError:
        return False
    return True


def normalize_poster_url(raw_pic: object, *, base_url: str = "") -> str | None:
    """规范化海报 URL，放行无凭据的公网 `http://` 与 `https://` 地址，拦截私网、本机与非法主机。"""
    raw = clean_single_line(raw_pic, 1024)
    if not raw or any(ch.isspace() for ch in raw):
        return None
    if raw.startswith("//"):
        candidate = f"https:{raw}"
    elif raw.startswith(("https://", "http://")):
        candidate = raw
    elif base_url and raw.startswith("/"):
        joined = safe_urljoin(base_url, raw)
        if joined is None:
            return None
        candidate = joined
    else:
        return None

    parsed = safe_urlsplit(candidate)
    if parsed is None or parsed.scheme.lower() not in {"http", "https"} or not _is_valid_url_authority(parsed):
        return None
    if not is_public_poster_host(parsed.hostname or ""):
        return None
    return candidate


def _parse_int(raw: object) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, float) and math.isfinite(raw):
        return int(raw)
    text = str(raw).strip()
    if not text:
        return None
    if text.isascii() and text.isdigit():
        return int(text)
    return None


def _parse_year(raw: object) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    match = _YEAR_RE.search(str(raw))
    if match is None:
        return None
    val = int(match.group(1))
    return val if MIN_VALID_YEAR <= val <= MAX_VALID_YEAR else None


def _clean_work_title(raw: object) -> str:
    title = clean_single_line(raw, MAX_TITLE_BYTES)
    while len(title) >= MIN_TITLE_DOT_TRIM_LEN and title.endswith(".") and not title.endswith(".."):
        prev = title[-2]
        if prev.isascii() and prev.isalpha():
            break
        title = title[:-1].rstrip()
    return title


def _clean_remarks(raw: object) -> str | None:
    text = clean_single_line(raw, MAX_BADGE_BYTES)
    if not text:
        return None
    if _DIGITS_RE.fullmatch(text) and len(text) <= MAX_BARE_DIGIT_REMARK_LEN:
        return None
    return text


def _parse_rating(primary: object, fallback: object) -> str | None:
    for is_fallback, candidate in ((False, primary), (True, fallback)):
        text = clean_single_line(candidate, MAX_RATING_BYTES)
        if not text:
            continue
        try:
            score = float(text)
        except ValueError:
            continue
        if not math.isfinite(score) or score < MIN_POSITIVE_SCORE or score > MAX_RATING_SCORE:
            continue
        if is_fallback and (score < MIN_CREDIBLE_FALLBACK_SCORE or score in {9.0, 10.0}):
            continue
        formatted = f"{score:.1f}" if score == round(score, 1) else f"{score:.2f}".rstrip("0").rstrip(".")
        return clean_single_line(formatted, MAX_RATING_BYTES) or None
    return None


def _parse_episodes_total(raw_total: object, remarks: str) -> int | None:
    direct = _parse_int(raw_total)
    if direct is not None and 0 < direct <= MAX_U32:
        return direct
    if remarks:
        matched = _TOTAL_EPS_RE.search(remarks)
        if matched is not None:
            val = int(matched.group(1))
            if 0 < val <= MAX_U32:
                return val
    return None


def _parse_douban_id(raw: object) -> str | None:
    text = clean_single_line(raw, MAX_META_BYTES)
    if text and _DIGITS_RE.fullmatch(text) and int(text) > 0:
        return text
    return None


def _extract_imdb_id(*values: object) -> str | None:
    for val in values:
        if val is None or isinstance(val, bool):
            continue
        matched = _IMDB_RE.search(str(val))
        if matched is not None:
            return matched.group(1).lower()
    return None


def _normalize_media_url(raw_url: str) -> str | None:
    cleaned = html.unescape(raw_url).strip()
    if not cleaned or _CTRL_RE.search(cleaned) or any(ch.isspace() for ch in cleaned):
        return None
    parsed = safe_urlsplit(cleaned)
    if parsed is None or parsed.scheme.lower() not in {"http", "https"} or not _is_valid_url_authority(parsed):
        return None
    return cleaned


def detect_stream_format(url: str) -> VideoLineFormat | None:
    """识别单集 URL 的媒体直链格式（`m3u8` / `mp4`），网页播放页返回 `None`。"""
    parsed = safe_urlsplit(url)
    if parsed is None:
        return None
    path_lower = urllib.parse.unquote(parsed.path or "").lower()
    query_lower = urllib.parse.unquote(parsed.query or "").lower()
    if ".m3u8" in path_lower:
        return "m3u8"
    if any(path_lower.endswith(ext) for ext in _DIRECT_VIDEO_EXTS):
        return "mp4"
    if any(path_lower.endswith(ext) for ext in _HTML_PAGE_EXTS):
        return None
    if ".m3u8" in query_lower:
        return "m3u8"
    return "mp4" if any(ext in query_lower for ext in (".mp4", ".mkv", ".flv")) else None


def _infer_quality(line_name: str, episodes: Sequence[ParsedEpisode]) -> str | None:
    samples = [line_name, *(ep.name for ep in episodes[:3])]
    for text in samples:
        for pat, label in _QUALITY_PATTERNS:
            if pat.search(text):
                return label
    return None


def _parse_episode_list(raw_block: str) -> list[ParsedEpisode]:
    episodes: list[ParsedEpisode] = []
    for raw_entry in raw_block.split("#"):
        if len(episodes) >= MAX_EPISODES_PER_LINE:
            break
        entry = raw_entry.strip()
        if not entry:
            continue
        if "$" in entry:
            raw_title, raw_url = entry.split("$", 1)
            ep_name = clean_single_line(raw_title, MAX_EP_NAME_BYTES)
        else:
            raw_url = entry
            ep_name = ""
        url = _normalize_media_url(raw_url)
        if url is None:
            continue
        if not ep_name:
            ep_name = f"第{len(episodes) + 1}集" if "#" in raw_block else "正片"
        episodes.append(ParsedEpisode(name=ep_name, url=url, stream_format=detect_stream_format(url)))
    return episodes


def _summarize_line_format(episodes: Sequence[ParsedEpisode]) -> tuple[VideoLineFormat | None, int]:
    m3u8_count = sum(1 for ep in episodes if ep.stream_format == "m3u8")
    mp4_count = sum(1 for ep in episodes if ep.stream_format == "mp4")
    if m3u8_count > 0 and m3u8_count >= mp4_count:
        return "m3u8", HLS_PRIORITY
    if mp4_count > 0:
        return "mp4", MP4_PRIORITY
    return None, OTHER_PRIORITY


def parse_play_lines(work: RawWork) -> list[ParsedLine]:
    """拆分并清洗播放线路与分集，自动优选 `.m3u8`/`.mp4` 直链并过滤网页干扰线路。"""
    raw_pairs: list[tuple[str, str]] = []
    if work.xml_lines:
        raw_pairs.extend(work.xml_lines)
    elif work.play_url.strip():
        sep = work.play_note.strip() or "$$$"
        url_groups = work.play_url.split(sep)
        from_groups = work.play_from.split(sep) if work.play_from.strip() else []
        for idx, block in enumerate(url_groups):
            raw_name = from_groups[idx] if idx < len(from_groups) else f"线路{idx + 1}"
            raw_pairs.append((raw_name, block))

    parsed_lines: list[tuple[int, ParsedLine]] = []
    seen_line_ids: set[str] = set()
    for orig_idx, (raw_name, raw_block) in enumerate(raw_pairs[:MAX_LINES_PER_WORK]):
        episodes = _parse_episode_list(raw_block)
        if not episodes:
            continue
        line_fmt, priority = _summarize_line_format(episodes)
        # 若同线路内混杂直链与网页项，仅保留直链分集
        if line_fmt is not None:
            direct_eps = [ep for ep in episodes if ep.stream_format is not None]
            if direct_eps:
                episodes = direct_eps
        base_name = clean_single_line(raw_name, MAX_LINE_NAME_BYTES) or f"线路{orig_idx + 1}"
        base_id = clean_single_line(raw_name, MAX_LINE_ID_BYTES) or f"line-{orig_idx + 1}"
        line_id = base_id
        suffix = orig_idx + 1
        while line_id in seen_line_ids:
            line_id = f"{truncate_utf8(base_id, 112)}-{suffix}"
            suffix += 1
        seen_line_ids.add(line_id)
        parsed_lines.append(
            (
                orig_idx,
                ParsedLine(
                    id=line_id,
                    name=base_name,
                    format=line_fmt,
                    quality=_infer_quality(base_name, episodes),
                    episodes=tuple(episodes),
                    priority=priority,
                ),
            )
        )

    has_direct = any(line.priority in {HLS_PRIORITY, MP4_PRIORITY} for _, line in parsed_lines)
    if has_direct:
        parsed_lines = [(idx, line) for idx, line in parsed_lines if line.priority in {HLS_PRIORITY, MP4_PRIORITY}]

    parsed_lines.sort(key=lambda item: (item[1].priority, -len(item[1].episodes), item[0]))
    return [line for _, line in parsed_lines]


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    if ":" in tag:
        return tag.rsplit(":", 1)[1].lower()
    return tag.lower()


def reject_unsafe_xml(raw_xml: bytes) -> None:
    """在交给 Expat 前拒绝超大体积与含 `<!DOCTYPE` / `<!ENTITY` 的 XML 载荷。"""
    if len(raw_xml) > MAX_BODY_BYTES:
        solen_plugin.fail("other", f"XML 响应超出体积上限（{MAX_BODY_BYTES} 字节）")
    if _FORBIDDEN_XML_RE.search(raw_xml):
        solen_plugin.fail("other", "拒绝解析包含 DOCTYPE 或实体声明的不安全 XML 响应")


class _SafeTreeBuilder:
    def __init__(self) -> None:
        self.stack: list[_XmlNode] = []
        self.root: list[_XmlNode] = []
        self.element_count = 0

    def forbid_dtd(self, *_args: object) -> None:
        solen_plugin.fail("other", "拒绝解析包含 DOCTYPE 或实体声明的不安全 XML 响应")

    def start(self, name: str, attrs: dict[str, str]) -> None:
        self.element_count += 1
        if self.element_count > MAX_XML_ELEMENTS:
            solen_plugin.fail("other", f"XML 节点数超出安全上限（{MAX_XML_ELEMENTS}）")
        if len(self.stack) >= MAX_XML_DEPTH:
            solen_plugin.fail("other", f"XML 嵌套深度超出安全上限（{MAX_XML_DEPTH}）")
        node = _XmlNode(tag=_local_name(name), attrs={_local_name(k): v for k, v in attrs.items()})
        if self.stack:
            self.stack[-1].children.append(node)
        else:
            self.root.append(node)
        self.stack.append(node)

    def end(self, _name: str) -> None:
        if self.stack:
            self.stack.pop()

    def data(self, chunk: str) -> None:
        if self.stack:
            self.stack[-1].text_parts.append(chunk)


def _parse_xml_tree(raw_xml: bytes) -> _XmlNode:
    reject_unsafe_xml(raw_xml)
    builder = _SafeTreeBuilder()
    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartDoctypeDeclHandler = builder.forbid_dtd
    parser.EntityDeclHandler = builder.forbid_dtd
    parser.UnparsedEntityDeclHandler = builder.forbid_dtd
    parser.NotationDeclHandler = builder.forbid_dtd
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.data
    is_final = True
    try:
        parser.Parse(raw_xml, is_final)
    except expat.ExpatError as err:
        solen_plugin.fail("other", f"接口返回了无法解析的 XML：{err}", cause=err)
    if not builder.root:
        solen_plugin.fail("other", "接口返回了空的 XML 响应")
    return builder.root[0]


def _first_child(node: _XmlNode, tag: str) -> _XmlNode | None:
    return next((child for child in node.children if child.tag == tag), None)


def _child_text(node: _XmlNode, *tags: str) -> str:
    for tag in tags:
        child = _first_child(node, tag)
        if child is not None and child.text.strip():
            return child.text.strip()
    return ""


def _parse_xml_video(node: _XmlNode, *, base_url: str) -> RawWork | None:
    vid = clean_single_line(_child_text(node, "id", "vod_id"), MAX_ID_BYTES)
    title = _clean_work_title(_child_text(node, "name", "vod_name"))
    if not vid or not title:
        return None
    type_id = clean_single_line(_child_text(node, "tid", "type_id"), MAX_CAT_ID_BYTES)
    type_name = clean_single_line(_child_text(node, "type", "type_name"), MAX_KIND_BYTES)
    vod_class = clean_single_line(_child_text(node, "vod_class"), MAX_KIND_BYTES)
    remarks = _clean_remarks(_child_text(node, "note", "vod_remarks"))
    dl_node = _first_child(node, "dl")
    xml_lines: list[tuple[str, str]] = []
    if dl_node is not None:
        for dd in dl_node.children:
            if dd.tag == "dd":
                flag = dd.attrs.get("flag") or dd.attrs.get("name") or ""
                if dd.text.strip():
                    xml_lines.append((flag, dd.text.strip()))
    raw_des = _child_text(node, "des", "vod_content", "vod_blurb")
    return RawWork(
        id=vid,
        title=title,
        type_id=type_id,
        type_name=type_name,
        vod_class=vod_class,
        year=_parse_year(_child_text(node, "year", "vod_year")),
        region=clean_single_line(_child_text(node, "area", "vod_area"), MAX_META_BYTES) or None,
        language=clean_single_line(_child_text(node, "lang", "vod_lang"), MAX_META_BYTES) or None,
        poster=normalize_poster_url(_child_text(node, "pic", "vod_pic"), base_url=base_url),
        summary=clean_html_summary(raw_des),
        episodes_total=_parse_episodes_total(_child_text(node, "total", "vod_total"), remarks or ""),
        rating=_parse_rating(_child_text(node, "douban_score", "vod_douban_score"), _child_text(node, "score")),
        update_badge=remarks,
        douban_id=_parse_douban_id(_child_text(node, "douban_id", "vod_douban_id")),
        imdb_id=_extract_imdb_id(_child_text(node, "imdb", "vod_imdb"), raw_des),
        tmdb_id=_parse_douban_id(_child_text(node, "tmdb_id", "vod_tmdb_id")),
        xml_lines=tuple(xml_lines),
    )


def _parse_xml_catalog(raw_bytes: bytes, *, base_url: str) -> CatalogPage:
    root = _parse_xml_tree(raw_bytes)
    list_node = _first_child(root, "list") if root.tag != "list" else root
    class_node = _first_child(root, "class")
    if list_node is None and class_node is None:
        solen_plugin.fail("other", f"不是有效的视频目录 XML 响应（根节点 <{root.tag}> 缺少 <list> 与 <class>）")

    raw_cats = (
        [(ty.attrs.get("id", ""), ty.attrs.get("pid", "0"), ty.text) for ty in class_node.children if ty.tag == "ty"]
        if class_node is not None
        else []
    )

    works: list[RawWork] = []
    page = 1
    pagecount = 1
    total: int | None = None
    limit: int | None = None
    if list_node is not None:
        page = max(1, _parse_int(list_node.attrs.get("page")) or 1)
        pagecount = max(0, _parse_int(list_node.attrs.get("pagecount")) or 0)
        total = _parse_int(list_node.attrs.get("recordcount") or list_node.attrs.get("total"))
        limit = _parse_int(list_node.attrs.get("pagesize") or list_node.attrs.get("limit"))
        if pagecount == 0 and total is not None and limit and limit > 0:
            pagecount = math.ceil(total / limit)
        for child in list_node.children:
            if child.tag == "video":
                work = _parse_xml_video(child, base_url=base_url)
                if work is not None:
                    works.append(work)

    site_name = clean_single_line(
        root.attrs.get("title") or _child_text(root, "title", "name", "site_name"),
        128,
    )
    return CatalogPage(
        categories=_resolve_categories(raw_cats),
        works=tuple(works),
        page=page,
        pagecount=pagecount,
        total=total,
        limit=limit,
        site_name=site_name,
        has_list_field=list_node is not None,
        has_class_field=class_node is not None,
        is_xml=True,
    )


def _as_mapping(value: object) -> Mapping[str, object] | None:
    return solen_plugin.as_mapping(value)


def _parse_json_work(item: Mapping[str, object], *, base_url: str) -> RawWork | None:
    vid = clean_single_line(item.get("vod_id") if "vod_id" in item else item.get("id"), MAX_ID_BYTES)
    title = _clean_work_title(item.get("vod_name") if "vod_name" in item else item.get("name"))
    if not vid or not title:
        return None
    type_id = clean_single_line(item.get("type_id") if "type_id" in item else item.get("tid"), MAX_CAT_ID_BYTES)
    type_name = clean_single_line(item.get("type_name") if "type_name" in item else item.get("type"), MAX_KIND_BYTES)
    vod_class = clean_single_line(item.get("vod_class"), MAX_KIND_BYTES)
    remarks = _clean_remarks(item.get("vod_remarks") or item.get("note"))
    raw_summary = item.get("vod_content") or item.get("vod_blurb") or item.get("des")
    return RawWork(
        id=vid,
        title=title,
        type_id=type_id,
        type_name=type_name,
        vod_class=vod_class,
        year=_parse_year(item.get("vod_year") or item.get("year")),
        region=clean_single_line(item.get("vod_area") or item.get("area"), MAX_META_BYTES) or None,
        language=clean_single_line(item.get("vod_lang") or item.get("lang"), MAX_META_BYTES) or None,
        poster=normalize_poster_url(item.get("vod_pic") or item.get("pic"), base_url=base_url),
        summary=clean_html_summary(raw_summary),
        episodes_total=_parse_episodes_total(item.get("vod_total") or item.get("total"), remarks or ""),
        rating=_parse_rating(item.get("vod_douban_score"), item.get("vod_score") or item.get("score")),
        update_badge=remarks,
        douban_id=_parse_douban_id(item.get("vod_douban_id")),
        imdb_id=_extract_imdb_id(
            item.get("vod_imdb"),
            item.get("vod_en"),
            item.get("vod_sub"),
            item.get("vod_tag"),
            item.get("vod_blurb"),
        ),
        tmdb_id=_parse_douban_id(item.get("vod_tmdb_id")),
        play_from=str(item.get("vod_play_from") or ""),
        play_url=str(item.get("vod_play_url") or ""),
        play_note=str(item.get("vod_play_note") or "$$$"),
    )


def _extract_json_categories(raw_classes: object) -> tuple[RawCategory, ...]:
    raw_entries: list[tuple[object, object, object]] = []
    for raw_cat in solen_plugin.as_list(raw_classes):
        cat = _as_mapping(raw_cat)
        if cat is None:
            continue
        cid = cat.get("type_id") if "type_id" in cat else cat.get("id")
        cpid = cat.get("type_pid") if "type_pid" in cat else cat.get("pid", "0")
        cname = cat.get("type_name") if "type_name" in cat else cat.get("name")
        raw_entries.append((cid, cpid, cname))
    return _resolve_categories(raw_entries)


def _parse_json_catalog(raw_bytes: bytes, *, base_url: str) -> CatalogPage:
    try:
        decoded = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as err:
        solen_plugin.fail("other", f"接口返回了无法解析的 JSON：{err}", cause=err)

    doc = _as_mapping(decoded)
    if doc is None:
        solen_plugin.fail("other", "视频目录 JSON 顶层须为对象")

    has_list_field = isinstance(doc.get("list"), list)
    has_class_field = isinstance(doc.get("class"), list)
    categories = _extract_json_categories(doc.get("class"))
    works: list[RawWork] = []
    for raw_item in solen_plugin.as_list(doc.get("list")):
        item = _as_mapping(raw_item)
        if item is not None:
            parsed_work = _parse_json_work(item, base_url=base_url)
            if parsed_work is not None:
                works.append(parsed_work)

    raw_code = _parse_int(doc.get("code"))
    if raw_code is not None and raw_code not in {1, 200} and not works and not categories:
        msg = clean_single_line(doc.get("msg"), 160) or f"接口返回错误码 {raw_code}"
        solen_plugin.fail("network", f"视频目录接口返回异常：{msg}")
    if not has_list_field and not has_class_field:
        solen_plugin.fail("other", "不是有效的视频目录 JSON 响应（缺少 list 与 class 字段）")

    page = max(1, _parse_int(doc.get("page")) or 1)
    total = _parse_int(doc.get("total"))
    limit = _parse_int(doc.get("limit"))
    pagecount = max(0, _parse_int(doc.get("pagecount")) or 0)
    if pagecount == 0 and total is not None and limit and limit > 0:
        pagecount = math.ceil(total / limit)

    site_name = clean_single_line(
        doc.get("site_name") or doc.get("name") or doc.get("title") or doc.get("server_name"),
        128,
    )
    return CatalogPage(
        categories=categories,
        works=tuple(works),
        page=page,
        pagecount=pagecount,
        total=total,
        limit=limit,
        site_name=site_name,
        has_list_field=has_list_field,
        has_class_field=has_class_field,
        is_xml=False,
    )


def parse_catalog_response(raw_bytes: bytes, *, base_url: str = "") -> CatalogPage:
    """自动识别响应体为 JSON 或 XML 并解析为统一 `CatalogPage` 结构。"""
    if len(raw_bytes) > MAX_BODY_BYTES:
        solen_plugin.fail("other", f"视频目录响应超出安全体积上限（{MAX_BODY_BYTES} 字节）")
    stripped = raw_bytes.lstrip(b"\xef\xbb\xbf \t\r\n")
    if not stripped:
        solen_plugin.fail("other", "视频目录接口返回了空响应")
    first = stripped[:1]
    if first == b"{":
        return _parse_json_catalog(stripped, base_url=base_url)
    if first == b"<":
        if _HTML_PAGE_RE.match(stripped[:4096]):
            solen_plugin.fail("other", "该片源返回了网页而非视频目录接口（站点可能已停服、跳转或触发访问防护）")
        return _parse_xml_catalog(stripped, base_url=base_url)
    return solen_plugin.fail("other", "视频目录接口返回的不是合法的 JSON 或 XML 响应")


def _build_identities(work: RawWork) -> dict[str, str]:
    pairs = (("tmdb", work.tmdb_id), ("douban", work.douban_id), ("imdb", work.imdb_id))
    return {key: val for key, val in pairs if val}


def _lookup_english_kind_alias(text: str) -> VideoCategoryKind | None:
    norm = _ENGLISH_KEY_NORM_RE.sub("", text.strip().lower())
    return _ENGLISH_KIND_ALIASES.get(norm) if norm else None


def _extract_readable_kind(
    raw: str,
    *,
    split_multi: bool = False,
    ignored_tokens: frozenset[str] = frozenset(),
) -> tuple[str | None, VideoCategoryKind | None]:
    """从原始分类名中提取干净的人类可读标签；若仅含裸英文枚举则返回其语义类供中文回退。"""
    cleaned = clean_single_line(raw, MAX_KIND_BYTES)
    if not cleaned:
        return None, None
    whole_alias = _lookup_english_kind_alias(cleaned)
    if whole_alias is not None:
        return None, whole_alias

    tokens = [part.strip() for part in _VOD_CLASS_SPLIT_RE.split(cleaned)] if split_multi else [cleaned]
    inferred_alias: VideoCategoryKind | None = None
    for token in tokens:
        if not token or not _MEANINGFUL_TEXT_RE.search(token):
            continue
        if token in _PLACEHOLDER_KIND_LABELS:
            continue
        if token.lower() in ignored_tokens:
            continue
        alias_kind = _lookup_english_kind_alias(token)
        if alias_kind is not None:
            if inferred_alias is None or (inferred_alias == "other" and alias_kind != "other"):
                inferred_alias = alias_kind
            continue
        # 过滤采集站 vod_class 中的纯 ASCII 账号名/乱码标识（如 "35wanghongtoutiao"、"vip01"）
        if token.isascii() and (
            any(ch.isdigit() for ch in token) or (" " not in token and len(token) >= MIN_ASCII_JUNK_SLUG_LEN)
        ):
            continue
        return clean_single_line(token, MAX_KIND_BYTES) or None, None
    return None, inferred_alias


def _is_episodic_work(work: RawWork) -> bool:
    if work.episodes_total is not None and work.episodes_total > 1:
        return True
    return bool(work.update_badge and _SERIES_BADGE_RE.search(work.update_badge))


def _resolve_work_kind_display(
    work: RawWork,
    cat: RawCategory | None,
    fallback_kind: VideoCategoryKind,
) -> str:
    """解析作品展示用 `kind`：优先 `vod_class` / `type_name`，缺失或裸英文时回退中文标签。"""
    region_tokens: frozenset[str] = (
        frozenset(
            part.strip().lower()
            for part in _VOD_CLASS_SPLIT_RE.split(work.region)
            if isinstance(part, str) and part.strip()
        )
        if work.region
        else frozenset()
    )
    candidates: tuple[tuple[str, bool, frozenset[str]], ...] = (
        (work.vod_class, True, region_tokens),
        (work.type_name, False, frozenset()),
        (cat.name if cat is not None else "", False, frozenset()),
    )
    alias_kind: VideoCategoryKind | None = None
    for raw_text, split_multi, ignored in candidates:
        readable, maybe_alias = _extract_readable_kind(raw_text, split_multi=split_multi, ignored_tokens=ignored)
        if readable is not None:
            return readable
        if maybe_alias is not None and (alias_kind is None or (alias_kind == "other" and maybe_alias != "other")):
            alias_kind = maybe_alias

    for candidate_kind in (cat.kind if cat is not None else None, alias_kind, fallback_kind):
        if candidate_kind is not None and candidate_kind != "other":
            return KIND_DISPLAY_LABELS[candidate_kind]
    return KIND_DISPLAY_LABELS["series"] if _is_episodic_work(work) else KIND_DISPLAY_LABELS["movie"]


def work_to_wire(
    work: RawWork,
    *,
    category_map: Mapping[str, RawCategory] | None = None,
    fallback_kind: VideoCategoryKind = "other",
) -> dict[str, object]:
    """将内部 `RawWork` 转换为严格对齐宿主 `VideoWork` 契约的字典。"""
    cat = category_map.get(work.type_id) if category_map and work.type_id else None
    kind_display = _resolve_work_kind_display(work, cat, fallback_kind)

    out: dict[str, object] = {
        "id": work.id,
        "title": work.title,
        "kind": kind_display,
    }
    optional_fields: tuple[tuple[str, object], ...] = (
        ("year", work.year),
        ("region", work.region),
        ("language", work.language),
        ("poster", work.poster),
        ("summary", work.summary),
        ("episodes_total", work.episodes_total),
        ("rating", work.rating),
        ("update_badge", work.update_badge),
    )
    out.update({key: val for key, val in optional_fields if val is not None and val != ""})

    identities = _build_identities(work)
    if identities:
        out["identities"] = identities
    return out


def as_semantic_kind(raw: str) -> VideoCategoryKind | None:
    """若输入为标准一级语义分类名（如 `movie` / `series`），返回对应 `VideoCategoryKind`。"""
    return SEMANTIC_CATEGORY_KINDS.get(raw.strip().lower())
