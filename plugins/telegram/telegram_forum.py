"""按 TDLib 的会话与话题标识读取消息，限制传给宿主的头像大小。"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

import solen_plugin

if TYPE_CHECKING:
    from collections.abc import Mapping

_MAX_AVATAR_BYTES = 64 * 1024
_MAX_AVATAR_CHARS = 4 * ((_MAX_AVATAR_BYTES + 2) // 3)
_LOCAL_TIMEOUT = 1.0
_TOPIC_PAGE_SIZE = 20


class _Client(Protocol):
    def get_file_snapshot(self, file_id: int) -> dict[str, object] | None: ...

    def call(
        self, request: Mapping[str, object], *, ctx: solen_plugin.Context, timeout: float = ...
    ) -> dict[str, object]: ...


@dataclass(frozen=True)
class Topic:
    """话题编号仅在所属会话内唯一。"""

    id: int
    name: str
    is_general: bool
    is_closed: bool
    is_hidden: bool


@dataclass(frozen=True)
class Cursor:
    """getForumTopics 的三个偏移量必须一起使用。"""

    date: int
    message_id: int
    topic_id: int


@dataclass(frozen=True)
class Page:
    """每页条数由 TDLib 决定，不能根据条数判断是否还有下一页。"""

    topics: tuple[Topic, ...]
    next_cursor: Cursor | None


def _number(value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        solen_plugin.fail("other", "Telegram 返回的编号或偏移量无效，请刷新")
    return value


def _positive(value: object) -> int:
    result = _number(value)
    if not result:
        solen_plugin.fail("other", "Telegram 未返回有效编号，请刷新")
    return result


def _rows(result: Mapping[str, object], key: str) -> list[Mapping[str, object]]:
    if not isinstance(result.get(key), list):
        solen_plugin.fail("other", "Telegram 未返回列表，请刷新")
    rows: list[Mapping[str, object]] = []
    for value in solen_plugin.as_list(result[key]):
        # Messages 允许返回已删除消息的空占位。
        if value is None and key == "messages":
            continue
        row = solen_plugin.as_mapping(value)
        if row is None:
            solen_plugin.fail("other", "Telegram 列表数据无效，请刷新")
        rows.append(row)
    return rows


def _topic(item: Mapping[str, object], chat_id: int) -> Topic:
    info = solen_plugin.as_mapping(item.get("info"))
    if not info or info.get("chat_id") != chat_id:
        solen_plugin.fail("changed", "话题所属的会话与所选群组不一致，请刷新")
    topic_id = _positive(info.get("forum_topic_id"))
    name = info.get("name")
    if not isinstance(name, str) or not name.strip():
        solen_plugin.fail("other", "Telegram 未返回话题名称，请刷新")
    return Topic(
        topic_id,
        name,
        is_general=info.get("is_general") is True,
        is_closed=info.get("is_closed") is True,
        is_hidden=info.get("is_hidden") is True,
    )


def _order(item: Mapping[str, object]) -> int:
    # TDLib 的 int64 在 JSON 中以十进制字符串传输。
    value = item.get("order")
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        return int(value)
    return _number(value)


def topics(
    client: _Client,
    ctx: solen_plugin.Context,
    chat_id: int,
    cursor: Cursor | None = None,
    *,
    query: str = "",
) -> Page:
    """按指定会话获取一页话题，保留置顶顺序和 General 的实际编号。"""
    result = client.call(
        {
            "@type": "getForumTopics",
            "chat_id": chat_id,
            "query": query,
            "offset_date": cursor.date if cursor else 0,
            "offset_message_id": cursor.message_id if cursor else 0,
            "offset_forum_topic_id": cursor.topic_id if cursor else 0,
            "limit": _TOPIC_PAGE_SIZE,
        },
        ctx=ctx,
    )
    return parse_topic_page(result, chat_id, cursor)


def parse_topic_page(result: Mapping[str, object], chat_id: int, cursor: Cursor | None) -> Page:
    """校验话题所属的群组，服务端返回的下一页游标与显示顺序无关。"""
    rows = sorted(_rows(result, "topics"), key=_order, reverse=True)
    parsed = tuple(_topic(row, chat_id) for row in rows)
    if len({item.id for item in parsed}) != len(parsed):
        solen_plugin.fail("changed", "话题列表包含重复编号，请刷新")
    offset = Cursor(
        _number(result.get("next_offset_date")),
        _number(result.get("next_offset_message_id")),
        _number(result.get("next_offset_forum_topic_id")),
    )
    return Page(parsed, offset if parsed and offset.topic_id and offset != cursor else None)


def _check_message(message: Mapping[str, object], chat_id: int, topic_id: int | None) -> int:
    if message.get("chat_id") != chat_id or not chat_id:
        solen_plugin.fail("changed", "消息与所选会话不一致，请重新选择会话")
    if topic_id is not None:
        # General 也有明确的话题编号。缺少 topic_id 不能证明消息属于 General。
        topic = solen_plugin.as_mapping(message.get("topic_id"))
        if not topic or topic.get("@type") != "messageTopicForum" or _positive(topic.get("forum_topic_id")) != topic_id:
            solen_plugin.fail("changed", "无法确认消息属于所选话题，请重新选择话题")
    return _positive(message.get("id"))


@dataclass(frozen=True)
class Search:
    """topic_id 为 None 时在整个会话检索。"""

    chat_id: int
    topic_id: int | None
    page_size: int
    keyword: str
    filter_name: str


def messages(
    client: _Client,
    ctx: solen_plugin.Context,
    search: Search,
    from_message_id: int,
) -> tuple[list[dict[str, object]], int]:
    """搜索沿用服务端游标，历史记录以上页末条为锚点并排除重复消息。"""
    chat_id, topic_id = search.chat_id, search.topic_id
    request: dict[str, object] = {
        "chat_id": chat_id,
        "from_message_id": from_message_id,
        "offset": 0,
        "limit": search.page_size,
    }
    history = search.filter_name == "searchMessagesFilterEmpty" and not search.keyword
    if history:
        if topic_id is None:
            request.update({"@type": "getChatHistory", "only_local": False})
        else:
            request.update({"@type": "getForumTopicHistory", "forum_topic_id": _positive(topic_id)})
    else:
        request.update(
            {"@type": "searchChatMessages", "query": search.keyword, "filter": {"@type": search.filter_name}}
        )
        if topic_id is not None:
            request["topic_id"] = {"@type": "messageTopicForum", "forum_topic_id": _positive(topic_id)}
    result = client.call(request, ctx=ctx)
    selected: list[dict[str, object]] = []
    next_id = 0 if history else _number(result.get("next_from_message_id"))
    for message in _rows(result, "messages"):
        message_id = _check_message(message, chat_id, topic_id)
        if history:
            if message_id == from_message_id:
                continue
            next_id = message_id
        selected.append(dict(message))
    return selected, 0 if next_id == from_message_id else next_id


def jpeg_data(value: object, *, expected_size: int | None = None) -> str | None:
    """检查 Base64 编码、文件边界和大小，图像解码与尺寸校验由宿主负责。"""
    if not isinstance(value, str) or len(value) > _MAX_AVATAR_CHARS:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        solen_plugin.fail("other", "Telegram 头像编码无效，请刷新", cause=error)
    if expected_size is not None and len(raw) != expected_size:
        solen_plugin.fail("changed", "Telegram 头像缓存已变更，请刷新")
    if len(raw) > _MAX_AVATAR_BYTES or not raw.startswith(b"\xff\xd8\xff") or not raw.endswith(b"\xff\xd9"):
        return None
    return base64.b64encode(raw).decode("ascii")


@dataclass(frozen=True)
class PendingAvatar:
    """小图正在预取。再次展示时只检查本账号的 updateFile 快照。"""

    file_id: int


def _read_avatar(client: _Client, ctx: solen_plugin.Context, photo: Mapping[str, object]) -> str | None:
    file_id = _positive(photo.get("id"))
    size = _number(photo.get("size"))
    if size > _MAX_AVATAR_BYTES:
        return None
    # readFilePart 的 count=0 表示读取整个文件。只请求已知大小的完整缓存。
    if not size:
        solen_plugin.fail("changed", "无法确定 Telegram 头像大小，请刷新")
    result = client.call(
        {"@type": "readFilePart", "file_id": file_id, "offset": 0, "count": size},
        ctx=ctx,
        timeout=_LOCAL_TIMEOUT,
    )
    image = jpeg_data(result.get("data"), expected_size=size)
    if image is None:
        solen_plugin.fail("changed", "Telegram 头像缓存无效，请刷新")
    return image


@dataclass(frozen=True)
class SmallAvatar:
    """可见时使用的 160×160 JPEG 读取条件，不保存 TDLib 文件路径。"""

    file_id: int
    size: int
    complete: bool
    active: bool


def small_source(photo: Mapping[str, object]) -> SmallAvatar | None:
    """会话首屏只解析缓存元数据，无需发起下载。"""
    file_id = _positive(photo.get("id"))
    local = solen_plugin.as_mapping(photo.get("local"))
    if _number(photo.get("size")) > _MAX_AVATAR_BYTES:
        return None
    if not local:
        solen_plugin.fail("other", "Telegram 未返回头像缓存状态，请刷新")
    complete = local.get("is_downloading_completed") is True
    active = local.get("is_downloading_active") is True
    if not complete and _number(local.get("downloaded_size", 0)) >= _MAX_AVATAR_BYTES:
        return None
    if complete or active or local.get("can_be_downloaded") is True:
        return SmallAvatar(file_id, _number(photo.get("size")), complete, active)
    return None


def _small_photo(client: _Client, ctx: solen_plugin.Context, photo: SmallAvatar) -> str | PendingAvatar | None:
    if photo.complete:
        return _read_avatar(client, ctx, {"id": photo.file_id, "size": photo.size})
    return _pending_photo(client, ctx, PendingAvatar(photo.file_id), start=not photo.active)


def _pending_photo(
    client: _Client, ctx: solen_plugin.Context, pending: PendingAvatar, *, start: bool
) -> str | PendingAvatar | None:
    file_id = pending.file_id
    snapshot = client.get_file_snapshot(file_id)
    state = solen_plugin.as_mapping(snapshot.get("local")) if snapshot else None
    if snapshot and state and state.get("is_downloading_completed") is True:
        return _read_avatar(client, ctx, snapshot)
    if state and state.get("is_downloading_active") is True:
        return pending
    if not start:
        # getChat 中尚未下载的小图可以发起预取。只有预取后的停止事件才代表失败。
        if snapshot is None:
            return pending
        if state and state.get("is_downloading_active") is False and state.get("is_downloading_completed") is False:
            solen_plugin.fail("network", "Telegram 头像下载已停止，请刷新")
        solen_plugin.fail("other", "Telegram 头像下载状态不完整，请刷新")
    # 低优先级预取 160×160 小图，缓存命中时 downloadFile 也可直接返回完整文件。
    started = client.call(
        {
            "@type": "downloadFile",
            "file_id": file_id,
            "priority": 1,
            "offset": 0,
            "limit": _MAX_AVATAR_BYTES,
            "synchronous": False,
        },
        ctx=ctx,
        timeout=_LOCAL_TIMEOUT,
    )
    if started.get("id") != file_id:
        solen_plugin.fail("changed", "Telegram 头像文件已变更，请刷新")
    state = solen_plugin.as_mapping(started.get("local"))
    if state and state.get("is_downloading_completed") is True:
        return _read_avatar(client, ctx, started)
    return pending


def avatar(
    client: _Client, ctx: solen_plugin.Context, chat: Mapping[str, object] | PendingAvatar | SmallAvatar
) -> str | PendingAvatar | None:
    """会话对象可直接使用内嵌预览，可见行传入小图信息升级头像，后续请求仅检查下载状态。"""
    if isinstance(chat, SmallAvatar):
        return _small_photo(client, ctx, chat)
    if isinstance(chat, PendingAvatar):
        return _pending_photo(client, ctx, chat, start=False)
    photo = solen_plugin.as_mapping(chat.get("photo"))
    if not photo:
        return None
    mini = solen_plugin.as_mapping(photo.get("minithumbnail"))
    if mini and (image := jpeg_data(mini.get("data"))) is not None:
        return image
    small = solen_plugin.as_mapping(photo.get("small"))
    source = small_source(small) if small else None
    return _small_photo(client, ctx, source) if source else None
