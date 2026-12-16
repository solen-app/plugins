"""Telegram 话题列表与头像数据的边界测试。"""

from __future__ import annotations

import base64
from typing import Any

import pytest
import solen_plugin

from plugin_loader import load_plugin_module

forum: Any = load_plugin_module("telegram", "telegram_forum")
CHAT_ID = -1000000000123
LAST_MESSAGE_ID = 8271 << 20


def _page() -> dict[str, object]:
    return {
        "topics": [
            {"info": {"chat_id": CHAT_ID, "forum_topic_id": 7, "name": "讨论"}, "order": "9"},
            {"info": {"chat_id": CHAT_ID, "forum_topic_id": 1, "name": "讨论", "is_general": True}, "order": "10"},
        ],
        "next_offset_date": 1234567890,
        "next_offset_message_id": LAST_MESSAGE_ID,
        "next_offset_forum_topic_id": 1,
    }


def test_distinct_topics_with_equal_titles_sort_numerically_without_changing_cursor() -> None:
    page = forum.parse_topic_page(_page(), CHAT_ID, None)
    assert [t.id for t in page.topics] == [1, 7]
    assert page.topics[0].is_general
    assert page.next_cursor == forum.Cursor(1234567890, LAST_MESSAGE_ID, 1)
    assert forum.parse_topic_page(_page(), CHAT_ID, page.next_cursor).next_cursor is None
    assert forum.parse_topic_page({**_page(), "topics": []}, CHAT_ID, None).next_cursor is None


def test_topic_page_rejects_wrong_chat_and_duplicate_identifiers() -> None:
    with pytest.raises(solen_plugin.PluginError, match="会话"):
        forum.parse_topic_page(_page(), CHAT_ID - 1, None)
    row = {"info": {"chat_id": CHAT_ID, "name": "讨论", "forum_topic_id": 9}, "order": "100"}
    with pytest.raises(solen_plugin.PluginError, match="重复"):
        forum.parse_topic_page({**_page(), "topics": [row, row]}, CHAT_ID, None)


@pytest.mark.parametrize("bad_offset", [-1, True, "1", None])
def test_topic_cursor_requires_valid_integer_offsets(bad_offset: object) -> None:
    with pytest.raises(solen_plugin.PluginError, match="偏移量"):
        forum.parse_topic_page({**_page(), "next_offset_date": bad_offset}, CHAT_ID, None)


def test_avatar_budget_is_measured_after_decoding() -> None:
    # Base64 中这两种长度占用的字符数相同，保留 JPEG 首尾标记以单独验证容量。
    start = b"\xff\xd8\xff"
    end = b"\xff\xd9"
    padding = bytes(64 * 1024 - len(start) - len(end))
    exact = base64.b64encode(start + padding + end).decode("ascii")
    over = base64.b64encode(start + padding + b"\0" + end).decode("ascii")
    assert len(exact) == len(over)
    assert forum.jpeg_data(exact, expected_size=64 * 1024) == exact
    assert forum.jpeg_data(over) is None


def test_avatar_cache_size_change_requires_refresh() -> None:
    raw = b"\xff\xd8\xff" + bytes(6000) + b"\xff\xd9"
    image = base64.b64encode(raw).decode("ascii")
    with pytest.raises(solen_plugin.PluginError, match="请刷新") as failure:
        forum.jpeg_data(image, expected_size=len(raw) + 1)
    assert failure.value.kind == "changed"


def test_avatar_rejects_other_formats_and_invalid_base64() -> None:
    assert forum.jpeg_data(base64.b64encode(b"<svg/>").decode("ascii")) is None
    assert forum.jpeg_data(base64.b64encode(b"\xff\xd8\xff").decode("ascii")) is None
    with pytest.raises(solen_plugin.PluginError, match="头像编码"):
        forum.jpeg_data("broken-base64!")
