"""Telegram 协议第 3 版（`storage` + `claims`）契约单元测试。"""

from __future__ import annotations

import json
import os
import queue
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

from plugin_loader import load_plugin_module
from plugin_ui_preview import (
    validate_claims_resolve_url,
    validate_storage_list,
    validate_storage_resolve,
    validate_storage_roots,
)
from registry_pack import as_dict, as_list, validate_manifest_compat

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    import solen_plugin

tg_mod: Any = load_plugin_module("telegram", "main")

EXPECTED_PROTOCOL_V3 = 3
EXPECTED_UI_V2 = 2
EXPECTED_VIDEO_SIZE = 2048
EXPECTED_VIDEO_DURATION = 125
SHUTDOWN_REQ_ID = 9999


def _obj(value: object) -> dict[str, object]:
    return as_dict(value) or {}


def _items(value: object) -> list[dict[str, object]]:
    return [_obj(item) for item in as_list(value)]


class _FakeTdTransport:
    def __init__(self, handler: Callable[[dict[str, object]], dict[str, object]]) -> None:
        self._handler = handler
        self._inbox: queue.Queue[bytes | None] = queue.Queue()
        self._client_id = 1
        self._closed = False

    @property
    def version(self) -> str:
        return "1.8.72"

    def _put(self, payload: Mapping[str, object]) -> None:
        self._inbox.put(json.dumps(dict(payload), ensure_ascii=False).encode("utf-8"))

    def create_client_id(self) -> int:
        return self._client_id

    def send(self, _client_id: int, request: bytes) -> None:
        req = _obj(json.loads(request.decode("utf-8")))
        extra = req.get("@extra")
        rtype = str(req.get("@type") or "")
        if rtype == "getAuthorizationState":
            self._put({"@type": "authorizationStateReady", "@extra": extra})
            return
        if rtype == "setTdlibParameters":
            self._put({"@type": "ok", "@extra": extra})
            self._put(
                {
                    "@type": "updateAuthorizationState",
                    "authorization_state": {"@type": "authorizationStateReady"},
                }
            )
            self._put(
                {
                    "@type": "updateChatFolders",
                    "chat_folders": [{"@type": "chatFolderInfo", "id": 10, "name": {"text": {"text": "媒体收藏"}}}],
                    "main_chat_list_position": 0,
                }
            )
            return
        if rtype == "close":
            self._put({"@type": "ok", "@extra": extra})
            self._put(
                {
                    "@type": "updateAuthorizationState",
                    "authorization_state": {"@type": "authorizationStateClosed"},
                }
            )
            return
        reply = dict(self._handler(req))
        if extra is not None:
            reply["@extra"] = extra
        self._put(reply)

    def receive(self, timeout: float) -> bytes | None:
        if self._closed:
            return None
        try:
            return self._inbox.get(timeout=min(timeout, 0.2))
        except queue.Empty:
            return None

    def execute(self, _request: bytes) -> bytes | None:
        return b'{"@type":"ok"}'

    def close(self) -> None:
        self._closed = True
        self._inbox.put(None)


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
            assert msg is not None, "插件响应管道意外关闭"
            if msg.get("id") == target_id and ("ok" in msg or "error" in msg):
                return msg

    def close(self) -> None:
        if not self._req_w.closed:
            self._req_w.close()
        self._t_srv.join(timeout=3.0)
        self._t_rd.join(timeout=3.0)


def _sample_video_msg(chat_id: int, msg_id: int) -> dict[str, object]:
    return {
        "@type": "message",
        "id": msg_id,
        "chat_id": chat_id,
        "date": 1766534400,
        "can_be_saved": True,
        "content": {
            "@type": "messageVideo",
            "caption": {"@type": "formattedText", "text": "山野航拍"},
            "video": {
                "@type": "video",
                "duration": EXPECTED_VIDEO_DURATION,
                "width": 1920,
                "height": 1080,
                "file_name": "drone_4k.mp4",
                "mime_type": "video/mp4",
                "video": {
                    "@type": "file",
                    "id": 77,
                    "size": EXPECTED_VIDEO_SIZE,
                    "expected_size": EXPECTED_VIDEO_SIZE,
                    "remote": {"@type": "remoteFile", "unique_id": "uid-drone-77"},
                },
            },
        },
    }


FORUM_SG_ID = 2222333444
CHAN_ID = -1001234567890
FORUM_ID = -1002222333444
SAMPLE_MSG_ID = 1048576


def _handle_chat_and_group(rtype: str, req: dict[str, object]) -> dict[str, object] | None:
    if rtype == "getChat":
        if req.get("chat_id") == FORUM_ID:
            return {
                "@type": "chat",
                "id": FORUM_ID,
                "title": "极客话题群",
                "type": {"@type": "chatTypeSupergroup", "supergroup_id": FORUM_SG_ID, "is_channel": False},
            }
        return {
            "@type": "chat",
            "id": CHAN_ID,
            "title": "航拍精选",
            "type": {"@type": "chatTypeSupergroup", "supergroup_id": 1234567890, "is_channel": True},
        }
    if rtype == "getSupergroup":
        sg_id = req.get("supergroup_id")
        return {"@type": "supergroup", "id": sg_id, "is_forum": sg_id == FORUM_SG_ID}
    if rtype == "getForumTopics":
        return {
            "@type": "forumTopics",
            "topics": [
                {
                    "@type": "forumTopic",
                    "order": "1",
                    "info": {
                        "@type": "forumTopicInfo",
                        "chat_id": FORUM_ID,
                        "forum_topic_id": 500,
                        "name": "航拍原片",
                        "is_general": False,
                        "is_closed": False,
                        "is_hidden": False,
                    },
                }
            ],
            "next_offset_date": 0,
            "next_offset_message_id": 0,
            "next_offset_forum_topic_id": 0,
        }
    return None


def _make_td_handler() -> Callable[[dict[str, object]], dict[str, object]]:
    sample_msg = _sample_video_msg(CHAN_ID, SAMPLE_MSG_ID)
    static_replies: dict[str, dict[str, object]] = {
        "getMe": {"@type": "user", "id": 7001, "first_name": "Alice"},
        "getChats": {"@type": "chats", "chat_ids": [CHAN_ID, FORUM_ID]},
        "getChatHistory": {"@type": "messages", "messages": [sample_msg]},
        "searchChatMessages": {"@type": "foundChatMessages", "messages": [sample_msg], "next_from_message_id": 0},
        "getMessage": sample_msg,
        "getMessageLinkInfo": {"@type": "messageLinkInfo", "chat_id": CHAN_ID, "message": sample_msg},
        "searchPublicChat": {"@type": "chat", "id": CHAN_ID, "title": "航拍精选"},
    }

    def handler(req: dict[str, object]) -> dict[str, object]:
        rtype = str(req.get("@type") or "")
        if rtype in static_replies:
            return static_replies[rtype]
        chat_reply = _handle_chat_and_group(rtype, req)
        return chat_reply if chat_reply is not None else {"@type": "ok"}

    return handler


def test_telegram_v3_manifest_storage_and_claims(tmp_path: Path) -> None:
    manifest = _obj(json.loads(Path(tg_mod.MANIFEST_PATH).read_text(encoding="utf-8")))
    assert validate_manifest_compat(manifest) == (EXPECTED_PROTOCOL_V3, "0.7.12", EXPECTED_UI_V2, False)
    assert manifest["version"] == "0.2.0"
    assert _obj(manifest["provides"])["storage"] == {"version": 1, "accounts": True}

    td = _FakeTdTransport(_make_td_handler())
    app, _ = tg_mod.create_plugin(lambda: td)
    pipe = _PipeSession(app)
    data_dir = tmp_path / "data"
    cache_dir = tmp_path / "cache"
    data_dir.mkdir()
    cache_dir.mkdir()
    try:
        ack = pipe.call(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "ui_versions": [1, 2],
                "session": {"mode": "multiplex", "scope": "account", "role": "account", "account_id": "7001"},
                "runtimes": {"python": "python3"},
                "data_dir": str(data_dir),
                "cache_dir": str(cache_dir),
                "settings": {"api_id": "123456", "api_hash": "a" * 32},
                "proxy": "",
                "speed_limit": None,
            }
        )
        assert _obj(ack["ok"])["protocol"] == EXPECTED_PROTOCOL_V3

        # 1. storage.roots
        roots_ok = _obj(pipe.call({"id": 1, "op": "storage.roots", "account_id": "7001"})["ok"])
        validate_storage_roots(roots_ok)
        root_ids = [str(r["id"]) for r in _items(roots_ok["roots"])]
        assert "folder:main" in root_ids
        assert "folder:10" in root_ids
        assert "saved" in root_ids
        assert "chat:-1001234567890" in root_ids

        # 2. storage.list 论坛话题群先返回话题目录，再查频道媒体返回完整元数据
        topics_ok = _obj(
            pipe.call({"id": 2, "op": "storage.list", "account_id": "7001", "root": "chat:-1002222333444", "path": ""})[
                "ok"
            ]
        )
        validate_storage_list(topics_ok)
        topic_entries = _items(topics_ok["entries"])
        assert topic_entries[0]["dir"] is True
        assert topic_entries[0]["path"] == "chat:-1002222333444/topic:500"

        media_ok = _obj(
            pipe.call({"id": 3, "op": "storage.list", "account_id": "7001", "root": "chat:-1001234567890", "path": ""})[
                "ok"
            ]
        )
        validate_storage_list(media_ok)
        media_entries = _items(media_ok["entries"])
        assert len(media_entries) == 1
        assert media_entries[0]["name"] == "drone_4k.mp4"
        assert media_entries[0]["size"] == EXPECTED_VIDEO_SIZE
        assert media_entries[0]["duration"] == EXPECTED_VIDEO_DURATION
        assert media_entries[0]["resolution"] == "1080p"
        assert media_entries[0]["mime"] == "video/mp4"

        # 3. storage.resolve 返回内部稳定链接
        res_ok = _obj(
            pipe.call(
                {
                    "id": 4,
                    "op": "storage.resolve",
                    "account_id": "7001",
                    "root": "chat:-1001234567890",
                    "path": str(media_entries[0]["path"]),
                }
            )["ok"]
        )
        validate_storage_resolve(res_ok)
        assert str(res_ok["url"]).startswith("https://telegram.solen.invalid/")

        # 4. claims.resolve_url：频道返回 open.storage，单条消息返回 download
        chan_claim = _obj(
            pipe.call({"id": 5, "op": "claims.resolve_url", "account_id": "7001", "url": "https://t.me/drone_chan"})[
                "ok"
            ]
        )
        validate_claims_resolve_url(chan_claim)
        assert _obj(_obj(chan_claim["open"])["storage"])["root"] == "chat:-1001234567890"

        msg_claim = _obj(
            pipe.call(
                {
                    "id": 6,
                    "op": "claims.resolve_url",
                    "account_id": "7001",
                    "url": "https://t.me/c/1234567890/1",
                }
            )["ok"]
        )
        validate_claims_resolve_url(msg_claim)
        assert len(_items(msg_claim["download"])) == 1

        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()
        td.close()
