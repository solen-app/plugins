"""Telegram 协议 2 插件离线单元与全双工协议级测试。"""

from __future__ import annotations

import base64
import itertools
import json
import os
import queue
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from plugin_loader import load_plugin_module
from registry_pack import as_dict, as_list

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    import solen_plugin

tg_mod: Any = load_plugin_module("telegram", "main")

EXPECTED_PROTOCOL_V2 = 2
EXPECTED_UI_V2 = 2
EXPECTED_REV_2 = 2
EXPECTED_REV_3 = 3
EXPECTED_REV_4 = 4
EXPECTED_SOCKS_PORT = 7897
MIN_CLOSE_WAIT_SECONDS = 0.06
PROTECTED_CHAT_ID = -1000000000999
SAVED_USER_ID = 7001
PAGE_TWO_SIZE = 7000
PAGE_TWO_DURATION = 80.0
DEFAULT_API_CREDS: dict[str, object] = {"api_id": "123456", "api_hash": "deadbeef0123456789"}


def _obj(value: object) -> dict[str, object]:
    return as_dict(value) or {}


def _items(value: object) -> list[dict[str, object]]:
    return [_obj(item) for item in as_list(value)]


@dataclass
class FakeTdTransport:
    """可编程的离线 TDLib JSON 传输桩，模拟 `solen_tdjson` 1.8.72 全双工异步行为。"""

    version: str = "1.8.72"
    initial_auth_state: dict[str, object] = field(
        default_factory=lambda: {"@type": "authorizationStateWaitPhoneNumber"}
    )
    handlers: dict[str, Callable[[FakeTdTransport, dict[str, object]], dict[str, object] | None]] = field(
        default_factory=dict
    )
    close_delay: float = 0.02
    created_clients: int = 0
    sent_requests: list[dict[str, object]] = field(default_factory=list)
    executed_requests: list[dict[str, object]] = field(default_factory=list)
    _inbox: queue.Queue[bytes] = field(default_factory=queue.Queue)
    _client_id: int = 0
    _params_ready: bool = False
    _pre_params_queue: list[tuple[int, dict[str, object]]] = field(default_factory=list)
    _auth_state_type: str = ""
    _saved_chat_ready: bool = False

    def create_client_id(self) -> int:
        """创建模拟客户端编号并推送初始 `WaitTdlibParameters` 事件。"""
        self.created_clients += 1
        self._client_id = self.created_clients
        self._params_ready = False
        self._saved_chat_ready = False
        self._pre_params_queue.clear()
        self._auth_state_type = ""
        self.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {"@type": "authorizationStateWaitTdlibParameters"},
            }
        )
        return self._client_id

    def push_event(self, payload: Mapping[str, object]) -> None:
        """向接收队列注入一条异步 TDLib 事件。"""
        wire = dict(payload)
        wire.setdefault("@client_id", self._client_id or 1)
        if wire.get("@type") == "updateAuthorizationState":
            auth = _obj(wire.get("authorization_state"))
            auth_type = str(auth.get("@type") or "")
            if auth_type:
                self._auth_state_type = auth_type
        self._inbox.put(json.dumps(wire, ensure_ascii=False).encode("utf-8"))

    def execute(self, request: bytes) -> bytes | None:
        """记录并返回同步 `td_execute` 调用结果。"""
        req = _obj(json.loads(request.decode("utf-8")))
        self.executed_requests.append(req)
        return json.dumps({"@type": "ok"}).encode("utf-8")

    def receive(self, timeout: float) -> bytes | None:
        """从事件队列读取下一条 JSON 字节消息。"""
        try:
            return self._inbox.get(timeout=timeout)
        except queue.Empty:
            return None

    def _flush_pre_params_queue(self) -> None:
        queued = list(self._pre_params_queue)
        self._pre_params_queue.clear()
        for q_cid, q_req in queued:
            self._dispatch_request(q_cid, q_req)

    def _local_response(self, req_type: str, req: dict[str, object]) -> dict[str, object] | None:
        if req_type == "getCurrentState" and req_type not in self.handlers:
            return {"@type": "updates", "updates": []}
        if (
            req_type == "createPrivateChat"
            and req_type not in self.handlers
            and req.get("user_id") == SAVED_USER_ID
            and req.get("force") is True
        ):
            self._saved_chat_ready = True
            return {
                "@type": "chat",
                "id": SAVED_USER_ID,
                "type": {"@type": "chatTypePrivate", "user_id": SAVED_USER_ID},
            }
        if (
            req_type in {"getMessage", "getChatHistory", "searchChatMessages"}
            and req.get("chat_id") == SAVED_USER_ID
            and not self._saved_chat_ready
        ):
            return {"@type": "error", "code": 400, "message": "Chat not found"}

        required_state = {
            "requestQrCodeAuthentication": "authorizationStateWaitPhoneNumber",
            "setAuthenticationPhoneNumber": "authorizationStateWaitPhoneNumber",
            "checkAuthenticationCode": "authorizationStateWaitCode",
            "resendAuthenticationCode": "authorizationStateWaitCode",
            "checkAuthenticationPassword": "authorizationStateWaitPassword",
        }.get(req_type)
        if required_state is not None and self._auth_state_type != required_state:
            return {"@type": "error", "code": 400, "message": f"Call to {req_type} unexpected"}
        return None

    def _emit_closed_async(self) -> None:
        def emit_closed() -> None:
            time.sleep(self.close_delay)
            self.push_event(
                {
                    "@type": "updateAuthorizationState",
                    "authorization_state": {"@type": "authorizationStateClosed"},
                }
            )

        threading.Thread(target=emit_closed, daemon=True).start()

    def _dispatch_request(self, client_id: int, req: dict[str, object]) -> None:
        req_type = str(req.get("@type") or "")
        extra = req.get("@extra")

        def reply(obj: Mapping[str, object]) -> None:
            wire = dict(obj)
            wire["@client_id"] = client_id
            if extra is not None:
                wire["@extra"] = extra
            self._inbox.put(json.dumps(wire, ensure_ascii=False).encode("utf-8"))

        local = self._local_response(req_type, req)
        if local is not None:
            reply(local)
            return

        custom = self.handlers.get(req_type)
        if custom is not None:
            result = custom(self, req)
            if result is not None:
                reply(result)
            return

        if req_type == "setTdlibParameters":
            self._params_ready = True
            reply({"@type": "ok"})
            self.push_event(
                {
                    "@type": "updateAuthorizationState",
                    "authorization_state": dict(self.initial_auth_state),
                }
            )
            self._flush_pre_params_queue()
            return
        if req_type in {"addProxy", "disableProxy", "loadChats", "cancelDownloadFile", "deleteFile"}:
            reply({"@type": "ok"})
            return
        if req_type in {"close", "logOut"}:
            if extra is not None:
                reply({"@type": "ok"})
            self._emit_closed_async()
            return
        reply({"@type": "error", "code": 400, "message": f"Unhandled fake request: {req_type}"})

    def send(self, client_id: int, request: bytes) -> None:
        """路由并响应异步 `td_send` 请求；还原真实 TDLib 行为，在 `setTdlibParameters` 前暂存代理请求不提前回包。"""
        req = _obj(json.loads(request.decode("utf-8")))
        self.sent_requests.append(req)
        req_type = str(req.get("@type") or "")
        if not self._params_ready and req_type in {"addProxy", "disableProxy"}:
            self._pre_params_queue.append((client_id, req))
            return
        self._dispatch_request(client_id, req)


class _LivePipe:
    """支持后台线程持续收发 JSON 行的双向文本通道，用于测试 `multiplex` 全双工交互。"""

    def __init__(self, app: solen_plugin.Plugin) -> None:
        self.extend_ids = itertools.count(500)
        self._in_r, self._in_w = os.pipe()
        self._out_r, self._out_w = os.pipe()
        self._req_reader = os.fdopen(self._in_r, "r", encoding="utf-8", buffering=1)
        self._req_writer = os.fdopen(self._in_w, "w", encoding="utf-8", buffering=1)
        self._rep_reader = os.fdopen(self._out_r, "r", encoding="utf-8", buffering=1)
        self._rep_writer = os.fdopen(self._out_w, "w", encoding="utf-8", buffering=1)
        self._messages: queue.Queue[dict[str, object] | None] = queue.Queue()
        self._server_thread = threading.Thread(
            target=self._run_server,
            args=(app,),
            daemon=True,
        )
        self._reader_thread = threading.Thread(target=self._read_replies, daemon=True)
        self._server_thread.start()
        self._reader_thread.start()

    def _run_server(self, app: solen_plugin.Plugin) -> None:
        try:
            app.serve_streams(self._req_reader, self._rep_writer, exit_on_abort=False)
        finally:
            self._rep_writer.close()
            self._req_reader.close()

    def _read_replies(self) -> None:
        try:
            for line in self._rep_reader:
                if line.strip():
                    self._messages.put(_obj(json.loads(line)))
        finally:
            self._messages.put(None)
            self._rep_reader.close()

    def send(self, payload: Mapping[str, object]) -> None:
        self._req_writer.write(json.dumps(dict(payload), ensure_ascii=True) + "\n")
        self._req_writer.flush()

    def recv(self, *, timeout: float = 5.0) -> dict[str, object]:
        item = self._messages.get(timeout=timeout)
        assert item is not None, "插件响应管道意外关闭"
        return item

    def recv_terminal(self, req_id: int, *, timeout: float = 5.0) -> tuple[dict[str, object], list[dict[str, object]]]:
        intermediates: list[dict[str, object]] = []
        deadline = time.monotonic() + timeout
        while True:
            rem = max(0.05, deadline - time.monotonic())
            msg = self.recv(timeout=rem)
            if msg.get("id") == req_id and ("ok" in msg or "error" in msg):
                return msg, intermediates
            intermediates.append(msg)

    def close(self) -> None:
        if not self._req_writer.closed:
            self._req_writer.close()
        self._server_thread.join(timeout=3.0)
        self._reader_thread.join(timeout=3.0)


@dataclass(frozen=True)
class _HelloOpts:
    role: str = "account"
    account_id: str | None = "7001"
    settings: Mapping[str, object] | None = None
    proxy: str = ""
    speed_limit: int | None = None


def _hello_frame(tmp_path: Path, opts: _HelloOpts | None = None) -> dict[str, object]:
    cfg = opts or _HelloOpts()
    data_dir = tmp_path / "data"
    cache_dir = tmp_path / "cache"
    data_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    return {
        "id": 0,
        "op": "hello",
        "protocol": 3,
        "ui_versions": [1, 2],
        "session": {
            "mode": "multiplex",
            "scope": "account",
            "role": cfg.role,
            "account_id": cfg.account_id,
        },
        "runtimes": {"python": "python3"},
        "data_dir": str(data_dir),
        "cache_dir": str(cache_dir),
        "settings": dict(cfg.settings if cfg.settings is not None else DEFAULT_API_CREDS),
        "proxy": cfg.proxy,
        "speed_limit": cfg.speed_limit,
    }


@dataclass(frozen=True)
class _VideoSpec:
    chat_id: int
    msg_id: int
    file_id: int
    unique_id: str = "uid-video-1"
    file_name: str = "demo_clip.mp4"
    size: int = 1024
    duration: int = 95
    can_be_saved: bool = True


def _video_message(spec: _VideoSpec) -> dict[str, object]:
    return {
        "@type": "message",
        "id": spec.msg_id,
        "chat_id": spec.chat_id,
        "can_be_saved": spec.can_be_saved,
        "content": {
            "@type": "messageVideo",
            "caption": {"@type": "formattedText", "text": "示例视频字幕"},
            "video": {
                "@type": "video",
                "duration": spec.duration,
                "width": 1920,
                "height": 1080,
                "file_name": spec.file_name,
                "mime_type": "video/mp4",
                "video": {
                    "@type": "file",
                    "id": spec.file_id,
                    "size": spec.size,
                    "expected_size": spec.size,
                    "local": {
                        "@type": "localFile",
                        "path": "",
                        "can_be_downloaded": True,
                        "is_downloading_active": False,
                        "is_downloading_completed": False,
                        "downloaded_prefix_size": 0,
                        "downloaded_size": 0,
                    },
                    "remote": {"@type": "remoteFile", "id": "rem-1", "unique_id": spec.unique_id},
                },
            },
        },
    }


def _open_pipe(
    fake: FakeTdTransport, tmp_path: Path, opts: _HelloOpts | None = None
) -> tuple[_LivePipe, dict[str, object]]:
    app: solen_plugin.Plugin
    app, svc = tg_mod.create_plugin(lambda: fake)

    def _legacy_browse(ctx: solen_plugin.Context, req: Mapping[str, object]) -> Mapping[str, object]:
        with svc.route(ctx, req):
            return _obj(svc.handle_browse(ctx, req))

    app.register("browse", _legacy_browse)
    pipe = _LivePipe(app)
    pipe.send(_hello_frame(tmp_path, opts))
    ack, _ = pipe.recv_terminal(0)
    return pipe, ack


def test_manifest_compliance_and_quick_slot_zero_lock(tmp_path: Path) -> None:
    manifest = _obj(json.loads(Path(tg_mod.MANIFEST_PATH).read_text(encoding="utf-8")))
    expected_v3 = 3
    assert manifest["protocol"] == expected_v3
    assert manifest["min_solen_version"] == "0.7.12"
    assert manifest["session"] == {"mode": "multiplex", "scope": "account"}
    assert _obj(manifest["ui"])["version"] == EXPECTED_UI_V2
    assert _obj(manifest["provides"])["storage"] == {"version": 1, "accounts": True}
    assert manifest["name"] == "Telegram"
    assert _obj(manifest["name_i18n"]) == {"zh-Hans": "Telegram", "zh-Hant": "Telegram", "en": "Telegram"}
    settings_by_key = {str(item["key"]): item for item in _items(manifest["settings"])}
    assert settings_by_key["api_id"]["default"] == ""
    assert settings_by_key["api_hash"]["type"] == "secret"
    assert "default" not in settings_by_key["api_hash"]
    assert settings_by_key["save_protected"]["default"] is False
    src_text = Path(tg_mod.__file__).read_text(encoding="utf-8")
    assert "17349" not in src_text
    assert "344583e45741c457fe1862106095a5eb" not in src_text

    # quick 槽零锁：不创建 TDLib 实例
    fake = FakeTdTransport()
    pipe, ack = _open_pipe(fake, tmp_path / "quick", _HelloOpts(role="quick", account_id=None, settings={}))
    try:
        ack_ok = _obj(ack["ok"])
        assert ack_ok["id"] == "telegram"
        assert ack_ok["protocol"] == expected_v3
        assert ack_ok["ui_version"] == EXPECTED_UI_V2
        assert ack_ok["session"] == "multiplex"
        assert ack_ok["package_version"] == "1.8.72"
        assert fake.created_clients == 0
        pipe.send({"id": 1, "op": "shutdown"})
        shut, _ = pipe.recv_terminal(1)
        assert shut == {"id": 1, "ok": {}}
        assert fake.created_clients == 0
    finally:
        pipe.close()


def test_default_and_partial_credentials_and_system_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 留空时自动回退至内置默认 AppDesktop 凭据且 system_version 非空
    monkeypatch.delenv("SOLEN_TELEGRAM_API_ID", raising=False)
    monkeypatch.delenv("SOLEN_TELEGRAM_API_HASH", raising=False)
    fake_default = FakeTdTransport(initial_auth_state={"@type": "authorizationStateWaitPhoneNumber"})

    def _on_req_qr(transport: FakeTdTransport, _req: dict[str, object]) -> dict[str, object]:
        transport.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {
                    "@type": "authorizationStateWaitOtherDeviceConfirmation",
                    "link": "tg://login?token=def",
                },
            }
        )
        return {"@type": "ok"}

    fake_default.handlers["requestQrCodeAuthentication"] = _on_req_qr
    pipe_def, _ = _open_pipe(fake_default, tmp_path / "defcred", _HelloOpts(role="login", account_id=None, settings={}))
    try:
        pipe_def.send({"id": 1, "op": "login", "flow": "f_def", "event": "open", "proxy": ""})
        ok_resp, _ = pipe_def.recv_terminal(1)
        assert "ok" in ok_resp
        assert fake_default.created_clients == 1
        params_req = next(r for r in fake_default.sent_requests if r.get("@type") == "setTdlibParameters")
        assert params_req["api_id"] == tg_mod.DEFAULT_API_ID
        assert params_req["api_hash"] == tg_mod.DEFAULT_API_HASH
        sys_ver = params_req["system_version"]
        assert isinstance(sys_ver, str)
        assert sys_ver.strip() != ""
        pipe_def.send({"id": 2, "op": "shutdown"})
        pipe_def.recv_terminal(2)
    finally:
        pipe_def.close()

    # 半填凭据（只填 api_id 或只填 api_hash）时明确报错且不启动 TDLib
    for partial_settings in ({"api_id": "123456"}, {"api_hash": "abc123"}):
        fake2 = FakeTdTransport()
        pipe2, _ = _open_pipe(
            fake2,
            tmp_path / f"partial-{len(partial_settings)}-{next(iter(partial_settings))}",
            _HelloOpts(role="login", account_id=None, settings=partial_settings),
        )
        try:
            pipe2.send({"id": 1, "op": "login", "flow": "f0", "event": "open", "proxy": ""})
            err_resp, _ = pipe2.recv_terminal(1)
            assert "API" in str(_obj(err_resp["error"])["message"])
            assert fake2.created_clients == 0
            pipe2.send({"id": 2, "op": "shutdown"})
            pipe2.recv_terminal(2)
        finally:
            pipe2.close()


def test_proxy_nested_add_dynamic_control_and_logout_wait_closed(tmp_path: Path) -> None:
    fake = FakeTdTransport(initial_auth_state={"@type": "authorizationStateReady"})
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": SAVED_USER_ID, "first_name": "Alice"}
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": []}
    pipe, _ = _open_pipe(
        fake,
        tmp_path / "proxy",
        _HelloOpts(proxy="socks5://u1:p%401@127.0.0.1:7897"),
    )
    try:
        pipe.send({"id": 1, "op": "browse", "flow": "b1", "event": "open", "entry": "channels", "account_id": "7001"})
        res, _ = pipe.recv_terminal(1)
        assert "ok" in res

        types = [str(r.get("@type")) for r in fake.sent_requests]
        add_idx = types.index("addProxy")
        assert add_idx < types.index("setTdlibParameters")
        first_proxy = fake.sent_requests[add_idx]
        assert first_proxy["enable"] is True
        nested = _obj(first_proxy["proxy"])
        assert nested["@type"] == "proxy"
        assert nested["server"] == "127.0.0.1"
        assert nested["port"] == EXPECTED_SOCKS_PORT
        assert nested["type"] == {"@type": "proxyTypeSocks5", "username": "u1", "password": "p@1"}

        pipe.send({"id": 2, "op": "control", "proxy": "http://127.0.0.1:8080", "speed_limit": None})
        assert pipe.recv_terminal(2)[0] == {"id": 2, "ok": {}}
        http_add = [r for r in fake.sent_requests if r.get("@type") == "addProxy"][-1]
        http_type = _obj(_obj(http_add["proxy"])["type"])
        assert http_type["@type"] == "proxyTypeHttp"
        assert http_type["http_only"] is False

        pipe.send({"id": 3, "op": "control", "proxy": ""})
        assert pipe.recv_terminal(3)[0] == {"id": 3, "ok": {}}
        assert any(r.get("@type") == "disableProxy" for r in fake.sent_requests)

        fake.close_delay = 0.08
        t0 = time.monotonic()
        pipe.send({"id": 4, "op": "logout", "account_id": "7001", "proxy": ""})
        assert pipe.recv_terminal(4)[0] == {"id": 4, "ok": {}}
        assert time.monotonic() - t0 >= MIN_CLOSE_WAIT_SECONDS
        assert any(r.get("@type") == "logOut" for r in fake.sent_requests)

        pipe.send({"id": 5, "op": "shutdown"})
        assert pipe.recv_terminal(5)[0] == {"id": 5, "ok": {}}
    finally:
        pipe.close()


def test_shutdown_waits_for_authorization_state_closed(tmp_path: Path) -> None:
    fake = FakeTdTransport(initial_auth_state={"@type": "authorizationStateReady"}, close_delay=0.08)
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": 7002, "first_name": "Bob"}
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": []}
    pipe, _ = _open_pipe(fake, tmp_path / "shut", _HelloOpts(account_id="7002"))
    try:
        pipe.send({"id": 1, "op": "browse", "flow": "b2", "event": "open", "entry": "channels", "account_id": "7002"})
        pipe.recv_terminal(1)

        t0 = time.monotonic()
        pipe.send({"id": 2, "op": "shutdown"})
        assert pipe.recv_terminal(2)[0] == {"id": 2, "ok": {}}
        assert time.monotonic() - t0 >= MIN_CLOSE_WAIT_SECONDS
        assert any(r.get("@type") == "close" for r in fake.sent_requests)
    finally:
        pipe.close()


def test_login_qr_auto_refresh_and_2fa_preserves_password_spaces(tmp_path: Path) -> None:
    fake = FakeTdTransport()
    expected_pass = "  " + "alpha beta" + "  "
    received: list[str] = []

    def handle_qr(t: FakeTdTransport, _r: dict[str, object]) -> dict[str, object]:
        t.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {
                    "@type": "authorizationStateWaitOtherDeviceConfirmation",
                    "link": "tg://login?token=TOKEN_V1",
                },
            }
        )
        return {"@type": "ok"}

    def handle_check(t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        submitted = str(req.get("password") or "")
        received.append(submitted)
        if submitted != expected_pass:
            return {"@type": "error", "code": 400, "message": "PASSWORD_HASH_INVALID"}
        t.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {"@type": "authorizationStateReady"},
            }
        )
        return {"@type": "ok"}

    fake.handlers["requestQrCodeAuthentication"] = handle_qr
    fake.handlers["checkAuthenticationPassword"] = handle_check
    fake.handlers["getMe"] = lambda _t, _r: {
        "@type": "user",
        "id": 998877,
        "first_name": "Lin",
        "last_name": "Solen",
        "usernames": {"editable_username": "linsolen"},
    }

    pipe, _ = _open_pipe(fake, tmp_path / "qr", _HelloOpts(role="login", account_id=None))
    try:
        pipe.send({"id": 1, "op": "login", "flow": "f_qr", "event": "open", "proxy": ""})
        view1 = _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["view"])
        assert view1["rev"] == 1
        assert _items(view1["blocks"])[0]["payload"] == "tg://login?token=TOKEN_V1"
        assert _items(view1["actions"])[0]["send"] == []

        pipe.send({"id": 2, "op": "login", "flow": "f_qr", "event": "poll", "rev": 1})
        assert pipe.recv_terminal(2)[0]["ok"] == {"pending": True}

        fake.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {
                    "@type": "authorizationStateWaitOtherDeviceConfirmation",
                    "link": "tg://login?token=TOKEN_V2",
                },
            }
        )
        time.sleep(0.05)
        pipe.send({"id": 3, "op": "login", "flow": "f_qr", "event": "poll", "rev": 1})
        view2 = _obj(_obj(pipe.recv_terminal(3)[0]["ok"])["view"])
        assert view2["rev"] == EXPECTED_REV_2
        assert _items(view2["blocks"])[0]["payload"] == "tg://login?token=TOKEN_V2"

        fake.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {"@type": "authorizationStateWaitPassword", "password_hint": "my hint"},
            }
        )
        time.sleep(0.05)
        pipe.send({"id": 4, "op": "login", "flow": "f_qr", "event": "poll", "rev": 2})
        view3 = _obj(_obj(pipe.recv_terminal(4)[0]["ok"])["view"])
        assert view3["rev"] == EXPECTED_REV_3
        form_block = next(b for b in _items(view3["blocks"]) if b["type"] == "form")
        secret_field = _items(form_block["fields"])[0]
        assert secret_field["type"] == "password"
        assert "value" not in secret_field

        pipe.send(
            {
                "id": 5,
                "op": "login",
                "flow": "f_qr",
                "event": "submit",
                "rev": 3,
                "action": "verify_password",
                "values": {"password": "wrong"},
            }
        )
        view4 = _obj(_obj(pipe.recv_terminal(5)[0]["ok"])["view"])
        assert view4["rev"] == EXPECTED_REV_4
        assert _items(view4["blocks"])[0]["tone"] == "error"

        pipe.send(
            {
                "id": 6,
                "op": "login",
                "flow": "f_qr",
                "event": "submit",
                "rev": 4,
                "action": "verify_password",
                "values": {"password": expected_pass},
            }
        )
        assert pipe.recv_terminal(6)[0]["ok"] == {
            "account": {"id": "998877", "name": "Lin Solen", "handle": "@linsolen"},
        }
        assert received == ["wrong", expected_pass]
        pipe.send({"id": 7, "op": "shutdown"})
        pipe.recv_terminal(7)
    finally:
        pipe.close()


def test_login_phone_otp_and_idempotent_cancel(tmp_path: Path) -> None:
    fake = FakeTdTransport()
    seen_codes: list[str] = []

    def handle_qr(t: FakeTdTransport, _r: dict[str, object]) -> dict[str, object]:
        t.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {
                    "@type": "authorizationStateWaitOtherDeviceConfirmation",
                    "link": "tg://login?token=INIT",
                },
            }
        )
        return {"@type": "ok"}

    def handle_phone(t: FakeTdTransport, _r: dict[str, object]) -> dict[str, object]:
        t.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {"@type": "authorizationStateWaitCode"},
            }
        )
        return {"@type": "ok"}

    def handle_code(t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        code = str(req.get("code") or "")
        seen_codes.append(code)
        if code != "00421":
            return {"@type": "error", "code": 400, "message": "PHONE_CODE_INVALID"}
        t.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {"@type": "authorizationStateReady"},
            }
        )
        return {"@type": "ok"}

    fake.handlers["requestQrCodeAuthentication"] = handle_qr
    fake.handlers["setAuthenticationPhoneNumber"] = handle_phone
    fake.handlers["checkAuthenticationCode"] = handle_code
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": 5566, "first_name": "PhoneUser"}

    pipe, _ = _open_pipe(fake, tmp_path / "phone", _HelloOpts(role="login", account_id=None))
    try:
        pipe.send({"id": 1, "op": "login", "flow": "f_ph", "event": "open", "proxy": ""})
        pipe.recv_terminal(1)

        pipe.send(
            {"id": 2, "op": "login", "flow": "f_ph", "event": "submit", "rev": 1, "action": "use_phone", "values": {}}
        )
        assert _obj(_obj(pipe.recv_terminal(2)[0]["ok"])["view"])["rev"] == EXPECTED_REV_2

        pipe.send(
            {
                "id": 3,
                "op": "login",
                "flow": "f_ph",
                "event": "submit",
                "rev": 2,
                "action": "send_code",
                "values": {"phone": "+8613800138000"},
            }
        )
        v_otp = _obj(_obj(pipe.recv_terminal(3)[0]["ok"])["view"])
        otp_form = next(b for b in _items(v_otp["blocks"]) if b["type"] == "form")
        otp_field = _items(otp_form["fields"])[0]
        assert otp_field["type"] == "otp"
        assert "value" not in otp_field

        pipe.send(
            {
                "id": 4,
                "op": "login",
                "flow": "f_ph",
                "event": "submit",
                "rev": 3,
                "action": "verify_code",
                "values": {"code": "00421"},
            }
        )
        assert _obj(pipe.recv_terminal(4)[0]["ok"])["account"] == {"id": "5566", "name": "PhoneUser"}
        assert seen_codes == ["00421"]
        assert fake.created_clients == EXPECTED_REV_2

        pipe.send({"id": 5, "op": "login", "flow": "f_ph", "event": "cancel", "rev": 3})
        assert pipe.recv_terminal(5)[0] == {"id": 5, "ok": {"cancelled": True}}
        pipe.send({"id": 6, "op": "shutdown"})
        pipe.recv_terminal(6)
    finally:
        pipe.close()


def test_comment_links_refuse_invalid_or_original_post_even_with_saved_media_id(tmp_path: Path) -> None:
    pipe, _ = _open_pipe(_make_resolve_fake(), tmp_path)
    try:
        invalid_requests = [
            {"op": "resolve", "url": "https://t.me/telegram/200?comment="},
            {"op": "resolve", "url": "https://t.me/s/telegram/200?single&%63omment=abc"},
            {
                "op": "download",
                "url": "https://t.me/c/555/15/42?comment=",
                "media_id": f"-1000000000555:{42 << 20}",
                "name": "original.zip",
                "dir": str(tmp_path),
            },
        ]
        for rid, req in enumerate(invalid_requests, start=1):
            pipe.send({"id": rid, **req})
            err = _obj(pipe.recv_terminal(rid)[0]["error"])
            assert err["kind"] == "unavailable"
            assert "评论链接" in str(err["message"])

        # 带原帖 expected_id 绝不能匹配到评论消息
        pipe.send(
            {
                "id": 10,
                "op": "resolve",
                "url": "https://t.me/c/555/200?comment=91",
                "expected_id": f"-1000000000555:{200 << 20}",
            }
        )
        err_mismatch = _obj(pipe.recv_terminal(10)[0]["error"])
        assert err_mismatch["kind"] == "changed"
    finally:
        pipe.close()


def test_comment_links_resolve_and_report_trilingual_errors(tmp_path: Path) -> None:
    discussion_chat_id = -1000000000888
    comment_mid = 91 << 20
    comment_resp: dict[str, object] = {
        "@type": "messageLinkInfo",
        "chat_id": discussion_chat_id,
        "message": _video_message(_VideoSpec(discussion_chat_id, comment_mid, 910, unique_id="uid-comment-91")),
    }
    responses: dict[str, dict[str, object]] = {
        "https://t.me/telegram/200?comment=91": comment_resp,
        "https://t.me/c/555/200?comment=91&thread=15": comment_resp,
        "https://t.me/private_noaccess/200?comment=91": {"@type": "error", "code": 400, "message": "CHANNEL_PRIVATE"},
        "https://t.me/missing_comment/200?comment=91": {"@type": "error", "code": 400, "message": "MESSAGE_ID_INVALID"},
    }
    fake = _make_resolve_fake()
    channel_post = _video_message(_VideoSpec(discussion_chat_id, comment_mid, 910, unique_id="uid-post-91"))
    channel_post["is_channel_post"] = True
    responses["https://t.me/channel_post_fallback/91?comment=91"] = {
        "@type": "messageLinkInfo",
        "chat_id": discussion_chat_id,
        "message": channel_post,
    }
    fake.handlers["getMessageLinkInfo"] = lambda _t, req: responses.get(
        str(req.get("url") or ""), {"@type": "error", "code": 400, "message": "MESSAGE NOT FOUND"}
    )
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        pipe.send({"id": 1, "op": "resolve", "url": "https://t.me/telegram/200?comment=91"})
        media1 = _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["media"])
        assert media1["id"] == f"{discussion_chat_id}:{comment_mid}"
        assert media1["page_url"] == "https://t.me/telegram/200?comment=91"

        pipe.send({"id": 2, "op": "resolve", "url": "https://t.me/c/555/200?comment=91&thread=15"})
        media2 = _obj(_obj(pipe.recv_terminal(2)[0]["ok"])["media"])
        assert media2["id"] == f"{discussion_chat_id}:{comment_mid}"
        assert media2["page_url"] == "https://t.me/c/555/200?comment=91&thread=15"

        pipe.send(
            {"id": 3, "op": "resolve", "url": "https://t.me/private_noaccess/200?comment=91", "locale": "zh-Hant"}
        )
        err3 = _obj(pipe.recv_terminal(3)[0]["error"])
        assert (err3["kind"], err3["reason"]) == ("account_required", "forbidden")
        assert "討論群組" in str(err3["message"])

        pipe.send({"id": 4, "op": "resolve", "url": "https://t.me/missing_comment/200?comment=91", "locale": "en"})
        err4 = _obj(pipe.recv_terminal(4)[0]["error"])
        assert err4["kind"] == "unavailable"
        assert "Comment message not found" in str(err4["message"])

        pipe.send({"id": 5, "op": "resolve", "url": "https://t.me/channel_post_fallback/91?comment=91", "locale": "en"})
        err5 = _obj(pipe.recv_terminal(5)[0]["error"])
        assert err5["kind"] == "unavailable"
        assert "Comment message not found" in str(err5["message"])
    finally:
        pipe.close()


def test_topic_links_resolve_and_report_trilingual_errors(tmp_path: Path) -> None:
    forum_chat_id = -1000000000777
    topic_mid = 42 << 20
    topic_msg = _video_message(_VideoSpec(forum_chat_id, topic_mid, 770, unique_id="uid-topic-42"))
    topic_msg["topic_id"] = {"@type": "messageTopicForum", "forum_topic_id": 15}
    responses: dict[str, dict[str, object]] = {
        "https://t.me/c/777/15/42": {"@type": "messageLinkInfo", "chat_id": forum_chat_id, "message": topic_msg},
        "https://t.me/c/777/99/42": {"@type": "messageLinkInfo", "chat_id": forum_chat_id, "message": topic_msg},
        "https://t.me/forum_private/15/42": {"@type": "error", "code": 400, "message": "USER_NOT_PARTICIPANT"},
        "https://t.me/forum_gone/15/42": {"@type": "error", "code": 400, "message": "Chat not found"},
    }
    fake = _make_resolve_fake()
    fake.handlers["getMessageLinkInfo"] = lambda _t, req: responses.get(
        str(req.get("url") or ""), {"@type": "error", "code": 400, "message": "MESSAGE NOT FOUND"}
    )
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        pipe.send({"id": 1, "op": "resolve", "url": "https://t.me/c/777/42?thread=15"})
        media1 = _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["media"])
        assert media1["id"] == f"{forum_chat_id}:{topic_mid}"
        assert media1["page_url"] == "https://t.me/c/777/15/42"

        pipe.send({"id": 2, "op": "resolve", "url": "https://t.me/c/777/99/42"})
        err2 = _obj(pipe.recv_terminal(2)[0]["error"])
        assert err2["kind"] == "unavailable"
        assert "话题" in str(err2["message"])

        pipe.send({"id": 3, "op": "resolve", "url": "https://t.me/c/777/15/42?thread=16", "locale": "en"})
        err3 = _obj(pipe.recv_terminal(3)[0]["error"])
        assert err3["kind"] == "unavailable"
        assert "conflicts with the thread" in str(err3["message"])

        pipe.send({"id": 4, "op": "resolve", "url": "https://t.me/forum_private/15/42", "locale": "en"})
        err4 = _obj(pipe.recv_terminal(4)[0]["error"])
        assert (err4["kind"], err4["reason"]) == ("account_required", "forbidden")
        assert "group topic" in str(err4["message"])

        pipe.send({"id": 5, "op": "resolve", "url": "https://t.me/forum_gone/15/42", "locale": "en"})
        err5 = _obj(pipe.recv_terminal(5)[0]["error"])
        assert err5["kind"] == "unavailable"
        assert "Topic message not found" in str(err5["message"])
    finally:
        pipe.close()


def test_resolve_account_required_missing_and_expired(tmp_path: Path) -> None:
    fake_anon = FakeTdTransport()
    pipe_a, _ = _open_pipe(fake_anon, tmp_path / "anon", _HelloOpts(role="anonymous", account_id=None))
    try:
        pipe_a.send({"id": 1, "op": "resolve", "url": "https://t.me/telegram/200", "account_id": None})
        err_missing = _obj(pipe_a.recv_terminal(1)[0]["error"])
        assert err_missing["kind"] == "account_required"
        assert err_missing["reason"] == "missing"
        pipe_a.send({"id": 2, "op": "shutdown"})
        pipe_a.recv_terminal(2)
    finally:
        pipe_a.close()

    fake_exp = FakeTdTransport(initial_auth_state={"@type": "authorizationStateWaitPhoneNumber"})
    pipe_e, _ = _open_pipe(fake_exp, tmp_path / "exp", _HelloOpts(role="account", account_id="7001"))
    try:
        pipe_e.send({"id": 1, "op": "resolve", "url": "https://t.me/telegram/200", "account_id": "7001"})
        err_exp = _obj(pipe_e.recv_terminal(1)[0]["error"])
        assert err_exp["kind"] == "account_required"
        assert err_exp["reason"] == "expired"
        pipe_e.send({"id": 2, "op": "shutdown"})
        pipe_e.recv_terminal(2)
    finally:
        pipe_e.close()


def _make_resolve_fake() -> FakeTdTransport:
    fake = FakeTdTransport(initial_auth_state={"@type": "authorizationStateReady"})
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": SAVED_USER_ID, "first_name": "Tester"}
    fake.handlers["searchChatMessages"] = lambda _t, _r: {
        "@type": "foundChatMessages",
        "messages": [],
        "next_from_message_id": 0,
    }
    fake.handlers["getChat"] = lambda _t, req: {
        "@type": "chat",
        "id": req["chat_id"],
        "title": "Test Channel",
        "chat_lists": [{"@type": "chatListMain"}],
        "has_protected_content": req["chat_id"] == PROTECTED_CHAT_ID,
    }
    fake.handlers["getMessageProperties"] = lambda _t, req: {
        "@type": "messageProperties",
        "can_be_saved": req["chat_id"] != PROTECTED_CHAT_ID,
    }

    def handle_link_info(_t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        url = str(req.get("url") or "")
        if url == "https://t.me/telegram/200":
            return {
                "@type": "messageLinkInfo",
                "is_public": True,
                "chat_id": -1000000000100,
                "message": _video_message(
                    _VideoSpec(chat_id=-1000000000100, msg_id=200 << 20, file_id=10, unique_id="uid-pub-200", size=4096)
                ),
            }
        if url == "https://t.me/c/555/15/42":
            return {
                "@type": "messageLinkInfo",
                "is_public": False,
                "chat_id": -1000000000555,
                "message": {
                    "@type": "message",
                    "id": 42 << 20,
                    "chat_id": -1000000000555,
                    "can_be_saved": True,
                    "content": {
                        "@type": "messageDocument",
                        "document": {
                            "@type": "document",
                            "file_name": "archive.zip",
                            "mime_type": "application/zip",
                            "document": {
                                "@type": "file",
                                "id": 11,
                                "size": 8192,
                                "remote": {"@type": "remoteFile", "unique_id": "uid-doc-42"},
                            },
                        },
                    },
                },
            }
        if url == "https://t.me/c/999/7":
            return {
                "@type": "messageLinkInfo",
                "is_public": False,
                "chat_id": PROTECTED_CHAT_ID,
                "message": _video_message(
                    _VideoSpec(
                        chat_id=PROTECTED_CHAT_ID,
                        msg_id=7 << 20,
                        file_id=12,
                        unique_id="uid-prot-7",
                        can_be_saved=False,
                    )
                ),
            }
        if url == "https://t.me/c/403/1":
            return {"@type": "error", "code": 400, "message": "CHANNEL_PRIVATE"}
        return {"@type": "error", "code": 404, "message": "Message not found"}

    fake.handlers["getMessageLinkInfo"] = handle_link_info
    return fake


def test_resolve_public_private_document_forbidden_and_protected_toggle(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    pipe, _ = _open_pipe(fake, tmp_path / "ok")
    try:
        pipe.send({"id": 1, "op": "resolve", "url": "https://t.me/s/telegram/200", "account_id": "7001"})
        media1 = _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["media"])
        fmt1 = _items(media1["formats"])[0]
        assert media1["id"] == f"-1000000000100:{200 << 20}"
        assert fmt1["id"] == "uid-pub-200"
        assert fmt1["protocol"] == "mtproto"
        assert fmt1["download"] == "plugin"

        pipe.send({"id": 2, "op": "resolve", "url": "https://t.me/c/555/15/42", "account_id": "7001"})
        fmt2 = _items(_obj(_obj(pipe.recv_terminal(2)[0]["ok"])["media"])["formats"])[0]
        assert fmt2["video"] == "none"
        assert fmt2["audio"] == "none"
        assert fmt2["ext"] == "zip"
        assert fmt2["id"] == "uid-doc-42"

        pipe.send({"id": 3, "op": "resolve", "url": "https://t.me/c/403/1", "account_id": "7001"})
        err3 = _obj(pipe.recv_terminal(3)[0]["error"])
        assert err3["kind"] == "account_required"
        assert err3["reason"] == "forbidden"

        pipe.send({"id": 4, "op": "resolve", "url": "https://t.me/c/999/7", "account_id": "7001"})
        assert _obj(pipe.recv_terminal(4)[0]["error"])["kind"] == "blocked"

        pipe.send({"id": 5, "op": "shutdown"})
        pipe.recv_terminal(5)
    finally:
        pipe.close()

    fake_allow = _make_resolve_fake()
    allow_settings: dict[str, object] = {**DEFAULT_API_CREDS, "save_protected": True}
    pipe_allow, _ = _open_pipe(fake_allow, tmp_path / "allow", _HelloOpts(settings=allow_settings))
    try:
        pipe_allow.send({"id": 1, "op": "resolve", "url": "https://t.me/c/999/7", "account_id": "7001"})
        fmt_ok = _items(_obj(_obj(pipe_allow.recv_terminal(1)[0]["ok"])["media"])["formats"])[0]
        assert fmt_ok["id"] == "uid-prot-7"
        pipe_allow.send({"id": 2, "op": "shutdown"})
        pipe_allow.recv_terminal(2)
    finally:
        pipe_allow.close()


def _browse_view(
    pipe: _LivePipe, view: dict[str, object] | None = None, action: str = "", **values: str
) -> dict[str, object]:
    frame: dict[str, object] = {"op": "browse", "flow": "folders", "event": "open", "entry": "channels"}
    req_id = 1
    if view is not None:
        req_id = int(str(view["rev"])) + 1
        blocks = _items(view["blocks"])
        nav = next((b for b in blocks if b.get("action") == action), None)
        buttons = _items(view["actions"]) + [tool for b in blocks for tool in _items(b.get("tools"))]
        send = [nav["key"]] if nav else as_list(next(a for a in buttons if a["id"] == action)["send"])
        defaults = {
            str(field["key"]): field["value"]
            for block in _items(view["blocks"])
            for field in (_items(block["fields"]) if block["type"] == "form" else [block])
            if "key" in field and "value" in field
        }
        defaults.update(values)
        frame = {
            "op": "browse",
            "flow": "folders",
            "event": "submit",
            "rev": view["rev"],
            "action": action,
            "values": {str(k): defaults[str(k)] for k in send},
        }
    pipe.send({"id": req_id, **frame})
    response = pipe.recv_terminal(req_id)[0]
    assert len(json.dumps(response, ensure_ascii=True)) + 1 <= 256 * 1024
    assert "ok" in response, response
    result = _obj(_obj(response["ok"])["view"])
    blocks = _items(result["blocks"])
    for block in blocks:
        if block.get("reuse"):
            assert view is not None
            old = _block(view, str(block["key"]))
            assert block["items"] == []
            assert block["more"] == old["more"]
            assert _block(view, "folder")["value"] == _block(result, "folder")["value"]
            block["items"] = old["items"]
        if block["type"] == "navigation" and "value" in block:
            assert block["value"] in [item["id"] for item in _items(block["items"])]
    return {**result, "blocks": blocks}


def _extend_request(pipe: _LivePipe, view: dict[str, object], key: str, offset: int) -> dict[str, object]:
    req_id = next(pipe.extend_ids)
    pipe.send(
        {
            "id": req_id,
            "op": "browse",
            "event": "extend",
            "flow": "folders",
            "rev": view["rev"],
            "key": key,
            "offset": offset,
            **({"progress": view.get("progress", 0)} if key == "preview" else {}),
        }
    )
    response = pipe.recv_terminal(req_id)[0]
    assert len(json.dumps(response)) + 1 <= 256 * 1024
    return response


def _extend(pipe: _LivePipe, view: dict[str, object], key: str = "chat") -> dict[str, object]:
    blocks = _items(view["blocks"])
    nav = next(b for b in blocks if b.get("key") == key)
    assert nav["more"] is True
    items = _items(nav["items"])
    result = _obj(_extend_request(pipe, view, key, len(items))["ok"])
    assert set(result) == {"items", "more"}
    new = _items(result["items"])
    if key == "preview":
        view = {**view, "progress": int(str(view.get("progress", 0))) + 1}
    else:
        assert new or result["more"] is False
    nav = {**nav, "items": items + new, "more": result["more"]}
    assert len(items + new) == len({item["id"] for item in items + new})
    return {**view, "blocks": [nav if b.get("key") == key else b for b in blocks]}


def _load_all(pipe: _LivePipe, view: dict[str, object], key: str = "chat") -> dict[str, object]:
    while _block(view, key)["more"]:
        view = _extend(pipe, view, key)
    return view


def _folder_update(*folders: tuple[int, str], position: int = 0) -> dict[str, object]:
    return {
        "@type": "updateChatFolders",
        "chat_folders": [
            {
                "@type": "chatFolderInfo",
                "id": key,
                "name": {"@type": "chatFolderName", "text": {"@type": "formattedText", "text": name, "entities": []}},
            }
            for key, name in folders
        ],
        "main_chat_list_position": position,
        "are_tags_enabled": False,
    }


def _block(view: dict[str, object], key: str) -> dict[str, object]:
    return next(b for b in _items(view["blocks"]) if b.get("key") == key)


def _ids(view: dict[str, object], key: str = "chat") -> list[str]:
    return [str(item["id"]) for item in _items(_block(view, key)["items"])]


# 16×16 蓝色 JPEG，使协议测试中的头像可以解码。
AVATAR = (
    "/9j/4AAQSkZJRgABAgAAAQABAAD//gAQTGF2YzYyLjExLjEwMAD/2wBDAAgEBAQEBAUFBQUFBQYGBgYGBgYGBgYGBgYHBwcI"
    "CAgHBwcGBgcHCAgICAkJCQgICAgJCQoKCgwMCwsODg4RERT/xABLAAEBAAAAAAAAAAAAAAAAAAAABAEBAAAAAAAAAAAAAAAA"
    "AAAABhABAAAAAAAAAAAAAAAAAAAAABEBAAAAAAAAAAAAAAAAAAAAAP/AABEIABAAEAMBIgACEQADEQD/2gAMAwEAAhEDEQA/"
    "AKQC4Hf/2Q=="
)
FORUM_ID = -1000000000123


def _topic_message(topic_id: int) -> dict[str, object]:
    msg = _video_message(_VideoSpec(FORUM_ID, topic_id << 20, topic_id))
    msg["topic_id"] = {"@type": "messageTopicForum", "forum_topic_id": topic_id}
    return msg


def _forum_transport() -> FakeTdTransport:
    fake = _make_resolve_fake()
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": [FORUM_ID, 321]}
    fake.handlers["getChat"] = lambda _t, req: {
        "@type": "chat",
        "id": req["chat_id"],
        "title": "Studio",
        "chat_lists": [{"@type": "chatListMain"}],
        "type": {"@type": "chatTypeSupergroup", "supergroup_id": 123, "is_channel": False}
        if req["chat_id"] == FORUM_ID
        else {"@type": "chatTypePrivate", "user_id": 321},
        "photo": {"minithumbnail": {"data": AVATAR}},
        "usernames": {"editable_username": "studio"},
    }
    fake.handlers["getSupergroup"] = lambda _t, _r: {"@type": "supergroup", "id": 123, "is_forum": True}

    def get_topics(_t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        first = req["offset_forum_topic_id"] == 0
        return {
            "@type": "forumTopics",
            "topics": [
                {
                    "info": {"chat_id": FORUM_ID, "forum_topic_id": i, "is_general": i == 1, "name": "Discuss"},
                    "order": str(100 - i),
                }
                for i in ((1, 8) if first else (15,))
            ],
            "next_offset_date": 73 if first else 0,
            "next_offset_message_id": 9 << 20 if first else 0,
            "next_offset_forum_topic_id": 8 if first else 0,
        }

    fake.handlers["getForumTopics"] = get_topics
    fake.handlers["searchChatMessages"] = lambda _t, req: {
        "@type": "foundChatMessages",
        "messages": [_topic_message(int(str(_obj(req["topic_id"])["forum_topic_id"])))],
        "next_from_message_id": 0,
    }
    fake.handlers["getForumTopicHistory"] = lambda _t, req: {
        "@type": "messages",
        "messages": [_topic_message(int(str(req["forum_topic_id"])))],
    }
    return fake


def test_full_chat_list_keeps_navigation_when_topics_no_longer_fit(tmp_path: Path) -> None:
    fake = _forum_transport()
    # 主列表还包含账号自己的收藏会话。
    limit = 10_000
    ids = [FORUM_ID, *range(10000, 10000 + limit - 2)]
    fake.handlers["getChats"] = lambda _t, r: {"@type": "chats", "chat_ids": ids[: int(str(r["limit"]))]}
    original_chat = fake.handlers["getChat"]
    fake.handlers["getChat"] = lambda t, r: (
        _obj(original_chat(t, r))
        if r["chat_id"] == FORUM_ID
        else {"@type": "chat", "id": r["chat_id"], "title": "Profile", "chat_lists": [{"@type": "chatListMain"}]}
    )
    original_search = fake.handlers["searchChatMessages"]
    fake.handlers["searchChatMessages"] = lambda t, r: (
        original_search(t, r)
        if r["chat_id"] == FORUM_ID
        else {
            "@type": "foundChatMessages",
            "messages": [_video_message(_VideoSpec(SAVED_USER_ID, 1 << 20, 1))],
            "next_from_message_id": 0,
        }
    )
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        initial = _browse_view(pipe)
        topics = _browse_view(pipe, initial, "open_chat", chat=str(FORUM_ID))
        media = _browse_view(pipe, topics, "open_topic", topic="8")
        complete = _load_all(pipe, media)
        assert len(_ids(complete)) == limit
        back = _browse_view(pipe, complete, "back_topics")
        again = _browse_view(pipe, back, "open_chat", chat=str(FORUM_ID))
        for view in (back, again):
            assert _ids(view) == _ids(complete)
            assert _block(view, "chat")["value"] == str(FORUM_ID)
            assert all(block.get("key") != "topic" for block in _items(view["blocks"]))
            assert any(
                block.get("tone") == "error" and "上限" in str(block["text"]) for block in _items(view["blocks"])
            )
        saved = _browse_view(pipe, again, "open_chat", chat=str(SAVED_USER_ID))
        assert _ids(saved, "preview") == [f"{SAVED_USER_ID}:{1 << 20}"]
        refreshed = _browse_view(pipe, saved, "refresh_chats")
        reopened = _browse_view(pipe, refreshed, "open_chat", chat=str(FORUM_ID))
        assert _ids(reopened, "topic") == ["1", "8"]
    finally:
        pipe.close()


def test_topic_overlap_and_empty_final_batch_keep_earlier_topics_selectable(tmp_path: Path) -> None:
    fake = _forum_transport()
    original = fake.handlers["getForumTopics"]
    first_end, second_end = 8, 15

    def reordered(t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        offset = req["offset_forum_topic_id"]
        result = original(t, req)
        assert result is not None
        if offset == first_end:
            prior = original(t, {**req, "offset_forum_topic_id": 0})
            assert prior is not None
            result["topics"] = [*_items(prior["topics"]), *_items(result["topics"])]
            result["next_offset_forum_topic_id"] = second_end
        if offset == second_end:
            result["topics"] = []
        return result

    fake.handlers["getForumTopics"] = reordered
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        first = _browse_view(pipe, _browse_view(pipe), "open_chat", chat=str(FORUM_ID))
        complete = _load_all(pipe, first, "topic")
        assert _ids(complete, "topic") == ["1", "8", "15"]
        result = _browse_view(pipe, complete, "open_topic", topic="8")
        assert _ids(result, "preview") == [f"{FORUM_ID}:{8 << 20}"]
    finally:
        pipe.close()


def test_browse_forum_keeps_avatars_and_scope_across_paging_search_and_history(tmp_path: Path) -> None:
    fake = _forum_transport()
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        initial = _browse_view(pipe)
        topics = _browse_view(pipe, initial, "open_chat", chat=str(FORUM_ID))
        assert _ids(topics, "topic") == ["1", "8"]
        assert [item["detail"] for item in _items(_block(topics, "topic")["items"])] == ["默认话题 · #1", "#8"]
        assert _block(topics, "chat").get("reuse") is True
        page = _extend(pipe, topics, "topic")
        assert _ids(page, "topic") == ["1", "8", "15"]
        assert _items(_block(page, "topic")["items"])[-1]["detail"] == "#15"
        media = _browse_view(pipe, page, "open_topic", topic="15")
        assert _ids(media, "preview") == [f"{FORUM_ID}:{15 << 20}"]
        assert [row.get("avatar_jpeg") for row in _items(_block(media, "chat")["items"])] == [None, AVATAR, AVATAR]
        back = _browse_view(pipe, media, "back_topics")
        assert _ids(_load_all(pipe, back, "topic"), "topic") == _ids(page, "topic")
        general = _browse_view(pipe, back, "open_topic", topic="1")
        lookup = _browse_view(pipe, general, "search", keyword="studio")
        history = _browse_view(pipe, lookup, "search", keyword="", media_type="all")
        assert (
            _ids(general, "preview") == _ids(lookup, "preview") == _ids(history, "preview") == [f"{FORUM_ID}:{1 << 20}"]
        )
    finally:
        pipe.close()


@pytest.mark.parametrize(
    ("name", "hans", "hant", "en"),
    [
        ("默认话题", "默认", "預設話題", "Default topic"),
        ("預設話題", "默认话题", "預設", "Default topic"),
        ("DEFAULT TOPIC", "默认话题", "預設話題", "Default"),
    ],
)
def test_default_topic_label_only_shortens_in_matching_locale(
    tmp_path: Path, name: str, hans: str, hant: str, en: str
) -> None:
    fake = _forum_transport()
    topic: dict[str, object] = {"chat_id": FORUM_ID, "forum_topic_id": 1, "is_general": True, "name": name}
    items: list[dict[str, object]] = [{"info": topic, "order": "10"}]
    fake.handlers["getForumTopics"] = lambda _t, _r: {
        "@type": "forumTopics",
        "topics": items,
        "next_offset_date": 0,
        "next_offset_message_id": 0,
        "next_offset_forum_topic_id": 0,
    }
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        topics = _browse_view(pipe, _browse_view(pipe), "open_chat", chat=str(FORUM_ID))
        [first] = _items(_block(topics, "topic")["items"])
        assert first["title"] == name
        assert first["detail"] == hans
        assert first["detail_i18n"] == {"zh-Hans": hans, "zh-Hant": hant, "en": en}
        topic.update(is_closed=True, is_hidden=True)
        items.append({"info": {"chat_id": FORUM_ID, "forum_topic_id": 8, "name": name}, "order": "9"})
        updated = _browse_view(pipe, topics, "refresh_topics")
        first, second = _items(_block(updated, "topic")["items"])
        assert first["detail"] == f"{hans} · 已关闭 · 已隐藏 · #1"
        assert _obj(first["detail_i18n"])["zh-Hant"] == f"{hant} · 已關閉 · 已隱藏 · #1"
        assert _obj(first["detail_i18n"])["en"] == f"{en} · Closed · Hidden · #1"
        assert second["detail"] == "#8"
    finally:
        pipe.close()


def test_chat_opens_new_forum_without_loading_unscoped_history(tmp_path: Path) -> None:
    fake = _forum_transport()
    group: dict[str, object] = {"@type": "supergroup", "id": 123, "is_forum": False}
    fake.handlers["getSupergroup"] = lambda _t, _r: group
    original = fake.handlers["getChat"]
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        initial = _browse_view(pipe)
        group["is_forum"] = True
        fake.handlers["getChat"] = lambda t, r: {**_obj(original(t, r)), "title": "New name"}
        topics = _browse_view(pipe, initial, "open_chat", chat=str(FORUM_ID))
        assert _ids(topics, "topic") == ["1", "8"]
        assert not any(r["@type"] == "searchChatMessages" for r in fake.sent_requests)
        assert topics["title"] == "New name"
        assert "群组信息已变更" in str(topics["blocks"])
        archive = _browse_view(pipe, topics, "open_folder", folder="archive")
        back = _browse_view(pipe, archive, "open_folder", folder="main")
        changed = _items(_block(back, "chat")["items"])[1]
        assert changed["title"] == "New name"
        assert "话题群" in str(changed["detail"])
        assert "群组信息已变更" not in str(back["blocks"])
    finally:
        pipe.close()


@pytest.mark.parametrize("retained", [True, False])
def test_first_visit_to_folder_invalidates_changed_group_in_other_lists(tmp_path: Path, *, retained: bool) -> None:
    fake = _forum_transport()
    main = {"@type": "chatListMain"}
    folder = {"@type": "chatListFolder", "chat_folder_id": 9}
    group: dict[str, object] = {"@type": "supergroup", "id": 123, "is_forum": False}
    chat: dict[str, object] = {
        "@type": "chat",
        "id": FORUM_ID,
        "title": "Original",
        "type": {"@type": "chatTypeSupergroup", "supergroup_id": 123, "is_channel": False},
        "chat_lists": [main, folder],
    }
    fake.handlers["getCurrentState"] = lambda _t, _r: {"@type": "updates", "updates": [_folder_update((9, "Studio"))]}
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": [FORUM_ID]}
    fake.handlers["getChat"] = lambda _t, _r: chat
    fake.handlers["getSupergroup"] = lambda _t, _r: group
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        initial = _browse_view(pipe)
        assert "Original" in str(_block(initial, "chat"))
        chat["title"] = "New name"
        group["is_forum"] = True
        inside = _browse_view(pipe, initial, "open_folder", folder="9")
        assert "New name" in str(_block(inside, "chat"))
        opened = _browse_view(pipe, inside, "open_chat", chat=str(FORUM_ID))
        assert _ids(opened, "topic") == ["1", "8"]
        if not retained:
            chat["chat_lists"] = [folder]
        returned = _browse_view(pipe, opened, "open_folder", folder="main")
        if retained:
            changed = _items(_block(returned, "chat")["items"])[1]
            assert changed["title"] == "New name"
            assert changed["detail"] == "话题群"
        else:
            assert _ids(returned) == [str(SAVED_USER_ID)]
    finally:
        pipe.close()


def _avatar_request(pipe: _LivePipe, view: dict[str, object], *ids: str) -> dict[str, object]:
    req_id = next(pipe.extend_ids)
    pipe.send(
        {
            "op": "browse",
            "event": "avatars",
            "id": req_id,
            "key": "chat",
            "ids": list(ids),
            "flow": "folders",
            "rev": view["rev"],
        }
    )
    result = pipe.recv_terminal(req_id)[0]
    assert len(json.dumps(result)) + 1 <= 256 * 1024
    return result


def _avatars(pipe: _LivePipe, view: dict[str, object], *ids: str) -> list[dict[str, object]]:
    reply = _avatar_request(pipe, view, *ids)
    rows = _items(_obj(reply["ok"])["items"])
    assert [item["id"] for item in rows] == list(ids)
    return rows


def test_visible_avatar_read_error_preserves_topics_and_pending_preview(tmp_path: Path) -> None:
    fake = _forum_transport()
    original = fake.handlers["getChat"]
    small = {"id": 99, "size": 512, "local": {"is_downloading_completed": True}}
    fake.handlers["getChat"] = lambda t, r: {
        **_obj(original(t, r)),
        "photo": {"minithumbnail": {"data": AVATAR}, "small": small},
    }
    fake.handlers["readFilePart"] = lambda _t, _r: {"@type": "error", "code": 400, "message": "File unavailable"}
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        initial = _browse_view(pipe)
        opened = _browse_view(pipe, initial, "open_chat", chat=str(FORUM_ID))
        assert not any(r["@type"] == "readFilePart" for r in fake.sent_requests)
        assert "error" in _avatar_request(pipe, initial, str(FORUM_ID))
        assert _avatars(pipe, opened, str(FORUM_ID)) == [{"id": str(FORUM_ID), "error": "TDLib 400"}]
        selected = _browse_view(pipe, opened, "open_topic", topic="8")
        assert _ids(selected, "preview") == [f"{FORUM_ID}:{8 << 20}"]
        fake.handlers["readFilePart"] = lambda _t, _r: {"@type": "filePart", "data": _jpeg_of_size(512)}
        refreshed = _browse_view(pipe, selected, "refresh_chats")
        [upgraded] = _avatars(pipe, refreshed, str(FORUM_ID))
        assert upgraded["avatar_jpeg"] == _jpeg_of_size(512)
    finally:
        pipe.close()


@pytest.mark.parametrize("activate", [True, False])
def test_group_topic_setting_can_change_while_loading_history(tmp_path: Path, *, activate: bool) -> None:
    fake = _forum_transport()
    group: dict[str, object] = {"@type": "supergroup", "id": 123, "is_forum": False}
    fake.handlers["getSupergroup"] = lambda _t, _r: group

    def search(_t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        if req["chat_id"] == FORUM_ID:
            group["is_forum"] = activate
        return {
            "@type": "foundChatMessages",
            "messages": [{**_topic_message(1), "chat_id": req["chat_id"]}],
            "next_from_message_id": 0,
        }

    fake.handlers["searchChatMessages"] = search
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        initial = _browse_view(pipe)
        bot = _browse_view(pipe, initial, "open_chat", chat="321")
        assert _ids(bot, "preview") == [f"321:{1 << 20}"]
        pipe.send(
            {
                "id": 3,
                "op": "browse",
                "flow": "folders",
                "event": "submit",
                "rev": bot["rev"],
                "action": "open_chat",
                "values": {"chat": str(FORUM_ID)},
            }
        )
        response = pipe.recv_terminal(3)[0]
        if activate:
            assert _obj(response["error"])["kind"] == "changed"
        else:
            history = _obj(_obj(response["ok"])["view"])
            assert _ids(history, "preview") == [f"{FORUM_ID}:{1 << 20}"]
    finally:
        pipe.close()


@pytest.mark.parametrize("wrong", ["chat", "topic", "unspecified"])
def test_unrelated_messages_never_replace_topic_results(tmp_path: Path, wrong: str) -> None:
    fake = _forum_transport()
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        topics = _browse_view(pipe, _browse_view(pipe), "open_chat", chat=str(FORUM_ID))
        view = _browse_view(pipe, topics, "open_topic", topic="8")
        other = _topic_message(1 if wrong == "topic" else 8)
        if wrong == "chat":
            other["chat_id"] = 321
        elif wrong == "unspecified":
            del other["topic_id"]
        fake.handlers["searchChatMessages"] = lambda _t, _r: {
            "@type": "foundChatMessages",
            "messages": [other],
            "next_from_message_id": 0,
        }
        submit: dict[str, object] = {"op": "browse", "flow": "folders", "event": "submit", "rev": view["rev"]}
        pipe.send(
            {
                **submit,
                "id": 4,
                "action": "search",
                "values": {"media_type": "video", "keyword": "x"},
            }
        )
        assert _obj(pipe.recv_terminal(4)[0]["error"])["kind"] == "changed"
        original = _ids(view, "preview")
        pipe.send({**submit, "id": 5, "action": "import_page", "values": {"preview": original}})
        assert [item["id"] for item in _items(_obj(pipe.recv_terminal(5)[0]["ok"])["entries"])] == original
    finally:
        pipe.close()


def _jpeg_of_size(size: int) -> str:
    # 用 JPEG 的 COM 段填充到指定字节数，不改变图像像素。
    raw = base64.b64decode(AVATAR, validate=True)
    padding = size - len(raw) - 4
    return base64.b64encode(raw[:2] + b"\xff\xfe" + (padding + 2).to_bytes(2, "big") + bytes(padding) + raw[2:]).decode(
        "ascii"
    )


def _avatar_transport(
    with_photo: int, without_photo: int, file_id: int, large: str
) -> tuple[FakeTdTransport, dict[str, object]]:
    fake = _make_resolve_fake()
    size = len(base64.b64decode(large))
    photo: dict[str, object] = {
        "@type": "file",
        "id": file_id,
        "size": size,
        "local": {"can_be_downloaded": True, "is_downloading_completed": False},
    }
    fake.handlers["getChats"] = lambda _t, r: {
        "@type": "chats",
        "chat_ids": [with_photo, without_photo] if _obj(r["chat_list"])["@type"] == "chatListMain" else [],
    }
    fake.handlers["getChat"] = lambda _t, r: {
        "@type": "chat",
        "id": r["chat_id"],
        "title": "Studio",
        "chat_lists": [{"@type": "chatListMain"}],
        "photo": {"small": photo, "minithumbnail": {"data": AVATAR}} if r["chat_id"] == with_photo else None,
    }
    fake.handlers["downloadFile"] = lambda _t, _r: {**photo, "local": {"is_downloading_active": True}}
    fake.handlers["readFilePart"] = lambda _t, r: (
        {"@type": "filePart", "data": large}
        if r["file_id"] == file_id
        else {"@type": "error", "code": 400, "message": "Wrong file"}
    )

    return fake, photo


@pytest.mark.parametrize("retry", [None, "complete", "active", "pushed"])
def test_return_to_folder_distinguishes_active_stopped_and_finished_avatars(tmp_path: Path, retry: str | None) -> None:
    with_photo, without_photo, file_id = 42, 43, 9
    large = _jpeg_of_size(6144)
    fake, photo = _avatar_transport(with_photo, without_photo, file_id, large)
    ready: dict[str, object] = {**photo, "local": {"is_downloading_completed": True}}
    pipe, _ = _open_pipe(fake, tmp_path)

    def roundtrip(view: dict[str, object]) -> dict[str, object]:
        archive = _browse_view(pipe, view, "open_folder", folder="archive")
        return _browse_view(pipe, archive, "open_folder", folder="main")

    try:
        initial = _browse_view(pipe)
        row = _items(_block(initial, "chat")["items"])[1]
        assert row["avatar_jpeg"] == AVATAR
        assert row["avatar_pending"] is True
        assert not any(r["@type"] in {"downloadFile", "readFilePart"} for r in fake.sent_requests)
        key = str(with_photo)
        waiting = [{"id": key, "pending": True}]
        assert _avatars(pipe, initial, key) == waiting
        pending = roundtrip(initial)
        assert _avatars(pipe, pending, key) == waiting
        active: dict[str, object] = {
            **photo,
            "local": {"is_downloading_active": True, "is_downloading_completed": False},
        }
        fake.push_event({"@type": "updateFile", "file": active})
        response = _avatars(pipe, pending, key)
        assert response == waiting
        if retry:
            halted = {
                **active,
                "local": {"is_downloading_active": False, "is_downloading_completed": False, "can_be_downloaded": True},
            }
            fake.push_event({"@type": "updateFile", "file": halted})
            failed = roundtrip(pending)
            assert _avatars(pipe, failed, key) == [{"id": key, "error": "network"}]
            assert [r["file_id"] for r in fake.sent_requests if r["@type"] == "downloadFile"] == [file_id]

            def restart(t: FakeTdTransport, r: dict[str, object]) -> dict[str, object] | None:
                if retry == "pushed":
                    # 完成事件紧随响应抵达，两者之间没有新的 getChat。
                    t.push_event({**active, "@extra": r["@extra"]})
                    t.push_event({"@type": "updateFile", "file": ready})
                    return None
                return ready if retry == "complete" else active

            fake.handlers["downloadFile"] = restart
            pending = _browse_view(pipe, failed, "refresh_chats")
            response = _avatars(pipe, pending, key)
            if retry == "active":
                pending = roundtrip(pending)
                assert _avatars(pipe, pending, key) == waiting
        if retry in {None, "active"}:
            fake.push_event({"@type": "updateFile", "file": ready})
        if retry != "complete":
            response = _avatars(pipe, pending, key)
        assert response == [{"id": key, "avatar_jpeg": large}]
        attempts = 2 if retry else 1
        assert [r["file_id"] for r in fake.sent_requests if r["@type"] == "downloadFile"] == [file_id] * attempts
        assert [r["file_id"] for r in fake.sent_requests if r["@type"] == "readFilePart"] == [file_id]
        assert [r["chat_id"] for r in fake.sent_requests if r["@type"] == "getChat"] == [
            with_photo,
            without_photo,
        ] * attempts
    finally:
        pipe.close()


def test_avatar_cache_failure_preserves_browsing_and_refresh_respects_wire_budget(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    sizes = {1: 4096, 2: 4097, 3: 6144, 4: 65536, 5: 65536, 6: 65536}
    photos = {i: _jpeg_of_size(size) for i, size in sizes.items()}
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": list(sizes)}
    fake.handlers["getChat"] = lambda _t, r: {
        "@type": "chat",
        "id": r["chat_id"],
        "title": "Studio",
        "chat_lists": [{"@type": "chatListMain"}],
        "photo": {
            "small": {
                "id": r["chat_id"],
                "size": sizes[int(str(r["chat_id"]))],
                "local": {"is_downloading_completed": True},
            }
        },
    }

    def photo(_t: FakeTdTransport, r: dict[str, object]) -> dict[str, object]:
        return {"@type": "filePart", "data": photos[int(str(r["file_id"]))]}

    fake.handlers["readFilePart"] = lambda t, r: (
        {"@type": "error", "code": 400, "message": "File unavailable"} if r["file_id"] == 1 else photo(t, r)
    )
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        view = _browse_view(pipe)
        assert _ids(view) == [str(SAVED_USER_ID), *map(str, sizes)]
        for ids in [(), ("1", "2", "3"), ("2", "2"), ("2", "1000"), (str(SAVED_USER_ID),)]:
            assert "error" in _avatar_request(pipe, view, *ids)
        assert not any(r["@type"] == "readFilePart" for r in fake.sent_requests)
        failed, upgraded = _avatars(pipe, view, "1", "2")
        assert failed == {"id": "1", "error": "TDLib 400"}
        assert upgraded["avatar_jpeg"] == photos[2]
        fake.handlers["readFilePart"] = photo
        view = _browse_view(pipe, view, "refresh_chats")
        rows = _avatars(pipe, view, "1", "2") + _avatars(pipe, view, "3", "4") + _avatars(pipe, view, "5", "6")
        assert [item["avatar_jpeg"] for item in rows] == list(photos.values())
        fake.handlers["readFilePart"] = lambda _t, _r: {
            "@type": "error",
            "code": 401,
            "message": "AUTH_KEY_UNREGISTERED",
        }
        refreshed = _browse_view(pipe, view, "refresh_chats")
        assert _obj(_avatar_request(pipe, refreshed, "1")["error"])["kind"] == "account_required"
    finally:
        pipe.close()


def test_avatar_upgrades_leave_room_for_more_chats_and_topics(tmp_path: Path) -> None:
    fake = _forum_transport()
    large = _jpeg_of_size(65536)
    # 384 个最大尺寸头像仅 Base64 数据就超过宿主 32 MiB 上限。
    avatar_count = 384
    ids = [FORUM_ID, *range(1, avatar_count + 21)]
    fake.handlers["getChats"] = lambda _t, r: {"@type": "chats", "chat_ids": ids[: int(str(r["limit"]))]}
    original = fake.handlers["getChat"]

    def chat(t: FakeTdTransport, r: dict[str, object]) -> dict[str, object]:
        info = _obj(original(t, r))
        small = {"id": r["chat_id"], "size": 65536, "local": {"is_downloading_completed": True}}
        if r["chat_id"] != FORUM_ID:
            info["photo"] = {"minithumbnail": {"data": AVATAR}, "small": small}
        return info

    fake.handlers["getChat"] = chat
    fake.handlers["readFilePart"] = lambda _t, _r: {"@type": "filePart", "data": large}
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        view = _browse_view(pipe)
        upgrades = 0
        for first in range(1, avatar_count + 1, 2):
            while str(first + 1) not in _ids(view):
                view = _extend(pipe, view)
            for patch in _avatars(pipe, view, str(first), str(first + 1)):
                if patch.get("avatar_jpeg") == large:
                    upgrades += 1
                else:
                    assert patch == {"id": patch["id"], "error": "32 MiB"}
        assert 0 < upgrades < avatar_count
        assert _block(view, "chat")["more"]
        complete = _load_all(pipe, view)
        assert _ids(complete) == [str(SAVED_USER_ID), *map(str, ids)]
        topics = _load_all(pipe, _browse_view(pipe, complete, "open_chat", chat=str(FORUM_ID)), "topic")
        assert _ids(topics, "topic") == ["1", "8", "15"]
    finally:
        pipe.close()


def _full_page_transport() -> FakeTdTransport:
    # 表情符号在 SDK 转义后占 12 个字节。
    jpeg = _jpeg_of_size(4096)
    fake = _make_resolve_fake()
    title = "🌍" * 64
    folders = _folder_update(*[(i, title) for i in range(1, 21)])
    fake.handlers["getCurrentState"] = lambda _t, _r: {"@type": "updates", "updates": [folders]}
    group = {"@type": "chatListFolder", "chat_folder_id": 9}
    fake.handlers["getChats"] = lambda _t, r: {
        "@type": "chats",
        "chat_ids": [FORUM_ID - i for i in range(20)] if r["chat_list"] == group else [],
    }
    fake.handlers["getChat"] = lambda _t, r: {
        "@type": "chat",
        "id": r["chat_id"],
        "type": {"@type": "chatTypeSupergroup", "is_channel": True, "supergroup_id": -int(str(r["chat_id"])) - 10**12},
        "title": title,
        "photo": {"minithumbnail": {"data": jpeg}},
        "chat_lists": [group],
    }
    fake.handlers["getSupergroup"] = lambda _t, r: {
        "@type": "supergroup",
        "id": r["supergroup_id"],
        "usernames": {"editable_username": "a" * 32},
    }
    fake.handlers["getChatSponsoredMessages"] = lambda _t, _r: {
        "@type": "sponsoredMessages",
        "messages": [{"title": "🌍" * 1024}] * 4,
    }

    def media(_t: FakeTdTransport, r: dict[str, object]) -> dict[str, object]:
        start = int(str(r["from_message_id"]))
        total = 100
        end = min(start + int(str(r["limit"])), total)
        rows: list[dict[str, object]] = []
        for n in range(start + 1, end + 1):
            row = _video_message(_VideoSpec(FORUM_ID, n << 20, n, file_name=title + ".mp4"))
            row["content"] = {**_obj(row["content"]), "caption": {"text": "🌊" * 1024}}
            rows.append(row)
        return {"@type": "foundChatMessages", "messages": rows, "next_from_message_id": 0 if end == total else end}

    fake.handlers["searchChatMessages"] = media
    return fake


def test_large_reply_keeps_every_avatar_and_original_import_title(tmp_path: Path) -> None:
    pipe, _ = _open_pipe(_full_page_transport(), tmp_path)
    try:
        page = _load_all(pipe, _browse_view(pipe, _browse_view(pipe), "open_folder", folder="9"))
        assert _ids(page) == [str(FORUM_ID - i) for i in range(20)]
        view = _browse_view(pipe, page, "open_chat", chat=str(FORUM_ID))
        initial = _browse_view(pipe, view, "search", keyword="🌍" * 1024)
        full = _load_all(pipe, initial, "preview")
        assert all(row["caption"] == "🌊" * 1024 for row in _items(_block(full, "preview")["items"]))
        assert all(item["avatar_jpeg"] for item in _items(_block(full, "chat")["items"]))
        preview = _items(_block(full, "preview")["items"])[0]
        assert preview["detail"] == "视频 · 1.0 KB · 1:35"
        assert _obj(preview["detail_i18n"])["zh-Hant"] == "影片 · 1.0 KB · 1:35"
        assert _obj(preview["detail_i18n"])["en"] == "Video · 1.0 KB · 1:35"
        ids = _ids(full, "preview")
        assert ids == [f"{FORUM_ID}:{i << 20}" for i in range(1, 101)]
        pipe.send(
            {
                "id": 5,
                "op": "browse",
                "event": "submit",
                "flow": "folders",
                "rev": full["rev"],
                "action": "import_page",
                "values": {"preview": ids},
            }
        )
        entries = _items(_obj(pipe.recv_terminal(5)[0]["ok"])["entries"])
        assert [entry["title"] for entry in entries] == ["🌍" * 64 for _ in ids]
    finally:
        pipe.close()


def _poll_folders(pipe: _LivePipe, view: dict[str, object], req_id: int, *, flow: str = "folders") -> dict[str, object]:
    pipe.send({"id": req_id, "op": "browse", "event": "poll", "flow": flow, "rev": view["rev"]})
    return pipe.recv_terminal(req_id)[0]


def _wait_for_folders(pipe: _LivePipe, view: dict[str, object]) -> list[dict[str, object]]:
    # 通过实际接收线程分发 updateChatFolders，不假设推送和协议请求的线程调度顺序。
    for req_id in range(200, 300):
        result = _obj(_poll_folders(pipe, view, req_id)["ok"])
        if "items" in result:
            assert set(result) == {"items"}
            return _items(result["items"])
        assert result == {"pending": True}
        time.sleep(0.01)
    pytest.fail("接收线程未能及时显示账号文件夹")


@pytest.mark.parametrize("initial", ["missing", "empty"])
def test_late_folders_leave_selected_media_and_revision_intact(tmp_path: Path, initial: str) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getCurrentState"] = lambda _t, _r: {
        "@type": "updates",
        "updates": [_folder_update()] if initial == "empty" else [],
    }
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": []}
    fake.handlers["searchChatMessages"] = lambda _t, _r: {
        "@type": "foundChatMessages",
        "messages": [_video_message(_VideoSpec(SAVED_USER_ID, i << 20, i)) for i in (8, 7)],
        "next_from_message_id": 0,
    }
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        main = _browse_view(pipe)
        assert _block(main, "folder")["pending"] is True
        media = _browse_view(pipe, main, "open_chat", chat=str(SAVED_USER_ID))
        before = _block(media, "folder")
        assert before["pending"] is True
        selected = _ids(media, "preview")[1]
        requests = len(fake.sent_requests)
        assert _poll_folders(pipe, media, 91)["ok"] == {"pending": True}
        fake.push_event(_folder_update((9, "所有聊天"), (12, "Studio"), position=1))
        items = _wait_for_folders(pipe, media)
        assert [row["id"] for row in items] == ["9", "main", "12", "archive"]
        assert all("avatar_jpeg" not in row for row in items)
        old_main, old_archive = _items(before["items"])
        assert items[1] == {**old_main, "detail": items[1]["detail"], "detail_i18n": items[1]["detail_i18n"]}
        assert items[3] == old_archive
        assert _poll_folders(pipe, media, 301)["ok"] == {"items": items}
        assert len(fake.sent_requests) == requests
        pipe.send(
            {
                "id": 302,
                "op": "browse",
                "event": "submit",
                "flow": "folders",
                "rev": media["rev"],
                "action": "import_page",
                "values": {"preview": [selected]},
            }
        )
        entries = _items(_obj(pipe.recv_terminal(302)[0]["ok"])["entries"])
        assert [item["id"] for item in entries] == [selected]
    finally:
        pipe.close()


def test_new_folders_are_selectable_at_original_revision_and_poll_stops_on_cancel(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": []}
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        view = _browse_view(pipe)
        fake.push_event(_folder_update((17, "Studio")))
        items = _wait_for_folders(pipe, view)
        selected = _browse_view(pipe, view, "open_folder", folder=str(items[1]["id"]))
        assert _block(selected, "folder")["value"] == "17"
        assert "pending" not in _block(selected, "folder")
        assert "error" in _poll_folders(pipe, view, 301)
        assert "error" in _poll_folders(pipe, selected, 302)
        fake.push_event(_folder_update())
        removed = _browse_view(pipe, selected, "refresh_chats")
        assert _block(removed, "folder")["pending"] is True
        pipe.send({"id": 303, "op": "browse", "flow": "folders", "event": "cancel"})
        assert pipe.recv_terminal(303)[0]["ok"] == {"cancelled": True}
        assert "error" in _poll_folders(pipe, removed, 304)
        pipe.send({"id": 305, "op": "browse", "flow": "saved", "event": "open", "entry": "saved"})
        saved = _obj(_obj(pipe.recv_terminal(305)[0]["ok"])["view"])
        assert "error" in _poll_folders(pipe, saved, 306, flow="saved")
    finally:
        pipe.close()


@pytest.mark.parametrize("request_type", ["getChats", "getChat"])
def test_first_chat_list_includes_folders_received_while_loading(tmp_path: Path, request_type: str) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getCurrentState"] = lambda _t, _r: {"@type": "updates", "updates": [_folder_update()]}
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": [321]}
    handler = fake.handlers[request_type]

    def update(t: FakeTdTransport, r: dict[str, object]) -> dict[str, object] | None:
        t.push_event(_folder_update((9, "Studio")))
        return handler(t, r)

    fake.handlers[request_type] = update
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        view = _browse_view(pipe)
        assert _ids(view, "folder") == ["main", "9", "archive"]
        assert "pending" not in _block(view, "folder")
    finally:
        pipe.close()


def test_poll_during_chat_switch_does_not_cancel_submit_or_restore_stale_folders(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": []}
    entered, release = threading.Event(), threading.Event()

    def search(t: FakeTdTransport, _req: dict[str, object]) -> dict[str, object]:
        t.push_event(_folder_update((9, "Studio")))
        entered.set()
        if not release.wait(timeout=5):
            return {"@type": "error", "code": 500, "message": "Timed out"}
        return {"@type": "foundChatMessages", "messages": [], "next_from_message_id": 0}

    fake.handlers["searchChatMessages"] = search
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        main = _browse_view(pipe)
        pipe.send(
            {
                "id": 2,
                "op": "browse",
                "event": "submit",
                "flow": "folders",
                "rev": main["rev"],
                "action": "open_chat",
                "values": {"chat": str(SAVED_USER_ID)},
            }
        )
        assert entered.wait(timeout=3)
        assert [item["id"] for item in _wait_for_folders(pipe, main)] == ["main", "9", "archive"]
        release.set()
        result = _obj(_obj(pipe.recv_terminal(2)[0]["ok"])["view"])
        assert _ids(result, "folder") == ["main", "9", "archive"]
        assert "pending" not in _block(result, "folder")
        assert _block(result, "chat")["value"] == str(SAVED_USER_ID)
    finally:
        release.set()
        pipe.close()


def test_chat_folder_order_empty_archive_and_return_without_loading_media(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    update = _folder_update((9, "🗂 工作"), (8, "🗂 工作"), (17, "已归档"), (18, "所有聊天"), position=1)
    grouped: dict[object, list[dict[str, object]]] = {
        200: [{"@type": "chatListMain"}],
        300: [{"@type": "chatListArchive"}],
        301: [],
    }
    fake.handlers["getChat"] = lambda _t, req: {
        "@type": "chat",
        "id": req["chat_id"],
        "title": "Work",
        "chat_lists": grouped.get(req["chat_id"], [{"@type": "chatListFolder", "chat_folder_id": 9}]),
    }
    fake.handlers["getCurrentState"] = lambda _t, _r: {
        "@type": "updates",
        "updates": [{"@type": "updateOption", "value": "a" * 300_000}, update],
    }

    def chats(_t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        group = _obj(req["chat_list"])
        if group == {"@type": "chatListMain"}:
            ids = [SAVED_USER_ID, 200]
        elif group == {"@type": "chatListArchive"}:
            # 301 在列表查询后被移出归档。
            ids = [300, 301]
        elif group == {"@type": "chatListFolder", "chat_folder_id": 9}:
            ids = list(range(110, 132))
        elif group == {"@type": "chatListFolder", "chat_folder_id": 8}:
            ids = []
        else:
            return {"@type": "error", "code": 400, "message": "Chat list not found"}
        return {"@type": "chats", "chat_ids": ids[: int(str(req["limit"]))]}

    fake.handlers["getChats"] = chats
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        folders = _browse_view(pipe)
        assert _ids(folders) == ["7001", "200"]
        assert _ids(folders, "folder") == ["9", "main", "8", "17", "18", "archive"]
        details = {row["id"]: str(row["detail"]) for row in _items(_items(folders["blocks"])[0]["items"])}
        assert "第 1 个" in details["9"]
        assert "第 3 个" in details["8"]
        assert details["17"] != details["archive"]
        assert details["18"] != details["main"]
        empty = _browse_view(pipe, folders, "open_folder", folder="8")
        assert not _ids(empty)
        assert all(a["id"] != "open_chat" for a in _items(empty["actions"]))
        archived = _browse_view(pipe, empty, "open_folder", folder="archive")
        assert _ids(archived) == ["300"]
        first = _browse_view(pipe, archived, "open_folder", folder="9")
        assert _block(first, "chat")["label"] == "🗂 工作"
        assert not _block(first, "chat")["tools"]
        listed = _extend(pipe, first)
        assert _ids(listed) == [str(cid) for cid in range(110, 132)]
        results = _browse_view(pipe, listed, "open_chat", chat="131")
        assert _ids(results) == _ids(listed)
        assert _block(results, "chat")["value"] == "131"
        fake.sent_requests.clear()
        returned = _browse_view(pipe, results, "open_folder", folder="main")
        back = _load_all(pipe, _browse_view(pipe, returned, "open_folder", folder="9"))
        assert _ids(back) == _ids(listed)
        assert "value" not in _block(back, "chat")
        assert not any(r["@type"] in {"searchChatMessages", "getChat"} for r in fake.sent_requests)
    finally:
        pipe.close()


@pytest.mark.parametrize("response", ["empty", "missing"])
def test_refresh_accepts_late_folders_and_removed_folder_requires_new_selection(tmp_path: Path, response: str) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getCurrentState"] = lambda _t, _r: {"@type": "updates", "updates": []}
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": []}

    def while_refreshing(t: FakeTdTransport, _req: dict[str, object]) -> dict[str, object]:
        t.push_event(_folder_update((9, "🌏 News")))
        return {"@type": "updates", "updates": [_folder_update((8, "Old"))]}

    def remove_folder(t: FakeTdTransport, _req: dict[str, object]) -> dict[str, object]:
        t.push_event(_folder_update())
        if response == "missing":
            return {"@type": "error", "code": 400, "message": "Chat list not found"}
        return {"@type": "chats", "chat_ids": []}

    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        initial = _browse_view(pipe)
        assert _ids(initial, "folder") == ["main", "archive"]
        fake.handlers["getCurrentState"] = while_refreshing
        updated = _browse_view(pipe, initial, "refresh_chats")
        assert _ids(updated, "folder") == ["main", "9", "archive"]
        fake.handlers["getChats"] = remove_folder
        removed = _browse_view(pipe, updated, "open_folder", folder="9")
        assert "文件夹已移除" in str(removed["blocks"])
        assert _ids(removed, "folder") == ["main", "archive"]
    finally:
        pipe.close()


def test_reordered_chats_append_without_replacing_selection(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    order = list(range(1, 22))
    group = {"@type": "chatListFolder", "chat_folder_id": 9}
    fake.handlers["getCurrentState"] = lambda _t, _r: {"@type": "updates", "updates": [_folder_update((9, "Group"))]}
    fake.handlers["getChats"] = lambda _t, req: {
        "@type": "chats",
        "chat_ids": order[: int(str(req["limit"]))] if req["chat_list"] == group else [],
    }
    fake.handlers["getChat"] = lambda _t, req: {
        "@type": "chat",
        "id": req["chat_id"],
        "title": f"Chat {req['chat_id']}",
        "chat_lists": [group] if req["chat_id"] in order else [],
        "positions": [{"list": group, "order": "100"}],
    }
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        folders = _browse_view(pipe)
        first = _browse_view(pipe, folders, "open_folder", folder="9")
        assert _ids(first) == [str(cid) for cid in order[:-1]]
        order.insert(0, order.pop())
        selected = _browse_view(pipe, first, "open_chat", chat="7")
        second = _extend(pipe, selected)
        assert _ids(second) == [*_ids(first), "21"]
        assert _block(second, "chat")["value"] == "7"
        back = _browse_view(pipe, second, "open_chat", chat="21")
        assert _ids(back) == _ids(second)
        order.remove(7)
        changed = _browse_view(pipe, back, "open_folder", folder="9")
        assert _ids(changed) == [str(cid) for cid in order]
        assert "value" not in _block(changed, "chat")
        assert not _block(changed, "chat")["more"]
    finally:
        pipe.close()


def test_extend_beyond_one_hundred_chats_checks_offset_and_keeps_media(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    ids = list(range(1, 143))
    fake.handlers["getChats"] = lambda _t, r: {
        "@type": "chats",
        "chat_ids": ids[: int(str(r["limit"]))],
        "total_count": len(ids),
    }
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        opening = _browse_view(pipe)
        assert "error" in _extend_request(pipe, opening, "topic", 0)
        assert "error" in _extend_request(pipe, opening, "chat", len(_ids(opening)) + 1)
        media = _browse_view(pipe, opening, "open_chat", chat="7")
        assert "error" in _extend_request(pipe, opening, "chat", len(_ids(opening)))
        first = _extend(pipe, media)
        again = _extend(pipe, media)
        assert first == again
        complete = _load_all(pipe, first)
        assert _ids(complete) == [str(SAVED_USER_ID), *map(str, ids)]
        assert "error" in _extend_request(pipe, complete, "chat", len(_ids(complete)))
        assert _block(complete, "chat")["value"] == "7"
        selected = _browse_view(pipe, complete, "open_chat", chat=str(ids[-1]))
        assert _block(selected, "chat")["value"] == str(ids[-1])
        fake.sent_requests.clear()
        refreshed = _browse_view(pipe, selected, "refresh_chats")
        assert _ids(refreshed) == _ids(opening)
        assert "value" not in _block(refreshed, "chat")
        assert not any(r["@type"] == "searchChatMessages" for r in fake.sent_requests)
    finally:
        pipe.close()


@pytest.mark.parametrize(
    ("code", "message", "kind"),
    [
        (500, "NETWORK_UNAVAILABLE", "network"),
        (502, "Bad Gateway", "network"),
        (503, "Service Unavailable", "network"),
        (504, "Gateway Timeout", "network"),
        (429, "FLOOD_WAIT_2", "rate_limited"),
        (400, "PROXY_CONNECTION_FAILED", "proxy"),
    ],
)
def test_mid_batch_error_does_not_advance_visible_chat_offset(
    tmp_path: Path, code: int, message: str, kind: str
) -> None:
    fake = _make_resolve_fake()
    ids = list(range(1, 24))
    fake.handlers["getChats"] = lambda _t, r: {"@type": "chats", "chat_ids": ids[: int(str(r["limit"]))]}
    original = fake.handlers["getChat"]
    fake.handlers["getChat"] = lambda t, r: (
        {"@type": "error", "code": code, "message": message} if r["chat_id"] == ids[-2] else original(t, r)
    )
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        first = _browse_view(pipe)
        error = _extend_request(pipe, first, "chat", len(_ids(first)))
        assert _obj(error["error"])["kind"] == kind
        fake.handlers["getChat"] = original
        recovered = _extend(pipe, first)
        assert _ids(recovered) == [str(SAVED_USER_ID), *map(str, ids)]
        assert not _block(recovered, "chat")["more"]
    finally:
        pipe.close()


def test_short_chat_prefix_can_retry_without_skipping_or_ending_the_list(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    ids = [1, 2, 3]
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": ids[:], "total_count": 5}
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        first = _browse_view(pipe)
        assert _ids(first) == ["7001", "1", "2", "3"]
        response = _extend_request(pipe, first, "chat", len(_ids(first)))
        assert _obj(response["error"])["kind"] == "changed"
        ids[:] = [5, 2, 3, 1, 4]
        complete = _extend(pipe, first)
        assert _ids(complete) == [*_ids(first), "5", "4"]
        assert not _block(complete, "chat")["more"]
    finally:
        pipe.close()


def test_media_extension_retries_server_error_and_keeps_earlier_selection(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": []}
    earlier = _video_message(_VideoSpec(SAVED_USER_ID, 1 << 20, 1))
    latest = _video_message(_VideoSpec(SAVED_USER_ID, 2 << 20, 2))
    fake.handlers["searchChatMessages"] = lambda _t, _r: {
        "@type": "foundChatMessages",
        "messages": [latest],
        "next_from_message_id": earlier["id"],
    }
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        view = _browse_view(pipe, _browse_view(pipe), "open_chat", chat=str(SAVED_USER_ID))
        selected = _ids(view, "preview")
        fake.handlers["searchChatMessages"] = lambda _t, _r: {
            "@type": "error",
            "code": 500,
            "message": "Internal Server Error",
        }
        error = _obj(_extend_request(pipe, view, "preview", len(selected))["error"])
        assert error["kind"] == "network"
        assert "Internal Server Error" in str(error["message"])
        fake.handlers["searchChatMessages"] = lambda _t, r: {
            "@type": "foundChatMessages",
            "messages": [earlier] if r["from_message_id"] == earlier["id"] else [],
            "next_from_message_id": 0,
        }
        complete = _extend(pipe, view, "preview")
        assert _ids(complete, "preview") == [*selected, f"{SAVED_USER_ID}:{earlier['id']}"]
        pipe.send(
            {
                "id": 3,
                "op": "browse",
                "flow": "folders",
                "event": "submit",
                "rev": view["rev"],
                "action": "import_page",
                "values": {"preview": selected},
            }
        )
        entries = _items(_obj(pipe.recv_terminal(3)[0]["ok"])["entries"])
        assert [entry["id"] for entry in entries] == selected
    finally:
        pipe.close()


def test_caption_uses_only_unambiguous_album_and_omits_title(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": []}

    def clip(number: int, album: str, text: str, file_name: str = "Clip.mp4") -> dict[str, object]:
        row = _video_message(_VideoSpec(SAVED_USER_ID, number << 20, number, file_name=file_name))
        row["content"] = {**_obj(row["content"]), "caption": {"text": text}}
        row["media_album_id"] = album
        return row

    long_text = "山川" * 300
    same_prefix = "山" * 1365
    rows = [
        clip(12, "102", same_prefix + "甲"),
        clip(11, "102", same_prefix + "乙"),
        clip(10, "102", ""),
        clip(9, "-100", "Clip\r\n云层\x00和风\n下一行"),
        clip(8, "-100", ""),
        clip(7, "0", "旁边的文字"),
        clip(6, "0", ""),
        clip(5, "101", "海"),
        clip(4, "101", "岛"),
        clip(3, "101", ""),
        clip(2, "0", "Clip"),
        clip(1, "0", long_text, file_name=""),
    ]
    fake.handlers["searchChatMessages"] = lambda _t, _r: {
        "@type": "foundChatMessages",
        "messages": rows,
        "next_from_message_id": 0,
    }
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        view = _browse_view(pipe, _browse_view(pipe), "open_chat", chat=str(SAVED_USER_ID))
        items = _items(_block(view, "preview")["items"])
        assert items[0]["caption"] == items[1]["caption"]
        assert "caption" not in items[2]
        assert [item.get("caption") for item in items[3:-1]] == [
            "云层 和风\n下一行",
            "云层 和风\n下一行",
            "旁边的文字",
            None,
            "海",
            "岛",
            None,
            None,
        ]
        last = items[-1]
        assert str(last["title"]).removesuffix("...") + str(last["caption"]).removeprefix("…") == long_text
    finally:
        pipe.close()


def test_text_only_batches_advance_cursor_without_losing_media(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": []}
    text: dict[str, object] = {
        "@type": "message",
        "chat_id": SAVED_USER_ID,
        "id": 2 << 20,
        "content": {"@type": "messageText", "text": {"@type": "formattedText", "text": "Hello"}},
    }
    media = _video_message(_VideoSpec(SAVED_USER_ID, 1 << 20, 20))
    earlier = {**text, "id": 3 << 20}
    first = {**text, "id": 4 << 20}
    pages: dict[object, list[dict[str, object]]] = {
        0: [first],
        4 << 20: [first, earlier],
        3 << 20: [earlier, text],
        2 << 20: [text, media],
        1 << 20: [],
    }
    fake.handlers["getChatHistory"] = lambda _t, r: {"@type": "messages", "messages": pages[r["from_message_id"]]}
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        selected = _browse_view(pipe, _browse_view(pipe), "open_chat", chat=str(SAVED_USER_ID))
        empty = _browse_view(pipe, selected, "search", media_type="all")
        assert not _ids(empty, "preview")
        first_empty = _extend(pipe, empty, "preview")
        assert _extend(pipe, empty, "preview") == first_empty
        second_empty = _extend(pipe, first_empty, "preview")
        assert not _ids(second_empty, "preview")
        assert "error" in _extend_request(pipe, empty, "preview", 0)
        results = _load_all(pipe, second_empty, "preview")
        assert _ids(results, "preview") == [f"{SAVED_USER_ID}:{1 << 20}"]
        assert not _block(results, "preview")["more"]
    finally:
        pipe.close()


def test_invalid_keyword_stays_on_current_view_without_searching_or_truncating(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": list(range(1, 22))}
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        chats = _browse_view(pipe)
        too_long = "中" * 1366
        selected = _browse_view(pipe, chats, "open_chat", chat=str(SAVED_USER_ID))
        valid = "中" * 1365 + "a"
        results = _browse_view(pipe, selected, "search", keyword=valid)
        retry = _browse_view(pipe, results, "search", keyword=too_long)
        assert "4096" in str(retry["blocks"])
        assert valid in str(retry["blocks"])
        _browse_view(pipe, retry, "search", keyword="ok")
        searches = [(r["query"], r["limit"]) for r in fake.sent_requests if r["@type"] == "searchChatMessages"]
        assert searches == [("", 20), (valid, 20), ("ok", 20)]
    finally:
        pipe.close()


@pytest.mark.parametrize(
    ("message", "removed", "kind"), [("Chat list not found", False, "other"), ("NETWORK_UNAVAILABLE", True, "network")]
)
def test_folder_failure_stays_visible_without_confirmed_removal(
    tmp_path: Path, message: str, *, removed: bool, kind: str
) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getCurrentState"] = lambda _t, _r: {"@type": "updates", "updates": [_folder_update((9, "Group"))]}
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": []}

    def fail(t: FakeTdTransport, _req: dict[str, object]) -> dict[str, object]:
        if removed:
            t.push_event(_folder_update())
        return {"@type": "error", "code": 400, "message": message}

    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        folders = _browse_view(pipe)
        fake.handlers["getChats"] = fail
        pipe.send(
            {
                "id": 3,
                "op": "browse",
                "flow": "folders",
                "event": "submit",
                "rev": folders["rev"],
                "action": "open_folder",
                "values": {"folder": "9"},
            }
        )
        assert _obj(pipe.recv_terminal(3)[0]["error"])["kind"] == kind
    finally:
        pipe.close()


@pytest.mark.parametrize("request_type", ["getChats", "getChat", "getCurrentState"])
def test_folder_errors_are_not_empty_results(tmp_path: Path, request_type: str) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": [123]}
    fake.handlers[request_type] = lambda _t, _r: {"@type": "error", "code": 500, "message": "NETWORK_UNAVAILABLE"}
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        request: dict[str, object] = {"id": 1, "op": "browse", "flow": "folders", "event": "open", "entry": "channels"}
        pipe.send(request)
        assert _obj(pipe.recv_terminal(int(str(request["id"])))[0]["error"])["kind"] == "network"
    finally:
        pipe.close()


def test_saved_history_in_new_database_and_wrong_account_chat(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": []}
    fake.handlers["getChatHistory"] = lambda _t, _r: {"@type": "messages", "messages": []}
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        selected = _browse_view(pipe, _browse_view(pipe), "open_chat", chat=str(SAVED_USER_ID))
        history = _browse_view(pipe, selected, "search", media_type="all")
        assert "发给自己的文件" in str(history["blocks"])
        assert not _ids(history, "preview")
        assert _block(history, "preview")["more"] is False
        fake.handlers["createPrivateChat"] = lambda _t, _r: {
            "@type": "chat",
            "id": SAVED_USER_ID,
            "type": {"@type": "chatTypePrivate", "user_id": 888},
        }
        pipe.send({"id": 4, "op": "browse", "flow": "saved", "event": "open", "entry": "saved"})
        assert _obj(pipe.recv_terminal(4)[0]["error"])["kind"] == "changed"
    finally:
        pipe.close()


def test_browse_channels_sponsored_messages_pagination_and_saved_messages(tmp_path: Path) -> None:
    fake = FakeTdTransport(initial_auth_state={"@type": "authorizationStateReady"})
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": SAVED_USER_ID, "first_name": "Alice"}
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": [-1000000000888]}
    fake.handlers["getChat"] = lambda _t, req: {
        "@type": "chat",
        "id": req["chat_id"],
        "title": "Cinema Channel",
        "chat_lists": [{"@type": "chatListMain"}],
        "type": {"@type": "chatTypeSupergroup", "supergroup_id": 888, "is_channel": True},
    }
    fake.handlers["getSupergroup"] = lambda _t, _r: {
        "@type": "supergroup",
        "id": 888,
        "usernames": {"editable_username": "cinema_pub"},
    }
    fake.handlers["getChatSponsoredMessages"] = lambda _t, _r: {
        "@type": "sponsoredMessages",
        "messages": [
            {
                "@type": "sponsoredMessage",
                "title": "Official Ad",
                "content": {
                    "@type": "messageText",
                    "text": {"@type": "formattedText", "text": "Try Sponsor App\nLine 2\u0085Control"},
                },
                "sponsor": {"@type": "messageSponsor", "url": "https://sponsor.example"},
            }
        ],
    }

    def handle_search(_t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        chat_id = int(str(req["chat_id"]))
        from_id = int(str(req["from_message_id"]))
        if chat_id == SAVED_USER_ID:
            return {
                "@type": "foundChatMessages",
                "messages": [_video_message(_VideoSpec(chat_id=SAVED_USER_ID, msg_id=5 << 20, file_id=50, size=2048))],
                "next_from_message_id": 0,
            }
        if from_id == 0:
            return {
                "@type": "foundChatMessages",
                "messages": [
                    _video_message(
                        _VideoSpec(chat_id=-1000000000888, msg_id=100 << 20, file_id=20, size=5000, duration=60)
                    ),
                    _video_message(
                        _VideoSpec(chat_id=-1000000000888, msg_id=99 << 20, file_id=21, size=6000, duration=70)
                    ),
                ],
                "next_from_message_id": 99 << 20,
            }
        return {
            "@type": "foundChatMessages",
            "messages": [
                _video_message(
                    _VideoSpec(
                        chat_id=-1000000000888,
                        msg_id=50 << 20,
                        file_id=22,
                        size=PAGE_TWO_SIZE,
                        duration=int(PAGE_TWO_DURATION),
                    )
                )
            ],
            "next_from_message_id": 0,
        }

    fake.handlers["searchChatMessages"] = handle_search
    pipe, _ = _open_pipe(fake, tmp_path / "browse")
    try:
        pipe.send({"id": 1, "op": "browse", "flow": "b_ch", "event": "open", "entry": "channels", "account_id": "7001"})
        v1 = _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["view"])
        chat_list = _block(v1, "chat")
        assert [str(it["id"]) for it in _items(chat_list["items"])] == ["7001", "-1000000000888"]

        pipe.send(
            {
                "id": 2,
                "op": "browse",
                "flow": "b_ch",
                "event": "submit",
                "rev": 1,
                "action": "open_chat",
                "values": {"chat": "-1000000000888"},
            }
        )
        v2 = _obj(_obj(pipe.recv_terminal(2)[0]["ok"])["view"])
        notes = [b for b in _items(v2["blocks"]) if b["type"] == "note"]
        sponsor_note = next(n for n in notes if "Try Sponsor App" in str(n["text"]))
        assert not any(unicodedata.category(ch) == "Cc" for ch in str(sponsor_note["text"]))
        assert any(_obj(note.get("text_i18n")).get("en") == "Sponsored messages" for note in notes)
        assert _block(v2, "preview")["more"] is True
        fields = _items(next(b for b in _items(v2["blocks"]) if b["type"] == "form")["fields"])
        assert [field["key"] for field in fields] == ["media_type", "keyword"]
        assert fields[0]["on_change"] == "search"
        pipe.send(
            {
                "id": 3,
                "op": "browse",
                "flow": "b_ch",
                "event": "extend",
                "rev": 2,
                "key": "preview",
                "offset": 2,
                "progress": 0,
            }
        )
        result = _obj(pipe.recv_terminal(3)[0]["ok"])
        assert not result["more"]
        current = _items(result["items"])
        chosen = [_ids(v2, "preview")[0], str(current[0]["id"])]
        pipe.send(
            {
                "id": 4,
                "op": "browse",
                "flow": "b_ch",
                "event": "submit",
                "rev": 2,
                "action": "import_page",
                "values": {"preview": chosen},
            }
        )
        entries = _items(_obj(pipe.recv_terminal(4)[0]["ok"])["entries"])
        assert [entry["id"] for entry in entries] == chosen
        assert str(entries[0]["url"]).startswith("https://telegram.solen.invalid/")
        assert entries[-1]["size"] == PAGE_TWO_SIZE
        assert entries[-1]["duration"] == PAGE_TWO_DURATION

        pipe.send({"id": 5, "op": "browse", "flow": "b_sv", "event": "open", "entry": "saved", "account_id": "7001"})
        assert _obj(_obj(pipe.recv_terminal(5)[0]["ok"])["view"])["rev"] == 1
        pipe.send(
            {
                "id": 6,
                "op": "browse",
                "flow": "b_sv",
                "event": "submit",
                "rev": 1,
                "action": "import_page",
                "values": {"preview": [f"{SAVED_USER_ID}:{5 << 20}"]},
            }
        )
        sv_entries = _items(_obj(pipe.recv_terminal(6)[0]["ok"])["entries"])
        assert str(sv_entries[0]["url"]).startswith("https://telegram.solen.invalid/")
        pipe.send({"id": 7, "op": "shutdown"})
        pipe.recv_terminal(7)
    finally:
        pipe.close()


@pytest.mark.parametrize("scope", ["selected", "subset", "page"])
def test_browse_imports_selected_or_all_loaded_media_without_guessing_more_results(tmp_path: Path, scope: str) -> None:
    fake = _make_resolve_fake()
    messages = [_video_message(_VideoSpec(SAVED_USER_ID, n << 20, n)) for n in range(20, 0, -1)]
    fake.handlers["searchChatMessages"] = lambda _t, _r: {
        "@type": "foundChatMessages",
        "messages": messages,
        "next_from_message_id": 0,
    }
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        pipe.send({"id": 1, "op": "browse", "flow": "pick", "event": "open", "entry": "saved"})
        view = _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["view"])
        actions = _items(view["actions"])
        assert not _block(view, "preview")["more"]
        assert actions[0]["id"] == "search"
        assert "keyword" in as_list(actions[0]["send"])
        pick = next(a for a in actions if a["id"] == "import_page")
        preview = _block(view, "preview")
        assert preview["type"] == "multi_list"
        assert preview["value"] == []
        ids = [f"{SAVED_USER_ID}:{msg['id']}" for msg in messages]
        selected = {"selected": ids[7:8], "subset": ids[2:7:2], "page": ids}[scope]
        values = {"preview": selected}
        pipe.send(
            {
                "id": 2,
                "op": "browse",
                "flow": "pick",
                "event": "submit",
                "rev": view["rev"],
                "action": pick["id"],
                "values": {str(k): values[str(k)] for k in as_list(pick["send"])},
            }
        )
        entries = _items(_obj(pipe.recv_terminal(2)[0]["ok"])["entries"])
        assert [entry["id"] for entry in entries] == selected
    finally:
        pipe.close()


def test_expired_login_code_can_be_replaced_without_reopening_login(tmp_path: Path) -> None:
    fake, phones = _make_qr_to_phone_fake("example", 5)
    fake.handlers["checkAuthenticationCode"] = lambda _t, _r: {
        "@type": "error",
        "code": 400,
        "message": "PHONE_CODE_EXPIRED: 12345",
    }
    phone = "+8613800001234"
    pipe, _ = _open_pipe(fake, tmp_path, _HelloOpts(role="login", account_id=None))
    try:
        pipe.send({"id": 1, "op": "login", "event": "open", "flow": "retry"})
        view = _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["view"])
        actions: list[tuple[str, dict[str, str]]] = [
            ("use_phone", {}),
            ("send_code", {"phone": phone}),
            ("verify_code", {"code": "12345"}),
            ("send_code", {"phone": phone}),
        ]
        for rid, (action, values) in enumerate(actions, start=2):
            assert any(a["id"] == action for a in _items(view["actions"]))
            pipe.send(
                {
                    "id": rid,
                    "op": "login",
                    "flow": "retry",
                    "event": "submit",
                    "rev": view["rev"],
                    "action": action,
                    "values": values,
                }
            )
            view = _obj(_obj(pipe.recv_terminal(rid)[0]["ok"])["view"])
            if action == "verify_code":
                note, form = _items(view["blocks"])
                assert "expired" in str(_obj(note["text_i18n"])["en"])
                assert "12345" not in str(view)
                assert _items(form["fields"])[0]["value"] == phone
        assert phones == [phone, phone]
        assert any(a["id"] == "verify_code" for a in _items(view["actions"]))
    finally:
        pipe.close()


def _make_download_fake(
    payload: bytes,
    cache_src: Path,
    refreshed_file_id: int,
) -> tuple[FakeTdTransport, list[tuple[int, int]], list[int]]:
    downloaded_end = 0
    download_calls: list[tuple[int, int]] = []
    deleted_ids: list[int] = []

    fake = FakeTdTransport(initial_auth_state={"@type": "authorizationStateReady"})
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": SAVED_USER_ID, "first_name": "Alice"}
    fake.handlers["getChat"] = lambda _t, req: {"@type": "chat", "id": req["chat_id"], "title": "Chan"}
    fake.handlers["getMessageProperties"] = lambda _t, _r: {"@type": "messageProperties", "can_be_saved": True}
    fake.handlers["getMessage"] = lambda _t, req: _video_message(
        _VideoSpec(
            chat_id=int(str(req["chat_id"])),
            msg_id=int(str(req["message_id"])),
            file_id=refreshed_file_id,
            unique_id="uid-stable-777",
            size=len(payload),
        )
    )

    def make_file_obj(*, offset: int, prefix: int, total_done: int, completed: bool, active: bool) -> dict[str, object]:
        return {
            "@type": "file",
            "id": refreshed_file_id,
            "size": len(payload),
            "expected_size": len(payload),
            "local": {
                "@type": "localFile",
                "path": str(cache_src) if completed else "",
                "can_be_downloaded": True,
                "is_downloading_active": active,
                "is_downloading_completed": completed,
                "download_offset": offset,
                "downloaded_prefix_size": prefix,
                "downloaded_size": total_done,
            },
            "remote": {"@type": "remoteFile", "unique_id": "uid-stable-777"},
        }

    def handle_download_file(_t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        nonlocal downloaded_end
        req_offset = int(str(req.get("offset") or 0))
        req_limit = int(str(req.get("limit") or 0))
        download_calls.append((req_offset, req_limit))
        req_end = len(payload) if req_limit == 0 else min(len(payload), req_offset + req_limit)
        if req_offset <= downloaded_end:
            downloaded_end = max(downloaded_end, req_end)
        done_all = downloaded_end >= len(payload)
        if done_all:
            cache_src.write_bytes(payload)
        return make_file_obj(
            offset=req_offset,
            prefix=max(0, downloaded_end - req_offset),
            total_done=downloaded_end,
            completed=done_all,
            active=not done_all,
        )

    def handle_delete_file(_t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        deleted_ids.append(int(str(req["file_id"])))
        if cache_src.exists():
            cache_src.unlink()
        return {"@type": "ok"}

    fake.handlers["getFile"] = lambda _t, _r: make_file_obj(
        offset=0,
        prefix=downloaded_end,
        total_done=downloaded_end,
        completed=downloaded_end >= len(payload),
        active=False,
    )
    fake.handlers["downloadFile"] = handle_download_file
    fake.handlers["deleteFile"] = handle_delete_file
    return fake, download_calls, deleted_ids


def test_download_refresh_file_id_throttle_nlink_one_and_changed(tmp_path: Path) -> None:
    payload = b"SOLEN-TELEGRAM-PAYLOAD-0123456789" * 26000
    cache_src = tmp_path / "td_cache_file.mp4"
    staging_dir = tmp_path / "staging"
    staging_dir.mkdir()
    refreshed_file_id = 777
    fake, download_calls, deleted_ids = _make_download_fake(payload, cache_src, refreshed_file_id)

    pipe, _ = _open_pipe(fake, tmp_path / "dl")
    try:
        pipe.send(
            {
                "id": 1,
                "op": "download",
                "url": "https://t.me/c/100/42",
                "account_id": "7001",
                "media_id": "-1000000000100:44040192",
                "format": {"id": "uid-stable-777", "ext": "mp4"},
                "dir": str(staging_dir),
                "name": "media.mp4",
                "speed_limit": 2 * 1024 * 1024,
                "proxy": "",
                "cookies": [],
                "site": "t.me",
            }
        )
        dl_ok, intermediates = pipe.recv_terminal(1, timeout=10.0)
        assert dl_ok == {"id": 1, "ok": {}}
        assert any("progress" in m for m in intermediates)
        min_expected_chunks = 3
        assert len(download_calls) >= min_expected_chunks
        assert all(off == 0 for off, _ in download_calls)
        target = staging_dir / "media.mp4"
        assert target.read_bytes() == payload
        assert target.stat().st_nlink == 1
        assert refreshed_file_id in deleted_ids
        assert not cache_src.exists()

        pipe.send(
            {
                "id": 2,
                "op": "download",
                "url": "https://t.me/c/100/42",
                "account_id": "7001",
                "media_id": "-1000000000100:44040192",
                "format": {"id": "uid-old-mismatch", "ext": "mp4"},
                "dir": str(staging_dir),
                "name": "mismatch.mp4",
                "speed_limit": None,
                "proxy": "",
                "cookies": [],
                "site": "t.me",
            }
        )
        assert _obj(pipe.recv_terminal(2)[0]["error"])["kind"] == "changed"
        pipe.send({"id": 3, "op": "shutdown"})
        pipe.recv_terminal(3)
    finally:
        pipe.close()


def test_download_cooperative_cancel_and_cleanup(tmp_path: Path) -> None:
    staging_dir = tmp_path / "staging"
    staging_dir.mkdir()
    refreshed_file_id = 888
    cancelled_ids: list[int] = []
    deleted_ids: list[int] = []
    cancel_gate = threading.Event()

    fake = FakeTdTransport(initial_auth_state={"@type": "authorizationStateReady"})
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": SAVED_USER_ID, "first_name": "Alice"}
    fake.handlers["getChat"] = lambda _t, req: {"@type": "chat", "id": req["chat_id"], "title": "Chan"}
    fake.handlers["getMessageProperties"] = lambda _t, _r: {"@type": "messageProperties", "can_be_saved": True}
    fake.handlers["getMessage"] = lambda _t, req: _video_message(
        _VideoSpec(
            chat_id=int(str(req["chat_id"])),
            msg_id=int(str(req["message_id"])),
            file_id=refreshed_file_id,
            unique_id="uid-stable-888",
            size=65536,
        )
    )

    def make_active_file(*, done: int, active: bool) -> dict[str, object]:
        return {
            "@type": "file",
            "id": refreshed_file_id,
            "size": 65536,
            "expected_size": 65536,
            "local": {
                "@type": "localFile",
                "path": "",
                "can_be_downloaded": True,
                "is_downloading_active": active,
                "is_downloading_completed": False,
                "downloaded_prefix_size": done,
                "downloaded_size": done,
            },
            "remote": {"@type": "remoteFile", "unique_id": "uid-stable-888"},
        }

    def handle_slow(_t: FakeTdTransport, _r: dict[str, object]) -> dict[str, object]:
        cancel_gate.set()
        return make_active_file(done=1024, active=True)

    def handle_cancel(_t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        cancelled_ids.append(int(str(req["file_id"])))
        return {"@type": "ok"}

    def handle_delete(_t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        deleted_ids.append(int(str(req["file_id"])))
        return {"@type": "ok"}

    fake.handlers["getFile"] = lambda _t, _r: make_active_file(done=0, active=False)
    fake.handlers["downloadFile"] = handle_slow
    fake.handlers["cancelDownloadFile"] = handle_cancel
    fake.handlers["deleteFile"] = handle_delete

    pipe, _ = _open_pipe(fake, tmp_path / "cancel")
    try:
        pipe.send(
            {
                "id": 1,
                "op": "download",
                "url": "https://t.me/c/100/42",
                "account_id": "7001",
                "media_id": "-1000000000100:44040192",
                "format": {"id": "uid-stable-888", "ext": "mp4"},
                "dir": str(staging_dir),
                "name": "cancelled.mp4",
                "speed_limit": None,
                "proxy": "",
                "cookies": [],
                "site": "t.me",
            }
        )
        assert cancel_gate.wait(timeout=3.0)
        pipe.send({"id": 2, "op": "cancel", "target_id": 1})
        assert pipe.recv_terminal(2)[0] == {"id": 2, "ok": {"cancelled": True}}
        assert _obj(pipe.recv_terminal(1)[0]["error"])["kind"] == "cancelled"
        assert refreshed_file_id in cancelled_ids

        pipe.send(
            {
                "id": 3,
                "op": "cleanup",
                "url": "https://t.me/c/100/42",
                "account_id": "7001",
                "media_id": "-1000000000100:44040192",
                "format_id": "uid-stable-888",
            }
        )
        assert pipe.recv_terminal(3)[0] == {"id": 3, "ok": {}}
        assert refreshed_file_id in deleted_ids

        pipe.send({"id": 4, "op": "shutdown"})
        pipe.recv_terminal(4)
    finally:
        pipe.close()


def test_start_failure_closes_client_and_cancel_wakes_blocked_td_call(tmp_path: Path) -> None:
    # 1. start() 途中失败（setTdlibParameters 报错）必须关闭客户端并回收线程
    fake_fail = FakeTdTransport()
    fake_fail.handlers["setTdlibParameters"] = lambda _t, _r: {
        "@type": "error",
        "code": 400,
        "message": "INVALID_PARAMETERS",
    }
    pipe_f, _ = _open_pipe(fake_fail, tmp_path / "startfail", _HelloOpts(role="login", account_id=None))
    try:
        pipe_f.send({"id": 1, "op": "login", "flow": "f_bad", "event": "open", "proxy": ""})
        err_resp = pipe_f.recv_terminal(1)[0]
        assert "error" in err_resp
        assert any(r.get("@type") == "close" for r in fake_fail.sent_requests)
        pipe_f.send({"id": 2, "op": "shutdown"})
        pipe_f.recv_terminal(2)
    finally:
        pipe_f.close()

    # 2. 阻塞在 TDLib call 的 resolve 收到 op: "cancel" 立刻被唤醒返回 cancelled
    entered = threading.Event()
    fake_hang = FakeTdTransport(initial_auth_state={"@type": "authorizationStateReady"})

    def hang_link_info(_t: FakeTdTransport, _r: dict[str, object]) -> dict[str, object] | None:
        entered.set()
        return None

    fake_hang.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": SAVED_USER_ID}
    fake_hang.handlers["getMessageLinkInfo"] = hang_link_info
    pipe_h, _ = _open_pipe(fake_hang, tmp_path / "hang")
    try:
        pipe_h.send({"id": 1, "op": "resolve", "url": "https://t.me/telegram/200", "account_id": "7001"})
        assert entered.wait(timeout=3.0)
        # 另一条走不同代理的请求不能将已在途的请求切换到自己的线路。
        pipe_h.send({"id": 2, "op": "resolve", "url": "https://t.me/telegram/200", "proxy": "socks5://127.0.0.1:7897"})
        assert _obj(pipe_h.recv_terminal(2)[0]["error"])["kind"] == "proxy"
        assert not any(r.get("@type") == "addProxy" for r in fake_hang.sent_requests)
        t0 = time.monotonic()
        pipe_h.send({"id": 3, "op": "cancel", "target_id": 1})
        assert pipe_h.recv_terminal(3)[0] == {"id": 3, "ok": {"cancelled": True}}
        cancelled_resp = pipe_h.recv_terminal(1, timeout=3.0)[0]
        assert _obj(cancelled_resp["error"])["kind"] == "cancelled"
        max_cancel_latency = 2.0
        assert time.monotonic() - t0 < max_cancel_latency
        pipe_h.send({"id": 4, "op": "shutdown"})
        pipe_h.recv_terminal(4)
    finally:
        pipe_h.close()


@pytest.mark.parametrize("link", ["https://t.me/c/888888/1048576", "https://t.me/newsroom/1048576"])
def test_missing_server_message_never_falls_back_to_message_one_or_another_chat(tmp_path: Path, link: str) -> None:
    fake = _make_resolve_fake()
    channel = -1_000_000_888_888
    fake.handlers["getMessageLinkInfo"] = lambda _t, _r: {"@type": "messageLinkInfo", "chat_id": channel}

    def get_message(_t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        cid, mid = int(str(req["chat_id"])), int(str(req["message_id"]))
        if cid in (888888, -888888) or mid == 1 << 20:
            return _video_message(_VideoSpec(cid, mid, 77))
        return {"@type": "error", "code": 404, "message": "Message not found"}

    fake.handlers["getMessage"] = get_message
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        pipe.send({"id": 1, "op": "resolve", "url": link})
        assert _obj(pipe.recv_terminal(1)[0]["error"])["kind"] == "unavailable"
        fake.handlers["getMessageLinkInfo"] = lambda _t, _r: {
            "@type": "error",
            "code": 400,
            "message": "CHANNEL_PRIVATE",
        }
        pipe.send({"id": 2, "op": "resolve", "url": link})
        assert _obj(pipe.recv_terminal(2)[0]["error"])["kind"] == "account_required"
    finally:
        pipe.close()


@pytest.mark.parametrize(("cid", "mid"), [(-1_000_000_000_555, 1 << 20), (555, 42 << 20), (-555, 42 << 20)])
def test_private_link_rejects_other_message_or_chat(tmp_path: Path, cid: int, mid: int) -> None:
    fake = _make_resolve_fake()
    fake.handlers["getMessageLinkInfo"] = lambda _t, _r: {
        "@type": "messageLinkInfo",
        "chat_id": -1_000_000_000_555,
        "message": _video_message(_VideoSpec(cid, mid, 77)),
    }
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        pipe.send({"id": 1, "op": "resolve", "url": "https://t.me/c/555/42"})
        assert _obj(pipe.recv_terminal(1)[0]["error"])["kind"] == "changed"
    finally:
        pipe.close()


def _import_media(tmp_path: Path, cid: int, mid: int) -> str:
    fake = _make_resolve_fake()
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": [888888, -888888]}
    fake.handlers["searchChatMessages"] = lambda _t, req: {
        "@type": "foundChatMessages",
        "messages": [_video_message(_VideoSpec(int(str(req["chat_id"])), mid, 77, unique_id="uid-stable-777"))],
        "next_from_message_id": 0,
    }
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        pipe.send({"id": 1, "op": "browse", "flow": "choose", "event": "open", "entry": "channels"})
        view = _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["view"])
        pipe.send(
            {
                "id": 2,
                "op": "browse",
                "flow": "choose",
                "event": "submit",
                "rev": view["rev"],
                "action": "open_chat",
                "values": {"chat": str(cid)},
            }
        )
        selected = _obj(_obj(pipe.recv_terminal(2)[0]["ok"])["view"])
        pipe.send(
            {
                "id": 3,
                "op": "browse",
                "flow": "choose",
                "event": "submit",
                "rev": selected["rev"],
                "action": "import_page",
                "values": {"preview": [f"{cid}:{mid}"]},
            }
        )
        entries = _items(_obj(pipe.recv_terminal(3)[0]["ok"])["entries"])
        assert [entry["id"] for entry in entries] == [f"{cid}:{mid}"]
        return str(entries[0]["url"])
    finally:
        pipe.close()


@pytest.mark.parametrize("cid", [888888, -888888, SAVED_USER_ID])
def test_browse_reopens_exact_account_chat_and_message_after_restart(tmp_path: Path, cid: int) -> None:
    mid = 1_500_000 << 20
    url = _import_media(tmp_path, cid, mid)
    assert url == _import_media(tmp_path, cid, mid)
    assert url.startswith("https://telegram.solen.invalid/")
    payload = b"attachment"
    fake, _, _ = _make_download_fake(payload, tmp_path / "td-cache", 777)
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        pipe.send({"id": 1, "op": "resolve", "url": url})
        media = _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["media"])
        assert media["id"] == f"{cid}:{mid}"
        assert media["page_url"] == url
        download = {
            "op": "download",
            "url": url,
            "media_id": media["id"],
            "format": _items(media["formats"])[0],
            "dir": str(tmp_path),
            "name": "saved.mp4",
        }
        pipe.send({**download, "id": 2, "media_id": f"{-cid}:{mid}"})
        assert _obj(pipe.recv_terminal(2)[0]["error"])["kind"] == "changed"
        assert not (tmp_path / "saved.mp4").exists()
        pipe.send({**download, "id": 3})
        assert pipe.recv_terminal(3)[0] == {"id": 3, "ok": {}}
        assert (tmp_path / "saved.mp4").read_bytes() == payload
        requests = [(r["chat_id"], r["message_id"]) for r in fake.sent_requests if r["@type"] == "getMessage"]
        assert requests == [(cid, mid), (cid, mid)]
        assert not any(r["@type"] == "getMessageLinkInfo" for r in fake.sent_requests)
    finally:
        pipe.close()


def test_resume_after_account_directory_replacement_requires_original_account_and_attachment(tmp_path: Path) -> None:
    cid, mid = 888888, 17 << 20
    url = _import_media(tmp_path / "previous", cid, mid)
    resume = {"op": "resolve", "url": url, "expected_id": f"{cid}:{mid}"}
    fake, _, _ = _make_download_fake(b"resumed", tmp_path / "cache", 777)
    other, _ = _open_pipe(fake, tmp_path / "other", _HelloOpts(account_id="7999"))
    try:
        other.send({**resume, "id": 1})
        assert _obj(other.recv_terminal(1)[0]["error"])["kind"] == "changed"
        assert not fake.sent_requests
    finally:
        other.close()

    pipe, _ = _open_pipe(fake, tmp_path / "relogin")
    try:
        pipe.send({"id": 1, "op": "resolve", "url": url})
        error = _obj(pipe.recv_terminal(1)[0]["error"])
        assert error["kind"] == "unavailable"
        assert "会话列表重新导入" in str(error["message"])
        pipe.send({**resume, "id": 2, "expected_id": f"{-cid}:{mid}"})
        assert _obj(pipe.recv_terminal(2)[0]["error"])["kind"] == "changed"
        assert not fake.sent_requests

        pipe.send({**resume, "id": 3})
        media = _obj(_obj(pipe.recv_terminal(3)[0]["ok"])["media"])
        assert media["id"] == resume["expected_id"]
        download = {
            "op": "download",
            "url": url,
            "media_id": media["id"],
            "dir": str(tmp_path),
            "name": "resume.mp4",
        }
        pipe.send({**download, "id": 4, "format": {"id": "other"}})
        assert _obj(pipe.recv_terminal(4)[0]["error"])["kind"] == "changed"
        assert not (tmp_path / "resume.mp4").exists()
        pipe.send({**download, "id": 5, "format": _items(media["formats"])[0]})
        assert pipe.recv_terminal(5)[0] == {"id": 5, "ok": {}}
        assert (tmp_path / "resume.mp4").read_bytes() == b"resumed"
        fake.handlers["getMessage"] = lambda _t, _r: _video_message(_VideoSpec(cid, mid, 80, unique_id="replaced"))
        pipe.send({**resume, "id": 6})
        assert _obj(pipe.recv_terminal(6)[0]["error"])["kind"] == "changed"
    finally:
        pipe.close()


def test_import_index_retries_after_write_failure_and_accepts_concurrent_submissions(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    fake.handlers["searchChatMessages"] = lambda _t, _r: {
        "@type": "foundChatMessages",
        "messages": [_video_message(_VideoSpec(SAVED_USER_ID, 17 << 20, 77))],
        "next_from_message_id": 0,
    }
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        for req_id in (1, 2):
            pipe.send({"id": req_id, "op": "browse", "flow": str(req_id), "event": "open", "entry": "saved"})
            assert "ok" in pipe.recv_terminal(req_id)[0]
        submit: dict[str, object] = {
            "op": "browse",
            "event": "submit",
            "action": "import_page",
            "rev": 1,
            "values": {"preview": [f"{SAVED_USER_ID}:{17 << 20}"]},
        }
        index = tmp_path / "data" / "imports.sqlite3"
        index.mkdir()
        pipe.send({**submit, "id": 3, "flow": "1"})
        assert _obj(pipe.recv_terminal(3)[0]["error"])["kind"] == "other"
        index.rmdir()
        pipe.send({**submit, "id": 4, "flow": "1"})
        pipe.send({**submit, "id": 5, "flow": "2"})
        results = [pipe.recv(), pipe.recv()]
        assert {reply["id"] for reply in results} == {4, 5}
        urls = [_items(_obj(reply["ok"])["entries"])[0]["url"] for reply in results]
        assert urls[0] == urls[1]
        assert b"demo_clip" not in index.read_bytes()
    finally:
        pipe.close()


def test_import_rejects_a_different_signed_in_account_even_with_the_same_local_index(tmp_path: Path) -> None:
    url = _import_media(tmp_path, 888888, 17 << 20)
    fake = _make_resolve_fake()
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": 7002}
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        pipe.send({"id": 1, "op": "resolve", "url": url})
        assert _obj(pipe.recv_terminal(1)[0]["error"])["kind"] == "account_required"
        assert any(r["@type"] == "close" for r in fake.sent_requests)
        pipe.send({"id": 2, "op": "cleanup", "media_id": f"888888:{17 << 20}", "format_id": "uid-stable-777"})
        assert "ok" in pipe.recv_terminal(2)[0]
        pipe.send({"id": 3, "op": "logout", "account_id": "7001"})
        assert _obj(pipe.recv_terminal(3)[0]["error"])["kind"] == "account_required"
        assert not any(
            r["@type"] in {"getMessage", "logOut", "cancelDownloadFile", "deleteFile"} for r in fake.sent_requests
        )
    finally:
        pipe.close()


@pytest.mark.parametrize("op", ["logout", "cleanup"])
def test_account_mutation_rechecks_cached_identity_before_acting(tmp_path: Path, op: str) -> None:
    fake = _make_resolve_fake()
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        pipe.send({"id": 1, "op": "resolve", "url": "https://t.me/telegram/200"})
        media = _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["media"])
        fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": 7002}
        pipe.send({"id": 2, "op": op, "account_id": "7001", "media_id": media["id"], "format_id": "uid-pub-200"})
        assert _obj(pipe.recv_terminal(2)[0]["error"])["kind"] == "account_required"
        types = {r["@type"] for r in fake.sent_requests}
        assert "close" in types
        assert types.isdisjoint({"logOut", "getMessage", "cancelDownloadFile", "deleteFile"})
    finally:
        pipe.close()


@pytest.mark.parametrize("auth", ["authorizationStateReady", "authorizationStateWaitPhoneNumber"])
def test_logout_closes_offline_or_unauthorized_session_locally(tmp_path: Path, auth: str) -> None:
    fake = FakeTdTransport(initial_auth_state={"@type": auth})
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "error", "code": 500, "message": "NETWORK_UNAVAILABLE"}
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        (tmp_path / "data" / "db").mkdir()
        pipe.send({"id": 1, "op": "logout", "account_id": "7001"})
        response = pipe.recv_terminal(1)[0]
        if auth == "authorizationStateReady":
            assert _obj(response["error"])["kind"] == "network"
        else:
            assert "ok" in response
        types = {r["@type"] for r in fake.sent_requests}
        assert "close" in types
        assert "logOut" not in types
    finally:
        pipe.close()


def test_local_import_rejects_other_accounts_and_replaced_attachments(tmp_path: Path) -> None:
    cid, mid = 888888, 17 << 20
    url = _import_media(tmp_path, cid, mid)
    assert url != _import_media(tmp_path, -cid, mid)
    fake = _make_resolve_fake()
    fake.handlers["getMessage"] = lambda _t, _r: _video_message(_VideoSpec(cid, mid, 80, unique_id="replaced"))
    pipe, _ = _open_pipe(fake, tmp_path)
    try:
        for request in [
            {"id": 1, "op": "resolve", "url": url, "expected_id": f"{cid}:{mid}"},
            {"id": 2, "op": "download", "url": url, "media_id": f"{cid}:{mid}", "dir": str(tmp_path), "name": "a.mp4"},
        ]:
            pipe.send({**request, "account_id": "7999"})
            assert _obj(pipe.recv_terminal(int(str(request["id"])))[0]["error"])["kind"] == "account_required"
        assert not fake.sent_requests
        pipe.send({"id": 3, "op": "resolve", "url": url})
        assert _obj(pipe.recv_terminal(3)[0]["error"])["kind"] == "changed"
    finally:
        pipe.close()


def test_start_pipelines_add_proxy_without_deadlock_and_propagates_proxy_error(tmp_path: Path) -> None:
    fake_ok = FakeTdTransport(initial_auth_state={"@type": "authorizationStateWaitPhoneNumber"})

    def _on_qr(transport: FakeTdTransport, _req: dict[str, object]) -> dict[str, object]:
        transport.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {
                    "@type": "authorizationStateWaitOtherDeviceConfirmation",
                    "link": "tg://login?token=proxied",
                },
            }
        )
        return {"@type": "ok"}

    fake_ok.handlers["requestQrCodeAuthentication"] = _on_qr
    pipe_ok, _ = _open_pipe(
        fake_ok,
        tmp_path / "proxy-ok",
        _HelloOpts(role="login", account_id=None, proxy="http://127.0.0.1:7897"),
    )
    try:
        pipe_ok.send({"id": 1, "op": "login", "flow": "fp1", "event": "open", "proxy": "http://127.0.0.1:7897"})
        resp, _ = pipe_ok.recv_terminal(1, timeout=5.0)
        assert "ok" in resp
        types = [str(r.get("@type")) for r in fake_ok.sent_requests]
        assert types.index("addProxy") < types.index("setTdlibParameters")
        pipe_ok.send({"id": 2, "op": "shutdown"})
        pipe_ok.recv_terminal(2)
    finally:
        pipe_ok.close()

    # addProxy 返回错误时应以 kind="proxy" 上抛并关闭回收客户端
    fake_err = FakeTdTransport(initial_auth_state={"@type": "authorizationStateWaitPhoneNumber"})
    fake_err.handlers["addProxy"] = lambda _t, _r: {"@type": "error", "code": 400, "message": "Proxy rejected"}
    pipe_err, _ = _open_pipe(
        fake_err,
        tmp_path / "proxy-err",
        _HelloOpts(role="login", account_id=None, proxy="http://127.0.0.1:7897"),
    )
    try:
        pipe_err.send({"id": 1, "op": "login", "flow": "fp2", "event": "open", "proxy": "http://127.0.0.1:7897"})
        err_resp, _ = pipe_err.recv_terminal(1, timeout=5.0)
        assert _obj(err_resp["error"])["kind"] == "proxy"
        assert any(r.get("@type") == "close" for r in fake_err.sent_requests)
        pipe_err.send({"id": 2, "op": "shutdown"})
        pipe_err.recv_terminal(2)
    finally:
        pipe_err.close()


def test_request_proxy_survives_speed_control_and_invalid_switch_stops_client(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    pipe, _ = _open_pipe(fake, tmp_path)
    request = {"op": "resolve", "url": "https://t.me/telegram/200"}
    proxy = "socks5://127.0.0.1:7897"
    unsupported = "socks4://127.0.0.1:7897"
    try:
        pipe.send({"id": 1, **request, "proxy": ""})
        assert "media" in _obj(pipe.recv_terminal(1)[0]["ok"])
        # 握手完成后请求指定的代理可能不同于握手快照，调速不能切回旧代理。
        pipe.send({"id": 2, **request, "proxy": proxy})
        assert "media" in _obj(pipe.recv_terminal(2)[0]["ok"])
        pipe.send({"id": 3, "op": "control", "speed_limit": 1024})
        assert "ok" in pipe.recv_terminal(3)[0]
        updates = [r for r in fake.sent_requests if r["@type"] in ("addProxy", "disableProxy")]
        assert [r["@type"] for r in updates] == ["disableProxy", "addProxy"]
        assert _obj(updates[-1]["proxy"])["port"] == EXPECTED_SOCKS_PORT

        pipe.send({"id": 4, "op": "control", "proxy": unsupported})
        assert "error" in pipe.recv_terminal(4)[0]
        assert fake.sent_requests[-1]["@type"] == "close"
        sent = len(fake.sent_requests)
        pipe.send({"id": 5, **request, "proxy": unsupported})
        assert _obj(pipe.recv_terminal(5)[0]["error"])["kind"] == "proxy"
        assert len(fake.sent_requests) == sent

        # SDK 的调速帧还会附上被拒绝的代理，不能干扰已经按业务请求恢复的会话。
        pipe.send({"id": 6, **request, "proxy": proxy})
        assert "media" in _obj(pipe.recv_terminal(6)[0]["ok"])
        assert fake.sent_requests[sent]["@type"] == "addProxy"
        sent = len(fake.sent_requests)
        pipe.send({"id": 7, "op": "control", "speed_limit": 2048})
        assert "ok" in pipe.recv_terminal(7)[0]
        assert len(fake.sent_requests) == sent

        pipe.send({"id": 8, "op": "control", "proxy": proxy})
        assert "ok" in pipe.recv_terminal(8)[0]
        pipe.send({"id": 9, **request, "proxy": ""})
        assert "media" in _obj(pipe.recv_terminal(9)[0]["ok"])
        assert fake.sent_requests[sent]["@type"] == "disableProxy"
    finally:
        pipe.close()


def test_direct_start_propagates_disable_proxy_failure_and_retries(tmp_path: Path) -> None:
    fake = _make_resolve_fake()
    fake.handlers["disableProxy"] = lambda _t, _r: {"@type": "error", "code": 400, "message": "Proxy rejected"}
    proxy = "http://127.0.0.1:7897"
    pipe, _ = _open_pipe(fake, tmp_path, _HelloOpts(proxy=proxy))
    try:
        pipe.send({"id": 1, "op": "control", "proxy": ""})
        assert pipe.recv_terminal(1)[0] == {"id": 1, "ok": {}}
        pipe.send({"id": 2, "op": "resolve", "url": "https://t.me/telegram/200", "proxy": ""})
        assert _obj(pipe.recv_terminal(2)[0]["error"])["kind"] == "proxy"
        del fake.handlers["disableProxy"]
        pipe.send({"id": 3, "op": "resolve", "url": "https://t.me/telegram/200"})
        assert "media" in _obj(pipe.recv_terminal(3)[0]["ok"])
    finally:
        pipe.close()


def _make_qr_to_phone_fake(
    expected_secret: str,
    expected_otp_len: int,
) -> tuple[FakeTdTransport, list[str]]:
    fake = FakeTdTransport()
    seen_phones: list[str] = []

    def handle_qr(t: FakeTdTransport, _r: dict[str, object]) -> dict[str, object]:
        t.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {
                    "@type": "authorizationStateWaitOtherDeviceConfirmation",
                    "link": "tg://login?token=QR_INITIAL",
                },
            }
        )
        return {"@type": "ok"}

    def handle_phone(t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        phone = str(req.get("phone_number") or "")
        seen_phones.append(phone)
        t.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {
                    "@type": "authorizationStateWaitCode",
                    "code_info": {
                        "@type": "authenticationCodeInfo",
                        "phone_number": phone,
                        "type": {"@type": "authenticationCodeTypeTelegramMessage", "length": expected_otp_len},
                        "next_type": {"@type": "authenticationCodeTypeSms", "length": expected_otp_len},
                    },
                },
            }
        )
        return {"@type": "ok"}

    def handle_resend(t: FakeTdTransport, _r: dict[str, object]) -> dict[str, object]:
        t.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {
                    "@type": "authorizationStateWaitCode",
                    "code_info": {
                        "@type": "authenticationCodeInfo",
                        "type": {"@type": "authenticationCodeTypeSms", "length": expected_otp_len},
                    },
                },
            }
        )
        return {"@type": "ok"}

    def handle_code(t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        if str(req.get("code") or "") != "54321":
            return {"@type": "error", "code": 400, "message": "PHONE_CODE_INVALID"}
        t.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {"@type": "authorizationStateWaitPassword", "password_hint": "solen-hint"},
            }
        )
        return {"@type": "ok"}

    def handle_pwd(t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        if str(req.get("password") or "") != expected_secret:
            return {"@type": "error", "code": 400, "message": "PASSWORD_HASH_INVALID"}
        t.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {"@type": "authorizationStateReady"},
            }
        )
        return {"@type": "ok"}

    fake.handlers["requestQrCodeAuthentication"] = handle_qr
    fake.handlers["setAuthenticationPhoneNumber"] = handle_phone
    fake.handlers["resendAuthenticationCode"] = handle_resend
    fake.handlers["checkAuthenticationCode"] = handle_code
    fake.handlers["checkAuthenticationPassword"] = handle_pwd
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": 8899, "first_name": "ResetOk"}
    return fake, seen_phones


def test_login_qr_to_phone_reset_resend_change_phone_and_2fa(tmp_path: Path) -> None:
    expected_secret = "  " + "two-step pass" + "  "
    expected_otp_len = 5
    expected_clients_after_change = 3
    fake, seen_phones = _make_qr_to_phone_fake(expected_secret, expected_otp_len)

    pipe, _ = _open_pipe(fake, tmp_path / "qr2phone", _HelloOpts(role="login", account_id=None))
    try:
        pipe.send({"id": 1, "op": "login", "flow": "f_r", "event": "open", "proxy": ""})
        assert _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["view"])["rev"] == 1
        assert fake.created_clients == 1

        pipe.send(
            {"id": 2, "op": "login", "flow": "f_r", "event": "submit", "rev": 1, "action": "use_phone", "values": {}}
        )
        assert _obj(_obj(pipe.recv_terminal(2)[0]["ok"])["view"])["rev"] == EXPECTED_REV_2

        # 1. 从 QR 切手机号：重置临时客户端回到 WaitPhoneNumber，不触发 400 unexpected
        pipe.send(
            {
                "id": 3,
                "op": "login",
                "flow": "f_r",
                "event": "submit",
                "rev": 2,
                "action": "send_code",
                "values": {"phone": "+8613800001111"},
            }
        )
        v3 = _obj(_obj(pipe.recv_terminal(3)[0]["ok"])["view"])
        assert fake.created_clients == EXPECTED_REV_2
        otp_note = next(b for b in _items(v3["blocks"]) if b["type"] == "note")
        assert "其他 Telegram 设备" in str(otp_note["text"])
        otp_form = next(b for b in _items(v3["blocks"]) if b["type"] == "form")
        assert _items(otp_form["fields"])[0]["length"] == expected_otp_len
        assert any(a["id"] == "resend_code" for a in _items(v3["actions"]))

        # 2. 重新发送验证码（切换为 SMS 通道且无 next_type）
        pipe.send(
            {"id": 4, "op": "login", "flow": "f_r", "event": "submit", "rev": 3, "action": "resend_code", "values": {}}
        )
        v4 = _obj(_obj(pipe.recv_terminal(4)[0]["ok"])["view"])
        resent_note = next(b for b in _items(v4["blocks"]) if b["type"] == "note")
        assert "已重新发送验证码" in str(resent_note["text"])
        assert "短信" in str(resent_note["text"])
        assert all(a["id"] != "resend_code" for a in _items(v4["actions"]))

        # 3. 从 WaitCode 返回改手机号再次发送：再次重置临时客户端
        pipe.send(
            {"id": 5, "op": "login", "flow": "f_r", "event": "submit", "rev": 4, "action": "back_phone", "values": {}}
        )
        v5 = _obj(_obj(pipe.recv_terminal(5)[0]["ok"])["view"])
        pipe.send(
            {
                "id": 6,
                "op": "login",
                "flow": "f_r",
                "event": "submit",
                "rev": v5["rev"],
                "action": "send_code",
                "values": {"phone": "+8613800002222"},
            }
        )
        v6 = _obj(_obj(pipe.recv_terminal(6)[0]["ok"])["view"])
        assert fake.created_clients == expected_clients_after_change
        assert seen_phones == ["+8613800001111", "+8613800002222"]

        # 4. 校验 OTP -> 进入 2FA（展示 password_hint 且保留密码首尾空格）-> 登录完成
        pipe.send(
            {
                "id": 7,
                "op": "login",
                "flow": "f_r",
                "event": "submit",
                "rev": v6["rev"],
                "action": "verify_code",
                "values": {"code": "54321"},
            }
        )
        v7 = _obj(_obj(pipe.recv_terminal(7)[0]["ok"])["view"])
        hint_note = next(b for b in _items(v7["blocks"]) if b["type"] == "note")
        assert "solen-hint" in str(hint_note["text"])

        pipe.send(
            {
                "id": 8,
                "op": "login",
                "flow": "f_r",
                "event": "submit",
                "rev": v7["rev"],
                "action": "verify_password",
                "values": {"password": expected_secret},
            }
        )
        assert _obj(pipe.recv_terminal(8)[0]["ok"])["account"] == {"id": "8899", "name": "ResetOk"}

        pipe.send({"id": 9, "op": "shutdown"})
        pipe.recv_terminal(9)
    finally:
        pipe.close()


def _assert_otp_code_length(tmp_path: Path, name: str, code_type_obj: dict[str, object], expected_len: int) -> None:
    fake = FakeTdTransport()
    fake.handlers["requestQrCodeAuthentication"] = lambda _t, _r: {"@type": "error", "code": 400, "message": "NO_QR"}

    def handle_phone(t: FakeTdTransport, _r: dict[str, object]) -> dict[str, object]:
        t.push_event(
            {
                "@type": "updateAuthorizationState",
                "authorization_state": {
                    "@type": "authorizationStateWaitCode",
                    "code_info": {"@type": "authenticationCodeInfo", "type": code_type_obj},
                },
            }
        )
        return {"@type": "ok"}

    fake.handlers["setAuthenticationPhoneNumber"] = handle_phone
    pipe, _ = _open_pipe(fake, tmp_path / name, _HelloOpts(role="login", account_id=None))
    try:
        pipe.send({"id": 1, "op": "login", "flow": "f_len", "event": "open", "proxy": ""})
        v1 = _obj(_obj(pipe.recv_terminal(1)[0]["ok"])["view"])
        pipe.send(
            {
                "id": 2,
                "op": "login",
                "flow": "f_len",
                "event": "submit",
                "rev": v1["rev"],
                "action": "send_code",
                "values": {"phone": "+8613800004444"},
            }
        )
        v2 = _obj(_obj(pipe.recv_terminal(2)[0]["ok"])["view"])
        otp_form = next(b for b in _items(v2["blocks"]) if b["type"] == "form")
        assert _items(otp_form["fields"])[0]["length"] == expected_len
        pipe.send({"id": 3, "op": "shutdown"})
        pipe.recv_terminal(3)
    finally:
        pipe.close()


def test_review_edge_cases_flashcall_creds_layering_and_account_slot_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. OTP length 边界：FlashCall 无 length -> 12、过长 15 -> 12、过短 3 -> 默认 6
    _assert_otp_code_length(
        tmp_path, "len-flash", {"@type": "authenticationCodeTypeFlashCall", "pattern": "*"}, tg_mod.OTP_MAX_LENGTH
    )
    _assert_otp_code_length(
        tmp_path, "len-hi", {"@type": "authenticationCodeTypeSms", "length": 15}, tg_mod.OTP_MAX_LENGTH
    )
    _assert_otp_code_length(
        tmp_path, "len-lo", {"@type": "authenticationCodeTypeSms", "length": 3}, tg_mod.OTP_DEFAULT_LENGTH
    )

    # 2. 设置层半填不得静默混配环境变量层凭据
    monkeypatch.setenv("SOLEN_TELEGRAM_API_ID", "99999")
    monkeypatch.setenv("SOLEN_TELEGRAM_API_HASH", "envhashvalue")
    fake_mix = FakeTdTransport()
    pipe_mix, _ = _open_pipe(
        fake_mix, tmp_path / "mixcred", _HelloOpts(role="login", account_id=None, settings={"api_id": "12345"})
    )
    try:
        pipe_mix.send({"id": 1, "op": "login", "flow": "f_mix", "event": "open", "proxy": ""})
        err_mix = _obj(pipe_mix.recv_terminal(1)[0]["error"])
        assert "API" in str(err_mix["message"])
        assert fake_mix.created_clients == 0
        pipe_mix.send({"id": 2, "op": "shutdown"})
        pipe_mix.recv_terminal(2)
    finally:
        pipe_mix.close()

    # 3. WaitCode -> back_phone -> use_qr 切回扫码应触发临时客户端重置
    _assert_wait_code_to_qr_reset(tmp_path)


def _assert_wait_code_to_qr_reset(tmp_path: Path) -> None:
    fake, _ = _make_qr_to_phone_fake("secret", 5)
    pipe, _ = _open_pipe(fake, tmp_path / "code2qr", _HelloOpts(role="login", account_id=None))
    try:
        pipe.send({"id": 1, "op": "login", "flow": "f_q", "event": "open", "proxy": ""})
        pipe.recv_terminal(1)
        pipe.send(
            {"id": 2, "op": "login", "flow": "f_q", "event": "submit", "rev": 1, "action": "use_phone", "values": {}}
        )
        pipe.recv_terminal(2)
        pipe.send(
            {
                "id": 3,
                "op": "login",
                "flow": "f_q",
                "event": "submit",
                "rev": 2,
                "action": "send_code",
                "values": {"phone": "+8613800003333"},
            }
        )
        v3 = _obj(_obj(pipe.recv_terminal(3)[0]["ok"])["view"])
        pipe.send(
            {
                "id": 4,
                "op": "login",
                "flow": "f_q",
                "event": "submit",
                "rev": v3["rev"],
                "action": "back_phone",
                "values": {},
            }
        )
        v4 = _obj(_obj(pipe.recv_terminal(4)[0]["ok"])["view"])
        pipe.send(
            {
                "id": 5,
                "op": "login",
                "flow": "f_q",
                "event": "submit",
                "rev": v4["rev"],
                "action": "use_qr",
                "values": {},
            }
        )
        v5 = _obj(_obj(pipe.recv_terminal(5)[0]["ok"])["view"])
        assert _items(v5["blocks"])[0]["type"] == "qr"
        expected_clients = 3
        assert fake.created_clients == expected_clients
        pipe.send({"id": 6, "op": "shutdown"})
        pipe.recv_terminal(6)
    finally:
        pipe.close()


def test_account_slot_never_resets_or_deletes_db(tmp_path: Path) -> None:
    acct_tmp = tmp_path / "acct_guard"
    db_file = acct_tmp / "data" / "db" / "td.binlog"
    db_file.parent.mkdir(parents=True)
    db_file.write_bytes(b"real-session")
    fake_acct = FakeTdTransport(
        initial_auth_state={"@type": "authorizationStateWaitOtherDeviceConfirmation", "link": "tg://login?token=KEEP"}
    )
    pipe_a, _ = _open_pipe(fake_acct, acct_tmp, _HelloOpts(role="account", account_id="7001"))
    try:
        pipe_a.send({"id": 1, "op": "login", "flow": "f_a", "event": "open", "proxy": ""})
        pipe_a.recv_terminal(1)
        pipe_a.send(
            {"id": 2, "op": "login", "flow": "f_a", "event": "submit", "rev": 1, "action": "use_phone", "values": {}}
        )
        v_ph = _obj(_obj(pipe_a.recv_terminal(2)[0]["ok"])["view"])
        pipe_a.send(
            {
                "id": 3,
                "op": "login",
                "flow": "f_a",
                "event": "submit",
                "rev": v_ph["rev"],
                "action": "send_code",
                "values": {"phone": "+8613800005555"},
            }
        )
        v_err = _obj(_obj(pipe_a.recv_terminal(3)[0]["ok"])["view"])
        assert _items(v_err["blocks"])[0]["tone"] == "error"
        assert fake_acct.created_clients == 1
        assert db_file.exists()
        pipe_a.send({"id": 4, "op": "shutdown"})
        pipe_a.recv_terminal(4)
    finally:
        pipe_a.close()


def test_storage_list_saved_chat_initializes_private_chat_in_fresh_db(tmp_path: Path) -> None:
    saved_msg = _video_message(_VideoSpec(SAVED_USER_ID, 42 << 20, 901, file_name="saved_clip.mp4"))
    fake = FakeTdTransport(initial_auth_state={"@type": "authorizationStateReady"})
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": SAVED_USER_ID, "first_name": "SavedOwner"}

    def _has_saved_chat(t: FakeTdTransport) -> bool:
        return any(
            r.get("@type") == "createPrivateChat" and r.get("user_id") == SAVED_USER_ID and r.get("force") is True
            for r in t.sent_requests
        )

    fake.handlers["getChat"] = lambda t, req: (
        {"@type": "error", "code": 400, "message": "Chat not found"}
        if req.get("chat_id") == SAVED_USER_ID and not _has_saved_chat(t)
        else {
            "@type": "chat",
            "id": req.get("chat_id"),
            "title": "Saved Messages",
            "type": {"@type": "chatTypePrivate", "user_id": req.get("chat_id")},
        }
    )
    fake.handlers["getChats"] = lambda _t, _r: {"@type": "chats", "chat_ids": [-1001234567890]}
    fake.handlers["getChatHistory"] = lambda _t, req: {
        "@type": "messages",
        "messages": [saved_msg] if req.get("chat_id") == SAVED_USER_ID else [],
    }
    fake.handlers["searchChatMessages"] = lambda _t, req: {
        "@type": "foundChatMessages",
        "messages": [saved_msg] if req.get("chat_id") == SAVED_USER_ID else [],
        "next_from_message_id": 0,
    }

    pipe, _ = _open_pipe(fake, tmp_path / "saved-fresh")
    try:
        pipe.send({"id": 1, "op": "storage.list", "account_id": str(SAVED_USER_ID), "root": "saved", "path": ""})
        ok = _obj(pipe.recv_terminal(1)[0]["ok"])
        entries = _items(ok["entries"])
        assert len(entries) == 1
        assert entries[0]["name"] == "saved_clip.mp4"
        assert entries[0]["path"] == f"msg:{SAVED_USER_ID}:{42 << 20}"

        req_types = [str(r.get("@type")) for r in fake.sent_requests]
        assert "createPrivateChat" in req_types
        assert "getChatHistory" in req_types
        assert req_types.index("createPrivateChat") < req_types.index("getChatHistory")
        assert not any(r.get("@type") == "getChat" and r.get("chat_id") == SAVED_USER_ID for r in fake.sent_requests)

        # storage.roots 已单独列出 saved，不重复返回 chat:<self_id>
        pipe.send({"id": 2, "op": "storage.roots", "account_id": str(SAVED_USER_ID)})
        roots_ok = _obj(pipe.recv_terminal(2)[0]["ok"])
        root_ids = [str(r["id"]) for r in _items(roots_ok["roots"])]
        assert "saved" in root_ids
        assert f"chat:{SAVED_USER_ID}" not in root_ids

        # folder:main 内同样列出已保存的消息条目
        pipe.send({"id": 3, "op": "storage.list", "account_id": str(SAVED_USER_ID), "root": "folder:main", "path": ""})
        folder_ok = _obj(pipe.recv_terminal(3)[0]["ok"])
        folder_paths = [str(e["path"]) for e in _items(folder_ok["entries"])]
        assert f"chat:{SAVED_USER_ID}" in folder_paths

        pipe.send({"id": 4, "op": "shutdown"})
        pipe.recv_terminal(4)
    finally:
        pipe.close()


def test_storage_td_call_errors_return_structured_error_without_traceback(tmp_path: Path) -> None:
    missing_channel = -1009999999999
    private_channel = -1008888888888
    missing_private_chat = 999999
    fake = FakeTdTransport(initial_auth_state={"@type": "authorizationStateReady"})
    fake.handlers["getMe"] = lambda _t, _r: {"@type": "user", "id": SAVED_USER_ID, "first_name": "SavedOwner"}

    def handle_get_chat(_t: FakeTdTransport, req: dict[str, object]) -> dict[str, object]:
        cid = req.get("chat_id")
        if cid == private_channel:
            return {"@type": "error", "code": 400, "message": "CHANNEL_PRIVATE"}
        return {"@type": "error", "code": 400, "message": "Chat not found"}

    fake.handlers["getChat"] = handle_get_chat
    fake.handlers["getChatHistory"] = lambda _t, _r: {
        "@type": "error",
        "code": 400,
        "message": "Chat not found",
    }
    fake.handlers["searchChatMessages"] = lambda _t, _r: {
        "@type": "error",
        "code": 400,
        "message": "Chat not found",
    }
    fake.handlers["getMessage"] = lambda _t, _r: {
        "@type": "error",
        "code": 400,
        "message": "MESSAGE_NOT_FOUND",
    }

    pipe, _ = _open_pipe(fake, tmp_path / "storage-err")
    try:
        # 1. 不存在的负数频道：getChat 报 Chat not found -> unavailable，无裸 Traceback
        pipe.send(
            {
                "id": 1,
                "op": "storage.list",
                "account_id": str(SAVED_USER_ID),
                "root": f"chat:{missing_channel}",
                "path": "",
            }
        )
        err_missing = _obj(pipe.recv_terminal(1)[0]["error"])
        assert err_missing["kind"] == "unavailable"
        assert "Traceback" not in str(err_missing["message"])
        assert "目标消息或频道不存在" in str(err_missing["message"])

        # 2. 无权限频道：CHANNEL_PRIVATE -> account_required(forbidden)，无裸 Traceback
        pipe.send(
            {
                "id": 2,
                "op": "storage.list",
                "account_id": str(SAVED_USER_ID),
                "root": f"chat:{private_channel}",
                "path": "",
            }
        )
        err_forbidden = _obj(pipe.recv_terminal(2)[0]["error"])
        assert err_forbidden["kind"] == "account_required"
        assert err_forbidden["reason"] == "forbidden"
        assert "Traceback" not in str(err_forbidden["message"])
        assert "当前账号无权访问" in str(err_forbidden["message"])

        # 3. 不存在的正数私聊：跳过 getChat 后在 getChatHistory 报 Chat not found -> unavailable
        pipe.send(
            {
                "id": 3,
                "op": "storage.list",
                "account_id": str(SAVED_USER_ID),
                "root": f"chat:{missing_private_chat}",
                "path": "",
            }
        )
        err_priv = _obj(pipe.recv_terminal(3)[0]["error"])
        assert err_priv["kind"] == "unavailable"
        assert "Traceback" not in str(err_priv["message"])
        assert not any(
            r.get("@type") == "getChat" and r.get("chat_id") == missing_private_chat for r in fake.sent_requests
        )

        # 4. storage.resolve 遇到 MESSAGE_NOT_FOUND -> unavailable，无裸 Traceback
        pipe.send(
            {
                "id": 4,
                "op": "storage.resolve",
                "account_id": str(SAVED_USER_ID),
                "root": f"chat:{missing_channel}",
                "path": f"msg:{missing_channel}:{10 << 20}",
            }
        )
        err_resolve = _obj(pipe.recv_terminal(4)[0]["error"])
        assert err_resolve["kind"] == "unavailable"
        assert "Traceback" not in str(err_resolve["message"])

        pipe.send({"id": 5, "op": "shutdown"})
        pipe.recv_terminal(5)
    finally:
        pipe.close()
