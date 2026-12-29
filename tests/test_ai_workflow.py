"""AI 媒体工作流后处理连接器离线单测与本地模拟 ComfyUI / Whisper 服务端集成测试。"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import queue
import threading
import time
import urllib.parse
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from plugin_loader import load_plugin_module
from registry_pack import as_dict, validate_manifest_compat

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    import solen_plugin

ai_mod: Any = load_plugin_module("ai-workflow", "main")
wf_http: Any = load_plugin_module("ai-workflow", "workflow_http")

EXPECTED_PROTOCOL_V3 = 3
SHUTDOWN_REQ_ID = 9999
COMFY_AUTH_FIXTURE = "fixture-comfy-bearer-12345"
WHISPER_AUTH_FIXTURE = "fixture-whisper-key-67890"
MIN_POLLS_BEFORE_DONE = 2
EXPECTED_STRENGTH = 0.45


def _obj(value: object) -> dict[str, object]:
    return as_dict(value) or {}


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

    def call_with_events(self, frame: Mapping[str, object]) -> tuple[dict[str, object], list[dict[str, object]]]:
        self.send(frame)
        target_id = frame["id"]
        events: list[dict[str, object]] = []
        while True:
            msg = self._messages.get(timeout=10.0)
            assert msg is not None, "AI 工作流插件响应管道意外关闭"
            if msg.get("id") != target_id:
                continue
            if "ok" in msg or "error" in msg:
                return msg, events
            events.append(msg)

    def wait_for(self, target_id: int, *, timeout: float = 10.0) -> dict[str, object]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            msg = self._messages.get(timeout=max(0.1, deadline - time.monotonic()))
            assert msg is not None
            if msg.get("id") == target_id and ("ok" in msg or "error" in msg):
                return msg
        msg_err = f"等待请求 {target_id} 超时"
        raise TimeoutError(msg_err)

    def close(self) -> None:
        if not self._req_w.closed:
            self._req_w.close()
        self._t_srv.join(timeout=3.0)
        self._t_rd.join(timeout=3.0)


class _MockAiState:
    def __init__(self) -> None:
        self.uploaded_bytes: bytes = b""
        self.submitted_graph: dict[str, object] = {}
        self.history_polls: int = 0
        self.interrupted: bool = False
        self.stall_history: bool = False
        self.whisper_auth: str = ""
        self.whisper_body: bytes = b""
        self.output_video: bytes = b"PROCESSED-MP4-BYTES-0123456789"
        self.srt_text: str = "1\n00:00:00,000 --> 00:00:02,500\n你好，Solen。\n"


def _dispatch_mock_post(state: _MockAiState, path: str, auth: str, body: bytes) -> tuple[int, bytes, str]:
    result: tuple[int, bytes, str] = (404, b"not found", "text/plain")
    if path == "/upload/image":
        if auth != f"Bearer {COMFY_AUTH_FIXTURE}":
            result = (401, b'{"error":"unauthorized"}', "application/json")
        else:
            state.uploaded_bytes = body
            result = (200, b'{"name":"uploaded_src.mp4","subfolder":"","type":"input"}', "application/json")
    elif path == "/prompt":
        if auth != f"Bearer {COMFY_AUTH_FIXTURE}":
            result = (401, b'{"error":"unauthorized"}', "application/json")
        else:
            state.submitted_graph = json.loads(body.decode("utf-8")).get("prompt", {})
            result = (200, b'{"prompt_id":"pid-42"}', "application/json")
    elif path == "/interrupt":
        state.interrupted = True
        result = (200, b"{}", "application/json")
    elif path == "/v1/audio/transcriptions":
        state.whisper_auth = auth
        state.whisper_body = body
        if auth != f"Bearer {WHISPER_AUTH_FIXTURE}":
            result = (401, f"bad auth {WHISPER_AUTH_FIXTURE}".encode(), "text/plain")
        else:
            result = (200, state.srt_text.encode("utf-8"), "text/plain; charset=utf-8")
    return result


def _make_ai_handler(state: _MockAiState) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            auth = self.headers.get("Authorization") or ""
            status, payload, ctype = _dispatch_mock_post(state, self.path, auth, body)
            self._send(status, payload, ctype)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/history/pid-42":
                state.history_polls += 1
                if state.stall_history or state.history_polls < MIN_POLLS_BEFORE_DONE:
                    self._send(200, b"{}", "application/json")
                    return
                payload = {
                    "pid-42": {
                        "status": {"status_str": "success"},
                        "outputs": {
                            "3": {
                                "videos": [{"filename": "result_out.mp4", "subfolder": "solen", "type": "output"}],
                            }
                        },
                    }
                }
                self._send(200, json.dumps(payload).encode("utf-8"), "application/json")
                return

            if parsed.path == "/view":
                self._send(200, state.output_video, "video/mp4")
                return

            self._send(404, b"not found", "text/plain")

        def _send(self, status: int, data: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Handler


@pytest.fixture
def ai_server() -> Iterator[tuple[str, _MockAiState]]:
    state = _MockAiState()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_ai_handler(state))
    base_url = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield base_url, state
    finally:
        srv.shutdown()
        srv.server_close()


def test_manifest_and_proxy_bypass_rules() -> None:
    manifest = _obj(json.loads(Path(ai_mod.MANIFEST_PATH).read_text(encoding="utf-8")))
    assert validate_manifest_compat(manifest) == (EXPECTED_PROTOCOL_V3, "0.8.1", None, False)
    assert manifest["id"] == "ai-workflow"
    assert manifest["min_solen_version"] == "0.8.1"
    assert manifest["ops"] == ["postprocess.run"]
    assert "requires" not in manifest

    # 本机与局域网地址默认绕过代理，公网地址保留宿主代理
    assert wf_http.effective_proxy_for("http://127.0.0.1:8188", "http://127.0.0.1:7890", bypass_local=True) == ""
    assert wf_http.effective_proxy_for("http://192.168.1.50:8188", "http://127.0.0.1:7890", bypass_local=True) == ""
    assert (
        wf_http.effective_proxy_for("https://inference.example/v1", "http://127.0.0.1:7890", bypass_local=True)
        == "http://127.0.0.1:7890"
    )
    assert (
        wf_http.effective_proxy_for("http://127.0.0.1:8188", "http://127.0.0.1:7890", bypass_local=False)
        == "http://127.0.0.1:7890"
    )


def test_comfyui_workflow_sandbox_readonly_and_progress(ai_server: tuple[str, _MockAiState], tmp_path: Path) -> None:
    base_url, state = ai_server
    src_dir = tmp_path / "downloads"
    src_dir.mkdir()
    src_file = src_dir / "source_clip.mp4"
    src_bytes = b"ORIGINAL-IMMUTABLE-VIDEO-BYTES-ABC"
    src_file.write_bytes(src_bytes)
    src_sha_before = hashlib.sha256(src_file.read_bytes()).hexdigest()

    pp_tmp = tmp_path / "cache" / "postprocess" / ".solen-pp-tmp-1234"
    pp_tmp.mkdir(parents=True)

    app, _ = ai_mod.create_plugin(poll_interval=0.02)
    pipe = _PipeSession(app)
    try:
        ack, _ = pipe.call_with_events(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "contracts": {"postprocess": [1]},
                "session": {"mode": "multiplex", "scope": "plugin", "role": "worker"},
                "runtimes": {"python": "python3"},
                "data_dir": str(tmp_path / "data"),
                "cache_dir": str(tmp_path / "cache"),
                "settings": {
                    "comfyui_url": base_url,
                    "comfyui_token": COMFY_AUTH_FIXTURE,
                    "bypass_local_proxy": True,
                },
                "proxy": "http://127.0.0.1:1",
                "speed_limit": None,
            }
        )
        assert "ok" in ack

        reply, events = pipe.call_with_events(
            {
                "id": 1,
                "op": "postprocess.run",
                "action": "comfyui_video_workflow",
                "input": str(src_file),
                "output_dir": str(pp_tmp),
                "params": {
                    "workflow_preset": "video_enhance",
                    "input_mode": "upload",
                    "prompt": "sharp 4k restoration",
                    "strength": 0.45,
                    "timeout_minutes": 5,
                },
            }
        )
        assert "ok" in reply, reply
        ok = _obj(reply["ok"])
        out_path = Path(str(ok["output"]))
        assert out_path.parent.resolve() == pp_tmp.resolve()
        assert out_path.read_bytes() == state.output_video
        # 源件零篡改不变量
        assert hashlib.sha256(src_file.read_bytes()).hexdigest() == src_sha_before
        assert src_bytes in state.uploaded_bytes
        # 验证工作流占位符已替换
        node2 = _obj(_obj(state.submitted_graph["2"])["inputs"])
        assert node2["prompt"] == "sharp 4k restoration"
        assert node2["strength"] == EXPECTED_STRENGTH
        # 验证上报了 stage 与 progress 进度事件
        assert any(ev.get("stage") == "processing" for ev in events)
        assert any("progress" in ev for ev in events)

        # 路径穿越与覆写源件企图必须硬拒绝
        bad_escape, _ = pipe.call_with_events(
            {
                "id": 2,
                "op": "postprocess.run",
                "action": "comfyui_video_workflow",
                "input": str(src_file),
                "output_dir": str(pp_tmp),
                "output_path": str(src_dir / "source_clip.mp4"),
                "params": {},
            }
        )
        assert "error" in bad_escape
        assert hashlib.sha256(src_file.read_bytes()).hexdigest() == src_sha_before

        pipe.call_with_events({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_comfyui_cancel_triggers_interrupt(ai_server: tuple[str, _MockAiState], tmp_path: Path) -> None:
    base_url, state = ai_server
    state.stall_history = True
    src_file = tmp_path / "clip.mp4"
    src_file.write_bytes(b"VIDEO-DATA")
    pp_tmp = tmp_path / ".solen-pp-tmp-cancel"
    pp_tmp.mkdir()

    app, _ = ai_mod.create_plugin(poll_interval=0.05)
    pipe = _PipeSession(app)
    try:
        ack, _ = pipe.call_with_events(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "contracts": {"postprocess": [1]},
                "session": {"mode": "multiplex", "scope": "plugin", "role": "worker"},
                "runtimes": {"python": "python3"},
                "data_dir": str(tmp_path / "data"),
                "cache_dir": str(tmp_path / "cache"),
                "settings": {"comfyui_url": base_url, "comfyui_token": COMFY_AUTH_FIXTURE},
                "proxy": "",
                "speed_limit": None,
            }
        )
        assert "ok" in ack

        pipe.send(
            {
                "id": 10,
                "op": "postprocess.run",
                "action": "comfyui_video_workflow",
                "input": str(src_file),
                "output_dir": str(pp_tmp),
                "params": {"input_mode": "local_path"},
            }
        )
        deadline = time.monotonic() + 3.0
        while state.history_polls < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert state.history_polls >= 1

        pipe.send({"id": 11, "op": "cancel", "target_id": 10})
        cancel_ack = pipe.wait_for(11)
        assert _obj(cancel_ack["ok"]).get("cancelled") is True
        run_resp = pipe.wait_for(10)
        assert _obj(run_resp["error"]).get("kind") == "cancelled"
        assert state.interrupted is True

        pipe.call_with_events({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_speech_to_srt_and_secret_redaction(ai_server: tuple[str, _MockAiState], tmp_path: Path) -> None:
    base_url, state = ai_server
    src_audio = tmp_path / "podcast_ep1.m4a"
    src_audio.write_bytes(b"FAKE-M4A-AUDIO-STREAM")
    pp_tmp = tmp_path / ".solen-pp-tmp-srt"
    pp_tmp.mkdir()

    # 1. 成功生成 UTF-8 .srt 字幕
    app, _ = ai_mod.create_plugin()
    pipe = _PipeSession(app)
    try:
        ack, _ = pipe.call_with_events(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "contracts": {"postprocess": [1]},
                "session": {"mode": "multiplex", "scope": "plugin", "role": "worker"},
                "runtimes": {"python": "python3"},
                "data_dir": str(tmp_path / "data"),
                "cache_dir": str(tmp_path / "cache"),
                "settings": {"whisper_url": base_url, "whisper_api_key": WHISPER_AUTH_FIXTURE},
                "proxy": "",
                "speed_limit": None,
            }
        )
        assert "ok" in ack
        reply, _ = pipe.call_with_events(
            {
                "id": 1,
                "op": "postprocess.run",
                "action": "speech_to_srt",
                "input": str(src_audio),
                "output_dir": str(pp_tmp),
                "params": {"model": "large-v3", "language": "zh"},
            }
        )
        assert "ok" in reply, reply
        srt_path = Path(str(_obj(reply["ok"])["output"]))
        assert srt_path.suffix == ".srt"
        assert srt_path.parent.resolve() == pp_tmp.resolve()
        assert srt_path.read_text(encoding="utf-8") == state.srt_text
        assert b"response_format" in state.whisper_body
        assert b"srt" in state.whisper_body
        assert b"large-v3" in state.whisper_body
        pipe.call_with_events({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()

    # 2. 错误 API Key 触发 401 时报错必须脱敏，不泄露密钥
    app2, _ = ai_mod.create_plugin()
    pipe2 = _PipeSession(app2)
    try:
        pipe2.call_with_events(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "contracts": {"postprocess": [1]},
                "session": {"mode": "multiplex", "scope": "plugin", "role": "worker"},
                "runtimes": {"python": "python3"},
                "data_dir": str(tmp_path / "data2"),
                "cache_dir": str(tmp_path / "cache2"),
                "settings": {"whisper_url": base_url, "whisper_api_key": "wrong-key-xyz"},
                "proxy": "",
                "speed_limit": None,
            }
        )
        err_reply, _ = pipe2.call_with_events(
            {
                "id": 2,
                "op": "postprocess.run",
                "action": "speech_to_srt",
                "input": str(src_audio),
                "output_dir": str(pp_tmp),
                "params": {},
            }
        )
        assert "error" in err_reply
        err_wire = json.dumps(err_reply)
        assert "wrong-key-xyz" not in err_wire
        assert WHISPER_AUTH_FIXTURE not in err_wire
        pipe2.call_with_events({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe2.close()


def test_ai_workflow_rejects_symlink_output_missing_dir_and_empty_completed(
    ai_server: tuple[str, _MockAiState],
    tmp_path: Path,
) -> None:
    base_url, state = ai_server
    src_file = tmp_path / "src.mp4"
    src_file.write_bytes(b"SRC-MEDIA")
    outside_target = tmp_path / "outside_victim.mp4"
    outside_target.write_bytes(b"DO-NOT-TOUCH")
    pp_tmp = tmp_path / ".solen-pp-tmp-sec"
    pp_tmp.mkdir()
    sym_out = pp_tmp / "escape.mp4"
    sym_out.symlink_to(outside_target)

    app, _ = ai_mod.create_plugin(poll_interval=0.01)
    pipe = _PipeSession(app)
    try:
        pipe.call_with_events(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "contracts": {"postprocess": [1]},
                "session": {"mode": "multiplex", "scope": "plugin", "role": "worker"},
                "runtimes": {"python": "python3"},
                "data_dir": str(tmp_path / "data"),
                "cache_dir": str(tmp_path / "cache"),
                "settings": {"comfyui_url": base_url, "comfyui_token": COMFY_AUTH_FIXTURE},
                "proxy": "",
                "speed_limit": None,
            }
        )
        # 1. 缺少 output_dir 时即使传入含 .. 的 output_path 也不得提前 mkdir
        ghost_dir = tmp_path / "should_not_exist"
        r1, _ = pipe.call_with_events(
            {
                "id": 1,
                "op": "postprocess.run",
                "action": "comfyui_video_workflow",
                "input": str(src_file),
                "output_path": str(ghost_dir / ".." / "should_not_exist" / "a.mp4"),
                "params": {},
            }
        )
        assert "error" in r1
        assert not ghost_dir.exists()

        # 2. output_path 为指向目录外文件的符号链接时必须拒绝
        r2, _ = pipe.call_with_events(
            {
                "id": 2,
                "op": "postprocess.run",
                "action": "comfyui_video_workflow",
                "input": str(src_file),
                "output_dir": str(pp_tmp),
                "output_path": str(sym_out),
                "params": {},
            }
        )
        assert "error" in r2
        assert outside_target.read_bytes() == b"DO-NOT-TOUCH"

        # 3. custom_json 拒绝非 .json 后缀或路径穿越
        r3, _ = pipe.call_with_events(
            {
                "id": 3,
                "op": "postprocess.run",
                "action": "comfyui_video_workflow",
                "input": str(src_file),
                "output_dir": str(pp_tmp),
                "params": {"workflow_preset": "custom_json", "workflow_file": "../etc/passwd"},
            }
        )
        assert "error" in r3

        pipe.call_with_events({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()

    # 4. ComfyUI status.completed=True 且 outputs 为空时立即失败，不空转至超时
    comfy_mod: Any = load_plugin_module("ai-workflow", "comfyui_client")
    with pytest.raises(Exception, match="未产出任何媒体文件"):
        comfy_mod.check_history_status({"status": {"status_str": "success", "completed": True}}, has_asset=False)
    assert state.interrupted is False
