"""官方 PikPak 云离线连接器（`plugins/pikpak`，协议第 3 版 `provides.cloud`）全链路单测与契约一致性测试。"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import http.server
import io
import json
import os
import queue
import shutil
import socket
import struct
import threading
import time
import urllib.parse
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from plugin_loader import load_plugin_module
from plugin_review import SENSITIVE_ACCOUNT_KEYS, review_plugin_dir
from plugin_ui_preview import validate_ui_view
from registry_pack import (
    RegistryError,
    as_dict,
    as_list,
    build_deterministic_zip_bytes,
    validate_manifest_compat,
    validate_plugin_source_tree,
)

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    import solen_plugin

pp_mod: Any = load_plugin_module("pikpak", "main")
pp_client: Any = load_plugin_module("pikpak", "pikpak_client")
pp_proto: Any = load_plugin_module("pikpak", "pikpak_proto")
pp_http: Any = load_plugin_module("pikpak", "pikpak_http")

EXPECTED_PROTOCOL_V3 = 3
EXPECTED_UI_V2 = 2
EXPECTED_ICON_EDGE = 128
PNG_RGBA_COLOR_TYPE = 6
MIB = 1024 * 1024
SHUTDOWN_REQ_ID = 9999
EXPECTED_FOLDER_FILE_COUNT = 3
EXPECTED_CAPTCHA_INIT_COUNT = 3
EXPECTED_SUBMITTED_OFFLOADS = 3
EXPECTED_RUNNING_PROGRESS = 45
CONCURRENT_CALLERS = 6
CONCURRENT_THREADS = 4
DEVICE_ID_HEX_LEN = 32
GCID_HEX_LEN = 40
MAX_ID_BYTES = 256
MAX_NAME_BYTES = 512
MAX_MSG_BYTES = 1024
MAX_PERCENT = 100


def _obj(value: object) -> dict[str, object]:
    return as_dict(value) or {}


def _items(value: object) -> list[dict[str, object]]:
    return [_obj(item) for item in as_list(value)]


def _bencode(val: object) -> bytes:
    if isinstance(val, int) and not isinstance(val, bool):
        return f"i{val}e".encode("ascii")
    if isinstance(val, bytes):
        return f"{len(val)}:".encode("ascii") + val
    if isinstance(val, str):
        raw = val.encode("utf-8")
        return f"{len(raw)}:".encode("ascii") + raw
    if isinstance(val, list):
        seq = cast("list[object]", val)
        return b"l" + b"".join(_bencode(item) for item in seq) + b"e"
    if isinstance(val, dict):
        mapping = cast("dict[object, object]", val)
        out = bytearray(b"d")
        for k, v in mapping.items():
            kb = k if isinstance(k, bytes) else str(k).encode("utf-8")
            out.extend(_bencode(kb))
            out.extend(_bencode(v))
        out.extend(b"e")
        return bytes(out)
    msg = f"unsupported bencode type: {type(val)}"
    raise TypeError(msg)


def _assert_bounded_str(val: object, max_len: int) -> None:
    assert isinstance(val, str)
    assert 0 < len(val.strip()) <= max_len


def _assert_host_cloud_offload_ok(payload: Mapping[str, object]) -> None:
    """严格对齐宿主 `crates/plugin/src/contracts.rs::parse_cloud_offload_ok`（`deny_unknown_fields`）。"""
    assert set(payload) <= {"job_id", "name"}
    _assert_bounded_str(payload.get("job_id"), MAX_ID_BYTES)
    if "name" in payload and payload["name"] is not None:
        _assert_bounded_str(payload["name"], MAX_NAME_BYTES)


def _assert_host_cloud_poll_ok(payload: Mapping[str, object]) -> None:
    """严格对齐宿主 `crates/plugin/src/contracts.rs::parse_cloud_poll_ok`（`deny_unknown_fields`）。"""
    assert set(payload) <= {"phase", "progress", "file_ref", "message"}
    assert payload.get("phase") in {"queued", "running", "paused", "complete", "failed", "missing"}
    prog = payload.get("progress", 0)
    assert isinstance(prog, int)
    assert not isinstance(prog, bool)
    assert 0 <= prog <= MAX_PERCENT
    if "file_ref" in payload and payload["file_ref"] is not None:
        _assert_bounded_str(payload["file_ref"], MAX_ID_BYTES)
    if "message" in payload and payload["message"] is not None:
        _assert_bounded_str(payload["message"], MAX_MSG_BYTES)


def _assert_single_cloud_file(item: dict[str, object]) -> None:
    assert set(item) <= {"id", "path", "size", "checksum", "complete", "trashed"}
    _assert_bounded_str(item["id"], MAX_ID_BYTES)
    assert isinstance(item.get("path", ""), str)
    assert ".." not in str(item.get("path", "")).split("/")
    size_val = item["size"]
    assert isinstance(size_val, int)
    assert not isinstance(size_val, bool)
    assert size_val >= 0
    assert isinstance(item.get("complete", True), bool)
    assert isinstance(item.get("trashed", False), bool)
    cs_raw = item.get("checksum")
    if cs_raw is not None:
        cs = as_dict(cs_raw)
        assert cs is not None
        assert set(cs) == {"algorithm", "value"}
        assert cs["algorithm"] == "gcid"
        val = cs["value"]
        assert isinstance(val, str)
        assert len(val) == GCID_HEX_LEN
        assert all(c in "0123456789abcdef" for c in val)


def _assert_host_cloud_files_ok(payload: Mapping[str, object]) -> None:
    """严格对齐宿主 `crates/plugin/src/contracts.rs::parse_cloud_files_ok`（`deny_unknown_fields`）。"""
    assert set(payload) <= {"root_name", "is_folder", "files"}
    assert isinstance(payload.get("is_folder", False), bool)
    if "root_name" in payload and payload["root_name"] is not None:
        _assert_bounded_str(payload["root_name"], MAX_NAME_BYTES)
    assert isinstance(payload.get("files"), list)
    for raw_item in as_list(payload.get("files")):
        mapped = as_dict(raw_item)
        assert mapped is not None
        _assert_single_cloud_file(mapped)


def _assert_host_cloud_link_ok(payload: Mapping[str, object]) -> None:
    """严格对齐宿主 `crates/plugin/src/contracts.rs::parse_cloud_link_ok`（`deny_unknown_fields`）。"""
    assert set(payload) <= {"url", "headers", "trashed", "gone"}
    trashed = bool(payload.get("trashed", False))
    gone = bool(payload.get("gone", False))
    raw_headers = payload.get("headers", {})
    headers = as_dict(raw_headers)
    assert headers is not None
    if not trashed and not gone:
        url = payload.get("url")
        assert isinstance(url, str)
        assert url.startswith(("http://", "https://"))
        lowered_hdrs = {k.lower() for k in headers}
        assert lowered_hdrs.isdisjoint({"authorization", "x-captcha-token", "x-client-id", "x-device-id"})


def _assert_host_cloud_cleanup_ok(payload: Mapping[str, object]) -> None:
    """严格对齐宿主 `crates/plugin/src/contracts.rs::parse_cloud_cleanup_ok`（`deny_unknown_fields`）。"""
    assert set(payload) <= {"cleaned"}
    assert isinstance(payload.get("cleaned", True), bool)


class _PipeSession:
    def __init__(self, app: solen_plugin.Plugin) -> None:
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        self._req_r = os.fdopen(in_r, "r", encoding="utf-8", buffering=1)
        self._req_w = os.fdopen(in_w, "w", encoding="utf-8", buffering=1)
        self._rep_r = os.fdopen(out_r, "r", encoding="utf-8", buffering=1)
        self._rep_w = os.fdopen(out_w, "w", encoding="utf-8", buffering=1)
        self._messages: queue.Queue[dict[str, object] | None] = queue.Queue()
        self._lock = threading.Lock()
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
        with self._lock:
            self._req_w.write(json.dumps(dict(frame), ensure_ascii=True) + "\n")
            self._req_w.flush()
            target_id = frame["id"]
            stashed: list[dict[str, object]] = []
            try:
                while True:
                    msg = self._messages.get(timeout=10.0)
                    assert msg is not None, "pikpak 插件响应管道意外关闭"
                    if msg.get("id") == target_id and ("ok" in msg or "error" in msg):
                        return msg
                    stashed.append(msg)
            finally:
                for item in stashed:
                    self._messages.put(item)

    def send_raw(self, frame: Mapping[str, object]) -> None:
        with self._lock:
            self._req_w.write(json.dumps(dict(frame), ensure_ascii=True) + "\n")
            self._req_w.flush()

    def collect_replies(self, count: int) -> dict[int, dict[str, object]]:
        results: dict[int, dict[str, object]] = {}
        while len(results) < count:
            msg = self._messages.get(timeout=10.0)
            assert msg is not None
            rid = msg.get("id")
            if isinstance(rid, int) and ("ok" in msg or "error" in msg):
                results[rid] = msg
        return results

    def close(self) -> None:
        if not self._req_w.closed:
            self._req_w.close()
        self._t_srv.join(timeout=3.0)
        self._t_rd.join(timeout=3.0)


def test_manifest_icon_audit_and_deterministic_zip() -> None:
    plugin_dir = Path(pp_mod.MANIFEST_PATH).parent
    manifest = validate_plugin_source_tree(plugin_dir)
    assert validate_manifest_compat(manifest) == (EXPECTED_PROTOCOL_V3, "0.9.0", EXPECTED_UI_V2, False)
    assert manifest["id"] == "pikpak"
    assert manifest["version"] == "0.1.0"
    assert manifest["min_solen_version"] == "0.9.0"
    assert manifest["badge"] == "PP"
    assert manifest["icon"] == "icon.png"
    assert manifest["runtimes"] == ["python"]
    assert "requires" not in manifest
    assert not (plugin_dir / "locks").exists()
    assert manifest["session"] == {"mode": "multiplex", "scope": "account"}
    assert manifest["ops"] == [
        "login",
        "logout",
        "cloud.offload",
        "cloud.poll",
        "cloud.files",
        "cloud.link",
        "cloud.cleanup",
    ]
    assert _obj(manifest["provides"])["cloud"] == {
        "version": 1,
        "schemes": ["magnet", "ed2k", "torrent"],
        "accounts": True,
    }
    dual_keys = {
        **manifest,
        "provides": {"cloud": {"version": 1, "schemes": ["magnet"], "offload_schemes": ["magnet"]}},
    }
    with pytest.raises(RegistryError, match="不可同时声明"):
        validate_manifest_compat(dual_keys)

    icon_bytes = (plugin_dir / "icon.png").read_bytes()
    assert icon_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    width, height, bit_depth, color_type = struct.unpack(">IIBB", icon_bytes[16:26])
    assert (width, height, bit_depth, color_type) == (
        EXPECTED_ICON_EDGE,
        EXPECTED_ICON_EDGE,
        8,
        PNG_RGBA_COLOR_TYPE,
    )

    findings = review_plugin_dir(plugin_dir)
    severe = [f for f in findings if f.severity in {"error", "high"}]
    assert severe == [], f"pikpak 安全合规审计发现问题：{severe}"

    zip_a = build_deterministic_zip_bytes(plugin_dir, "stable")
    zip_b = build_deterministic_zip_bytes(plugin_dir, "stable")
    assert zip_a == zip_b
    with zipfile.ZipFile(io.BytesIO(zip_a), "r") as zf:
        assert set(zf.namelist()) >= {
            "plugin.json",
            "icon.png",
            "README.md",
            "CHANGELOG.md",
            "main.py",
            "pikpak_client.py",
            "pikpak_http.py",
            "pikpak_proto.py",
        }


def test_captcha_sign_gcid_reference_vectors_rejection_and_bencode_torrent() -> None:
    assert (
        pp_proto.ANDROID_PROFILE.captcha_sign("0123456789abcdef0123456789abcdef", "1794819746396")
        == "1.f288ce210646d0d62db77fa36070ca68"
    )

    piece_cases = [
        (0, 256 * 1024),
        (128 * MIB, 256 * 1024),
        (128 * MIB + 1, 512 * 1024),
        (256 * MIB, 512 * 1024),
        (256 * MIB + 1, MIB),
        (512 * MIB, MIB),
        (512 * MIB + 1, 2 * MIB),
        (10 * 1024 * MIB, 2 * MIB),
    ]
    for size, expected_piece in piece_cases:
        assert pp_proto.gcid_piece_size(size) == expected_piece

    gcid_vectors = [
        (0, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        (1, "8aacfde27b33a25ea9797815353fa580f744b3cb"),
        (262_144, "b21dcbd82929f47758eb01e52490f8a500d96d6c"),
        (262_145, "6805ed701e6ea96597858628f8999a955d441d9d"),
        (1_048_579, "92c310e1038a4c106fd2a55c8695156b8565589f"),
    ]
    for length, expected_gcid in gcid_vectors:
        payload = bytes((i * 31 + 7) % 251 for i in range(length))
        assert pp_proto.compute_gcid(payload) == expected_gcid
        streamed = pp_proto.GcidHasher(length)
        for offset in range(0, len(payload), 100_003):
            streamed.update(payload[offset : offset + 100_003])
        assert streamed.finish() == expected_gcid

    rej_cls = pp_proto.PikPakRejectionError
    assert rej_cls(400, "captcha_invalid", 9, "").reason == "captcha"
    assert rej_cls(400, "file_in_recycle_bin", 9, "").reason == "trashed"
    assert rej_cls(404, "file_not_found", 0, "").reason == "not_found"
    assert rej_cls(404, "", 0, "<html>404 Gateway Not Found</html>").reason == "other"
    assert rej_cls(400, "invalid_grant", 4126, "").reason == "login_expired"
    assert rej_cls(401, "unauthenticated", 16, "").reason == "access_expired"
    assert rej_cls(401, "", 0, "").reason == "access_expired"
    assert rej_cls(400, "task_daily_create_limit_vip", 11, "").reason == "quota"
    assert rej_cls(403, "monthly_cloud_download_size_exceeded", 0, "").reason == "quota"
    assert rej_cls(400, "file_space_not_enough", 8, "").reason == "quota"
    assert rej_cls(429, "", 0, "").reason == "rate_limited"

    info_dict: dict[bytes, object] = {
        b"piece length": 262144,
        b"name": "Big Buck Bunny.mkv",
        b"name.utf-8": "大雄兔 4K.mkv",
        b"pieces": b"\x11" * 20,
        b"length": 1048576,
        b"x-custom": 42,
    }
    raw_info_bytes = _bencode(info_dict)
    expected_ih = hashlib.sha1(raw_info_bytes, usedforsecurity=False).hexdigest()
    outer_prefix = _bencode(
        {
            b"announce": b"https://tracker.example/announce",
            b"announce-list": [[b"udp://tracker2.example:6969/ann", b"https://tracker.example/announce"]],
        }
    )
    raw_torrent = outer_prefix[:-1] + b"4:info" + raw_info_bytes + b"e"
    magnet_uri, parsed_title = pp_proto.torrent_base64_to_magnet(base64.b64encode(raw_torrent).decode("ascii"))
    assert parsed_title == "大雄兔 4K.mkv"
    assert magnet_uri.startswith(f"magnet:?xt=urn:btih:{expected_ih}&dn=")
    assert "tracker.example" in urllib.parse.unquote(magnet_uri)
    assert "tracker2.example" in urllib.parse.unquote(magnet_uri)

    v2_only_torrent = _bencode({b"info": {b"meta version": 2, b"name": b"pure-v2"}})
    with pytest.raises(pp_proto.solen_plugin.PluginError) as v2_exc:
        pp_proto.torrent_bytes_to_magnet(v2_only_torrent)
    assert v2_exc.value.kind == "unsupported"

    assert (
        pp_proto.validate_ed2k_uri("ed2k:|file|Demo.iso|1024|0123456789abcdef0123456789abcdef|/")
        == "ed2k://|file|Demo.iso|1024|0123456789abcdef0123456789abcdef|/"
    )


@dataclass
class _FakePikPakState:
    lock: threading.Lock = field(default_factory=threading.Lock)
    device_polls: int = 0
    generation: int = 1
    refresh_calls: int = 0
    captcha_inits: int = 0
    captcha_by_action: dict[str, str] = field(default_factory=dict)
    revoke_once: bool = False
    quota_exhausted: bool = False
    tasks_503_remaining: int = 0
    submitted_urls: list[str] = field(default_factory=list)
    deleted_calls: list[tuple[str, str]] = field(default_factory=list)
    task_phase: str = "PHASE_TYPE_RUNNING"
    task_progress: int = EXPECTED_RUNNING_PROGRESS
    task_message: str = ""
    task_file_id: str = "VFolder1"
    task_missing: bool = False

    def check_auth(self, action: str, headers: Mapping[str, str]) -> tuple[int, dict[str, object]] | None:
        auth = headers.get("authorization", "")
        dev_id = headers.get("x-device-id", "")
        cap = headers.get("x-captcha-token", "")
        with self.lock:
            if self.revoke_once or auth != f"Bearer access-tok-g{self.generation}":
                self.revoke_once = False
                return 401, {"error": "unauthenticated", "error_code": 16}
            if len(dev_id) != DEVICE_ID_HEX_LEN:
                return 400, {"error": "invalid_device", "error_code": 400}
            if self.captcha_by_action.get(action) != cap:
                return 400, {"error": "captcha_invalid", "error_code": 9}
        return None

    def handle_auth_token(self, body: Mapping[str, object]) -> tuple[int, dict[str, object]]:
        gtype = str(body.get("grant_type") or "")
        with self.lock:
            if gtype == "urn:ietf:params:oauth:grant-type:device_code":
                self.device_polls += 1
                if self.device_polls == 1:
                    return 400, {"error": "authorization_pending", "error_code": 4050}
                self.generation = 1
                return 200, {
                    "token_type": "Bearer",
                    "access_token": "access-tok-g1",
                    "refresh_token": "refresh-tok-g1",
                    "expires_in": 7200,
                    "sub": "user-pikpak-001",
                }
            if gtype == "refresh_token":
                if body.get("refresh_token") != f"refresh-tok-g{self.generation}":
                    return 400, {"error": "invalid_grant", "error_code": 4126}
                self.generation += 1
                self.refresh_calls += 1
                gen = self.generation
                return 200, {
                    "token_type": "Bearer",
                    "access_token": f"access-tok-g{gen}",
                    "refresh_token": f"refresh-tok-g{gen}",
                    "expires_in": 7200,
                    "sub": "user-pikpak-001",
                }
        return 400, {"error": "unsupported_grant_type"}

    def handle_captcha_init(self, body: Mapping[str, object]) -> tuple[int, dict[str, object]]:
        meta = _obj(body.get("meta"))
        assert str(meta.get("captcha_sign") or "").startswith("1.")
        assert meta.get("user_id") == "user-pikpak-001"
        action = str(body.get("action") or "")
        with self.lock:
            self.captcha_inits += 1
            ctok = f"cap-secret-{self.captcha_inits}"
            self.captcha_by_action[action] = ctok
        return 200, {"captcha_token": ctok, "expires_in": 300}

    def handle_submit_file(self, body: Mapping[str, object]) -> tuple[int, dict[str, object]]:
        assert body.get("upload_type") == "UPLOAD_TYPE_URL"
        submitted_url = str(_obj(body.get("url")).get("url") or "")
        with self.lock:
            if self.quota_exhausted:
                return 200, {"error": "task_daily_create_limit", "error_code": 11}
            self.submitted_urls.append(submitted_url)
            idx = len(self.submitted_urls)
            fid = self.task_file_id
        return 200, {
            "upload_type": "UPLOAD_TYPE_URL",
            "task": {
                "id": f"VTask{idx}",
                "name": "Big Buck Bunny",
                "phase": "PHASE_TYPE_RUNNING",
                "progress": 10,
                "message": "",
                "file_id": fid,
                "file_size": "262155",
                "params": {"url": submitted_url},
            },
        }

    def handle_get_tasks(self, qs: Mapping[str, str]) -> tuple[int, dict[str, object] | bytes]:
        with self.lock:
            if self.tasks_503_remaining > 0:
                self.tasks_503_remaining -= 1
                return 503, b"bad gateway"
            if self.task_missing:
                return 200, {"tasks": []}
            flt = _obj(json.loads(qs.get("filters") or "{}"))
            tid = str(_obj(flt.get("id")).get("in") or "VTask1")
            return 200, {
                "tasks": [
                    {
                        "id": tid,
                        "name": "Big Buck Bunny",
                        "phase": self.task_phase,
                        "progress": self.task_progress,
                        "message": self.task_message,
                        "file_id": self.task_file_id,
                        "file_size": "262155",
                        "params": {"url": "magnet:?xt=urn:btih:" + "a" * GCID_HEX_LEN},
                    }
                ]
            }


def _mock_folder_listing(parent_id: str, cursor: str) -> tuple[int, dict[str, object]]:
    if parent_id == "VFolder1" and not cursor:
        return 200, {
            "files": [
                {"kind": "drive#folder", "id": "VSub", "name": "Extras"},
                {"kind": "drive#folder", "id": "VTrashSub", "name": "Old", "trashed": True},
                {
                    "kind": "drive#file",
                    "id": "VA",
                    "name": "a.mkv",
                    "size": "262145",
                    "hash": "6805ED701E6EA96597858628F8999A955D441D9D",
                    "phase": "PHASE_TYPE_COMPLETE",
                },
            ],
            "next_page_token": "p2",
        }
    if parent_id == "VFolder1" and cursor == "p2":
        return 200, {
            "files": [
                {
                    "kind": "drive#file",
                    "id": "VB",
                    "name": "../evil\\b.srt",
                    "size": "10",
                    "hash": "8aacfde27b33a25ea9797815353fa580f744b3cb",
                    "phase": "PHASE_TYPE_COMPLETE",
                }
            ],
            "next_page_token": "",
        }
    if parent_id == "VSub":
        return 200, {
            "files": [
                {
                    "kind": "drive#file",
                    "id": "VC",
                    "name": "making_of.mp4",
                    "size": "262144",
                    "hash": "b21dcbd82929f47758eb01e52490f8a500d96d6c",
                    "phase": "PHASE_TYPE_COMPLETE",
                }
            ],
            "next_page_token": "",
        }
    return 404, {"error": "not_found"}


def _mock_single_entry(fid: str) -> tuple[int, dict[str, object]]:
    special: dict[str, tuple[int, dict[str, object]]] = {
        "VFolder1": (200, {"kind": "drive#folder", "id": "VFolder1", "name": "Big Buck Bunny"}),
        "VGone": (404, {"error": "file_not_found", "error_code": 404}),
        "VRecycleErr": (400, {"error": "file_in_recycle_bin", "error_code": 9}),
        "VTrashedFlag": (
            200,
            {
                "kind": "drive#file",
                "id": "VTrashedFlag",
                "name": "trashed.mkv",
                "size": "10",
                "hash": "8aacfde27b33a25ea9797815353fa580f744b3cb",
                "phase": "PHASE_TYPE_COMPLETE",
                "trashed": True,
            },
        ),
    }
    if fid in special:
        return special[fid]
    return 200, {
        "kind": "drive#file",
        "id": fid,
        "name": "single_movie.mkv",
        "size": "262145",
        "hash": "6805ED701E6EA96597858628F8999A955D441D9D",
        "phase": "PHASE_TYPE_COMPLETE",
        "web_content_link": f"https://dl-oss.example/{fid}.mkv?expire=1794819746&sign=abc",
    }


class _FakePikPakHandler(http.server.BaseHTTPRequestHandler):
    state: _FakePikPakState

    def _reply(self, status: int, payload: Mapping[str, object] | bytes) -> None:
        raw = payload if isinstance(payload, bytes) else json.dumps(dict(payload)).encode("utf-8")
        ctype = "text/plain" if isinstance(payload, bytes) else "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _hdr_map(self) -> dict[str, str]:
        return {k.lower(): v for k, v in self.headers.items()}

    def _read_json(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return _obj(json.loads(raw.decode("utf-8")))

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        body = self._read_json()
        if path == "/v1/auth/device/code":
            assert body.get("client_id") == "YNxT9w7GMdWvEOKa"
            self._reply(
                200,
                {
                    "device_code": "dev-secret-code-xyz123",
                    "user_code": "ABCD-EFGH",
                    "expires_in": 300,
                    "interval": 1,
                },
            )
            return
        if path == "/v1/auth/token":
            st, res = self.state.handle_auth_token(body)
            self._reply(st, res)
            return
        if path == "/v1/shield/captcha/init":
            st, res = self.state.handle_captcha_init(body)
            self._reply(st, res)
            return
        if path == "/drive/v1/files":
            if (rej := self.state.check_auth("POST:/drive/v1/files", self._hdr_map())) is not None:
                self._reply(*rej)
                return
            st, res = self.state.handle_submit_file(body)
            self._reply(st, res)
            return
        self._reply(404, {"error": "not_found"})

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        qs = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        if parsed.path == "/drive/v1/tasks":
            if (rej := self.state.check_auth("GET:/drive/v1/tasks", self._hdr_map())) is not None:
                self._reply(*rej)
                return
            st, res = self.state.handle_get_tasks(qs)
            self._reply(st, res)
            return
        if parsed.path == "/drive/v1/files" or parsed.path.startswith("/drive/v1/files/"):
            if (rej := self.state.check_auth("GET:/drive/v1/files", self._hdr_map())) is not None:
                self._reply(*rej)
                return
            if parsed.path == "/drive/v1/files":
                st, res = _mock_folder_listing(qs.get("parent_id", ""), qs.get("page_token", ""))
            else:
                assert qs.get("usage") == "FETCH"
                st, res = _mock_single_entry(parsed.path.rsplit("/", 1)[-1])
            self._reply(st, res)
            return
        self._reply(404, {"error": "not_found"})

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        qs = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        if parsed.path == "/drive/v1/tasks":
            if (rej := self.state.check_auth("DELETE:/drive/v1/tasks", self._hdr_map())) is not None:
                self._reply(*rej)
                return
            with self.state.lock:
                self.state.deleted_calls.append((qs.get("task_ids", ""), qs.get("delete_files", "")))
            self._reply(200, {})
            return
        self._reply(404, {"error": "not_found"})


class _FakePikPakServer:
    def __init__(self) -> None:
        self.state = _FakePikPakState()

        class BoundHandler(_FakePikPakHandler):
            state = self.state

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BoundHandler)
        self.base_url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture
def pikpak_server() -> Iterator[_FakePikPakServer]:
    srv = _FakePikPakServer()
    try:
        yield srv
    finally:
        srv.close()


def _make_pikpak_pipe(
    srv: _FakePikPakServer,
    data_dir: Path,
    cache_dir: Path,
    *,
    account_id: str | None = None,
    settings: Mapping[str, object] | None = None,
) -> _PipeSession:
    data_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    app, _ = pp_mod.create_plugin(
        lambda: pp_http.StdPikPakTransport(allow_loopback_http=True),
        endpoints=pp_client.PikPakEndpoints.at(srv.base_url),
        backoff_seconds=(0.01, 0.02),
    )
    pipe = _PipeSession(app)
    ack = pipe.call(
        {
            "id": 0,
            "op": "hello",
            "protocol": 3,
            "ui_versions": [1, 2],
            "contracts": {"cloud": [1]},
            "session": {
                "mode": "multiplex",
                "scope": "account",
                "role": "account" if account_id else "login",
                "account_id": account_id,
            },
            "runtimes": {"python": "python3"},
            "data_dir": str(data_dir),
            "cache_dir": str(cache_dir),
            "settings": dict(settings or {}),
            "proxy": "",
        }
    )
    assert "ok" in ack, ack
    assert _obj(_obj(ack["ok"])["contracts"]) == {"cloud": 1}
    return pipe


def _login_and_promote_account(srv: _FakePikPakServer, tmp_path: Path) -> Path:
    ephem_data = tmp_path / "ephemeral" / "flow-1"
    acct_data = tmp_path / "accounts" / "acct-1"
    cache_dir = tmp_path / "cache"
    login_pipe = _make_pikpak_pipe(srv, ephem_data, cache_dir)
    try:
        opened = _obj(login_pipe.call({"id": 1, "op": "login", "flow": "f1", "event": "open", "proxy": ""})["ok"])
        view = _obj(opened["view"])
        validate_ui_view(view, op="login", ui_version=2)
        qr_blocks = [b for b in _items(view["blocks"]) if b.get("type") == "qr"]
        assert len(qr_blocks) == 1
        assert "/drive/qr-login?" in str(qr_blocks[0]["payload"])
        assert "user_code=ABCD-EFGH" in str(qr_blocks[0]["payload"])

        p1 = _obj(login_pipe.call({"id": 2, "op": "login", "flow": "f1", "event": "poll", "rev": 1})["ok"])
        assert p1 == {"pending": True}

        p2 = _obj(login_pipe.call({"id": 3, "op": "login", "flow": "f1", "event": "poll", "rev": 1})["ok"])
        account_meta = _obj(p2["account"])
        assert account_meta["id"] == "user-pikpak-001"
        assert set(account_meta).isdisjoint(SENSITIVE_ACCOUNT_KEYS)
        assert "access-tok-g1" not in json.dumps(account_meta)
        assert "refresh-tok-g1" not in json.dumps(account_meta)
        login_pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        login_pipe.close()

    acct_data.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(ephem_data), str(acct_data))
    saved_json = _obj(json.loads((acct_data / "account.json").read_text(encoding="utf-8")))
    assert (saved_json.get("access_token"), saved_json.get("refresh_token")) == ("access-tok-g1", "refresh-tok-g1")
    assert len(str(saved_json["device_id"])) == DEVICE_ID_HEX_LEN
    return acct_data


def test_device_login_and_cloud_offload_poll_contract(
    pikpak_server: _FakePikPakServer,
    tmp_path: Path,
) -> None:
    acct_data = _login_and_promote_account(pikpak_server, tmp_path)
    pipe = _make_pikpak_pipe(pikpak_server, acct_data, tmp_path / "cache", account_id="user-pikpak-001")
    try:
        magnet_url = "magnet:?xt=urn:btih:" + "a" * GCID_HEX_LEN + "&dn=Big+Buck+Bunny"
        off_mag = _obj(
            pipe.call({"id": 10, "op": "cloud.offload", "scheme": "magnet", "uri": magnet_url, "proxy": "http://:0"})[
                "ok"
            ]
        )
        _assert_host_cloud_offload_ok(off_mag)
        assert off_mag["job_id"] == "VTask1"

        ed2k_uri = "ed2k://|file|Ubuntu.iso|4096|0123456789abcdef0123456789abcdef|/"
        off_ed2k = _obj(pipe.call({"id": 11, "op": "cloud.offload", "scheme": "ed2k", "uri": ed2k_uri})["ok"])
        _assert_host_cloud_offload_ok(off_ed2k)

        raw_tor = _bencode(
            {b"info": {b"name": b"demo.bin", b"piece length": 262144, b"pieces": b"\x22" * 20, b"length": 5}}
        )
        off_tor = _obj(
            pipe.call(
                {
                    "id": 12,
                    "op": "cloud.offload",
                    "scheme": "torrent",
                    "torrent_base64": base64.b64encode(raw_tor).decode("ascii"),
                }
            )["ok"]
        )
        _assert_host_cloud_offload_ok(off_tor)
        assert len(pikpak_server.state.submitted_urls) == EXPECTED_SUBMITTED_OFFLOADS
        assert pikpak_server.state.submitted_urls[2].startswith("magnet:?xt=urn:btih:")

        pikpak_server.state.tasks_503_remaining = 1
        poll_running = _obj(pipe.call({"id": 20, "op": "cloud.poll", "job_id": "VTask1"})["ok"])
        _assert_host_cloud_poll_ok(poll_running)
        assert (poll_running["phase"], poll_running["progress"]) == ("running", EXPECTED_RUNNING_PROGRESS)

        pikpak_server.state.task_phase = "PHASE_TYPE_COMPLETE"
        pikpak_server.state.task_progress = MAX_PERCENT
        poll_done = _obj(pipe.call({"id": 21, "op": "cloud.poll", "job_id": "VTask1"})["ok"])
        _assert_host_cloud_poll_ok(poll_done)
        assert poll_done == {"phase": "complete", "progress": MAX_PERCENT, "file_ref": "VFolder1"}

        pikpak_server.state.task_phase = "PHASE_TYPE_ERROR"
        pikpak_server.state.task_message = "磁力元数据无法下载"
        poll_err = _obj(pipe.call({"id": 22, "op": "cloud.poll", "job_id": "VTask1"})["ok"])
        _assert_host_cloud_poll_ok(poll_err)
        assert (poll_err["phase"], poll_err["message"]) == ("failed", "磁力元数据无法下载")

        pikpak_server.state.task_missing = True
        poll_miss = _obj(pipe.call({"id": 23, "op": "cloud.poll", "job_id": "VTask1"})["ok"])
        _assert_host_cloud_poll_ok(poll_miss)
        assert poll_miss == {"phase": "missing", "progress": 0}
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_cloud_files_gcid_and_link_states_contract(
    pikpak_server: _FakePikPakServer,
    tmp_path: Path,
) -> None:
    acct_data = _login_and_promote_account(pikpak_server, tmp_path)
    pipe = _make_pikpak_pipe(pikpak_server, acct_data, tmp_path / "cache", account_id="user-pikpak-001")
    try:
        listed = _obj(pipe.call({"id": 30, "op": "cloud.files", "job_id": "VTask1", "file_ref": "VFolder1"})["ok"])
        _assert_host_cloud_files_ok(listed)
        assert (listed["is_folder"], listed["root_name"]) == (True, "Big Buck Bunny")
        files = _items(listed["files"])
        assert len(files) == EXPECTED_FOLDER_FILE_COUNT
        by_id = {str(f["id"]): f for f in files}
        assert by_id["VA"]["path"] == "a.mkv"
        assert by_id["VA"]["checksum"] == {"algorithm": "gcid", "value": "6805ed701e6ea96597858628f8999a955d441d9d"}
        assert "/" not in str(by_id["VB"]["path"])
        assert ".." not in str(by_id["VB"]["path"])
        assert by_id["VC"]["path"] == "Extras/making_of.mp4"

        single_listed = _obj(
            pipe.call({"id": 31, "op": "cloud.files", "job_id": "VTask1", "file_ref": "VSingle1"})["ok"]
        )
        _assert_host_cloud_files_ok(single_listed)
        assert single_listed["is_folder"] is False

        for rid, fid, exp_trashed, exp_gone in (
            (40, "VA", False, False),
            (41, "VTrashedFlag", True, False),
            (42, "VRecycleErr", True, False),
            (43, "VGone", False, True),
        ):
            link_res = _obj(pipe.call({"id": rid, "op": "cloud.link", "job_id": "VTask1", "file_id": fid})["ok"])
            _assert_host_cloud_link_ok(link_res)
            assert (link_res["trashed"], link_res["gone"]) == (exp_trashed, exp_gone)

        assert pikpak_server.state.captcha_inits == 1
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_token_rotation_concurrency_http200_error_body_cleanup_and_logout(
    pikpak_server: _FakePikPakServer,
    tmp_path: Path,
) -> None:
    acct_data = _login_and_promote_account(pikpak_server, tmp_path)
    pipe = _make_pikpak_pipe(
        pikpak_server,
        acct_data,
        tmp_path / "cache",
        account_id="user-pikpak-001",
        settings={"delete_cloud_files": True},
    )
    try:
        pikpak_server.state.revoke_once = True
        for rid in range(100, 100 + CONCURRENT_CALLERS):
            pipe.send_raw({"id": rid, "op": "cloud.link", "job_id": "VTask1", "file_id": "VA"})
        batch_replies = pipe.collect_replies(CONCURRENT_CALLERS)
        for rep in batch_replies.values():
            assert "ok" in rep, rep
            _assert_host_cloud_link_ok(_obj(rep["ok"]))
        assert pikpak_server.state.refresh_calls == 1
        persisted_after = _obj(json.loads((acct_data / "account.json").read_text(encoding="utf-8")))
        assert (persisted_after.get("access_token"), persisted_after.get("refresh_token")) == (
            "access-tok-g2",
            "refresh-tok-g2",
        )

        pikpak_server.state.quota_exhausted = True
        magnet_url = "magnet:?xt=urn:btih:" + "a" * GCID_HEX_LEN
        quota_rep = pipe.call({"id": 50, "op": "cloud.offload", "scheme": "magnet", "uri": magnet_url})
        assert "error" in quota_rep
        assert "配额" in str(_obj(quota_rep["error"])["message"])
        pikpak_server.state.quota_exhausted = False

        clean_rep = _obj(pipe.call({"id": 60, "op": "cloud.cleanup", "job_id": "VTask1", "file_ids": ["VA"]})["ok"])
        _assert_host_cloud_cleanup_ok(clean_rep)
        assert clean_rep == {"cleaned": True}
        assert pikpak_server.state.deleted_calls[-1] == ("VTask1", "true")

        logout_rep = pipe.call({"id": 61, "op": "logout", "account_id": "user-pikpak-001"})
        assert _obj(logout_rep["ok"]) == {}
        assert not (acct_data / "account.json").exists()

        after_logout = pipe.call({"id": 62, "op": "cloud.poll", "job_id": "VTask1"})
        assert _obj(after_logout["error"])["kind"] == "account_required"

        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()


def test_pikpak_redaction_and_fake_ip_ssrf_guards(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    raw_err = (
        "POST https://user:my_pwd_123@api-drive.mypikpak.com/drive/v1/files?access_token=tok_abc123 "
        'Authorization: Bearer bearer_secret_999 {"refresh_token": "rt_secret_888", "device_code": "dc_777"}'
    )
    scrubbed = pp_http.redact_secrets(raw_err, ("custom_secret_val",))
    for leaked in ("my_pwd_123", "tok_abc123", "bearer_secret_999", "rt_secret_888", "dc_777", "custom_secret_val"):
        assert leaked not in scrubbed

    for shell in ("", "  ", "http://", "https://", "http://:", "http://:0", "socks5://:0"):
        assert pp_http.parse_proxy_url(shell) is None
    with pytest.raises(pp_http.solen_plugin.PluginError) as bad_p:
        pp_http.parse_proxy_url("http://127.0.0.1:0")
    assert bad_p.value.kind == "proxy"

    prod_transport = pp_http.StdPikPakTransport(allow_loopback_http=False)
    for blocked_url, expected_kind in (
        ("http://api-drive.mypikpak.com/drive/v1/tasks", "unsupported"),
        ("https://198.18.0.1/drive/v1/tasks", "blocked"),
        ("https://[2001::1]/drive/v1/tasks", "blocked"),
        ("https://[fc00::1]/drive/v1/tasks", "blocked"),
        ("https://169.254.169.254/latest/meta-data/", "blocked"),
        ("https://[fd00:ec2::254]/latest/meta-data/", "blocked"),
        ("https://[64:ff9b:1::a9fe:a9fe]/latest/meta-data/", "blocked"),
        ("https://[64:ff9b:1:a9fe:a9fe::]/latest/meta-data/", "blocked"),
        ("https://[64:ff9b:1:117f:0808:0801:0808:0808]/drive/v1/tasks", "blocked"),
        ("https://[64:ff9b:1:110a:0808:0801:0808:0808]/drive/v1/tasks", "blocked"),
        ("https://[::ffff:0:169.254.169.254]/latest/meta-data/", "blocked"),
        ("https://[::169.254.169.254]/latest/meta-data/", "blocked"),
        ("https://[fec0::1]/drive/v1/tasks", "blocked"),
        ("https://0.0.0.1/drive/v1/tasks", "blocked"),
        ("https://127.0.0.1/drive/v1/tasks", "blocked"),
    ):
        with pytest.raises(pp_http.solen_plugin.PluginError) as exc:
            prod_transport.request(pp_http.HttpRequest(url=blocked_url))
        assert exc.value.kind == expected_kind

    for enc_v6 in (
        "64:ff9b:1::a9fe:a9fe",
        "64:ff9b:1:117f:0808:0801:0808:0808",
        "64:ff9b:1:110a:0808:0801:0808:0808",
        "::ffff:0:169.254.169.254",
        "::169.254.169.254",
        "64:ff9b::c612:1",
        "::ffff:198.18.0.1",
        "2002:c612:1::",
    ):
        mixed_enc = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.18.10.20", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (enc_v6, 443, 0, 0)),
        ]
        with pytest.raises(pp_http.solen_plugin.PluginError) as enc_pp_exc:
            pp_http.select_dial_addrinfos(mixed_enc, allow_loopback=False, allow_fake_ip=True)
        assert enc_pp_exc.value.kind == "blocked"

    def _ula_only_dns(
        *_args: object,
        **_kwargs: object,
    ) -> list[tuple[socket.AddressFamily, socket.SocketKind, int, str, tuple[object, ...]]]:
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd12:3456:789a::1", 443, 0, 0))]

    monkeypatch.setattr(pp_http.socket, "getaddrinfo", _ula_only_dns)
    with pytest.raises(pp_http.solen_plugin.PluginError) as ula_exc:
        pp_http.preflight_proxy_target("rebind-ula.example", allow_loopback=False)
    assert ula_exc.value.kind == "blocked"

    infos = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001::55", 443, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.0.55", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.18.10.20", 443)),
    ]
    ordered = pp_http.select_dial_addrinfos(infos, allow_loopback=False, allow_fake_ip=True)
    assert [str(e[4][0]) for e in ordered] == ["104.18.10.20", "198.18.0.55", "2001::55"]

    monkeypatch.undo()
    srv = _FakePikPakServer()
    try:
        slot_dir = tmp_path / "conc_slot"
        slot_dir.mkdir(parents=True, exist_ok=True)
        init_rec = pp_client.PikPakAccountRecord(
            user_id="user-pikpak-001",
            device_id="a" * DEVICE_ID_HEX_LEN,
            access_grant="access-tok-g1",
            refresh_grant="refresh-tok-g1",
            access_expires_at=0,
        )
        pp_client.save_account_record(str(slot_dir), init_rec)
        sess = pp_client.PikPakAccountSession(
            data_dir=str(slot_dir),
            endpoints=pp_client.PikPakEndpoints.at(srv.base_url),
            transport_factory=lambda: pp_http.StdPikPakTransport(allow_loopback_http=True),
        )
        with concurrent.futures.ThreadPoolExecutor(max_workers=CONCURRENT_THREADS) as pool:
            futs = [
                pool.submit(
                    sess.get_entry,
                    "VA",
                    expected_account_id="user-pikpak-001",
                    proxy="",
                    ctx=None,
                )
                for _ in range(CONCURRENT_THREADS)
            ]
            entries = [f.result() for f in futs]
        assert len(entries) == CONCURRENT_THREADS
        assert srv.state.refresh_calls == 1
    finally:
        srv.close()


def test_pikpak_overlong_cloud_path_and_logout_refresh_race(tmp_path: Path) -> None:
    """回归深层嵌套 >2048 字节路径受控报错及在途 refresh_token 与 logout 互斥不残留写盘。"""
    deep_tree_levels = 11
    seg_210 = "影" * 70  # 210 UTF-8 bytes per level -> 11 levels > 2048 bytes

    class _DeepTreeTransport:
        def request(self, req: object, *, ctx: object = None) -> object:
            _ = ctx
            raw_url = str(getattr(req, "url", ""))
            parsed = urllib.parse.urlsplit(raw_url)
            if parsed.path == "/v1/shield/captcha/init":
                return pp_http.HttpResponse(200, {}, json.dumps({"captcha_token": "cap-deep"}).encode(), raw_url)
            if parsed.path.startswith("/drive/v1/files/"):
                return pp_http.HttpResponse(
                    200,
                    {},
                    json.dumps({"kind": "drive#folder", "id": "DRoot", "name": "Root"}).encode(),
                    raw_url,
                )
            qs = dict(urllib.parse.parse_qsl(parsed.query))
            pid = qs.get("parent_id", "")
            idx = 0 if pid == "DRoot" else int(pid.removeprefix("DL"))
            if idx < deep_tree_levels:
                child: dict[str, object] = {"kind": "drive#folder", "id": f"DL{idx + 1}", "name": seg_210}
            else:
                child = {
                    "kind": "drive#file",
                    "id": "DLeaf",
                    "name": f"{seg_210}.mkv",
                    "size": "1",
                    "hash": "8aacfde27b33a25ea9797815353fa580f744b3cb",
                    "phase": "PHASE_TYPE_COMPLETE",
                }
            return pp_http.HttpResponse(200, {}, json.dumps({"files": [child]}).encode(), raw_url)

    deep_slot = tmp_path / "deep_slot"
    deep_slot.mkdir(parents=True, exist_ok=True)
    pp_client.save_account_record(
        str(deep_slot),
        pp_client.PikPakAccountRecord(
            user_id="user-pikpak-001",
            device_id="b" * DEVICE_ID_HEX_LEN,
            access_grant="valid-acc",
            refresh_grant="valid-ref",
            access_expires_at=int(time.time()) + 3600,
        ),
    )
    app, _svc = pp_mod.create_plugin(_DeepTreeTransport)
    pipe = _PipeSession(app)
    try:
        pipe.call(
            {
                "id": 0,
                "op": "hello",
                "protocol": 3,
                "ui_versions": [1, 2],
                "contracts": {"cloud": [1]},
                "session": {
                    "mode": "multiplex",
                    "scope": "account",
                    "role": "account",
                    "account_id": "user-pikpak-001",
                },
                "runtimes": {"python": "python3"},
                "data_dir": str(deep_slot),
                "cache_dir": str(tmp_path / "deep_cache"),
                "settings": {},
                "proxy": "",
            }
        )
        overlong_rep = pipe.call({"id": 1, "op": "cloud.files", "job_id": "JDeep", "file_ref": "DRoot"})
        assert "error" in overlong_rep
        assert _obj(overlong_rep["error"])["kind"] == "other"
        assert "2048" in str(_obj(overlong_rep["error"])["message"])
        pipe.call({"id": SHUTDOWN_REQ_ID, "op": "shutdown"})
    finally:
        pipe.close()

    # 验证在途 refresh_token 等待网络返回期间触发 retire_and_delete 后不会把凭据重写回磁盘
    entered_refresh = threading.Event()
    release_refresh = threading.Event()

    class _SlowRefreshTransport:
        def request(self, req: object, *, ctx: object = None) -> object:
            _ = ctx
            raw_url = str(getattr(req, "url", ""))
            entered_refresh.set()
            release_refresh.wait(timeout=5.0)
            payload = {
                "token_type": "Bearer",
                "access_token": "acc-after-logout",
                "refresh_token": "ref-after-logout",
                "expires_in": 7200,
                "sub": "user-pikpak-001",
            }
            return pp_http.HttpResponse(200, {}, json.dumps(payload).encode(), raw_url)

    race_slot = tmp_path / "race_slot"
    race_slot.mkdir(parents=True, exist_ok=True)
    pp_client.save_account_record(
        str(race_slot),
        pp_client.PikPakAccountRecord(
            user_id="user-pikpak-001",
            device_id="c" * DEVICE_ID_HEX_LEN,
            access_grant="expired-acc",
            refresh_grant="expired-ref",
            access_expires_at=0,
        ),
    )
    race_sess = pp_client.PikPakAccountSession(
        data_dir=str(race_slot),
        endpoints=pp_client.PikPakEndpoints.official(),
        transport_factory=_SlowRefreshTransport,
    )
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(race_sess.get_entry, "VA", expected_account_id="user-pikpak-001", proxy="", ctx=None)
        assert entered_refresh.wait(timeout=3.0)
        race_sess.retire_and_delete()
        assert not (race_slot / "account.json").exists()
        release_refresh.set()
        with pytest.raises(pp_mod.solen_plugin.AccountRequiredError):
            fut.result(timeout=3.0)
    assert not (race_slot / "account.json").exists()
