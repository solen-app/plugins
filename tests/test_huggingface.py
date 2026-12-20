"""Hugging Face 协议 2（`ui.version = 2`）官方插件单元、全双工浏览与本地回环传输测试。"""

from __future__ import annotations

import contextlib
import hashlib
import http.server
import json
import os
import queue
import socket
import socketserver
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

import pytest

from plugin_loader import load_plugin_module
from registry_pack import as_dict, as_list

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    import solen_plugin

hf_main: Any = load_plugin_module("huggingface", "main")
hf_quant: Any = load_plugin_module("huggingface", "hf_quant")
hf_http: Any = load_plugin_module("huggingface", "hf_http")
hf_views: Any = load_plugin_module("huggingface", "hf_views")

COMMIT_V1 = "1a2b3c4d5e6f78901a2b3c4d5e6f78901a2b3c4d"
COMMIT_V2 = "9f8e7d6c5b4a32109f8e7d6c5b4a32109f8e7d6c"
COMMIT_PARQUET = "abcdef0123456789abcdef0123456789abcdef01"
SHA_Q4KM = "a" * 64
SHA_Q8 = "b" * 64
SHA_SAFE = "c" * 64
SHA_PARQUET = "d" * 64
GIT_BLOB_SHA1 = "e" * 40
SAMPLE_HF_PAT = "hf_SampleUnitTestingValue9876543210"
SIZE_Q4KM = 4_683_073_952
SIZE_Q8 = 8_098_123_776
SIZE_SAFE = 2_147_483_648
SIZE_PARQUET = 512_000_000
EXPECTED_PROTOCOL_V2 = 2
EXPECTED_UI_V2 = 2
EXPECTED_REV_TWO = 2
EXPECTED_AUTH_MODE = 0o600
MAX_LIST_ITEM_ID_BYTES = 128
SOCKS5_VER_BYTE = 5
SOCKS5_ATYP_V4 = 1
SOCKS5_ATYP_DOMAIN = 3


class _ReqLike(Protocol):
    url: str
    method: str
    headers: Mapping[str, str]
    body: bytes | None
    follow_redirects: bool


class _DownloadSpecLike(Protocol):
    url: str
    dest_dir: Path
    dest_name: str
    headers: Mapping[str, str]
    expected_sha256: str | None


def _obj(value: object) -> dict[str, object]:
    return as_dict(value) or {}


def _list_objs(value: object) -> list[dict[str, object]]:
    return [_obj(item) for item in as_list(value)]


@dataclass
class FakeHfTransport:
    """离线 HTTP 传输桩：记录全部外发请求（含方法、头与请求体）并按路由表返回模拟响应。"""

    responder: Callable[[_ReqLike], object]
    requests: list[_ReqLike] = field(default_factory=list)
    downloads: list[_DownloadSpecLike] = field(default_factory=list)

    def request(self, req: _ReqLike, *, ctx: solen_plugin.Context | None = None) -> object:
        """拦截并记录模拟 HTTP 请求。"""
        if ctx is not None:
            ctx.check_cancelled()
        self.requests.append(req)
        return self.responder(req)

    def download_to_file(self, spec: _DownloadSpecLike, *, ctx: solen_plugin.Context) -> None:
        """模拟沙盒内流式文件写入与可选 SHA-256 核验。"""
        ctx.check_cancelled()
        self.downloads.append(spec)
        spec.dest_dir.mkdir(parents=True, exist_ok=True)
        payload = b'{"model_type": "llama", "hidden_size": 4096}\n'
        if spec.expected_sha256:
            expected_hex = str(spec.expected_sha256).removeprefix("sha256:")
            actual_hex = hashlib.sha256(payload).hexdigest()
            if actual_hex != expected_hex:
                hf_main.solen_plugin.fail("other", "SHA-256 mismatch in fake download")
        (spec.dest_dir / spec.dest_name).write_bytes(payload)
        ctx.progress(float(len(payload)), float(len(payload)))


def _json_resp(
    url: str,
    data: object,
    *,
    status: int = 200,
    headers: Mapping[str, str] | None = None,
) -> object:
    hdrs = {"content-type": "application/json"}
    if headers:
        hdrs.update({k.lower(): v for k, v in headers.items()})
    return hf_http.HttpResponse(
        status=status,
        headers=hdrs,
        body=json.dumps(data, ensure_ascii=False).encode("utf-8"),
        url=url,
    )


def _empty_resp(
    url: str,
    *,
    status: int = 200,
    headers: Mapping[str, str] | None = None,
) -> object:
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    return hf_http.HttpResponse(status=status, headers=hdrs, body=b"", url=url)


def _make_ctx(
    tmp_path: Path,
    *,
    settings: Mapping[str, object] | None = None,
    account_id: str | None = None,
    session_role: str = "worker",
    proxy: str = "",
) -> tuple[solen_plugin.Context, list[dict[str, object]]]:
    events: list[dict[str, object]] = []
    data_dir = tmp_path / ("acc_" + account_id if account_id else "data")
    cache_dir = tmp_path / "cache"
    data_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    def _record_event(payload: Mapping[str, object]) -> None:
        events.append(dict(payload))

    ctx: solen_plugin.Context = hf_main.solen_plugin.Context(
        req_id=1,
        runtimes={"python": "python3"},
        data_dir=str(data_dir),
        cache_dir=str(cache_dir),
        settings=dict(settings or {}),
        _writer=_record_event,
        account_id=account_id,
        session_role=session_role,
        _initial_proxy=proxy,
    )
    return ctx, events


# --- 端点校验、链接解析、量化精度分类、LFS SHA-256 提取与令牌脱敏测试 ---


def test_validate_hf_endpoint_enforces_https_and_rejects_ssrf() -> None:
    assert hf_quant.validate_hf_endpoint("") == "https://huggingface.co"
    assert hf_quant.validate_hf_endpoint("https://hf-mirror.com/") == "https://hf-mirror.com"
    assert hf_quant.validate_hf_endpoint("https://hf.example.org:8443") == "https://hf.example.org:8443"

    for bad_ep in (
        "http://hf-mirror.com",
        "ftp://huggingface.co",
        "https://user:pass@hf-mirror.com",
        "https://hf-mirror.com/subpath",
        "https://hf-mirror.com?token=1",
        "https://localhost:8443",
        "https://nas.local",
        "https://127.0.0.1",
        "https://10.0.0.8",
        "https://192.168.1.10",
        "https://169.254.169.254",
    ):
        with pytest.raises(hf_main.solen_plugin.PluginError):
            hf_quant.validate_hf_endpoint(bad_ep)


def test_parse_hf_url_and_repo_input_shapes_and_traversal_defense() -> None:
    m_root = hf_quant.parse_hf_url("https://huggingface.co/Qwen/Qwen2.5-7B-Instruct-GGUF/")
    assert m_root.kind == "repo_root"
    assert m_root.repo_type == "model"
    assert m_root.repo_id == "Qwen/Qwen2.5-7B-Instruct-GGUF"

    ds_tree = hf_quant.parse_hf_url("https://hf-mirror.com/datasets/HuggingFaceFW/fineweb/tree/main/sample/10BT")
    assert ds_tree.kind == "tree"
    assert ds_tree.repo_type == "dataset"
    assert ds_tree.raw_tail == ("main", "sample", "10BT")

    sp_file = hf_quant.parse_hf_url("https://huggingface.co/spaces/gradio/hello_world/blob/main/app.py")
    assert sp_file.kind == "file"
    assert sp_file.repo_type == "space"
    assert sp_file.raw_tail == ("main", "app.py")

    custom = hf_quant.parse_hf_url(
        "https://hf.corp.example.com/meta-llama/Llama-3.3-70B-Instruct/resolve/main/model-00001.safetensors",
        extra_endpoint="https://hf.corp.example.com",
    )
    assert custom.kind == "file"
    assert custom.owner == "meta-llama"

    inp = hf_quant.parse_hf_repo_input("https://hf-mirror.com/Qwen/Qwen2.5-7B-GGUF/tree/v1.0/gguf")
    assert inp.owner == "Qwen"
    assert inp.revision_hint == "v1.0"
    assert inp.folder_hint == "gguf"

    for bad_url in (
        "ftp://huggingface.co/Qwen/Qwen2.5-7B",
        "https://evil.example.com/Qwen/Qwen2.5-7B",
        "https://huggingface.co/api/models/Qwen/Qwen2.5-7B",
        "https://huggingface.co/settings/tokens",
        "https://huggingface.co/models",
        "https://huggingface.co/datasets",
        "https://huggingface.co/Qwen/Qwen2.5-7B/discussions/1",
        "https://huggingface.co/Qwen/../etc/resolve/main/a.gguf",
        "https://huggingface.co/Qwen/Qwen2.5-7B/resolve/main/..%2fsecret",
        "https://huggingface.co/Qwen/Qwen2.5-7B/blob/main",
    ):
        with pytest.raises(hf_main.solen_plugin.PluginError):
            hf_quant.parse_hf_url(bad_url)


def test_quantization_filters_and_lfs_sha256_never_confuses_git_sha1() -> None:
    make_flt = hf_quant.HfFileFilter
    assert hf_quant.matches_hf_filter("gguf/qwen2.5-7b-instruct-q4_k_m.gguf", make_flt("q4_k_m"))
    assert not hf_quant.matches_hf_filter("gguf/qwen2.5-7b-instruct-q8_0.gguf", make_flt("q4_k_m"))
    assert hf_quant.matches_hf_filter("gguf/qwen2.5-7b-instruct-iq4_xs.gguf", make_flt("q4_k_s"))
    assert hf_quant.matches_hf_filter("gguf/qwen2.5-7b-instruct-q5_k_m.gguf", make_flt("q5_k_m"))
    assert hf_quant.matches_hf_filter("gguf/qwen2.5-7b-instruct-q6_k.gguf", make_flt("q6_k"))
    assert hf_quant.matches_hf_filter("gguf/qwen2.5-7b-instruct-q8_0.gguf", make_flt("q8_0"))
    assert hf_quant.matches_hf_filter("weights/model-bf16.safetensors", make_flt("fp16"))
    assert hf_quant.matches_hf_filter("weights/model-00001-of-00004.safetensors", make_flt("safetensors"))
    assert hf_quant.matches_hf_filter("data/train-00000-of-00010.parquet", make_flt("parquet"))
    assert hf_quant.matches_hf_filter("tokenizer_config.json", make_flt("configs"))
    assert hf_quant.format_hf_file_badge("qwen-q4_k_m.gguf", is_lfs=True) == "GGUF · Q4_K_M · LFS"

    # 非 LFS 普通文件只有 40 位 Git SHA-1 oid，绝不可误判为 SHA-256
    assert hf_quant.extract_lfs_sha256({"type": "file", "oid": GIT_BLOB_SHA1, "size": 120}) is None
    assert hf_quant.extract_lfs_sha256({"type": "file", "oid": GIT_BLOB_SHA1, "lfs": {"oid": GIT_BLOB_SHA1}}) is None
    assert (
        hf_quant.extract_lfs_sha256({"type": "file", "oid": GIT_BLOB_SHA1, "lfs": {"oid": SHA_Q4KM.upper()}})
        == f"sha256:{SHA_Q4KM}"
    )

    assert hf_quant.extract_linked_etag_sha256(f'"{GIT_BLOB_SHA1}"') is None
    assert hf_quant.extract_linked_etag_sha256(f'W/"{SHA_Q4KM}"') is None
    assert hf_quant.extract_linked_etag_sha256(f'"{SHA_Q4KM.upper()}"') == f"sha256:{SHA_Q4KM}"


def test_secret_redaction_and_safe_redirect_guards() -> None:
    leaked = (
        f"Authorization: Bearer {SAMPLE_HF_PAT}, org=api_org_AbCdEfGh123456, "
        f"https://user:{SAMPLE_HF_PAT}@huggingface.co/api/whoami-v2"
    )
    redacted = hf_http.redact_secrets(leaked, secrets=(SAMPLE_HF_PAT,))
    assert SAMPLE_HF_PAT not in redacted
    assert "api_org_AbCdEfGh123456" not in redacted
    assert "<redacted>" in redacted

    with pytest.raises(hf_main.solen_plugin.PluginError):
        hf_http.build_safe_redirect("http://cdn-lfs.hf.co/plain.bin")
    with pytest.raises(hf_main.solen_plugin.PluginError):
        hf_http.build_safe_redirect(
            f"https://cdn-lfs.hf.co/file?sig={SAMPLE_HF_PAT}",
            secret_token=SAMPLE_HF_PAT,
        )
    with pytest.raises(hf_main.solen_plugin.PluginError):
        hf_http.build_safe_redirect(
            "https://cdn-lfs.hf.co/file",
            headers={"Authorization": f"Bearer {SAMPLE_HF_PAT}"},
        )


# --- 登录 / 登出与受限（Gated）仓库 401/403 account_required 错误分级测试 ---


def test_login_logout_and_gated_model_auth_classification(tmp_path: Path) -> None:
    def responder(req: _ReqLike) -> object:
        auth = req.headers.get("Authorization", "")
        if req.url == "https://huggingface.co/api/whoami-v2":
            if auth == f"Bearer {SAMPLE_HF_PAT}":
                return _json_resp(
                    req.url,
                    {
                        "type": "user",
                        "id": "65f000111222333444555666",
                        "name": "alice",
                        "fullname": "Alice Researcher",
                        "orgs": [{"name": "open-ai-lab"}],
                        "auth": {"accessToken": {"role": "read"}},
                    },
                )
            return _json_resp(req.url, {"error": f"Invalid credentials: {SAMPLE_HF_PAT}"}, status=401)

        if "/meta-llama/Llama-3.3-70B-Instruct/" in req.url:
            if not auth:
                return _json_resp(
                    req.url,
                    {
                        "error": (
                            "Access to model meta-llama/Llama-3.3-70B-Instruct is restricted. "
                            "You must be authenticated."
                        )
                    },
                    status=401,
                    headers={"X-Error-Code": "GatedRepo"},
                )
            if auth == "Bearer hf_ExpiredAccountToken12345":
                return _json_resp(req.url, {"error": "Invalid username or password."}, status=401)
            if auth == f"Bearer {SAMPLE_HF_PAT}":
                return _json_resp(
                    req.url,
                    {
                        "error": (
                            "Access to model meta-llama/Llama-3.3-70B-Instruct is restricted and you are not in the "
                            f"authorized list (token={SAMPLE_HF_PAT})."
                        )
                    },
                    status=403,
                    headers={"X-Error-Code": "GatedRepo"},
                )
        return _json_resp(req.url, {"error": "Not Found"}, status=404)

    transport = FakeHfTransport(responder)
    _, svc = hf_main.create_plugin(lambda: transport)
    login_ctx, _ = _make_ctx(tmp_path, account_id="65f000111222333444555666", session_role="account")

    opened = _obj(svc.handle_login(login_ctx, {"flow": "lg1", "event": "open"})["view"])
    assert opened["rev"] == 1
    pwd_field = _list_objs(_list_objs(opened["blocks"])[1]["fields"])[0]
    assert pwd_field["type"] == "password"
    assert "value" not in pwd_field

    bad_view = _obj(
        svc.handle_login(
            login_ctx,
            {"flow": "lg1", "event": "submit", "rev": 1, "action": "auth_token", "values": {"token": "hf_wrong123456"}},
        )["view"]
    )
    assert bad_view["rev"] == EXPECTED_REV_TWO
    assert _list_objs(bad_view["blocks"])[0]["tone"] == "error"

    ok_res = svc.handle_login(
        login_ctx,
        {"flow": "lg1", "event": "submit", "rev": 2, "action": "auth_token", "values": {"token": SAMPLE_HF_PAT}},
    )
    acc = _obj(ok_res["account"])
    assert acc["id"] == "65f000111222333444555666"
    assert acc["name"] == "Alice Researcher"
    assert acc["handle"] == "@alice"
    assert "read" in str(acc["detail"])

    auth_file = tmp_path / "acc_65f000111222333444555666" / "auth.json"
    assert auth_file.is_file()
    assert (auth_file.stat().st_mode & 0o777) == EXPECTED_AUTH_MODE

    # 1) 未登录匿名访问 Gated 模型 -> account_required(reason="missing")
    anon_ctx, _ = _make_ctx(tmp_path)
    gated_url = "https://huggingface.co/meta-llama/Llama-3.3-70B-Instruct/resolve/main/model.safetensors"
    with pytest.raises(hf_main.solen_plugin.AccountRequiredError) as anon_err:
        svc.handle_resolve(anon_ctx, {"url": gated_url})
    assert anon_err.value.reason == "missing"

    # 2) 已登录但尚未同意模型主页 Gated 协议 (403 GatedRepo) -> account_required(reason="forbidden") 且零泄漏 Token
    with pytest.raises(hf_main.solen_plugin.AccountRequiredError) as forbidden_err:
        svc.handle_resolve(login_ctx, {"url": gated_url})
    assert forbidden_err.value.reason == "forbidden"
    assert forbidden_err.value.account_id == "65f000111222333444555666"
    assert SAMPLE_HF_PAT not in forbidden_err.value.detail

    # 3) 账号令牌已吊销 (401) -> account_required(reason="expired")
    auth_file.write_text(
        json.dumps({"id": "65f000111222333444555666", "name": "alice", "token": "hf_ExpiredAccountToken12345"}),
        encoding="utf-8",
    )
    with pytest.raises(hf_main.solen_plugin.AccountRequiredError) as exp_err:
        svc.handle_resolve(login_ctx, {"url": gated_url})
    assert exp_err.value.reason == "expired"

    # 4) logout 彻底删除本地凭据
    assert svc.handle_logout(login_ctx, {}) == {}
    assert not auth_file.exists()


# --- 单文件 resolve、40 位 SHA 锁定、跨天直链过期 expected_id 刷新与 hf-mirror 无损换源测试 ---


def test_resolve_pins_commit_sha_and_refreshes_expired_cdn_across_mirror_switch(tmp_path: Path) -> None:
    upstream_head_sha = COMMIT_V1

    def responder(req: _ReqLike) -> object:
        # refs 接口：main 的指针在第二天推进到 COMMIT_V2
        if req.url.endswith("/api/models/Qwen/Qwen2.5-7B-GGUF/refs"):
            return _json_resp(
                req.url,
                {"branches": [{"name": "main", "targetCommit": upstream_head_sha}], "tags": []},
            )

        # 第一天：请求 huggingface.co 上的 COMMIT_V1
        if req.url == (f"https://huggingface.co/Qwen/Qwen2.5-7B-GGUF/resolve/{COMMIT_V1}/gguf/qwen2.5-7b-q4_k_m.gguf"):
            assert req.method == "HEAD"
            assert not req.follow_redirects
            return _empty_resp(
                req.url,
                status=302,
                headers={
                    "Location": "https://cas-bridge.xethub.hf.co/day1-presigned-q4km?exp=1000",
                    "X-Repo-Commit": COMMIT_V1,
                    "X-Linked-Etag": f'"{SHA_Q4KM}"',
                    "X-Linked-Size": str(SIZE_Q4KM),
                    "Content-Length": "87",
                },
            )

        # 第二天：用户切换设置 endpoint = https://hf-mirror.com，即使上游 main 已变成 COMMIT_V2，
        # expected_id 依然强制锁定请求 COMMIT_V1 的镜像直链！
        if req.url == (f"https://hf-mirror.com/Qwen/Qwen2.5-7B-GGUF/resolve/{COMMIT_V1}/gguf/qwen2.5-7b-q4_k_m.gguf"):
            return _empty_resp(
                req.url,
                status=302,
                headers={
                    "Location": "https://cdn.hf-mirror.com/day2-refreshed-q4km?exp=9999",
                    "X-Repo-Commit": COMMIT_V1,
                    "X-Linked-Etag": f'"{SHA_Q4KM}"',
                    "X-Linked-Size": str(SIZE_Q4KM),
                },
            )

        return _json_resp(req.url, {"error": f"Unexpected URL: {req.url}"}, status=404)

    transport = FakeHfTransport(responder)
    _, svc = hf_main.create_plugin(lambda: transport)

    # 第一天：粘贴 /blob/main/gguf/qwen2.5-7b-q4_k_m.gguf
    day1_ctx, _ = _make_ctx(tmp_path)
    day1_res = svc.handle_resolve(
        day1_ctx,
        {"url": "https://huggingface.co/Qwen/Qwen2.5-7B-GGUF/blob/main/gguf/qwen2.5-7b-q4_k_m.gguf"},
    )
    media1 = _obj(day1_res["media"])
    expected_media_id = f"model:Qwen/Qwen2.5-7B-GGUF:{COMMIT_V1}:gguf/qwen2.5-7b-q4_k_m.gguf"
    assert media1["id"] == expected_media_id
    assert media1["title"] == "gguf/qwen2.5-7b-q4_k_m"
    assert media1["path"] == "gguf/qwen2.5-7b-q4_k_m.gguf"
    assert media1["expected_checksum"] == f"sha256:{SHA_Q4KM}"
    # page_url 永久固化到 40 位 COMMIT_V1 且保持在受认领的官方域名上
    assert media1["page_url"] == (
        f"https://huggingface.co/Qwen/Qwen2.5-7B-GGUF/resolve/{COMMIT_V1}/gguf/qwen2.5-7b-q4_k_m.gguf"
    )
    fmt1 = _list_objs(media1["formats"])[0]
    assert fmt1["url"] == "https://cas-bridge.xethub.hf.co/day1-presigned-q4km?exp=1000"
    assert fmt1["protocol"] == "http"
    assert fmt1["ext"] == "gguf"
    assert fmt1["download"] == "auto"
    assert fmt1["size"] == {"bytes": SIZE_Q4KM, "exact": True}

    # 第二天：上游 main 分支更新为 COMMIT_V2，且用户将 endpoint 切换至 https://hf-mirror.com 续传
    upstream_head_sha = COMMIT_V2
    day2_ctx, _ = _make_ctx(tmp_path, settings={"endpoint": "https://hf-mirror.com"})
    day2_res = svc.handle_resolve(
        day2_ctx,
        {
            "url": "https://huggingface.co/Qwen/Qwen2.5-7B-GGUF/blob/main/gguf/qwen2.5-7b-q4_k_m.gguf",
            "expected_id": expected_media_id,
        },
    )
    media2 = _obj(day2_res["media"])
    assert media2["id"] == expected_media_id
    fmt2 = _list_objs(media2["formats"])[0]
    assert fmt2["url"] == "https://cdn.hf-mirror.com/day2-refreshed-q4km?exp=9999"
    assert fmt2["size"] == {"bytes": SIZE_Q4KM, "exact": True}


def test_resolve_multi_segment_ref_and_mirror_tree_pagination_anchoring(tmp_path: Path) -> None:
    def responder(req: _ReqLike) -> object:
        # 确保所有请求均发往配置的 hf-mirror.com，即使上游 Link 头指向 huggingface.co 也不会逃逸！
        assert req.url.startswith("https://hf-mirror.com/")

        if req.url == "https://hf-mirror.com/api/datasets/org/bench/refs":
            return _json_resp(
                req.url,
                {
                    "branches": [{"name": "main", "targetCommit": COMMIT_V1}],
                    "tags": [],
                    "converts": [{"name": "refs/convert/parquet", "targetCommit": COMMIT_PARQUET}],
                },
            )
        if req.url == (
            f"https://hf-mirror.com/api/datasets/org/bench/tree/{COMMIT_PARQUET}/default/train?recursive=true"
        ):
            return _json_resp(
                req.url,
                [
                    {
                        "type": "file",
                        "path": "default/train/0000.parquet",
                        "oid": GIT_BLOB_SHA1,
                        "size": SIZE_PARQUET,
                        "lfs": {"oid": SHA_PARQUET, "size": SIZE_PARQUET},
                    },
                    {"type": "file", "path": "../evil-escape.parquet", "size": 10},
                ],
                headers={
                    "Link": (
                        f"<https://huggingface.co/api/datasets/org/bench/tree/{COMMIT_PARQUET}/default/train"
                        '?recursive=true&cursor=page2>; rel="next"'
                    )
                },
            )
        if req.url == (
            f"https://hf-mirror.com/api/datasets/org/bench/tree/{COMMIT_PARQUET}/default/train"
            "?recursive=true&cursor=page2"
        ):
            return _json_resp(
                req.url,
                [{"type": "file", "path": "default/train/README.md", "oid": GIT_BLOB_SHA1, "size": 512}],
            )
        return _json_resp(req.url, {"error": "not found"}, status=404)

    transport = FakeHfTransport(responder)
    _, svc = hf_main.create_plugin(lambda: transport)
    ctx, _ = _make_ctx(tmp_path, settings={"endpoint": "https://hf-mirror.com"})

    res = svc.handle_resolve(
        ctx,
        {"url": "https://hf-mirror.com/datasets/org/bench/tree/refs/convert/parquet/default/train"},
    )
    entries = _list_objs(res["entries"])
    expected_entries_len = 2
    assert len(entries) == expected_entries_len
    assert entries[0]["path"] == "default/train/0000.parquet"
    assert entries[0]["size"] == SIZE_PARQUET
    assert entries[0]["expected_checksum"] == f"sha256:{SHA_PARQUET}"
    assert entries[0]["url"] == (
        f"https://hf-mirror.com/datasets/org/bench/resolve/{COMMIT_PARQUET}/default/train/0000.parquet"
    )
    # 非 LFS README.md 只有 40 位 Git SHA-1，绝不填入 expected_checksum
    assert entries[1]["path"] == "default/train/README.md"
    assert "expected_checksum" not in entries[1]


def test_gated_inline_json_uses_sandbox_plugin_download_without_token_in_redirect(tmp_path: Path) -> None:
    config_bytes = b'{"model_type": "llama", "hidden_size": 4096}\n'
    config_sha = hashlib.sha256(config_bytes).hexdigest()

    def responder(req: _ReqLike) -> object:
        if req.url.endswith("/api/models/meta-llama/Llama-3.3-70B/refs"):
            return _json_resp(req.url, {"branches": [{"name": "main", "targetCommit": COMMIT_V1}], "tags": []})
        if req.url == f"https://huggingface.co/meta-llama/Llama-3.3-70B/resolve/{COMMIT_V1}/config.json":
            assert req.headers.get("Authorization") == f"Bearer {SAMPLE_HF_PAT}"
            return _empty_resp(
                req.url,
                status=200,
                headers={"X-Repo-Commit": COMMIT_V1, "Content-Length": str(len(config_bytes))},
            )
        if req.url == f"https://huggingface.co/api/models/meta-llama/Llama-3.3-70B/paths-info/{COMMIT_V1}":
            return _json_resp(
                req.url,
                [
                    {
                        "path": "config.json",
                        "size": len(config_bytes),
                        "lfs": {"oid": config_sha, "size": len(config_bytes)},
                    }
                ],
            )
        return _json_resp(req.url, {"error": "not found"}, status=404)

    transport = FakeHfTransport(responder)
    _, svc = hf_main.create_plugin(lambda: transport)
    ctx, _ = _make_ctx(tmp_path, settings={"token": SAMPLE_HF_PAT})

    resolved = svc.handle_resolve(ctx, {"url": "https://huggingface.co/meta-llama/Llama-3.3-70B/blob/main/config.json"})
    assert "redirect" not in resolved
    media = _obj(resolved["media"])
    assert media["expected_checksum"] == f"sha256:{config_sha}"
    fmt = _list_objs(media["formats"])[0]
    assert fmt["download"] == "plugin"
    assert SAMPLE_HF_PAT not in str(resolved)

    dl_dir = tmp_path / "dl"
    svc.handle_download(
        ctx,
        {
            "url": str(media["page_url"]),
            "dir": str(dl_dir),
            "name": "config.json",
        },
    )
    assert (dl_dir / "config.json").read_bytes() == config_bytes


# --- browse (ui.version = 2) 全双工协议测试（我的仓库长名压缩 ID、版本切换、目录树与量化筛选） ---


class _DuplexSession:
    """基于 `os.pipe()` 的全双工协议测试客户端，真实驱动 `Plugin.serve_streams` 多路复用会话。"""

    def __init__(self, app: solen_plugin.Plugin) -> None:
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        self._req_reader = os.fdopen(in_r, "r", encoding="utf-8", buffering=1)
        self._req_writer = os.fdopen(in_w, "w", encoding="utf-8", buffering=1)
        self._rep_reader = os.fdopen(out_r, "r", encoding="utf-8", buffering=1)
        self._rep_writer = os.fdopen(out_w, "w", encoding="utf-8", buffering=1)
        self._messages: queue.Queue[dict[str, object] | None] = queue.Queue()
        self._server_thread = threading.Thread(target=self._run_server, args=(app,), daemon=True)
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

    def call(self, payload: Mapping[str, object], *, timeout: float = 5.0) -> dict[str, object]:
        req_id = payload["id"]
        self._req_writer.write(json.dumps(dict(payload), ensure_ascii=True) + "\n")
        self._req_writer.flush()
        deadline = time.monotonic() + timeout
        while True:
            rem = max(0.05, deadline - time.monotonic())
            item = self._messages.get(timeout=rem)
            assert item is not None
            if item.get("id") == req_id and ("ok" in item or "error" in item):
                return item

    def close(self) -> None:
        if not self._req_writer.closed:
            self._req_writer.close()
        self._server_thread.join(timeout=3.0)
        self._reader_thread.join(timeout=3.0)


def _make_long_repo_browse_responder(long_owner: str, long_repo_id: str) -> Callable[[_ReqLike], object]:
    def responder(req: _ReqLike) -> object:
        if f"/api/models?author={long_owner}" in req.url:
            return _json_resp(
                req.url,
                [
                    {
                        "id": long_repo_id,
                        "private": False,
                        "gated": "auto",
                        "downloads": 4200,
                        "pipeline_tag": "text-generation",
                    }
                ],
            )
        if req.url == f"https://huggingface.co/api/models/{long_repo_id}":
            return _json_resp(req.url, {"id": long_repo_id, "sha": COMMIT_V2})
        if req.url == f"https://huggingface.co/api/models/{long_repo_id}/refs":
            return _json_resp(
                req.url,
                {
                    "branches": [{"name": "main", "targetCommit": COMMIT_V2}],
                    "tags": [{"name": "v1.0", "targetCommit": COMMIT_V1}],
                },
            )
        if req.url == f"https://huggingface.co/api/models/{long_repo_id}/tree/{COMMIT_V2}?recursive=true":
            return _json_resp(
                req.url,
                [
                    {"type": "file", "path": "README.md", "oid": GIT_BLOB_SHA1, "size": 2048},
                    {
                        "type": "file",
                        "path": "gguf/model-q4_k_m.gguf",
                        "oid": GIT_BLOB_SHA1,
                        "size": SIZE_Q4KM,
                        "lfs": {"oid": SHA_Q4KM, "size": SIZE_Q4KM},
                    },
                    {
                        "type": "file",
                        "path": "gguf/model-q8_0.gguf",
                        "oid": GIT_BLOB_SHA1,
                        "size": SIZE_Q8,
                        "lfs": {"oid": SHA_Q8, "size": SIZE_Q8},
                    },
                    {
                        "type": "file",
                        "path": "safetensors/unet/diffusion_pytorch_model.safetensors",
                        "oid": GIT_BLOB_SHA1,
                        "size": SIZE_SAFE,
                        "lfs": {"oid": SHA_SAFE, "size": SIZE_SAFE},
                    },
                ],
            )
        if req.url == f"https://huggingface.co/api/models/{long_repo_id}/tree/{COMMIT_V1}?recursive=true":
            return _json_resp(
                req.url,
                [
                    {
                        "type": "file",
                        "path": "gguf/model-v1-q4_k_m.gguf",
                        "oid": GIT_BLOB_SHA1,
                        "size": SIZE_Q4KM,
                        "lfs": {"oid": SHA_Q4KM, "size": SIZE_Q4KM},
                    }
                ],
            )
        return _json_resp(req.url, {"error": f"unhandled {req.url}"}, status=404)

    return responder


def _assert_imported_v1_entry(entry: Mapping[str, object], long_repo_id: str) -> None:
    assert entry["path"] == "gguf/model-v1-q4_k_m.gguf"
    assert entry["title"] == "gguf/model-v1-q4_k_m.gguf"
    assert entry["size"] == SIZE_Q4KM
    assert entry["expected_checksum"] == f"sha256:{SHA_Q4KM}"
    assert entry["url"] == f"https://huggingface.co/{long_repo_id}/resolve/{COMMIT_V1}/gguf/model-v1-q4_k_m.gguf"


def _send_hello_account_u1(sess: _DuplexSession, acc_dir: Path, cache_dir: Path) -> None:
    hello_ack = _obj(
        sess.call(
            {
                "id": 1,
                "op": "hello",
                "protocol": 2,
                "ui_versions": [1, 2],
                "runtimes": {"python": "python3"},
                "data_dir": str(acc_dir),
                "cache_dir": str(cache_dir),
                "session_role": "account",
                "account_id": "u1",
                "settings": {},
            }
        )["ok"]
    )
    assert hello_ack["id"] == "huggingface"
    assert hello_ack["protocol"] == EXPECTED_PROTOCOL_V2
    assert hello_ack["ui_version"] == EXPECTED_UI_V2


def test_browse_v2_my_repos_revisions_folders_and_quant_filter_over_duplex_wire(tmp_path: Path) -> None:
    long_owner = "enterprise-foundation-" + ("x" * 55)
    long_repo = "qwen-omni-instruct-gguf-" + ("y" * 60)
    long_repo_id = f"{long_owner}/{long_repo}"
    assert len(long_repo_id.encode("utf-8")) > MAX_LIST_ITEM_ID_BYTES

    acc_dir = tmp_path / "acc_u1"
    acc_dir.mkdir(parents=True, exist_ok=True)
    (acc_dir / "auth.json").write_text(
        json.dumps({"id": "u1", "name": long_owner, "token": SAMPLE_HF_PAT}),
        encoding="utf-8",
    )

    transport = FakeHfTransport(_make_long_repo_browse_responder(long_owner, long_repo_id))
    app, _ = hf_main.create_plugin(lambda: transport)
    sess = _DuplexSession(app)
    try:
        _send_hello_account_u1(sess, acc_dir, tmp_path / "cache")

        # 1) 打开 my_repos：首栏 navigation 不含 more/reuse，次栏短 ID <= 128 字节
        v_my = _obj(
            _obj(
                sess.call(
                    {"id": 2, "op": "browse", "flow": "f1", "event": "open", "entry": "my_repos", "account_id": "u1"}
                )["ok"]
            )["view"]
        )
        my_blocks = _list_objs(v_my["blocks"])
        assert "more" not in my_blocks[0]
        assert "reuse" not in my_blocks[0]
        repo_nav_item = _list_objs(my_blocks[1]["items"])[0]
        short_repo_id = str(repo_nav_item["id"])
        assert len(short_repo_id.encode("utf-8")) <= MAX_LIST_ITEM_ID_BYTES
        assert short_repo_id == "m1"

        # 2) 点选该超长名仓库进入文件树（默认锁定 main -> COMMIT_V2）
        v_repo = _obj(
            _obj(
                sess.call(
                    {
                        "id": 3,
                        "op": "browse",
                        "flow": "f1",
                        "event": "submit",
                        "rev": 1,
                        "action": "pick_my_repo",
                        "values": {"my_repo": "m1"},
                        "account_id": "u1",
                    }
                )["ok"]
            )["view"]
        )
        repo_blocks = _list_objs(v_repo["blocks"])
        assert repo_blocks[0]["key"] == "revision"
        assert "more" not in repo_blocks[0]
        assert repo_blocks[1]["key"] == "folder"
        folder_items = _list_objs(repo_blocks[1]["items"])
        gguf_folder_id = next(str(it["id"]) for it in folder_items if it.get("title") == "gguf")

        # 3) 选中 gguf 目录（次栏 folder 复用 reuse: True）
        v_folder = _obj(
            _obj(
                sess.call(
                    {
                        "id": 4,
                        "op": "browse",
                        "flow": "f1",
                        "event": "submit",
                        "rev": 2,
                        "action": "select_folder",
                        "values": {"folder": gguf_folder_id},
                        "account_id": "u1",
                    }
                )["ok"]
            )["view"]
        )
        assert _list_objs(v_folder["blocks"])[1].get("reuse") is True

        # 4) 按 Q4_K_M 量化精度即时筛选：仅保留 gguf/model-q4_k_m.gguf
        v_quant = _obj(
            _obj(
                sess.call(
                    {
                        "id": 5,
                        "op": "browse",
                        "flow": "f1",
                        "event": "submit",
                        "rev": 3,
                        "action": "apply_filter",
                        "values": {"quant": "q4_k_m", "keyword": ""},
                        "account_id": "u1",
                    }
                )["ok"]
            )["view"]
        )
        file_items = _list_objs(_list_objs(v_quant["blocks"])[-1]["items"])
        assert len(file_items) == 1
        q4_id = str(file_items[0]["id"])
        assert file_items[0]["title"] == "model-q4_k_m.gguf"
        assert "Q4_K_M" in str(file_items[0]["detail"])

        # 5) 切换至标签 v1.0（锁定 COMMIT_V1），导入选定权重验证 40 位 SHA 固化与子目录相对路径保留
        rev_items = _list_objs(repo_blocks[0]["items"])
        v1_rev_id = next(str(it["id"]) for it in rev_items if it.get("title") == "v1.0")
        v_tag = _obj(
            _obj(
                sess.call(
                    {
                        "id": 6,
                        "op": "browse",
                        "flow": "f1",
                        "event": "submit",
                        "rev": 4,
                        "action": "select_revision",
                        "values": {"revision": v1_rev_id},
                        "account_id": "u1",
                    }
                )["ok"]
            )["view"]
        )
        v1_file_id = str(_list_objs(_list_objs(v_tag["blocks"])[-1]["items"])[0]["id"])
        assert q4_id != ""

        imported = _list_objs(
            _obj(
                sess.call(
                    {
                        "id": 7,
                        "op": "browse",
                        "flow": "f1",
                        "event": "submit",
                        "rev": 5,
                        "action": "import_files",
                        "values": {"files": [v1_file_id]},
                        "account_id": "u1",
                    }
                )["ok"]
            )["entries"]
        )
        assert len(imported) == 1
        _assert_imported_v1_entry(imported[0], long_repo_id)

        assert _obj(sess.call({"id": 8, "op": "shutdown"})["ok"]) == {}
    finally:
        sess.close()


# --- 真实本地回环 HTTP + SOCKS5 代理 + Range .part 续传 + 跨端口跳转剥离 Authorization 集成测试 ---


class _MiniSocks5Server(threading.Thread):
    """用于验证真实套接字代理握手的最小本地 SOCKS5 转发器。"""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(8)
        self.port = int(self._srv.getsockname()[1])
        self._stop_evt = threading.Event()
        self.connections = 0

    def stop(self) -> None:
        self._stop_evt.set()
        self._srv.close()

    def run(self) -> None:
        while not self._stop_evt.is_set():
            try:
                client, _ = self._srv.accept()
            except OSError:
                break
            self.connections += 1
            threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()

    def _handle_client(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            ver, nmethods = client.recv(2)
            assert ver == SOCKS5_VER_BYTE
            client.recv(nmethods)
            client.sendall(b"\x05\x00")
            header = client.recv(4)
            atyp = header[3]
            if atyp == SOCKS5_ATYP_V4:
                target_host = socket.inet_ntoa(client.recv(4))
            elif atyp == SOCKS5_ATYP_DOMAIN:
                dlen = client.recv(1)[0]
                target_host = client.recv(dlen).decode("ascii")
            else:
                return
            target_port = struct.unpack("!H", client.recv(2))[0]
            upstream = socket.create_connection((target_host, target_port), timeout=5.0)
            client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            t1 = threading.Thread(target=self._pipe, args=(client, upstream), daemon=True)
            t2 = threading.Thread(target=self._pipe, args=(upstream, client), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        finally:
            with contextlib.suppress(OSError):
                client.close()
            if upstream is not None:
                with contextlib.suppress(OSError):
                    upstream.close()

    @staticmethod
    def _pipe(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(16384)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)


def test_real_loopback_socks5_range_resume_redirect_auth_stripping_and_cleanup(tmp_path: Path) -> None:
    payload = b"GGUF-WEIGHTS-PART1-" * 400 + b"GGUF-WEIGHTS-PART2-" * 500
    payload_sha = hashlib.sha256(payload).hexdigest()
    cdn_seen_auth: list[str] = []
    cdn_seen_ranges: list[str] = []

    class _CdnHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            cdn_seen_auth.append(self.headers.get("Authorization", ""))
            rng = self.headers.get("Range", "")
            cdn_seen_ranges.append(rng)
            if rng.startswith("bytes=") and rng.endswith("-"):
                start = int(rng.removeprefix("bytes=").removesuffix("-"))
                body = payload[start:]
                self.send_response(206)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Range", f"bytes {start}-{len(payload) - 1}/{len(payload)}")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    cdn_srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _CdnHandler)
    cdn_port = int(cdn_srv.server_address[1])
    cdn_thread = threading.Thread(target=cdn_srv.serve_forever, daemon=True)
    cdn_thread.start()

    class _HubHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            assert self.headers.get("Authorization") == f"Bearer {SAMPLE_HF_PAT}"
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{cdn_port}/cas-xet/weights.bin")
            self.end_headers()

    hub_srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _HubHandler)
    hub_port = int(hub_srv.server_address[1])
    hub_thread = threading.Thread(target=hub_srv.serve_forever, daemon=True)
    hub_thread.start()

    socks = _MiniSocks5Server()
    socks.start()

    try:
        dl_dir = tmp_path / "dl"
        dl_dir.mkdir(parents=True, exist_ok=True)
        # 预置前 1024 字节 .part 模拟中断后的跨会话续传
        cut_offset = 1024
        (dl_dir / "weights.gguf.part").write_bytes(payload[:cut_offset])

        ctx, events = _make_ctx(tmp_path)
        # 生产默认传输实例严禁请求明文 http://127.0.0.1
        prod_transport = hf_http.StdHttpTransport()
        with pytest.raises(hf_main.solen_plugin.PluginError):
            prod_transport.request(hf_http.HttpRequest(url=f"http://127.0.0.1:{hub_port}/probe"), ctx=ctx)

        transport = hf_http.StdHttpTransport(allow_loopback_http=True)
        transport.download_to_file(
            hf_http.StreamDownloadSpec(
                url=f"http://127.0.0.1:{hub_port}/Qwen/Model/resolve/{COMMIT_V1}/weights.gguf",
                dest_dir=dl_dir,
                dest_name="weights.gguf",
                headers={"Authorization": f"Bearer {SAMPLE_HF_PAT}"},
                proxy=f"socks5h://127.0.0.1:{socks.port}",
                expected_size=len(payload),
                expected_sha256=f"sha256:{payload_sha}",
                secrets=(SAMPLE_HF_PAT,),
            ),
            ctx=ctx,
        )

        min_socks_hops = 2
        assert socks.connections >= min_socks_hops
        assert cdn_seen_auth == [""]
        assert cdn_seen_ranges == [f"bytes={cut_offset}-"]
        assert (dl_dir / "weights.gguf").read_bytes() == payload
        assert not (dl_dir / "weights.gguf.part").exists()
        assert any("progress" in ev for ev in events)

        # cleanup 仅清理 cache_dir 下的 *.tmp，绝不误删用户任意目录文件
        user_keep = dl_dir / "keep.tmp"
        user_keep.write_bytes(b"user-data")
        cache_tmp = Path(ctx.cache_dir) / "scratch.tmp"
        cache_tmp.write_bytes(b"temp")
        _, svc = hf_main.create_plugin()
        assert svc.handle_cleanup(ctx, {"dir": str(dl_dir)}) == {}
        assert not cache_tmp.exists()
        assert user_keep.is_file()
    finally:
        socks.stop()
        hub_srv.shutdown()
        hub_srv.server_close()
        cdn_srv.shutdown()
        cdn_srv.server_close()


# --- 审查发现的 5 类安全与协议边界回归测试 ---


def test_gated_same_origin_resolve_cache_307_preserves_auth_and_uses_plugin_download(tmp_path: Path) -> None:
    merges_bytes = b"a b\nc d\n"
    config_bytes = b'{"model_type": "llama"}\n'
    routes: dict[str, object] = {
        f"https://huggingface.co/meta-llama/Llama-3.3-70B/resolve/{COMMIT_V1}/merges.txt": _empty_resp(
            f"https://huggingface.co/meta-llama/Llama-3.3-70B/resolve/{COMMIT_V1}/merges.txt",
            status=307,
            headers={
                "Location": f"/meta-llama/Llama-3.3-70B-Instruct/resolve/{COMMIT_V1}/merges.txt",
                "X-Repo-Commit": COMMIT_V1,
            },
        ),
        f"https://huggingface.co/meta-llama/Llama-3.3-70B-Instruct/resolve/{COMMIT_V1}/merges.txt": _empty_resp(
            f"https://huggingface.co/meta-llama/Llama-3.3-70B-Instruct/resolve/{COMMIT_V1}/merges.txt",
            status=307,
            headers={
                "Location": f"/api/resolve-cache/models/meta-llama/Llama-3.3-70B-Instruct/{COMMIT_V1}/merges.txt",
            },
        ),
        f"https://huggingface.co/api/resolve-cache/models/meta-llama/Llama-3.3-70B-Instruct/{COMMIT_V1}/merges.txt": (
            _empty_resp(
                f"https://huggingface.co/api/resolve-cache/models/meta-llama/Llama-3.3-70B-Instruct/{COMMIT_V1}/merges.txt",
                status=200,
                headers={"Content-Length": str(len(merges_bytes))},
            )
        ),
        f"https://huggingface.co/meta-llama/Llama-3.3-70B/resolve/{COMMIT_V1}/config.json": _empty_resp(
            f"https://huggingface.co/meta-llama/Llama-3.3-70B/resolve/{COMMIT_V1}/config.json",
            status=307,
            headers={
                "Location": f"/api/resolve-cache/models/meta-llama/Llama-3.3-70B/{COMMIT_V1}/config.json",
                "X-Repo-Commit": COMMIT_V1,
            },
        ),
        f"https://huggingface.co/api/resolve-cache/models/meta-llama/Llama-3.3-70B/{COMMIT_V1}/config.json": (
            _empty_resp(
                f"https://huggingface.co/api/resolve-cache/models/meta-llama/Llama-3.3-70B/{COMMIT_V1}/config.json",
                status=200,
                headers={"Content-Length": str(len(config_bytes))},
            )
        ),
    }

    def responder(req: _ReqLike) -> object:
        assert req.headers.get("Authorization") == f"Bearer {SAMPLE_HF_PAT}"
        if req.url.endswith("/api/models/meta-llama/Llama-3.3-70B/refs"):
            return _json_resp(req.url, {"branches": [{"name": "main", "targetCommit": COMMIT_V1}], "tags": []})
        hit = routes.get(req.url)
        if hit is not None:
            return hit
        return _json_resp(req.url, {"error": "not found"}, status=404)

    transport = FakeHfTransport(responder)
    _, svc = hf_main.create_plugin(lambda: transport)
    ctx, _ = _make_ctx(tmp_path, settings={"token": SAMPLE_HF_PAT})

    # 1) 安全后缀 merges.txt 在 Gated 同源 resolve-cache 下必须走 download="plugin"（禁止无鉴权 auto 导致 401）
    res_merges = svc.handle_resolve(
        ctx,
        {"url": "https://huggingface.co/meta-llama/Llama-3.3-70B/blob/main/merges.txt"},
    )
    media_merges = _obj(res_merges["media"])
    fmt_merges = _list_objs(media_merges["formats"])[0]
    assert fmt_merges["download"] == "plugin"
    assert fmt_merges["ext"] == "txt"
    assert fmt_merges["size"] == {"bytes": len(merges_bytes), "exact": True}

    # 2) 非安全后缀 config.json 在 Gated 同源 resolve-cache 下禁返无鉴权 Redirect，须走 plugin 带 Authorization 下载
    res_cfg = svc.handle_resolve(
        ctx,
        {"url": "https://huggingface.co/meta-llama/Llama-3.3-70B/blob/main/config.json"},
    )
    assert "redirect" not in res_cfg
    media_cfg = _obj(res_cfg["media"])
    assert _list_objs(media_cfg["formats"])[0]["download"] == "plugin"

    dl_dir = tmp_path / "gated_dl"
    svc.handle_download(
        ctx,
        {
            "url": str(media_cfg["page_url"]),
            "media_id": str(media_cfg["id"]),
            "dir": str(dl_dir),
            "name": "config.json",
        },
    )
    assert len(transport.downloads) == 1
    assert transport.downloads[0].headers.get("Authorization") == f"Bearer {SAMPLE_HF_PAT}"
    assert transport.downloads[0].url == (
        f"https://huggingface.co/api/resolve-cache/models/meta-llama/Llama-3.3-70B/{COMMIT_V1}/config.json"
    )


def test_ssrf_trailing_dot_ipv4_mapped_link_traversal_and_control_char_boundaries() -> None:
    for bad_host_ep in (
        "https://localhost.",
        "https://sub.localhost",
        "https://nas.local.",
        "https://[::ffff:127.0.0.1]",
        "https://[::ffff:169.254.169.254]",
    ):
        with pytest.raises(hf_main.solen_plugin.PluginError):
            hf_quant.validate_hf_endpoint(bad_host_ep)

    for bad_dl_url in (
        "https://127.0.0.1:8443/secret.bin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/weights.gguf",
        "https://localhost./weights.gguf",
    ):
        with pytest.raises(hf_main.solen_plugin.PluginError):
            hf_http.assert_url_has_no_secret(bad_dl_url)
        with pytest.raises(hf_main.solen_plugin.PluginError):
            hf_http.build_safe_redirect(bad_dl_url)

    # Link 分页头拦截 %2e%2e 百分号编码路径穿越与非预期 API 前缀跳转
    assert (
        hf_main.extract_next_api_path(
            '<https://hf-mirror.com/api/models/%2e%2e/%2e%2e/admin>; rel="next"',
            expected_prefix="/api/models",
        )
        is None
    )
    assert (
        hf_main.extract_next_api_path(
            '<https://hf-mirror.com/api/whoami-v2>; rel="next"',
            expected_prefix="/api/models",
        )
        is None
    )
    assert (
        hf_main.extract_next_api_path(
            '<https://huggingface.co/api/models?author=alice&cursor=next2>; rel="next"',
            expected_prefix="/api/models",
        )
        == "/api/models?author=alice&cursor=next2"
    )

    # DEL (0x7F) 与 C1 控制字符 (0x85) 拦截 + ASCII 大小上限校验
    assert hf_quant.has_control_char("abc\x7fdef")
    assert hf_quant.has_control_char("abc\x85def")
    with pytest.raises(hf_main.solen_plugin.PluginError):
        hf_main.validate_account_id_token("user\x7fid")
    assert hf_quant.parse_ascii_size("\u00b2") is None
    assert hf_quant.parse_ascii_size(str(1 << 63)) is None
    expected_parsed_4k = 4096
    assert hf_quant.parse_ascii_size("4096") == expected_parsed_4k


def test_default_endpoint_auto_routes_hf_mirror_urls_and_browse_edge_cases(tmp_path: Path) -> None:
    many_branches = [{"name": f"branch-{i}", "targetCommit": COMMIT_V1} for i in range(1, 108)]
    many_my_repos = [
        {"id": "invalid//double-slash"},
        {"id": "settings/tokens"},
        {"id": "alice/dup-model"},
        {"id": "alice/dup-model"},
        *[{"id": f"alice/model-{i}"} for i in range(1, 114)],
    ]

    json_routes: dict[str, object] = {
        "https://hf-mirror.com/api/models/Qwen/Qwen2.5-Mirror/refs": {
            "branches": [{"name": "main", "targetCommit": COMMIT_V1}],
            "tags": [],
        },
        "https://hf-mirror.com/api/datasets/org/fineweb": {"id": "org/fineweb", "sha": COMMIT_V1},
        "https://hf-mirror.com/api/datasets/org/fineweb/refs": {
            "branches": many_branches,
            "converts": [{"name": "refs/convert/parquet", "targetCommit": COMMIT_PARQUET}],
            "tags": [],
        },
        f"https://hf-mirror.com/api/datasets/org/fineweb/tree/{COMMIT_PARQUET}?recursive=true": [
            {
                "type": "file",
                "path": "sample/10BT/000.parquet",
                "size": SIZE_PARQUET,
                "lfs": {"oid": SHA_PARQUET, "size": SIZE_PARQUET},
            }
        ],
        "https://huggingface.co/api/models?author=alice&limit=30": many_my_repos,
    }

    def responder(req: _ReqLike) -> object:
        # 1) 默认设置下粘贴 hf-mirror.com 链接，绝不可请求 huggingface.co！
        if "fineweb" in req.url or "Qwen2.5-Mirror" in req.url:
            assert req.url.startswith("https://hf-mirror.com/")

        if req.url == f"https://hf-mirror.com/Qwen/Qwen2.5-Mirror/resolve/{COMMIT_V1}/model.gguf":
            return _empty_resp(
                req.url,
                status=302,
                headers={
                    "Location": "https://cdn.hf-mirror.com/qwen-mirror.gguf",
                    "X-Repo-Commit": COMMIT_V1,
                    "X-Linked-Etag": f'"{SHA_Q4KM}"',
                    "X-Linked-Size": str(SIZE_Q4KM),
                },
            )
        if req.url in json_routes:
            return _json_resp(req.url, json_routes[req.url])
        return _json_resp(req.url, {"error": f"unexpected {req.url}"}, status=404)

    transport = FakeHfTransport(responder)
    _, svc = hf_main.create_plugin(lambda: transport)

    # A. 默认空 settings 下直接 resolve hf-mirror.com 链接 -> 全程走 hf-mirror.com
    default_ctx, _ = _make_ctx(tmp_path)
    res = svc.handle_resolve(
        default_ctx,
        {"url": "https://hf-mirror.com/Qwen/Qwen2.5-Mirror/resolve/main/model.gguf"},
    )
    assert _list_objs(_obj(res["media"])["formats"])[0]["url"] == "https://cdn.hf-mirror.com/qwen-mirror.gguf"

    # B. 默认空 settings 下粘贴 >100 分支仓库的多段 converts 链接 -> 选中项必在前 100 项窗口内且自动定位子目录
    svc.handle_browse(default_ctx, {"flow": "bm", "event": "open", "entry": "browse_repo"})
    v_ds = _obj(
        svc.handle_browse(
            default_ctx,
            {
                "flow": "bm",
                "event": "submit",
                "rev": 1,
                "action": "open_repo",
                "values": {
                    "repo_type": "model",
                    "repo": "https://hf-mirror.com/datasets/org/fineweb/tree/refs/convert/parquet/sample/10BT",
                },
            },
        )["view"]
    )
    ds_blocks = _list_objs(v_ds["blocks"])
    rev_nav = ds_blocks[0]
    rev_ids = {str(it["id"]) for it in _list_objs(rev_nav["items"])}
    assert str(rev_nav["value"]) in rev_ids
    folder_nav = ds_blocks[1]
    selected_folder_item = next(it for it in _list_objs(folder_nav["items"]) if it["id"] == folder_nav["value"])
    assert selected_folder_item["title"] == "sample/10BT"

    # C. my_repos 过滤非法项/重复项，且单页 >100 项时首屏严格发 100 项并支持 extend(offset=100) 取出剩余 14 项
    acc_ctx, _ = _make_ctx(tmp_path, account_id="u_alice", session_role="account")
    (tmp_path / "acc_u_alice" / "auth.json").write_text(
        json.dumps({"id": "u_alice", "name": "alice", "token": SAMPLE_HF_PAT}),
        encoding="utf-8",
    )
    v_my = _obj(svc.handle_browse(acc_ctx, {"flow": "bmy", "event": "open", "entry": "my_repos"})["view"])
    my_nav = _list_objs(v_my["blocks"])[1]
    max_nav_page = 100
    expected_overflow_rem = 14
    assert len(_list_objs(my_nav["items"])) == max_nav_page
    assert my_nav["more"] is True
    ext = svc.handle_browse(acc_ctx, {"flow": "bmy", "event": "extend", "rev": 1, "key": "my_repo", "offset": 100})
    assert len(_list_objs(ext["items"])) == expected_overflow_rem
    assert ext["more"] is False
