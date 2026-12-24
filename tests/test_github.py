"""GitHub 协议 2（`ui.version = 2`）官方插件单元、全双工协议与本地回环传输测试。"""

from __future__ import annotations

import base64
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
from typing import TYPE_CHECKING, Any, Protocol

import pytest

from plugin_loader import load_plugin_module
from plugin_ui_preview import validate_claims_resolve_url, validate_generic_page
from registry_pack import as_dict, as_list, validate_manifest_compat

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from pathlib import Path

    import solen_plugin

gh_main: Any = load_plugin_module("github", "main")
gh_checksum: Any = load_plugin_module("github", "gh_checksum")
gh_content: Any = load_plugin_module("github", "gh_content")
gh_http: Any = load_plugin_module("github", "gh_http")
gh_views: Any = load_plugin_module("github", "gh_views")

SHA_DMG_HEX = "a" * 64
SHA_EXE_HEX = "b" * 64
SHA_APPIMAGE_HEX = "c" * 64
SHA_TAR_HEX = "d" * 64
SHA_LFS_HEX = "e" * 64
LFS_ACTUAL_SIZE = 987_654_321
TEST_PAT = "ghp_TestSecretTokenValue1234567890"
POLL_STEP_SLOW_DOWN = 2
EXPECTED_PROTOCOL_V3 = 3
EXPECTED_UI_V2 = 2
EXPECTED_INITIAL_RELEASE_ITEMS = 4
SOCKS5_VER_BYTE = 5
SOCKS5_ATYP_V4 = 1
SOCKS5_ATYP_DOMAIN = 3


class _ReqLike(Protocol):
    url: str
    method: str
    headers: Mapping[str, str]
    follow_redirects: bool


class _DownloadSpecLike(Protocol):
    url: str
    dest_dir: Path
    dest_name: str
    expected_sha256: str | None


def _obj(value: object) -> dict[str, object]:
    return as_dict(value) or {}


def _list_objs(value: object) -> list[dict[str, object]]:
    return [_obj(item) for item in as_list(value)]


@dataclass
class FakeGhTransport:
    """离线 HTTP 传输桩：记录发出的全部请求（含请求头与重定向开关）并按路由表返回响应。"""

    responder: Callable[[_ReqLike], object]
    requests: list[_ReqLike] = field(default_factory=list)
    downloads: list[_DownloadSpecLike] = field(default_factory=list)

    def request(self, req: _ReqLike, *, ctx: solen_plugin.Context | None = None) -> object:
        """拦截并分派模拟 HTTP 请求。"""
        if ctx is not None:
            ctx.check_cancelled()
        self.requests.append(req)
        return self.responder(req)

    def download_to_file(self, spec: _DownloadSpecLike, *, ctx: solen_plugin.Context) -> None:
        """模拟沙盒内流式文件写入与 SHA-256 校验。"""
        ctx.check_cancelled()
        self.downloads.append(spec)
        spec.dest_dir.mkdir(parents=True, exist_ok=True)
        payload = b"private-github-raw-content"
        if spec.expected_sha256:
            expected_hex = str(spec.expected_sha256).removeprefix("sha256:")
            actual_hex = hashlib.sha256(payload).hexdigest()
            if actual_hex != expected_hex:
                gh_main.solen_plugin.fail("other", "SHA-256 mismatch in fake download")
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
    return gh_http.HttpResponse(
        status=status,
        headers=hdrs,
        body=json.dumps(data, ensure_ascii=False).encode("utf-8"),
        url=url,
    )


def _text_resp(
    url: str,
    text: str,
    *,
    status: int = 200,
    headers: Mapping[str, str] | None = None,
) -> object:
    hdrs = {"content-type": "text/plain; charset=utf-8"}
    if headers:
        hdrs.update({k.lower(): v for k, v in headers.items()})
    return gh_http.HttpResponse(status=status, headers=hdrs, body=text.encode("utf-8"), url=url)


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

    ctx: solen_plugin.Context = gh_main.solen_plugin.Context(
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


# --- URL 解析、路径防穿越、脱敏与 Git LFS 指针识别测试 ---


def test_parse_github_url_all_supported_shapes() -> None:
    root = gh_main.parse_github_url("https://github.com/solen-app/solen/")
    assert root.kind == "repo_root"
    assert root.full_repo == "solen-app/solen"

    dl = gh_main.parse_github_url(
        "https://github.com/golang/tools/releases/download/gopls/v0.16.0/gopls-darwin-arm64.tar.gz"
    )
    assert dl.kind == "release_download"
    assert dl.tag == "gopls/v0.16.0"
    assert dl.asset_name == "gopls-darwin-arm64.tar.gz"

    tags = gh_main.parse_github_url("https://github.com/solen-app/solen/tags")
    assert tags.kind == "tags_list"

    tree = gh_main.parse_github_url("https://github.com/solen-app/solen/tree/feature/foo/examples")
    assert tree.kind == "tree_path"
    assert tree.raw_segments == ("feature", "foo", "examples")

    blob = gh_main.parse_github_url("https://github.com/solen-app/solen/blob/dev/crates/app/Cargo.toml")
    assert blob.kind == "blob_or_raw"
    assert blob.raw_segments == ("dev", "crates", "app", "Cargo.toml")

    api_zip = gh_main.parse_github_url("https://api.github.com/repos/solen-app/solen/zipball")
    assert api_zip.kind == "source_archive"
    assert api_zip.archive_format == "zipball"
    assert api_zip.archive_ref == ""


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://github.com/solen-app/solen/releases",
        "https://evil.example.com/solen-app/solen/releases",
        "https://github.com/settings/tokens",
        "https://github.com/explore",
        "https://github.com/solen-app/../etc/releases",
        "https://github.com/solen-app/solen/releases/download/..%2fsecret/a.zip",
        "https://github.com/solen-app/solen/blob/main/..%2fpasswd",
        "https://github.com/solen-app/solen/issues/1",
        "https://github.com/solen-app/solen/pull/2",
        "https://github.com/solen-app/solen/actions",
        "https://github.com/solen-app/solen/commits/main",
    ],
)
def test_parse_github_url_rejects_traversal_and_non_download_routes(bad_url: str) -> None:
    with pytest.raises(gh_main.solen_plugin.PluginError) as exc_info:
        gh_main.parse_github_url(bad_url)
    assert exc_info.value.kind == "unsupported"


def test_redact_secrets_and_cross_origin_header_stripping() -> None:
    raw = (
        f"Failed with Bearer {TEST_PAT}, pat=github_pat_AbCdEf123456789, "
        "proxy=http://alice:s3cr3tPass@127.0.0.1:8080 and custom=myCustomSecret99"
    )
    cleaned = gh_http.redact_secrets(raw, ("myCustomSecret99",))
    assert TEST_PAT not in cleaned
    assert "github_pat_" not in cleaned
    assert "s3cr3tPass" not in cleaned
    assert "myCustomSecret99" not in cleaned

    headers = {"Authorization": f"Bearer {TEST_PAT}", "Cookie": "sid=1", "Accept": "application/octet-stream"}
    cross = gh_http.strip_cross_origin_sensitive_headers(
        "https://api.github.com/repos/o/r/releases/assets/1",
        "https://objects.githubusercontent.com/github-production-release-asset/1?sig=abc",
        headers,
    )
    assert "Authorization" not in cross
    assert "Cookie" not in cross
    assert cross["Accept"] == "application/octet-stream"


def test_platform_classifier_checksums_and_lfs_pointer_parser() -> None:
    oses, arches = gh_checksum.classify_asset_platform("ripgrep-14.1.1-x86_64-apple-darwin.tar.gz")
    assert oses == frozenset({"macos"})
    assert arches == frozenset({"x64"})
    win_flt = gh_checksum.AssetFilter(os_filter="windows")
    assert not gh_checksum.matches_platform_filter("ripgrep-14.1.1-x86_64-apple-darwin.tar.gz", win_flt)

    mac_arm = gh_checksum.AssetFilter(os_filter="macos", arch_filter="arm64")
    mac_x64 = gh_checksum.AssetFilter(os_filter="macos", arch_filter="x64")
    assert gh_checksum.matches_platform_filter("Solen-0.7.5-universal.dmg", mac_arm)
    assert gh_checksum.matches_platform_filter("Solen-0.7.5-universal.dmg", mac_x64)
    assert gh_checksum.matches_platform_filter(
        "Source code (.zip)", gh_checksum.AssetFilter(kind_filter="with_source"), is_source_archive=True
    )
    assert not gh_checksum.matches_platform_filter(
        "Source code (.zip)", gh_checksum.AssetFilter(kind_filter="packages"), is_source_archive=True
    )

    sums_text = "\n".join(
        [
            f"{SHA_DMG_HEX.upper()}  Solen-0.7.5-aarch64.dmg",
            f"{SHA_EXE_HEX} *./dist/Solen-0.7.5-x64-setup.exe",
            f"SHA256 (Solen-0.7.5-amd64.AppImage) = {SHA_APPIMAGE_HEX}",
            f"{'1' * 64}  macos/dup.zip",
            f"{'2' * 64}  windows/dup.zip",
        ]
    )
    parsed = gh_checksum.parse_checksum_text(sums_text)
    assert parsed["Solen-0.7.5-aarch64.dmg"] == f"sha256:{SHA_DMG_HEX}"
    assert parsed["Solen-0.7.5-x64-setup.exe"] == f"sha256:{SHA_EXE_HEX}"
    assert parsed["Solen-0.7.5-amd64.AppImage"] == f"sha256:{SHA_APPIMAGE_HEX}"
    assert "dup.zip" not in parsed

    lfs_bytes = (
        f"version https://git-lfs.github.com/spec/v1\noid sha256:{SHA_LFS_HEX}\nsize {LFS_ACTUAL_SIZE}\n"
    ).encode()
    assert gh_checksum.parse_git_lfs_pointer(lfs_bytes) == (SHA_LFS_HEX, LFS_ACTUAL_SIZE)
    assert gh_checksum.parse_git_lfs_pointer(b"# ordinary markdown file\n") is None
    # Unicode 上标数字、超大溢出整数与夹带 LFS 示例的普通 Markdown 文档均必须被拒绝
    bad_unicode_num = f"version https://git-lfs.github.com/spec/v1\noid sha256:{SHA_LFS_HEX}\nsize \u00b2\n".encode()
    assert gh_checksum.parse_git_lfs_pointer(bad_unicode_num) is None
    overflow_num = f"version https://git-lfs.github.com/spec/v1\noid sha256:{SHA_LFS_HEX}\nsize {'9' * 25}\n".encode()
    assert gh_checksum.parse_git_lfs_pointer(overflow_num) is None
    markdown_with_lfs_example = (
        f"# Git LFS Pointer Guide\nversion https://git-lfs.github.com/spec/v1\noid sha256:{SHA_LFS_HEX}\nsize 123\n"
    ).encode()
    assert gh_checksum.parse_git_lfs_pointer(markdown_with_lfs_example) is None


def test_build_safe_redirect_blocks_http_and_token_leakage() -> None:
    with pytest.raises(gh_main.solen_plugin.PluginError):
        gh_http.build_safe_redirect("http://codeload.github.com/o/r/zip/main")
    with pytest.raises(gh_main.solen_plugin.PluginError):
        gh_http.build_safe_redirect(
            f"https://raw.githubusercontent.com/o/r/main/a.txt?token={TEST_PAT}",
            secret_token=TEST_PAT,
        )
    with pytest.raises(gh_main.solen_plugin.PluginError):
        gh_http.build_safe_redirect(
            "https://objects.githubusercontent.com/a",
            headers={"Authorization": f"Bearer {TEST_PAT}"},
            secret_token=TEST_PAT,
        )


# --- 登录（PAT + Device Flow）与登出测试 ---


def test_login_pat_device_flow_and_logout(tmp_path: Path) -> None:
    poll_step = 0

    def responder(req: _ReqLike) -> object:
        nonlocal poll_step
        if req.url == "https://api.github.com/user":
            if req.headers.get("Authorization") == f"Bearer {TEST_PAT}":
                return _json_resp(
                    req.url,
                    {"id": 4242, "login": "octocat", "name": "Mona Octocat"},
                    headers={"x-ratelimit-remaining": "4999", "x-ratelimit-limit": "5000"},
                )
            return _json_resp(req.url, {"message": "Bad credentials"}, status=401)
        if req.url == "https://github.com/login/device/code":
            return _json_resp(
                req.url,
                {
                    "device_code": "dev_secret_code_123",
                    "user_code": "ABCD-1234",
                    "verification_uri": "https://github.com/login/device",
                    "expires_in": 900,
                    "interval": 5,
                },
            )
        if req.url == "https://github.com/login/oauth/access_token":
            poll_step += 1
            poll_payload: dict[str, object] = (
                {"error": "authorization_pending"}
                if poll_step == 1
                else ({"error": "slow_down"} if poll_step == POLL_STEP_SLOW_DOWN else {"access_token": TEST_PAT})
            )
            return _json_resp(req.url, poll_payload)
        return pytest.fail(f"unexpected URL: {req.url}")

    fake = FakeGhTransport(responder)
    _, svc = gh_main.create_plugin(lambda: fake)
    ctx, _ = _make_ctx(tmp_path, session_role="login")
    svc.on_hello(ctx)

    v1 = _obj(svc.handle_login(ctx, {"flow": "l1", "event": "open"})["view"])
    assert v1["rev"] == 1
    v2 = _obj(
        svc.handle_login(
            ctx,
            {"flow": "l1", "event": "submit", "rev": 1, "action": "auth_pat", "values": {"pat": "ghp_bad12345"}},
        )["view"]
    )
    assert "ghp_bad12345" not in json.dumps(v2, ensure_ascii=False)

    v3 = _obj(
        svc.handle_login(ctx, {"flow": "l1", "event": "submit", "rev": 2, "action": "use_device", "values": {}})["view"]
    )
    v4 = _obj(
        svc.handle_login(
            ctx,
            {
                "flow": "l1",
                "event": "submit",
                "rev": v3["rev"],
                "action": "start_device",
                "values": {"client_id": "Iv1.1234567890abcdef"},
            },
        )["view"]
    )
    qr_rev = v4["rev"]
    assert any(b.get("type") == "qr" for b in _list_objs(v4["blocks"]))
    assert svc.handle_login(ctx, {"flow": "l1", "event": "poll", "rev": qr_rev}) == {"pending": True}
    assert svc.handle_login(ctx, {"flow": "l1", "event": "poll", "rev": qr_rev}) == {"pending": True}
    done = svc.handle_login(ctx, {"flow": "l1", "event": "poll", "rev": qr_rev})
    assert _obj(done["account"])["id"] == "4242"
    svc.handle_logout(ctx, {})


# --- resolve 测试：仓库主页、Release、/tags、/tree 分支与子目录、/blob 普通文件与 Git LFS ---


def _sample_release(tag: str = "v0.7.5") -> dict[str, object]:
    return {
        "id": 100,
        "tag_name": tag,
        "name": f"Solen {tag}",
        "prerelease": False,
        "draft": False,
        "published_at": "2026-12-20T10:00:00Z",
        "assets": [
            {
                "id": 1001,
                "name": f"Solen-{tag}-aarch64.dmg",
                "size": 45_000_000,
                "digest": f"sha256:{SHA_DMG_HEX}",
                "url": "https://api.github.com/repos/solen-app/solen/releases/assets/1001",
                "browser_download_url": f"https://github.com/solen-app/solen/releases/download/{tag}/Solen-{tag}-aarch64.dmg",
            },
            {
                "id": 1002,
                "name": f"Solen-{tag}-x64-setup.exe",
                "size": 38_000_000,
                "digest": None,
                "url": "https://api.github.com/repos/solen-app/solen/releases/assets/1002",
                "browser_download_url": f"https://github.com/solen-app/solen/releases/download/{tag}/Solen-{tag}-x64-setup.exe",
            },
            {
                "id": 1003,
                "name": "SHA256SUMS.txt",
                "size": 256,
                "digest": None,
                "url": "https://api.github.com/repos/solen-app/solen/releases/assets/1003",
                "browser_download_url": f"https://github.com/solen-app/solen/releases/download/{tag}/SHA256SUMS.txt",
            },
        ],
    }


def test_resolve_repo_root_releases_tags_and_tree(tmp_path: Path) -> None:
    sums_body = f"{SHA_DMG_HEX}  Solen-v0.7.5-aarch64.dmg\n{SHA_EXE_HEX}  Solen-v0.7.5-x64-setup.exe\n"
    static_routes: dict[str, Callable[[_ReqLike], object]] = {
        "https://api.github.com/repos/solen-app/solen": lambda r: _json_resp(
            r.url, {"full_name": "solen-app/solen", "default_branch": "dev"}
        ),
        "https://api.github.com/repos/solen-app/no-release-repo": lambda r: _json_resp(
            r.url, {"full_name": "solen-app/no-release-repo", "default_branch": "main"}
        ),
        "https://api.github.com/repos/solen-app/no-release-repo/releases/latest": lambda r: _json_resp(
            r.url, {"message": "Not Found"}, status=404
        ),
        "https://api.github.com/repos/solen-app/no-release-repo/zipball/main": lambda r: gh_http.HttpResponse(
            status=302,
            headers={"location": "https://codeload.github.com/solen-app/no-release-repo/legacy.zip/main"},
            body=b"",
            url=r.url,
        ),
        "https://api.github.com/repos/solen-app/solen/releases/latest": lambda r: _json_resp(r.url, _sample_release()),
        "https://api.github.com/repos/solen-app/solen/releases/tags/v0.7.5": lambda r: _json_resp(
            r.url, _sample_release()
        ),
        "https://github.com/solen-app/solen/releases/download/v0.7.5/SHA256SUMS.txt": lambda r: _text_resp(
            r.url, sums_body
        ),
        "https://api.github.com/repos/solen-app/solen/releases/assets/1003": lambda r: _text_resp(r.url, sums_body),
        "https://api.github.com/repos/solen-app/solen/releases/assets/1002": lambda r: gh_http.HttpResponse(
            status=302,
            headers={"location": "https://release-assets.githubusercontent.com/presigned-1002?sig=xyz"},
            body=b"",
            url=r.url,
        ),
        "https://api.github.com/repos/solen-app/solen/tags?per_page=30&page=1": lambda r: _json_resp(
            r.url, [{"name": "v0.7.5", "commit": {"sha": "77e01a0abcdef"}}]
        ),
        "https://api.github.com/repos/solen-app/solen/git/matching-refs/heads/feature": lambda r: _json_resp(
            r.url, [{"ref": "refs/heads/feature/foo"}]
        ),
        "https://api.github.com/repos/solen-app/solen/zipball/feature/foo": lambda r: gh_http.HttpResponse(
            status=302,
            headers={"location": "https://codeload.github.com/solen-app/solen/legacy.zip/feature/foo"},
            body=b"",
            url=r.url,
        ),
        "https://api.github.com/repos/solen-app/solen/contents/examples?ref=main": lambda r: _json_resp(
            r.url,
            [
                {"type": "file", "name": "demo.py", "path": "examples/demo.py", "size": 512},
                {"type": "file", "name": "README.md", "path": "examples/README.md", "size": 128},
            ],
        ),
    }

    def responder(req: _ReqLike) -> object:
        handler = static_routes.get(req.url)
        if handler is not None:
            return handler(req)
        if req.url.startswith("https://api.github.com/repos/solen-app/solen/git/matching-refs/"):
            return _json_resp(req.url, [])
        return pytest.fail(f"unexpected request: {req.url}")

    fake = FakeGhTransport(responder)
    _, svc = gh_main.create_plugin(lambda: fake)
    pub_ctx, _ = _make_ctx(tmp_path)
    pat_ctx, _ = _make_ctx(tmp_path, settings={"token": TEST_PAT})

    root_entries = _list_objs(svc.handle_resolve(pub_ctx, {"url": "https://github.com/solen-app/solen"})["entries"])
    assert [e["title"] for e in root_entries] == [
        "Solen-v0.7.5-aarch64.dmg",
        "Solen-v0.7.5-x64-setup.exe",
        "solen-dev.zip",
    ]
    assert root_entries[0]["expected_checksum"] == f"sha256:{SHA_DMG_HEX}"
    assert root_entries[1]["expected_checksum"] == f"sha256:{SHA_EXE_HEX}"

    no_rel = svc.handle_resolve(pub_ctx, {"url": "https://github.com/solen-app/no-release-repo"})
    assert _obj(no_rel["redirect"])["url"] == "https://codeload.github.com/solen-app/no-release-repo/legacy.zip/main"

    rel_entries = _list_objs(
        svc.handle_resolve(pub_ctx, {"url": "https://github.com/solen-app/solen/releases/latest"})["entries"]
    )
    assert [e["title"] for e in rel_entries] == [
        "Solen-v0.7.5-aarch64.dmg",
        "Solen-v0.7.5-x64-setup.exe",
        "solen-v0.7.5.zip",
    ]

    res_exe = svc.handle_resolve(
        pat_ctx,
        {"url": "https://github.com/solen-app/solen/releases/download/v0.7.5/Solen-v0.7.5-x64-setup.exe"},
    )
    assert _obj(res_exe["redirect"])["headers"] == {}
    assert TEST_PAT not in json.dumps(res_exe)

    tag_entries = _list_objs(svc.handle_resolve(pub_ctx, {"url": "https://github.com/solen-app/solen/tags"})["entries"])
    assert tag_entries[0]["title"] == "solen-v0.7.5.zip"

    tree_branch = svc.handle_resolve(pub_ctx, {"url": "https://github.com/solen-app/solen/tree/feature/foo"})
    assert _obj(tree_branch["redirect"])["url"] == "https://codeload.github.com/solen-app/solen/legacy.zip/feature/foo"

    tree_dir = _list_objs(
        svc.handle_resolve(pub_ctx, {"url": "https://github.com/solen-app/solen/tree/main/examples"})["entries"]
    )
    assert [e["title"] for e in tree_dir] == ["demo.py", "README.md"]


def test_resolve_blob_public_private_and_git_lfs(tmp_path: Path) -> None:
    readme_bytes = b"# Solen Download Manager\n"
    readme_sha = hashlib.sha256(readme_bytes).hexdigest()
    private_bytes = b"private-github-raw-content"
    private_sha = hashlib.sha256(private_bytes).hexdigest()
    lfs_ptr_bytes = (
        f"version https://git-lfs.github.com/spec/v1\noid sha256:{SHA_LFS_HEX}\nsize {LFS_ACTUAL_SIZE}\n"
    ).encode()

    def handle_secret_json(req: _ReqLike) -> object:
        if req.headers.get("Accept") == "application/vnd.github.raw+json":
            return gh_http.HttpResponse(status=200, headers={}, body=private_bytes, url=req.url)
        return _json_resp(
            req.url,
            {
                "type": "file",
                "name": "secret.json",
                "path": "secret.json",
                "size": len(private_bytes),
                "encoding": "base64",
                "content": base64.b64encode(private_bytes).decode("ascii"),
                "download_url": "https://raw.githubusercontent.com/solen-app/solen/dev/secret.json?token=GHSAT0TEMP",
            },
        )

    def handle_lfs_batch(req: _ReqLike) -> object:
        expected_basic = base64.b64encode(f"x-access-token:{TEST_PAT}".encode()).decode("ascii")
        assert req.headers.get("Authorization") == f"Basic {expected_basic}"
        return _json_resp(
            req.url,
            {
                "transfer": "basic",
                "objects": [
                    {
                        "oid": SHA_LFS_HEX,
                        "size": LFS_ACTUAL_SIZE,
                        "actions": {
                            "download": {
                                "href": "https://objects.githubusercontent.com/lfs-object-presigned?sig=ok",
                                "header": dict[str, str](),
                            }
                        },
                    }
                ],
            },
        )

    routes: dict[str, Callable[[_ReqLike], object]] = {
        "https://api.github.com/repos/solen-app/solen/contents/README.md?ref=dev": lambda r: _json_resp(
            r.url,
            {
                "type": "file",
                "name": "README.md",
                "path": "README.md",
                "size": len(readme_bytes),
                "encoding": "base64",
                "content": base64.b64encode(readme_bytes).decode("ascii"),
                "download_url": "https://raw.githubusercontent.com/solen-app/solen/dev/README.md",
            },
        ),
        "https://api.github.com/repos/solen-app/solen/contents/secret.json?ref=dev": handle_secret_json,
        "https://api.github.com/repos/solen-app/solen/contents/weights/model.safetensors?ref=main": lambda r: (
            _json_resp(
                r.url,
                {
                    "type": "file",
                    "name": "model.safetensors",
                    "path": "weights/model.safetensors",
                    "size": len(lfs_ptr_bytes),
                    "encoding": "base64",
                    "content": base64.b64encode(lfs_ptr_bytes).decode("ascii"),
                    "download_url": "https://raw.githubusercontent.com/solen-app/solen/main/weights/model.safetensors",
                },
            )
        ),
        "https://github.com/solen-app/solen.git/info/lfs/objects/batch": handle_lfs_batch,
    }

    def responder(req: _ReqLike) -> object:
        handler = routes.get(req.url)
        if handler is not None:
            return handler(req)
        if req.url.startswith("https://api.github.com/repos/solen-app/solen/git/matching-refs/"):
            return _json_resp(req.url, [])
        return pytest.fail(f"unexpected request: {req.url}")

    fake = FakeGhTransport(responder)
    _, svc = gh_main.create_plugin(lambda: fake)
    pub_ctx, _ = _make_ctx(tmp_path)
    pat_ctx, _ = _make_ctx(tmp_path, settings={"token": TEST_PAT})

    blob_pub = svc.handle_resolve(pub_ctx, {"url": "https://github.com/solen-app/solen/blob/dev/README.md"})
    redir_pub = _obj(blob_pub["redirect"])
    assert redir_pub["url"] == "https://raw.githubusercontent.com/solen-app/solen/dev/README.md"
    assert redir_pub["expected_checksum"] == f"sha256:{readme_sha}"

    blob_priv = svc.handle_resolve(pat_ctx, {"url": "https://github.com/solen-app/solen/blob/dev/secret.json"})
    media_priv = _obj(blob_priv["media"])
    assert TEST_PAT not in json.dumps(blob_priv)
    assert "GHSAT0TEMP" not in json.dumps(blob_priv)
    assert media_priv["expected_checksum"] == f"sha256:{private_sha}"
    dl_out = tmp_path / "priv_out"
    svc.handle_download(
        pat_ctx,
        {
            "url": "https://github.com/solen-app/solen/blob/dev/secret.json",
            "dir": str(dl_out),
            "name": "secret.json",
            "format": {"id": "raw"},
        },
    )
    assert (dl_out / "secret.json").read_bytes() == private_bytes

    blob_lfs = svc.handle_resolve(
        pat_ctx,
        {"url": "https://github.com/solen-app/solen/blob/main/weights/model.safetensors"},
    )
    redir_lfs = _obj(blob_lfs["redirect"])
    assert redir_lfs["url"] == "https://objects.githubusercontent.com/lfs-object-presigned?sig=ok"
    assert redir_lfs["headers"] == {}
    assert redir_lfs["expected_checksum"] == f"sha256:{SHA_LFS_HEX}"


def test_starred_long_repo_id_large_blob_object_accept_and_six_companions(tmp_path: Path) -> None:
    long_owner = "o" * 39
    long_repo = "r" * 98
    long_full = f"{long_owner}/{long_repo}"
    max_item_id_len = 128

    six_assets: list[dict[str, object]] = []
    for idx in range(1, 7):
        six_assets.extend(
            [
                {
                    "id": idx * 10,
                    "name": f"pkg-{idx}.tar.gz",
                    "size": 4096,
                    "digest": None,
                    "url": f"https://api.github.com/repos/{long_full}/releases/assets/{idx * 10}",
                    "browser_download_url": f"https://github.com/{long_full}/releases/download/v1.0/pkg-{idx}.tar.gz",
                },
                {
                    "id": idx * 10 + 1,
                    "name": f"pkg-{idx}.tar.gz.sha256",
                    "size": 70,
                    "digest": None,
                    "url": f"https://api.github.com/repos/{long_full}/releases/assets/{idx * 10 + 1}",
                    "browser_download_url": f"https://github.com/{long_full}/releases/download/v1.0/pkg-{idx}.tar.gz.sha256",
                },
            ]
        )

    def handle_manual_pdf(req: _ReqLike) -> object:
        if req.headers.get("Accept") != "application/vnd.github.object+json":
            return _json_resp(
                req.url,
                {"message": "This API returns blobs up to 1 MB in size", "errors": [{"code": "too_large"}]},
                status=403,
            )
        return _json_resp(
            req.url,
            {
                "type": "file",
                "name": "manual.pdf",
                "path": "docs/manual.pdf",
                "size": 5 * 1024 * 1024,
                "encoding": "none",
                "download_url": f"https://raw.githubusercontent.com/{long_full}/main/docs/manual.pdf",
            },
        )

    def responder(req: _ReqLike) -> object:
        if req.url == "https://api.github.com/user/starred?per_page=30&page=1":
            return _json_resp(req.url, [{"full_name": long_full, "stargazers_count": 12, "language": "Rust"}])
        if f"/repos/{long_full}/releases?per_page=30&page=1" in req.url:
            return _json_resp(req.url, [{"id": 9, "tag_name": "v1.0", "assets": six_assets}])
        if req.url.endswith(".sha256"):
            idx_char = req.url.rsplit("pkg-", 1)[-1][0]
            return _text_resp(req.url, f"{idx_char * 64}\n")
        if "/contents/docs/manual.pdf?ref=main" in req.url:
            return handle_manual_pdf(req)
        if "/git/matching-refs/" in req.url:
            return _json_resp(req.url, [])
        return pytest.fail(f"unexpected request: {req.url}")

    fake = FakeGhTransport(responder)
    _, svc = gh_main.create_plugin(lambda: fake)
    pat_ctx, _ = _make_ctx(tmp_path, settings={"token": TEST_PAT})
    pub_ctx, _ = _make_ctx(tmp_path)

    # 1) >128 字节的 owner/repo 在 starred 导航栏中使用短 ID（<=128 字节）且可正常点选进入该仓库
    star_view = _obj(svc.handle_browse(pat_ctx, {"flow": "s1", "event": "open", "entry": "starred"})["view"])
    star_nav_items = _list_objs(_list_objs(star_view["blocks"])[1]["items"])
    short_id = str(star_nav_items[0]["id"])
    assert len(short_id.encode("utf-8")) <= max_item_id_len
    repo_view = _obj(
        svc.handle_browse(
            pat_ctx,
            {
                "flow": "s1",
                "event": "submit",
                "rev": 1,
                "action": "pick_starred_repo",
                "values": {"starred_repo": short_id},
            },
        )["view"]
    )
    assert repo_view["title"] == long_full

    # 2) 同 Release 下 6 个独立伴随 .sha256 文件全部被提取，第 5、6 个资产不会丢失 expected_checksum
    all_asset_ids = [str(idx * 10) for idx in range(1, 7)]
    imported = _list_objs(
        svc.handle_browse(
            pub_ctx,
            {"flow": "b6", "event": "open", "entry": "browse_repo"},
        )
        and svc.handle_browse(
            pub_ctx,
            {"flow": "b6", "event": "submit", "rev": 1, "action": "open_repo", "values": {"repo": long_full}},
        )
        and svc.handle_browse(
            pub_ctx,
            {"flow": "b6", "event": "submit", "rev": 2, "action": "import_assets", "values": {"assets": all_asset_ids}},
        )["entries"]
    )
    expected_six_count = 6
    assert len(imported) == expected_six_count
    assert imported[4]["expected_checksum"] == f"sha256:{'5' * 64}"
    assert imported[5]["expected_checksum"] == f"sha256:{'6' * 64}"

    # 3) 5 MiB 非 LFS 普通文件通过 Accept: application/vnd.github.object+json 正常解析，不误报 account_required
    pdf_res = svc.handle_resolve(pub_ctx, {"url": f"https://github.com/{long_full}/blob/main/docs/manual.pdf"})
    assert _obj(pdf_res["redirect"])["url"] == f"https://raw.githubusercontent.com/{long_full}/main/docs/manual.pdf"


# --- browse (ui.version = 2) 三分栏（发行版 / 分支源码 / 标签源码）与跨页多选协议流测试 ---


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
        """发送一条协议请求并等待对应的终态响应。"""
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
        """关闭输入流并回收后台服务线程。"""
        if not self._req_writer.closed:
            self._req_writer.close()
        self._server_thread.join(timeout=3.0)
        self._reader_thread.join(timeout=3.0)


def test_browse_v2_three_tabs_releases_branches_tags_over_duplex_wire(tmp_path: Path) -> None:
    releases_page1 = [
        {
            "id": 1,
            "tag_name": "v0.7.5",
            "name": "Release v0.7.5",
            "prerelease": False,
            "draft": False,
            "published_at": "2026-12-20T00:00:00Z",
            "assets": [
                {
                    "id": 11,
                    "name": "Solen-0.7.5-aarch64.dmg",
                    "size": 1024,
                    "digest": f"sha256:{SHA_DMG_HEX}",
                    "url": "https://api.github.com/repos/solen-app/solen/releases/assets/11",
                    "browser_download_url": "https://github.com/solen-app/solen/releases/download/v0.7.5/Solen-0.7.5-aarch64.dmg",
                },
                {
                    "id": 12,
                    "name": "Solen-0.7.5-x64.exe",
                    "size": 2048,
                    "digest": f"sha256:{SHA_EXE_HEX}",
                    "url": "https://api.github.com/repos/solen-app/solen/releases/assets/12",
                    "browser_download_url": "https://github.com/solen-app/solen/releases/download/v0.7.5/Solen-0.7.5-x64.exe",
                },
            ],
        }
    ]

    def responder(req: _ReqLike) -> object:
        url = req.url
        routes: dict[str, object] = {
            "https://api.github.com/repos/solen-app/solen": {
                "full_name": "solen-app/solen",
                "default_branch": "dev",
                "description": "Solen",
                "private": False,
                "stargazers_count": 1200,
                "pushed_at": "2026-12-20T10:00:00Z",
            },
            "https://api.github.com/repos/solen-app/solen/releases/tags/v0.7.5": releases_page1[0],
        }
        if url in routes:
            return _json_resp(url, routes[url])
        if "/releases?per_page=30&page=1" in url:
            return _json_resp(url, releases_page1)
        if "/branches?per_page=30&page=1" in url:
            return _json_resp(
                url,
                [
                    {"name": "feature/ui-v2", "protected": False, "commit": {"sha": "88f12b0333444"}},
                    {"name": "dev", "protected": True, "commit": {"sha": "77e01a0111222"}},
                ],
            )
        if "/search/repositories?" in url:
            return _json_resp(
                url,
                {
                    "total_count": 1,
                    "items": [
                        {
                            "full_name": "solen-app/solen",
                            "description": "Fast downloader",
                            "stargazers_count": 1200,
                            "language": "Rust",
                            "pushed_at": "2026-12-20T10:00:00Z",
                            "license": {"spdx_id": "MIT"},
                            "owner": {"login": "solen-app", "avatar_url": "https://avatars.githubusercontent.com/u/1"},
                        }
                    ],
                },
            )
        if "/repos/solen-app/solen/contents?ref=dev" in url:
            return _json_resp(
                url,
                [
                    {"name": "crates", "path": "crates", "type": "dir"},
                    {"name": "Cargo.toml", "path": "Cargo.toml", "type": "file", "size": 512},
                ],
            )
        return _json_resp(url, [{"name": "v0.7.5", "commit": {"sha": "99aabbccddeeff"}}])

    _assert_github_v3_duplex_flow(tmp_path, responder)


def _assert_github_v3_duplex_flow(tmp_path: Path, responder: Callable[[_ReqLike], object]) -> None:
    manifest = _obj(json.loads(gh_main.MANIFEST_PATH.read_text(encoding="utf-8")))
    assert validate_manifest_compat(manifest) == (EXPECTED_PROTOCOL_V3, "0.7.12", EXPECTED_UI_V2, False)

    fake = FakeGhTransport(responder)
    app_plugin, _ = gh_main.create_plugin(lambda: fake)
    sess = _DuplexSession(app_plugin)
    try:
        r1 = sess.call(
            {
                "id": 1,
                "op": "hello",
                "protocol": 3,
                "ui_versions": [1, 2],
                "session": {"mode": "multiplex", "scope": "account", "role": "worker"},
                "runtimes": {"python": "python3"},
                "data_dir": str(tmp_path / "d"),
                "cache_dir": str(tmp_path / "c"),
                "settings": {"token": "", "include_prereleases": False, "oauth_client_id": ""},
            }
        )
        assert _obj(r1["ok"])["id"] == "github"
        assert _obj(r1["ok"])["protocol"] == EXPECTED_PROTOCOL_V3
        assert _obj(r1["ok"])["ui_version"] == EXPECTED_UI_V2

        r_search = sess.call({"id": 2, "op": "generic.search", "q": "solen", "filters": {"sort": "stars"}})
        search_page = _obj(r_search["ok"])
        validate_generic_page(search_page)
        assert _list_objs(_list_objs(search_page["sections"])[0]["items"])[0]["title"] == "solen-app/solen"

        r_rel = sess.call(
            {
                "id": 3,
                "op": "generic.list",
                "target": "repo:solen-app/solen:releases",
                "filters": {"os": "macos", "arch": "arm64"},
            }
        )
        rel_page = _obj(r_rel["ok"])
        validate_generic_page(rel_page)
        rel_items = _list_objs(_list_objs(rel_page["sections"])[0]["items"])
        assert len(rel_items) == 1
        assert rel_items[0]["title"] == "Solen-0.7.5-aarch64.dmg"
        assert _obj(rel_items[0]["open"])["expected_checksum"] == f"sha256:{SHA_DMG_HEX}"

        r_br = sess.call({"id": 4, "op": "generic.list", "target": "repo:solen-app/solen:branches"})
        br_page = _obj(r_br["ok"])
        validate_generic_page(br_page)
        assert _obj(br_page["tabs"])["value"] == "branches"

        r_tree = sess.call({"id": 5, "op": "generic.list", "target": "repo:solen-app/solen:tree:dev"})
        tree_page = _obj(r_tree["ok"])
        validate_generic_page(tree_page)
        tree_items = _list_objs(_list_objs(tree_page["sections"])[0]["items"])
        assert tree_items[0]["title"] == "crates"
        assert _obj(tree_items[0]["open"]) == {"kind": "page", "target": "repo:solen-app/solen:tree:dev:crates"}

        r_claim_repo = sess.call(
            {"id": 6, "op": "claims.resolve_url", "url": "https://github.com/solen-app/solen/releases"}
        )
        claim_repo_ok = _obj(r_claim_repo["ok"])
        validate_claims_resolve_url(claim_repo_ok)
        assert _obj(_obj(claim_repo_ok["open"])["generic"])["target"] == "repo:solen-app/solen:releases"

        r_claim_file = sess.call(
            {
                "id": 7,
                "op": "claims.resolve_url",
                "url": "https://github.com/solen-app/solen/releases/download/v0.7.5/Solen-0.7.5-aarch64.dmg",
            }
        )
        claim_file_ok = _obj(r_claim_file["ok"])
        validate_claims_resolve_url(claim_file_ok)
        dl_items = _list_objs(claim_file_ok["download"])
        assert dl_items[0]["expected_checksum"] == f"sha256:{SHA_DMG_HEX}"
        assert "Authorization" not in json.dumps(claim_file_ok)

        sess.call({"id": 8, "op": "shutdown"})
    finally:
        sess.close()


# --- 本地回环 HTTP Range 断点续传 + SOCKS5 代理 + SHA-256 终验测试 ---


class _RangeHandler(http.server.BaseHTTPRequestHandler):
    payload = b"0123456789abcdefghijklmnopqrstuvwxyz" * 512

    def do_HEAD(self) -> None:
        """模拟仅允许 GET 的对象存储预签名链接（对 HEAD 返回 405）。"""
        self.send_response(405)
        self.end_headers()

    def do_GET(self) -> None:
        """支持 GET 302 跳转与 `Range: bytes=N-` 的分段或全量文件下载。"""
        if self.path == "/redirect-artifact":
            self.send_response(302)
            self.send_header("Location", "/artifact.bin")
            self.end_headers()
            return
        range_hdr = self.headers.get("Range", "")
        if range_hdr.startswith("bytes=") and range_hdr.endswith("-"):
            start = int(range_hdr[len("bytes=") : -1])
            chunk = self.payload[start:]
            self.send_response(206)
            self.send_header("Content-Length", str(len(chunk)))
            self.send_header("Content-Range", f"bytes {start}-{len(self.payload) - 1}/{len(self.payload)}")
            self.end_headers()
            self.wfile.write(chunk)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.payload)))
        self.end_headers()
        self.wfile.write(self.payload)


class _ThreadingTcpServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _MiniSocks5Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        """处理免密 SOCKS5 CONNECT 握手并转发双向字节流。"""
        ver, nmethods = self.request.recv(2)
        assert ver == SOCKS5_VER_BYTE
        self.request.recv(nmethods)
        self.request.sendall(b"\x05\x00")
        header = self.request.recv(4)
        atyp = header[3]
        if atyp == SOCKS5_ATYP_V4:
            target_host = socket.inet_ntoa(self.request.recv(4))
        elif atyp == SOCKS5_ATYP_DOMAIN:
            dlen = self.request.recv(1)[0]
            target_host = self.request.recv(dlen).decode("ascii")
        else:
            return
        target_port = struct.unpack("!H", self.request.recv(2))[0]
        with socket.create_connection((target_host, target_port), timeout=5.0) as upstream:
            self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            self._pipe_bidirectional(self.request, upstream)

    @staticmethod
    def _pipe_bidirectional(a: socket.socket, b: socket.socket) -> None:
        def forward(src: socket.socket, dst: socket.socket) -> None:
            try:
                while data := src.recv(16384):
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                with contextlib.suppress(OSError):
                    dst.shutdown(socket.SHUT_WR)

        t1 = threading.Thread(target=forward, args=(a, b), daemon=True)
        t2 = threading.Thread(target=forward, args=(b, a), daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)


def test_real_loopback_range_resume_over_socks5_and_sha256_check(tmp_path: Path) -> None:
    payload = _RangeHandler.payload
    good_sha = f"sha256:{hashlib.sha256(payload).hexdigest()}"

    http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RangeHandler)
    socks_srv = _ThreadingTcpServer(("127.0.0.1", 0), _MiniSocks5Handler)
    t_http = threading.Thread(target=http_srv.serve_forever, daemon=True)
    t_socks = threading.Thread(target=socks_srv.serve_forever, daemon=True)
    t_http.start()
    t_socks.start()
    try:
        http_port = http_srv.server_address[1]
        socks_port = socks_srv.server_address[1]
        url = f"http://127.0.0.1:{http_port}/redirect-artifact"
        proxy_url = f"socks5h://127.0.0.1:{socks_port}"

        dl_dir = tmp_path / "dl"
        dl_dir.mkdir()
        (dl_dir / "artifact.bin.part").write_bytes(payload[:1024])

        ctx, events = _make_ctx(tmp_path, proxy=proxy_url)
        transport = gh_http.StdHttpTransport()
        transport.download_to_file(
            gh_http.StreamDownloadSpec(
                url=url,
                dest_dir=dl_dir,
                dest_name="artifact.bin",
                proxy=proxy_url,
                expected_size=len(payload),
                expected_sha256=good_sha,
            ),
            ctx=ctx,
        )
        assert (dl_dir / "artifact.bin").read_bytes() == payload
        assert not (dl_dir / "artifact.bin.part").exists()
        assert any("progress" in ev for ev in events)

        bad_sha = "sha256:" + ("0" * 64)
        with pytest.raises(gh_main.solen_plugin.PluginError) as bad_exc:
            transport.download_to_file(
                gh_http.StreamDownloadSpec(
                    url=url,
                    dest_dir=dl_dir,
                    dest_name="tampered.bin",
                    proxy=proxy_url,
                    expected_size=len(payload),
                    expected_sha256=bad_sha,
                ),
                ctx=ctx,
            )
        assert bad_exc.value.kind == "other"
        assert not (dl_dir / "tampered.bin").exists()
        assert not (dl_dir / "tampered.bin.part").exists()
    finally:
        http_srv.shutdown()
        socks_srv.shutdown()
        http_srv.server_close()
        socks_srv.server_close()


def test_exact_owner_repo_search_bypasses_anonymous_search_rate_limit() -> None:
    calls: list[str] = []

    class _Hooks:
        def api_json(self, path_or_url: str) -> tuple[object, Mapping[str, str]]:
            calls.append(path_or_url)
            if path_or_url == "/repos/solen-app/solen":
                return (
                    {
                        "full_name": "solen-app/solen",
                        "description": "Native desktop downloader",
                        "stargazers_count": 128,
                        "updated_at": "2026-12-24T10:00:00Z",
                        "license": {"spdx_id": "MIT"},
                        "owner": {"login": "solen-app", "avatar_url": "https://avatars.githubusercontent.com/u/1"},
                    },
                    {},
                )
            if path_or_url.startswith("/search/repositories"):
                kind, msg = "other", "API rate limit exceeded"
                raise gh_main.solen_plugin.PluginError(kind, msg)
            kind, msg = "unavailable", "404"
            raise gh_main.solen_plugin.PluginError(kind, msg)

        def require_account_token(self) -> None:
            pytest.fail("anonymous search must not require token")

        def lookup_release_checksum(
            self,
            full_repo: str,
            release_id: int,
            raw_assets: object,
            asset_name: str,
        ) -> str | None:
            del full_repo, release_id, raw_assets, asset_name
            return None

        def has_token(self) -> bool:
            return False

    page = gh_main.build_search_page(_Hooks(), "solen-app/solen", {}, None)
    validate_generic_page(page)
    assert calls == ["/repos/solen-app/solen"]
    sections = _list_objs(page.get("sections"))
    items = _list_objs(sections[0].get("items"))
    assert len(items) == 1
    assert items[0]["title"] == "solen-app/solen"
