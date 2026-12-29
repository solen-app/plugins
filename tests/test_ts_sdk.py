"""TypeScript SDK（@solen/plugin-sdk）、清单第 3 版扩展校验与真实 QuickJS-NG 0.18.0 端到端协议测试。"""

from __future__ import annotations

import io
import threading
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from plugin_dev import IsolatedPluginProcess, ScaffoldOptions, resolve_sdk_dir, scaffold_plugin
from qjs_check import (
    QjsCheckError,
    QjsPluginSession,
    assert_safe_quickjs_entry,
    find_quickjs_binary,
    run_quickjs_plugin_check,
)
from registry import discover_example_dirs, discover_plugin_dirs
from registry_pack import (
    RegistryError,
    as_dict,
    as_list,
    build_deterministic_zip_bytes,
    validate_manifest_compat,
    validate_plugin_source_tree,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

REPO_ROOT = Path(__file__).resolve().parent.parent
TS_EXAMPLE_DIR = REPO_ROOT / "examples" / "ts-multi-instance"


def _require_qjs() -> Path:
    qjs = find_quickjs_binary()
    assert qjs is not None, "测试需要可用的 QuickJS-NG 二进制（请设置 SOLEN_QJS_BIN 或 SOLEN_CORE_DIR）"
    assert qjs.is_file()
    return qjs


def test_quickjs_manifest_validation_network_and_v3_contracts() -> None:
    base_qjs: dict[str, object] = {
        "protocol": 3,
        "id": "demo-qjs",
        "min_solen_version": "0.9.0",
        "name": "QJS Demo",
        "version": "0.1.0",
        "entry": "main.js",
        "ops": [
            "claims.resolve_url",
            "video.categories",
            "video.search",
            "video.detail",
            "video.resolve",
            "video.validate_instance",
            "torrent.search",
            "torrent.files",
            "torrent.validate_instance",
            "postprocess.run",
            "cloud.offload",
            "cloud.poll",
            "cloud.files",
            "cloud.link",
            "cloud.cleanup",
        ],
        "runtimes": ["quickjs"],
        "network": ["api.example.com", "*.example.org"],
        "provides": {
            "claims": {"version": 1, "hosts": ["example.com"]},
            "video": {
                "version": 1,
                "search": True,
                "browse": False,
                "instances": {"import": "lines", "fields": [{"type": "text", "key": "api", "label": "API"}]},
            },
            "torrent": {
                "version": 1,
                "files": True,
                "instances": {"import": "json", "fields": [{"type": "text", "key": "api", "label": "API"}]},
            },
            "postprocess": {
                "version": 1,
                "actions": [{"id": "upscale", "title": "超分"}],
            },
            "cloud": {
                "version": 1,
                "offload_schemes": ["magnet", "torrent"],
                "accounts": False,
            },
        },
    }
    expected_proto = 3
    assert validate_manifest_compat(base_qjs) == (expected_proto, "0.9.0", None, False)

    # .mjs 入口也允许
    assert validate_manifest_compat({**base_qjs, "entry": "index.mjs"}) == (expected_proto, "0.9.0", None, False)

    # .py 入口配纯 quickjs 必须拒绝
    with pytest.raises(RegistryError, match=r"须以 \.js 或 \.mjs 结尾"):
        validate_manifest_compat({**base_qjs, "entry": "main.py"})

    # min_solen_version 低于 0.9.0 必须拒绝
    with pytest.raises(RegistryError, match=r"不低于 0\.9\.0"):
        validate_manifest_compat({**base_qjs, "min_solen_version": "0.8.1"})

    # QuickJS 禁止声明 requires
    with pytest.raises(RegistryError, match="禁止声明 Python requires"):
        validate_manifest_compat({**base_qjs, "requires": ["requests>=2"]})

    # 非法 network 白名单模式必须拒绝
    for bad_net in (["https://api.example.com"], ["*.127.0.0.1"], ["api.example.com", "API.EXAMPLE.COM"]):
        with pytest.raises(RegistryError, match="network"):
            validate_manifest_compat({**base_qjs, "network": bad_net})

    # torrent 声明 instances 但缺少 torrent.validate_instance 必须拒绝
    missing_validate_ops = [op for op in as_list(base_qjs["ops"]) if op != "torrent.validate_instance"]
    with pytest.raises(RegistryError, match=r"torrent\.validate_instance"):
        validate_manifest_compat({**base_qjs, "ops": missing_validate_ops})

    # cloud.accounts = true 但无 login 必须拒绝
    cloud_acc = {
        **base_qjs,
        "provides": {
            **(as_dict(base_qjs["provides"]) or {}),
            "cloud": {"version": 1, "offload_schemes": ["magnet"], "accounts": True},
        },
    }
    with pytest.raises(RegistryError, match="login"):
        validate_manifest_compat(cloud_acc)

    # 非法 offload_schemes 必须拒绝
    bad_cloud = {
        **base_qjs,
        "provides": {
            **(as_dict(base_qjs["provides"]) or {}),
            "cloud": {"version": 1, "offload_schemes": ["ftp"]},
        },
    }
    with pytest.raises(RegistryError, match="offload_schemes"):
        validate_manifest_compat(bad_cloud)

    # 非法主机标签（-bad-.com / 非 ASCII）、protocol 1 携带 network 与 0.7.12 携带 cloud 均须拒绝
    with pytest.raises(RegistryError, match="network"):
        validate_manifest_compat({**base_qjs, "network": ["-bad-.example.com"]})
    with pytest.raises(RegistryError, match="protocol >= 3"):
        validate_manifest_compat(
            {
                "protocol": 1,
                "id": "bad-v1",
                "name": "Bad V1",
                "version": "1.0.0",
                "entry": "main.py",
                "ops": ["resolve"],
                "network": ["api.example.com"],
            }
        )
    with pytest.raises(RegistryError, match=r"不能低于 0\.9\.0"):
        validate_manifest_compat(
            {
                "protocol": 3,
                "id": "bad-v0712",
                "min_solen_version": "0.7.12",
                "name": "Bad V3",
                "version": "1.0.0",
                "entry": "main.py",
                "ops": ["cloud.offload", "cloud.poll", "cloud.files", "cloud.link", "cloud.cleanup"],
                "runtimes": ["python"],
                "provides": {"cloud": {"version": 1, "offload_schemes": ["magnet"]}},
            }
        )
    # 与宿主对齐：仅含 generic.search 且无 lists 时允许只声明 generic.search
    assert validate_manifest_compat(
        {
            "protocol": 3,
            "id": "search-only",
            "min_solen_version": "0.7.12",
            "name": "Search Only",
            "version": "1.0.0",
            "entry": "main.py",
            "ops": ["generic.search"],
            "runtimes": ["python"],
            "provides": {"generic": {"version": 1, "search": {"filters": []}}},
        }
    ) == (expected_proto, "0.7.12", None, False)


def test_ts_multi_instance_example_excluded_from_public_plugins_and_packs_cleanly() -> None:
    public_ids = {p.name for p in discover_plugin_dirs(REPO_ROOT)}
    example_ids = {p.name for p in discover_example_dirs(REPO_ROOT)}
    assert "ts-multi-instance" not in public_ids
    assert "ts-multi-instance" in example_ids

    manifest = validate_plugin_source_tree(TS_EXAMPLE_DIR)
    zip_first = build_deterministic_zip_bytes(TS_EXAMPLE_DIR, "stable")
    zip_second = build_deterministic_zip_bytes(TS_EXAMPLE_DIR, "stable")
    assert zip_first == zip_second

    with zipfile.ZipFile(io.BytesIO(zip_first), "r") as zf:
        names = zf.namelist()
    assert "main.js" in names
    assert "plugin.json" in names
    assert "README.md" in names
    assert not any(name.startswith("src/") for name in names)
    assert "tsconfig.json" not in names
    assert "claims.tests.json" not in names

    report = run_quickjs_plugin_check(TS_EXAMPLE_DIR, _require_qjs(), manifest)
    assert report["plugin_id"] == "ts-multi-instance"
    assert report["version"] == manifest["version"]
    expected_tested_urls = 4
    assert report["tested_urls"] == expected_tested_urls
    assert report["mismatches"] == []


def _make_demo_http_stub(
    slow_entered: threading.Event,
    release_slow: threading.Event,
) -> Callable[[Mapping[str, object]], Mapping[str, object]]:
    def stub_http(req: Mapping[str, object]) -> Mapping[str, object]:
        url = str(req.get("url") or "")
        if url.endswith("/health"):
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "url": url,
                "json": {"ok": True, "name": "Alpha Media Hub"},
            }
        if "/search?" in url:
            if "slow-cancel" in url:
                slow_entered.set()
                release_slow.wait(timeout=5.0)
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "url": url,
                "json": {
                    "works": [{"id": "w-101", "title": "星际探索", "year": 2026, "kind": "movie"}],
                    "next": "cursor-p2",
                },
            }
        if "/browse?" in url:
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "url": url,
                "json": {"works": [{"id": "w-202", "title": "深海纪录", "year": 2025, "kind": "doc"}]},
            }
        if "/works/w-101" in url:
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "url": url,
                "json": {
                    "work": {"id": "w-101", "title": "星际探索", "year": 2026, "kind": "movie"},
                    "lines": [
                        {
                            "id": "line-hd",
                            "name": "主线路",
                            "format": "m3u8",
                            "quality": "1080p",
                            "episodes": [{"id": "ep-1", "name": "正片"}],
                        }
                    ],
                },
            }
        if "/episodes/ep-1" in url:
            return {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "url": url,
                "json": {
                    "url": "https://cdn.demo-media.example/hls/ep-1/master.m3u8",
                    "kind": "hls",
                    "headers": {"Referer": "https://demo-media.example/"},
                },
            }
        return {"status": 404, "headers": {}, "url": url, "json": {}}

    return stub_http


def _verify_video_flow(session: QjsPluginSession) -> None:
    cats = session.request({"op": "video.categories"})
    assert cats.ok is not None
    expected_cat_count = 3
    assert len(as_list(cats.ok.get("categories"))) == expected_cat_count

    inst = {"id": "src-a", "api": "https://api.demo-media.example/v1"}
    search_res = session.request({"op": "video.search", "instance": inst, "q": "星际"})
    assert search_res.ok is not None
    assert search_res.ok["next"] == "cursor-p2"
    assert all(line.isascii() for line in search_res.raw_lines)

    browse_res = session.request({"op": "video.browse", "instance": inst, "category": "doc", "year": 2025})
    assert browse_res.ok is not None
    assert len(as_list(browse_res.ok.get("works"))) == 1

    detail_res = session.request({"op": "video.detail", "instance": inst, "work_id": "w-101"})
    assert detail_res.ok is not None
    assert len(as_list(detail_res.ok.get("lines"))) == 1

    resolve_res = session.request({"op": "video.resolve", "instance": inst, "episode_id": "ep-1"})
    assert resolve_res.ok == {
        "url": "https://cdn.demo-media.example/hls/ep-1/master.m3u8",
        "kind": "hls",
        "headers": {"Referer": "https://demo-media.example/"},
    }


def _verify_claims_and_instances(session: QjsPluginSession) -> None:
    open_res = session.request(
        {
            "op": "claims.resolve_url",
            "url": "https://demo-media.example/work/w-101",
            "instance": {"id": "src-a", "api": "https://api.demo-media.example/v1"},
        }
    )
    assert open_res.ok == {"open": {"video": {"work_id": "w-101", "instance": "src-a"}}}
    assert open_res.stages == ["resolving"]

    dl_res = session.request({"op": "claims.resolve_url", "url": "https://sub.demo-media.example/direct/clip-7"})
    assert dl_res.ok is not None
    first_item = as_dict(as_list(dl_res.ok.get("download"))[0]) or {}
    checksum = str(first_item.get("expected_checksum") or "")
    expected_checksum_len = 7 + 64
    assert checksum.startswith("sha256:")
    assert len(checksum) == expected_checksum_len

    val_ok = session.request(
        {
            "op": "video.validate_instance",
            "fields": {"api": "https://api.demo-media.example/v1", "name": ""},
        }
    )
    assert val_ok.ok == {"ok": True, "name": "Alpha Media Hub"}
    assert session.kv_store.get("instance_last_ok:https://api.demo-media.example/v1") == "Alpha Media Hub"

    val_blocked = session.request(
        {
            "op": "video.validate_instance",
            "fields": {"api": "https://unlisted.evil.example/v1", "name": "Evil"},
        }
    )
    assert val_blocked.ok is not None
    assert val_blocked.ok["ok"] is False
    assert "白名单" in str(val_blocked.ok.get("reason") or "")

    val_backslash = session.request(
        {
            "op": "video.validate_instance",
            "fields": {"api": "https://evil.com\\@api.demo-media.example/v1", "name": "Bypass"},
        }
    )
    assert val_backslash.ok is not None
    assert val_backslash.ok["ok"] is False


def test_real_quickjs_end_to_end_protocol_claims_instances_search_browse_cancel_resolve() -> None:
    qjs_bin = _require_qjs()
    manifest = validate_plugin_source_tree(TS_EXAMPLE_DIR)
    network = [str(h) for h in as_list(manifest.get("network")) if isinstance(h, str)]

    slow_entered = threading.Event()
    release_slow = threading.Event()
    stub_http = _make_demo_http_stub(slow_entered, release_slow)

    session = QjsPluginSession(
        TS_EXAMPLE_DIR,
        qjs_bin=qjs_bin,
        entry_rel="main.js",
        network_allowlist=network,
        http_handler=stub_http,
    )
    try:
        session.start()

        # 1. hello 握手与契约协商
        hello_res = session.hello()
        assert hello_res.ok is not None
        assert hello_res.ok["id"] == "ts-multi-instance"
        expected_protocol = 3
        assert hello_res.ok["protocol"] == expected_protocol
        assert as_dict(hello_res.ok.get("contracts")) == {"claims": 1, "video": 1}

        # 2-3. claims.resolve_url 与多源实例探活 + 白名单/反斜杠防护
        _verify_claims_and_instances(session)

        # 4. 分类、搜索、浏览、详情、分集解析
        _verify_video_flow(session)

        # 5. 并发协作取消 cancel -> AbortSignal
        slow_id, slow_q = session.send_async(
            {
                "op": "video.search",
                "instance": {"id": "src-a", "api": "https://api.demo-media.example/v1"},
                "q": "slow-cancel",
            }
        )
        assert slow_entered.wait(timeout=5.0)
        cancel_ack = session.request({"op": "cancel", "target_id": slow_id})
        assert cancel_ack.ok == {"cancelled": True}
        release_slow.set()
        cancelled_res = slow_q.get(timeout=5.0)
        assert cancelled_res.error is not None
        assert cancelled_res.error["kind"] == "cancelled"

        # 6. 显式发送 shutdown：须返回 ok: {} 并在无需关闭 stdin 情况下优雅退出
        shut_res = session.request({"op": "shutdown"})
        assert shut_res.ok == {}
    finally:
        release_slow.set()
        exit_code = session.shutdown_and_close()
    assert exit_code == 0


def test_qjs_static_security_blocks_builtin_escape_and_default_deny_network(tmp_path: Path) -> None:
    escape_js = tmp_path / "escape.js"
    escape_js.write_text('import("qjs:os").then(m => m.exec(["id"]));\n', encoding="utf-8")
    with pytest.raises(QjsCheckError, match=r"qjs:os"):
        assert_safe_quickjs_entry(escape_js)

    dyn_js = tmp_path / "dyn.js"
    dyn_js.write_text("const target = 'x'; export const go = () => import(target);\n", encoding="utf-8")
    with pytest.raises(QjsCheckError, match="动态 import"):
        assert_safe_quickjs_entry(dyn_js)

    tpl_js = tmp_path / "tpl.js"
    tpl_js.write_text('const s = ["qjs", "os"].join(":"); const x = `${import(s)}`;\n', encoding="utf-8")
    with pytest.raises(QjsCheckError, match="动态 import"):
        assert_safe_quickjs_entry(tpl_js)

    # 省略 network 时默认拒绝一切外联（default-deny）
    qjs_bin = _require_qjs()
    session = QjsPluginSession(TS_EXAMPLE_DIR, qjs_bin=qjs_bin, entry_rel="main.js", network_allowlist=())
    try:
        session.start()
        assert session.hello().ok is not None
        val_res = session.request(
            {
                "op": "video.validate_instance",
                "fields": {"api": "https://api.demo-media.example/v1", "name": "Denied"},
            }
        )
        assert val_res.ok is not None
        assert val_res.ok["ok"] is False
        assert "白名单" in str(val_res.ok.get("reason") or "")
    finally:
        assert session.shutdown_and_close() == 0


def test_plugin_dev_scaffold_and_isolated_process_for_quickjs(tmp_path: Path) -> None:
    _require_qjs()
    pdir = scaffold_plugin(
        ScaffoldOptions(
            plugin_id="quickjs-starter",
            target_dir=tmp_path,
            name_zh="快速示例",
            name_zh_hant="快速範例",
            name_en="QuickJS Starter",
            host="starter.example.test",
            runtime="quickjs",
        )
    )
    assert (pdir / "main.js").is_file()
    assert (pdir / "src/index.ts").is_file()
    validate_plugin_source_tree(pdir)

    proc = IsolatedPluginProcess(pdir, sdk_dir=resolve_sdk_dir(), generation=1)
    try:
        ack = proc.start()
        assert ack["id"] == "quickjs-starter"
        expected_protocol = 3
        assert ack["protocol"] == expected_protocol
        resp = proc.request(
            {
                "op": "claims.resolve_url",
                "url": "https://starter.example.test/item/hello-1",
            }
        )
        ok_obj = as_dict(resp.get("ok")) or {}
        assert len(as_list(ok_obj.get("download"))) == 1
    finally:
        proc.stop()
