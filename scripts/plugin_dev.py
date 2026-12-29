"""Solen 插件开发者本地工具链：一键脚手架、隔离热重载、UI 预览、脱敏日志、打包与升级/回退。"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from plugin_ui_preview import (
    SUPPORTED_LOCALES,
    UiValidationReport,
    redact_log_text,
    redact_payload,
    render_view_html,
    render_view_terminal,
    validate_ui_view,
)
from qjs_check import QjsCheckError, QjsPluginSession, find_quickjs_binary
from registry_pack import (
    RegistryError,
    as_dict,
    as_list,
    assert_no_binaries_or_symlinks,
    build_deterministic_zip_bytes,
    is_quickjs_only_manifest,
    load_manifest,
    validate_manifest_compat,
    validate_plugin_source_tree,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
DEFAULT_MIN_SOLEN_VERSION = "0.7.2"
DEFAULT_POLL_INTERVAL = 0.5
MAX_STDERR_BYTES = 16 * 1024
PROTOCOL_V2 = 2


class DevToolsError(RegistryError):
    """插件开发者工具链运行期或参数错误。"""


@dataclass(frozen=True)
class ScaffoldOptions:
    """插件脚手架初始化选项。"""

    plugin_id: str
    target_dir: Path
    name_zh: str
    name_zh_hant: str
    name_en: str
    host: str
    author: str = "solen-community"
    with_login: bool = False
    runtime: str = "python"


def scaffold_plugin(opts: ScaffoldOptions) -> Path:
    """在目标目录生成符合三语规范的最小可运行插件骨架（支持 Python 与 QuickJS-NG TypeScript）。"""
    if not PLUGIN_ID_RE.match(opts.plugin_id):
        msg = f"插件编号 {opts.plugin_id!r} 不合法（须匹配 ^[a-z0-9][a-z0-9-]{{0,31}}$）"
        raise DevToolsError(msg)
    host = opts.host.strip().lower()
    if not host or "/" in host or " " in host or "." not in host:
        msg = f"目标站点域名 {opts.host!r} 不合法（例如 example.com）"
        raise DevToolsError(msg)

    plugin_dir = opts.target_dir / opts.plugin_id
    if plugin_dir.exists() and any(plugin_dir.iterdir()):
        msg = f"目标目录已存在且非空：{plugin_dir}"
        raise DevToolsError(msg)
    if opts.runtime == "quickjs":
        return _scaffold_quickjs_plugin(opts, plugin_dir, host)
    if opts.runtime != "python":
        msg = f"不支持的脚手架运行时：{opts.runtime!r}（仅支持 python / quickjs）"
        raise DevToolsError(msg)
    plugin_dir.mkdir(parents=True, exist_ok=True)

    ops = ["resolve", "browse"]
    manifest: dict[str, object] = {
        "protocol": 2,
        "id": opts.plugin_id,
        "min_solen_version": DEFAULT_MIN_SOLEN_VERSION,
        "name": opts.name_zh,
        "name_i18n": {"zh-Hant": opts.name_zh_hant, "en": opts.name_en},
        "version": "0.1.0",
        "description": f"从 {host} 浏览与解析公开资源",
        "description_i18n": {
            "zh-Hant": f"從 {host} 瀏覽與解析公開資源",
            "en": f"Browse and resolve public resources from {host}",
        },
        "author": opts.author,
        "entry": "main.py",
        "ops": ops,
        "runtimes": ["python"],
        "permissions": [],
        "ui": {
            "version": 2,
            "entries": [
                {
                    "key": "catalog",
                    "op": "browse",
                    "label": f"浏览 {opts.name_zh}",
                    "label_i18n": {
                        "zh-Hant": f"瀏覽 {opts.name_zh_hant}",
                        "en": f"Browse {opts.name_en}",
                    },
                }
            ],
        },
        "claims": [
            {
                "hosts": [host, f"*.{host}"],
                "pattern": f"^https?://(?:[a-z0-9-]+\\.)*{re.escape(host)}/item/[^/?#]+",
            }
        ],
    }
    if opts.with_login:
        ops.extend(["login", "logout"])
        manifest["session"] = {"mode": "multiplex", "scope": "account"}

    (plugin_dir / "plugin.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (plugin_dir / "main.py").write_text(
        _render_main_py(opts.plugin_id, host, with_login=opts.with_login),
        encoding="utf-8",
    )
    claims_tests = [
        {"url": f"https://{host}/item/demo-001", "expect": "claim"},
        {"url": f"https://www.{host}/item/demo-002", "expect": "claim"},
        {"url": f"https://{host}/about", "expect": "none"},
        {"url": "https://unrelated.example.invalid/item/demo-001", "expect": "none"},
    ]
    (plugin_dir / "claims.tests.json").write_text(
        json.dumps(claims_tests, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (plugin_dir / "README.md").write_text(
        textwrap.dedent(
            f"""\
            # {opts.name_zh}（`{opts.plugin_id}`）

            从 `{host}` 浏览目录并解析公开下载链接的 Solen 官方协议第 2 版插件。

            ## 支持的链接格式

            - `https://{host}/item/<id>`

            ## 权限说明

            - 默认零特殊权限，全程运行在系统沙盒隔离环境中。
            """
        ),
        encoding="utf-8",
    )
    (plugin_dir / "CHANGELOG.md").write_text(
        "## [0.1.0]\n- 初始版本：支持声明式 `ui.version = 2` 目录浏览与链接解析\n",
        encoding="utf-8",
    )
    return plugin_dir


def _scaffold_quickjs_plugin(opts: ScaffoldOptions, plugin_dir: Path, host: str) -> Path:
    """通过 `@solen/plugin-sdk` 生成协议第 3 版 QuickJS-NG TypeScript 插件模板并打包 `main.js`。"""
    repo_root = Path(__file__).resolve().parent.parent
    cli_script = repo_root / "packages/plugin-sdk/bin/solen-plugin-build.mjs"
    dist_cli = repo_root / "packages/plugin-sdk/dist/cli.js"
    node_bin = shutil.which("node")
    if cli_script.is_file() and dist_cli.is_file() and node_bin is not None:
        completed = subprocess.run(
            [
                node_bin,
                str(cli_script),
                "init",
                opts.plugin_id,
                "--dir",
                str(opts.target_dir),
                "--host",
                host,
                "--name",
                opts.name_zh,
                "--name-zh-hant",
                opts.name_zh_hant,
                "--name-en",
                opts.name_en,
                "--author",
                opts.author,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip()
            msg = f"初始化 TypeScript 插件模板失败：{detail}"
            raise DevToolsError(msg)
        return plugin_dir

    msg = "未找到已编译的 @solen/plugin-sdk CLI，请先在 packages/plugin-sdk 下运行 npm run build"
    raise DevToolsError(msg)


def _render_main_py(plugin_id: str, host: str, *, with_login: bool) -> str:
    login_block = ""
    if with_login:
        login_block = textwrap.dedent(
            """

            @plugin.on("login")
            def login(_ctx: Context, req: Mapping[str, object]) -> Mapping[str, object]:
                \"\"\"演示原生声明式令牌登录（不落盘明文至日志）。\"\"\"
                event = str(req.get("event") or "")
                if event == "cancel":
                    return {"cancelled": True}
                if event == "open":
                    return {
                        "view": {
                            "rev": 1,
                            "title": "登录账号",
                            "title_i18n": {"zh-Hant": "登入帳號", "en": "Sign in"},
                            "blocks": [
                                {
                                    "type": "form",
                                    "fields": [
                                        {
                                            "type": "password",
                                            "key": "token",
                                            "label": "访问令牌",
                                            "label_i18n": {"zh-Hant": "存取權杖", "en": "Access token"},
                                            "required": True,
                                        }
                                    ],
                                }
                            ],
                            "actions": [
                                {
                                    "id": "submit_token",
                                    "label": "登录",
                                    "label_i18n": {"zh-Hant": "登入", "en": "Sign in"},
                                    "send": ["token"],
                                }
                            ],
                        }
                    }
                if event == "submit" and str(req.get("action") or "") == "submit_token":
                    values = as_mapping(req.get("values")) or {}
                    token = str(values.get("token") or "").strip()
                    if not token:
                        fail("other", "访问令牌不能为空")
                    return {"account": {"id": "demo-user", "name": "演示账号", "handle": "@demo"}}
                fail("other", f"不支持的 login 事件：{event}")


            @plugin.on("logout")
            def logout(_ctx: Context, _req: Mapping[str, object]) -> Mapping[str, object]:
                \"\"\"清理账号会话。\"\"\"
                return {}
            """
        )

    return (
        textwrap.dedent(
            f'''\
        """{plugin_id} 插件入口（协议第 2 版 + `ui.version = 2`）。"""

        from __future__ import annotations

        import urllib.parse
        from pathlib import Path
        from typing import TYPE_CHECKING

        from solen_plugin import Context, Plugin, as_list, as_mapping, fail

        if TYPE_CHECKING:
            from collections.abc import Mapping

        HOST = {host!r}
        SAMPLE_ITEMS: tuple[dict[str, str], ...] = (
            {{"id": "demo-001", "title": "示例文件 A", "detail": "12.5 MB"}},
            {{"id": "demo-002", "title": "示例文件 B", "detail": "24.0 MB"}},
        )

        plugin = Plugin.from_manifest(Path(__file__).with_name("plugin.json"))


        @plugin.on_hello
        def hello(_ctx: Context) -> str | None:
            """启动自检。"""
            return None


        @plugin.on("resolve")
        def resolve(ctx: Context, req: Mapping[str, object]) -> Mapping[str, object]:
            """解析单条目标站点链接。"""
            url = str(req.get("url") or "")
            parsed = urllib.parse.urlsplit(url)
            parts = [seg for seg in parsed.path.split("/") if seg]
            min_parts = 2
            if len(parts) < min_parts or parts[0] != "item":
                fail("unsupported", f"不支持的链接路径：{{parsed.path}}")
            item_id = parts[1]
            ctx.stage("resolving")
            return {{
                "media": {{
                    "id": item_id,
                    "title": f"示例资源 {{item_id}}",
                    "page_url": url,
                    "formats": [
                        {{
                            "id": "source",
                            "url": f"https://{{HOST}}/download/{{item_id}}.bin",
                            "protocol": "http",
                            "ext": "bin",
                            "download": "auto",
                        }}
                    ],
                }}
            }}


        def _build_browse_view(rev: int, category: str) -> dict[str, object]:
            return {{
                "view": {{
                    "rev": rev,
                    "title": "浏览资源目录",
                    "title_i18n": {{"zh-Hant": "瀏覽資源目錄", "en": "Browse catalog"}},
                    "blocks": [
                        {{
                            "type": "navigation",
                            "key": "category",
                            "label": "分类",
                            "label_i18n": {{"zh-Hant": "分類", "en": "Category"}},
                            "action": "switch_category",
                            "value": category,
                            "items": [
                                {{
                                    "id": "featured",
                                    "title": "精选",
                                    "title_i18n": {{"zh-Hant": "精選", "en": "Featured"}},
                                }},
                                {{
                                    "id": "recent",
                                    "title": "最新",
                                    "title_i18n": {{"zh-Hant": "最新", "en": "Recent"}},
                                }},
                            ],
                        }},
                        {{
                            "type": "multi_list",
                            "key": "selected",
                            "label": "候选文件",
                            "label_i18n": {{"zh-Hant": "候選檔案", "en": "Files"}},
                            "items": list(SAMPLE_ITEMS),
                            "value": ["demo-001"],
                        }},
                    ],
                    "actions": [
                        {{
                            "id": "import_selected",
                            "label": "导入所选条目",
                            "label_i18n": {{"zh-Hant": "匯入所選項目", "en": "Import selected"}},
                            "send": ["selected"],
                        }}
                    ],
                }}
            }}


        @plugin.on("browse")
        def browse(_ctx: Context, req: Mapping[str, object]) -> Mapping[str, object]:
            """声明式 `ui.version = 2` 浏览交互入口。"""
            event = str(req.get("event") or "")
            if event == "cancel":
                return {{"cancelled": True}}
            if event == "open":
                return _build_browse_view(1, "featured")
            if event == "submit":
                action = str(req.get("action") or "")
                rev = int(req.get("rev") or 1) if isinstance(req.get("rev"), int) else 1
                values = as_mapping(req.get("values")) or {{}}
                if action == "switch_category":
                    category = str(values.get("category") or "featured")
                    return _build_browse_view(rev + 1, category)
                if action == "import_selected":
                    selected = [str(x) for x in as_list(values.get("selected")) if isinstance(x, str)]
                    if not selected:
                        fail("other", "请至少选择一条资源")
                    return {{
                        "entries": [
                            {{
                                "id": item_id,
                                "title": f"示例资源 {{item_id}}",
                                "url": f"https://{{HOST}}/item/{{item_id}}",
                            }}
                            for item_id in selected
                        ]
                    }}
            fail("other", f"不支持的 browse 事件：{{event}}")
        '''
        )
        + login_block
        + '\n\nif __name__ == "__main__":\n    plugin.run()\n'
    )


# --- 隔离目录本地运行与不中断在途下载的热重载监控器 ---


def compute_plugin_fingerprint(plugin_dir: Path) -> str:
    """计算插件源码目录（排除缓存与隐藏文件）的确定性内容指纹，用于触发热重载。"""
    hasher = hashlib.sha256()
    for path in sorted(plugin_dir.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(plugin_dir).parts
        if any(part.startswith(".") or part == "__pycache__" for part in rel):
            continue
        if path.suffix in (".pyc", ".pyo"):
            continue
        hasher.update("/".join(rel).encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(path.read_bytes())
        hasher.update(b"\x00")
    return hasher.hexdigest()


def resolve_sdk_dir(explicit_sdk: Path | None = None) -> Path:
    """查找包含 `solen_plugin.py` 的目录（支持显式指定、`build/sdk` 或 `SOLEN_CORE_DIR`）。"""
    if explicit_sdk is not None:
        sdk_dir = explicit_sdk.parent if explicit_sdk.is_file() else explicit_sdk
        if (sdk_dir / "solen_plugin.py").is_file():
            return sdk_dir.resolve()
        msg = f"指定路径缺少 solen_plugin.py：{explicit_sdk}"
        raise DevToolsError(msg)

    repo_root = Path(__file__).resolve().parent.parent
    candidates = [repo_root / "build/sdk"]
    env_core = os.environ.get("SOLEN_CORE_DIR")
    if env_core:
        candidates.append(Path(env_core) / "crates/plugin/src")
    candidates.extend(
        [
            repo_root.parent / "solen/crates/plugin/src",
            repo_root.parent / "hs-dlx/crates/plugin/src",
        ]
    )
    for cand in candidates:
        if (cand / "solen_plugin.py").is_file():
            return cand.resolve()
    msg = "找不到 solen_plugin.py，请先运行 bash scripts/check.sh 或通过 --sdk / SOLEN_CORE_DIR 指定路径"
    raise DevToolsError(msg)


class IsolatedPluginProcess:
    """在完全隔离临时目录中运行的单代插件子进程，自动对收发日志执行敏感脱敏。"""

    def __init__(
        self,
        plugin_dir: Path,
        *,
        sdk_dir: Path,
        generation: int,
        python_bin: Path | None = None,
    ) -> None:
        """初始化隔离插件进程上下文。"""
        self.plugin_dir = plugin_dir.resolve()
        self.sdk_dir = sdk_dir.resolve()
        self.generation = generation
        self.python_bin = (python_bin or Path(sys.executable)).resolve()
        self._tmp = tempfile.TemporaryDirectory(prefix=f"solen-dev-gen{generation}-")
        root = Path(self._tmp.name)
        self.data_dir = root / "data"
        self.cache_dir = root / "cache"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._next_id = 1
        self._proc: subprocess.Popen[str] | None = None
        self._qjs_session: QjsPluginSession | None = None
        self._stderr_chunks: list[str] = []
        self._stderr_bytes = 0
        self._stderr_thread: threading.Thread | None = None
        self.hello_ack: dict[str, object] = {}
        self.redacted_logs: list[str] = []
        self.active_downloads = 0
        self.draining = False

    def _drain_stderr(self, pipe: io.TextIOBase) -> None:
        while True:
            chunk = pipe.read(1024)
            if not chunk:
                break
            if self._stderr_bytes < MAX_STDERR_BYTES:
                remain = MAX_STDERR_BYTES - self._stderr_bytes
                piece = chunk[:remain]
                self._stderr_chunks.append(piece)
                self._stderr_bytes += len(piece)

    def _resolve_entry_path(self, manifest: Mapping[str, object]) -> Path:
        entry_path = (self.plugin_dir / str(manifest["entry"])).resolve()
        if not entry_path.is_relative_to(self.plugin_dir) or not entry_path.is_file():
            msg = f"插件入口文件路径非法或不存在：{entry_path}"
            raise DevToolsError(msg)
        return entry_path

    def start(self) -> dict[str, object]:
        """拉起隔离插件子进程并完成协议 `hello` 握手。"""
        try:
            manifest = load_manifest(self.plugin_dir)
            protocol, _, ui_version, _ = validate_manifest_compat(manifest)
            if is_quickjs_only_manifest(manifest):
                return self._start_quickjs(manifest)
            entry_path = self._resolve_entry_path(manifest)

            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(self.data_dir.parent),
                "PYTHONNOUSERSITE": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": os.pathsep.join([str(self.sdk_dir), str(self.plugin_dir)]),
            }
            self._proc = subprocess.Popen(
                [str(self.python_bin), "-X", "utf8", str(entry_path), "serve"],
                cwd=self.plugin_dir,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                start_new_session=True,
            )
            if self._proc.stderr is not None:
                self._stderr_thread = threading.Thread(
                    target=self._drain_stderr,
                    args=(self._proc.stderr,),
                    daemon=True,
                )
                self._stderr_thread.start()
            hello_req: dict[str, object] = {
                "id": 0,
                "op": "hello",
                "protocol": protocol,
                "data_dir": str(self.data_dir),
                "cache_dir": str(self.cache_dir),
            }
            return self._finish_start(hello_req, manifest=manifest, protocol=protocol, ui_version=ui_version)
        except Exception:
            self.stop()
            raise

    def _finish_start(
        self,
        hello_req: dict[str, object],
        *,
        manifest: Mapping[str, object],
        protocol: int,
        ui_version: int | None,
    ) -> dict[str, object]:
        if protocol >= PROTOCOL_V2:
            hello_req["ui_versions"] = [1, 2]
            session_cfg = as_dict(manifest.get("session")) or {}
            mode = str(session_cfg.get("mode") or "stateless")
            hello_req["session"] = {"mode": mode, "role": "default"}
        resp = self._send_raw(hello_req)
        ok_body = as_dict(resp.get("ok"))
        if ok_body is None:
            msg = f"插件 hello 握手失败：{redact_log_text(json.dumps(resp, ensure_ascii=False))}"
            raise DevToolsError(msg)
        if ok_body.get("id") != manifest.get("id") or ok_body.get("version") != manifest.get("version"):
            msg = (
                f"hello 响应 id/version ({ok_body.get('id')!r}, {ok_body.get('version')!r}) "
                f"与清单 ({manifest.get('id')!r}, {manifest.get('version')!r}) 不一致"
            )
            raise DevToolsError(msg)
        ack_ops = {str(x) for x in as_list(ok_body.get("ops")) if isinstance(x, str)}
        manifest_ops = {str(x) for x in as_list(manifest.get("ops")) if isinstance(x, str)}
        if not manifest_ops.issubset(ack_ops):
            msg = f"hello 响应 ops 未覆盖清单声明：{sorted(manifest_ops - ack_ops)}"
            raise DevToolsError(msg)
        if ui_version is not None and ok_body.get("ui_version") != ui_version:
            msg = f"hello 返回的 ui_version={ok_body.get('ui_version')!r} 与清单 {ui_version!r} 不一致"
            raise DevToolsError(msg)
        self.hello_ack = ok_body
        return ok_body

    def _start_quickjs(self, manifest: Mapping[str, object]) -> dict[str, object]:
        qjs_bin = find_quickjs_binary()
        if qjs_bin is None:
            msg = "未找到 QuickJS-NG 可执行文件，请设置 SOLEN_QJS_BIN 或 SOLEN_CORE_DIR"
            raise DevToolsError(msg)
        network = [str(h) for h in as_list(manifest.get("network")) if isinstance(h, str)]
        session = QjsPluginSession(
            self.plugin_dir,
            qjs_bin=qjs_bin,
            entry_rel=str(manifest["entry"]),
            network_allowlist=network,
        )
        self._qjs_session = session
        try:
            session.start()
            hello_res = session.hello()
        except QjsCheckError as err:
            raise DevToolsError(str(err)) from err
        self._record_log("tx", {"id": 0, "op": "hello", "protocol": 3})
        if hello_res.ok is None:
            msg = f"QuickJS 插件 hello 握手失败：{redact_log_text(json.dumps(hello_res.error, ensure_ascii=False))}"
            raise DevToolsError(msg)
        self._record_log("rx", {"id": 0, "ok": hello_res.ok})
        self.hello_ack = hello_res.ok
        return hello_res.ok

    def request(self, payload: Mapping[str, object]) -> dict[str, object]:
        """发送单条业务协议请求并返回终态响应（自动记录脱敏日志）。"""
        if self._qjs_session is not None:
            req = dict(payload)
            req_id = self._next_id
            self._next_id += 1
            self._record_log("tx", {**req, "id": req_id})
            try:
                res = self._qjs_session.request(req, req_id=req_id)
            except QjsCheckError as err:
                raise DevToolsError(str(err)) from err
            wire: dict[str, object] = {"id": res.req_id}
            if res.ok is not None:
                wire["ok"] = res.ok
            if res.error is not None:
                wire["error"] = res.error
            self._record_log("rx", wire)
            return wire
        req = dict(payload)
        req["id"] = self._next_id
        self._next_id += 1
        return self._send_raw(req)

    def _send_raw(self, req: Mapping[str, object]) -> dict[str, object]:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.stdout is None:
            msg = "插件子进程尚未启动或已关闭"
            raise DevToolsError(msg)
        is_login = req.get("op") == "login"
        self._record_log("tx", req)
        line = json.dumps(req, ensure_ascii=True, separators=(",", ":")) + "\n"
        proc.stdin.write(line)
        proc.stdin.flush()

        while True:
            raw_line = proc.stdout.readline()
            if not raw_line:
                if is_login:
                    msg = f"login 会话子进程异常退出（退出码 {proc.poll()}），已按安全策略隐藏 stderr"
                    raise DevToolsError(msg)
                if self._stderr_thread is not None:
                    self._stderr_thread.join(timeout=1.0)
                stderr_out = "".join(self._stderr_chunks).strip()
                msg = f"插件子进程意外退出（退出码 {proc.poll()}）：{redact_log_text(stderr_out)}"
                raise DevToolsError(msg)
            msg_obj = as_dict(json.loads(raw_line))
            if msg_obj is None:
                msg = "插件输出了非 JSON 对象消息"
                raise DevToolsError(msg)
            self._record_log("rx", msg_obj)
            if "ok" in msg_obj or "error" in msg_obj:
                return msg_obj

    def _record_log(self, direction: str, message: Mapping[str, object]) -> None:
        safe = redact_payload(dict(message))
        serialized = redact_log_text(json.dumps(safe, ensure_ascii=False))
        self.redacted_logs.append(f"[gen={self.generation} {direction}] {serialized}")

    def _terminate_proc(self, proc: subprocess.Popen[str]) -> None:
        if proc.poll() is not None:
            return
        if proc.stdin is not None:
            try:
                shutdown_msg = json.dumps({"id": self._next_id, "op": "shutdown"}) + "\n"
                proc.stdin.write(shutdown_msg)
                proc.stdin.flush()
                proc.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                self._kill_process_group(proc)
        else:
            self._kill_process_group(proc)

    @staticmethod
    def _kill_process_group(proc: subprocess.Popen[str]) -> None:
        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                proc.kill()
        else:
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=3)

    def stop(self) -> None:
        """优雅发送 `shutdown` 并在超时后终止进程组、关闭全部管道并清理隔离临时目录。"""
        qjs_session = self._qjs_session
        self._qjs_session = None
        if qjs_session is not None:
            qjs_session.shutdown_and_close()
        proc = self._proc
        self._proc = None
        try:
            if proc is not None:
                try:
                    self._terminate_proc(proc)
                finally:
                    if self._stderr_thread is not None:
                        self._stderr_thread.join(timeout=1.0)
                        self._stderr_thread = None
                    for pipe in (proc.stdin, proc.stdout, proc.stderr):
                        if pipe is not None:
                            with contextlib.suppress(OSError):
                                pipe.close()
        finally:
            self._tmp.cleanup()


class HotReloadSupervisor:
    """支持在途下载零中断的插件本地热重载管理器。"""

    def __init__(self, plugin_dir: Path, *, sdk_dir: Path, python_bin: Path | None = None) -> None:
        """初始化插件热重载监控器。"""
        self.plugin_dir = plugin_dir.resolve()
        self.sdk_dir = sdk_dir.resolve()
        self.python_bin = python_bin
        self._generation = 0
        self._fingerprint = ""
        self._failed_fingerprint: str | None = None
        self.active: IsolatedPluginProcess | None = None
        self.draining: list[IsolatedPluginProcess] = []
        self.events: list[str] = []

    def start(self) -> IsolatedPluginProcess:
        """启动初始隔离代际。"""
        self._fingerprint = compute_plugin_fingerprint(self.plugin_dir)
        self._generation = 1
        proc = IsolatedPluginProcess(
            self.plugin_dir,
            sdk_dir=self.sdk_dir,
            generation=self._generation,
            python_bin=self.python_bin,
        )
        proc.start()
        self.active = proc
        self.events.append(f"已启动 gen={proc.generation} (version={proc.hello_ack.get('version')})")
        return proc

    def begin_download(self) -> IsolatedPluginProcess:
        """登记一条正在当前活跃代际上执行的在途下载任务，返回该代际句柄。"""
        if self.active is None:
            msg = "热重载监控器尚未启动"
            raise DevToolsError(msg)
        self.active.active_downloads += 1
        return self.active

    def finish_download(self, proc: IsolatedPluginProcess) -> None:
        """结束指定代际上的一条在途下载；若该代际已处于 draining 且无剩余在途任务则立即回收。"""
        proc.active_downloads = max(0, proc.active_downloads - 1)
        self._reap_drained()

    def poll_reload(self) -> bool:
        """检测源码变化并尝试热重载：成功切换新代（保留在途旧代直到排干），失败保留旧代且不重复空转。"""
        current_fp = compute_plugin_fingerprint(self.plugin_dir)
        if current_fp in (self._fingerprint, self._failed_fingerprint):
            self._reap_drained()
            return False

        next_gen = self._generation + 1
        candidate = IsolatedPluginProcess(
            self.plugin_dir,
            sdk_dir=self.sdk_dir,
            generation=next_gen,
            python_bin=self.python_bin,
        )
        try:
            candidate.start()
        except (RegistryError, OSError, json.JSONDecodeError) as err:
            candidate.stop()
            self._failed_fingerprint = current_fp
            self.events.append(f"热重载 gen={next_gen} 失败，保留当前健康代：{redact_log_text(str(err))}")
            return False

        old = self.active
        self.active = candidate
        self._generation = next_gen
        self._fingerprint = current_fp
        self._failed_fingerprint = None
        if old is not None:
            old.draining = True
            if old.active_downloads > 0:
                self.draining.append(old)
                self.events.append(
                    f"热重载至 gen={next_gen}；旧代 gen={old.generation} 尚有 "
                    f"{old.active_downloads} 条在途下载，继续运行直至完成"
                )
            else:
                old.stop()
                self.events.append(f"热重载至 gen={next_gen}；旧代 gen={old.generation} 已无在途任务并优雅回收")
        self._reap_drained()
        return True

    def _reap_drained(self) -> None:
        still_running: list[IsolatedPluginProcess] = []
        for proc in self.draining:
            if proc.active_downloads == 0:
                proc.stop()
                self.events.append(f"旧代 gen={proc.generation} 全部在途下载已完成，已优雅关闭回收")
            else:
                still_running.append(proc)
        self.draining = still_running

    def shutdown_all(self) -> None:
        """关闭当前活跃代与所有排干中的旧代。"""
        if self.active is not None:
            self.active.stop()
            self.active = None
        for proc in self.draining:
            proc.stop()
        self.draining.clear()


# --- 打包、本地隔离安装、升级与一键回退 ---


@dataclass(frozen=True)
class LocalInstallRecord:
    """本地隔离安装目录的当前版本与回退快照元数据。"""

    plugin_id: str
    version: str
    sha256: str
    install_dir: Path
    previous_version: str | None


def pack_plugin_local(plugin_dir: Path, out_dir: Path, *, channel: str = "stable") -> tuple[Path, str]:
    """执行源码树安全校验、兼容校验、认领测试核对并产出确定性 `.zip` 包。"""
    manifest = validate_plugin_source_tree(plugin_dir)
    validate_manifest_compat(manifest)
    plugin_id = str(manifest["id"])
    version = str(manifest["version"])

    first = build_deterministic_zip_bytes(plugin_dir, channel)
    second = build_deterministic_zip_bytes(plugin_dir, channel)
    if first != second:
        msg = f"插件 {plugin_id} 连续两次打包字节不一致"
        raise DevToolsError(msg)

    digest = hashlib.sha256(first).hexdigest()
    out_dir.mkdir(parents=True, exist_ok=True)
    zip_path = out_dir / f"{plugin_id}-{channel}-{version}.zip"
    zip_path.write_bytes(first)
    return zip_path, digest


def _validate_plugin_id_path(install_root: Path, plugin_id: str) -> Path:
    if not PLUGIN_ID_RE.match(plugin_id):
        msg = f"非法的插件编号：{plugin_id!r}"
        raise DevToolsError(msg)
    root_resolved = install_root.resolve()
    plugin_root = (root_resolved / plugin_id).resolve()
    if not plugin_root.is_relative_to(root_resolved) or plugin_root == root_resolved:
        msg = f"插件目录越出隔离根目录：{plugin_id!r}"
        raise DevToolsError(msg)
    return plugin_root


def _extract_zip_safely(zip_bytes: bytes, dest_dir: Path) -> dict[str, object]:
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r") as zf:
        for member in zf.infolist():
            mode = member.external_attr >> 16
            if stat.S_ISLNK(mode):
                msg = f"插件包禁止包含符号链接条目：{member.filename!r}"
                raise DevToolsError(msg)
            name = member.filename
            if member.is_dir():
                clean = name.rstrip("/")
                parts = clean.split("/") if clean else []
                if not parts:
                    continue
            else:
                parts = name.split("/")
            if name.startswith("/") or "\\" in name or any(seg in ("", ".", "..") or ":" in seg for seg in parts):
                msg = f"插件包包含非法路径条目：{name!r}"
                raise DevToolsError(msg)
            target = dest_dir.joinpath(*parts).resolve()
            if not target.is_relative_to(dest_resolved) or target == dest_resolved:
                msg = f"插件包条目越出解压目录：{name!r}"
                raise DevToolsError(msg)
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(member))
    assert_no_binaries_or_symlinks(dest_dir)
    return load_manifest(dest_dir)


def install_or_upgrade_local(zip_path: Path, install_root: Path) -> LocalInstallRecord:
    """将 `.zip` 插件包安装或升级至隔离根目录，并在升级时自动保存上一版本快照以供回退。"""
    if not zip_path.is_file():
        msg = f"插件包不存在：{zip_path}"
        raise DevToolsError(msg)
    zip_bytes = zip_path.read_bytes()
    digest = hashlib.sha256(zip_bytes).hexdigest()

    staging = install_root / ".staging"
    try:
        manifest = _extract_zip_safely(zip_bytes, staging)
        validate_manifest_compat(manifest)
        plugin_id = str(manifest.get("id") or "")
        version = str(manifest.get("version") or "")
        plugin_root = _validate_plugin_id_path(install_root, plugin_id)

        current_dir = plugin_root / "current"
        backup_dir = plugin_root / "previous"
        state_file = plugin_root / "state.json"

        previous_version: str | None = None
        moved_current = False
        plugin_root.mkdir(parents=True, exist_ok=True)
        try:
            if current_dir.is_dir():
                old_manifest = load_manifest(current_dir)
                previous_version = str(old_manifest.get("version") or "")
                prev_meta_text = (
                    state_file.read_text(encoding="utf-8")
                    if state_file.is_file()
                    else json.dumps({"version": previous_version})
                )
                if backup_dir.exists():
                    shutil.rmtree(backup_dir)
                current_dir.rename(backup_dir)
                moved_current = True
                (plugin_root / "previous.meta.json").write_text(prev_meta_text, encoding="utf-8")

            staging.rename(current_dir)
        except Exception:
            if moved_current and backup_dir.is_dir() and not current_dir.exists():
                backup_dir.rename(current_dir)
            raise

        state_payload = {
            "plugin_id": plugin_id,
            "version": version,
            "sha256": digest,
            "previous_version": previous_version,
        }
        state_file.write_text(json.dumps(state_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return LocalInstallRecord(
            plugin_id=plugin_id,
            version=version,
            sha256=digest,
            install_dir=current_dir,
            previous_version=previous_version,
        )
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def rollback_local_install(install_root: Path, plugin_id: str) -> LocalInstallRecord:
    """将隔离安装目录中的插件原子回退至升级前保留的上一版本快照。"""
    plugin_root = _validate_plugin_id_path(install_root, plugin_id)
    current_dir = plugin_root / "current"
    backup_dir = plugin_root / "previous"
    prev_meta_path = plugin_root / "previous.meta.json"
    if not backup_dir.is_dir():
        msg = f"插件 {plugin_id} 没有可回退的上一版本快照"
        raise DevToolsError(msg)

    # 先校验快照清单合法，防止切入损坏快照
    restored_manifest = load_manifest(backup_dir)
    validate_manifest_compat(restored_manifest)
    restored_ver = str(restored_manifest["version"])

    rolled_back_dir = plugin_root / ".rolled_back"
    if rolled_back_dir.exists():
        shutil.rmtree(rolled_back_dir)
    moved_current = False
    try:
        if current_dir.is_dir():
            current_dir.rename(rolled_back_dir)
            moved_current = True
        backup_dir.rename(current_dir)
    except Exception:
        if moved_current and rolled_back_dir.is_dir() and not current_dir.exists():
            rolled_back_dir.rename(current_dir)
        raise
    shutil.rmtree(rolled_back_dir, ignore_errors=True)

    prev_meta = as_dict(json.loads(prev_meta_path.read_text(encoding="utf-8"))) if prev_meta_path.is_file() else {}
    restored_sha = str((prev_meta or {}).get("sha256") or "")
    prev_meta_path.unlink(missing_ok=True)

    state_payload = {
        "plugin_id": plugin_id,
        "version": restored_ver,
        "sha256": restored_sha,
        "previous_version": None,
    }
    (plugin_root / "state.json").write_text(
        json.dumps(state_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return LocalInstallRecord(
        plugin_id=plugin_id,
        version=restored_ver,
        sha256=restored_sha,
        install_dir=current_dir,
        previous_version=None,
    )


def preview_plugin_ui(
    plugin_dir: Path,
    *,
    sdk_dir: Path,
    entry_key: str | None = None,
    locale: str = "zh-Hans",
    html_out: Path | None = None,
) -> tuple[UiValidationReport, str]:
    """在隔离目录启动本地插件，调用 `browse open` 获取首屏视图、执行严格校验并渲染预览。"""
    if locale not in SUPPORTED_LOCALES:
        msg = f"不支持的预览语言：{locale!r}（可选：{', '.join(SUPPORTED_LOCALES)}）"
        raise DevToolsError(msg)
    manifest = load_manifest(plugin_dir)
    _, _, ui_version, _ = validate_manifest_compat(manifest)
    if ui_version is None:
        msg = "该插件未声明 ui.version，无法预览声明式界面"
        raise DevToolsError(msg)
    ui_obj = as_dict(manifest.get("ui")) or {}
    entries = [as_dict(e) for e in as_list(ui_obj.get("entries"))]
    chosen_key = entry_key or str((entries[0] or {}).get("key") or "")
    if not chosen_key:
        msg = "清单 ui.entries 为空，无法确定 browse 入口"
        raise DevToolsError(msg)

    proc = IsolatedPluginProcess(plugin_dir, sdk_dir=sdk_dir, generation=1)
    try:
        proc.start()
        resp = proc.request({"op": "browse", "flow": "preview1", "event": "open", "entry": chosen_key, "proxy": ""})
    finally:
        proc.stop()

    ok_body = as_dict(resp.get("ok"))
    view_obj = as_dict((ok_body or {}).get("view"))
    if view_obj is None:
        msg = f"browse open 未返回合法 view：{redact_log_text(json.dumps(resp, ensure_ascii=False))}"
        raise DevToolsError(msg)

    report = validate_ui_view(view_obj, op="browse", ui_version=ui_version)
    terminal_text = render_view_terminal(view_obj, locale=locale)
    if html_out is not None:
        html_out.parent.mkdir(parents=True, exist_ok=True)
        html_out.write_text(
            render_view_html(view_obj, plugin_id=str(manifest["id"]), op="browse", locale=locale),
            encoding="utf-8",
        )
    return report, terminal_text


# --- CLI 子命令实现 ---


def _cmd_init(args: argparse.Namespace) -> int:
    plugin_id = str(args.id)
    name_zh = args.name or plugin_id
    created = scaffold_plugin(
        ScaffoldOptions(
            plugin_id=plugin_id,
            target_dir=Path(args.dir).resolve(),
            name_zh=name_zh,
            name_zh_hant=args.name_zh_hant or name_zh,
            name_en=args.name_en or plugin_id.replace("-", " ").title(),
            host=args.host,
            author=args.author,
            with_login=bool(args.with_login),
            runtime=str(args.runtime),
        )
    )
    sys.stdout.write(f"已初始化插件脚手架：{created}\n")
    return 0


def _cmd_preview(args: argparse.Namespace) -> int:
    if args.view_json:
        raw = as_dict(json.loads(Path(args.view_json).read_text(encoding="utf-8")))
        if raw is None:
            msg = "视图 JSON 文件顶层须为对象"
            raise DevToolsError(msg)
        view_obj = as_dict(raw.get("view")) if "view" in raw else raw
        if view_obj is None:
            msg = "视图 JSON 缺少 view 对象"
            raise DevToolsError(msg)
        report = validate_ui_view(view_obj, op=args.op, ui_version=args.ui_version)
        sys.stdout.write(render_view_terminal(view_obj, locale=args.locale))
        if args.html_out:
            out_path = Path(args.html_out).resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                render_view_html(view_obj, plugin_id="static-preview", op=args.op, locale=args.locale),
                encoding="utf-8",
            )
        sys.stdout.write(
            f"[校验通过] ui.version={report.ui_version} blocks={report.block_count} size={report.json_bytes}B\n"
        )
        return 0

    plugin_dir = Path(args.plugin_dir).resolve()
    sdk_dir = resolve_sdk_dir(Path(args.sdk) if args.sdk else None)
    report, text = preview_plugin_ui(
        plugin_dir,
        sdk_dir=sdk_dir,
        entry_key=args.entry,
        locale=args.locale,
        html_out=Path(args.html_out).resolve() if args.html_out else None,
    )
    sys.stdout.write(text)
    sys.stdout.write(
        f"[校验通过] ui.version={report.ui_version} blocks={report.block_count} size={report.json_bytes}B\n"
    )
    return 0


def _cmd_pack(args: argparse.Namespace) -> int:
    plugin_dir = Path(args.plugin_dir).resolve()
    out_dir = Path(args.out_dir).resolve()
    zip_path, digest = pack_plugin_local(plugin_dir, out_dir, channel=args.channel)
    sys.stdout.write(f"[打包通过] {zip_path} (sha256={digest})\n")
    return 0


def _cmd_dev(args: argparse.Namespace) -> int:
    plugin_dir = Path(args.plugin_dir).resolve()
    sdk_dir = resolve_sdk_dir(Path(args.sdk) if args.sdk else None)
    sup = HotReloadSupervisor(plugin_dir, sdk_dir=sdk_dir)
    try:
        proc = sup.start()
        sys.stdout.write(f"[就绪] {sup.events[-1]}\n")
        if args.once:
            for line in proc.redacted_logs:
                sys.stdout.write(line + "\n")
            return 0
        sys.stdout.write("正在监听源码变化（Ctrl+C 退出，所有日志自动脱敏）...\n")
        while True:
            time.sleep(DEFAULT_POLL_INTERVAL)
            if sup.poll_reload():
                sys.stdout.write(f"[热重载] {sup.events[-1]}\n")
    except KeyboardInterrupt:
        return 0
    finally:
        sup.shutdown_all()


def main(argv: Sequence[str] | None = None) -> int:
    """命令行主入口。"""
    parser = argparse.ArgumentParser(
        prog="plugin_dev.py", description="Solen 插件本地开发、热重载、UI 预览与打包工具链"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="一键初始化符合协议第 2 版 + ui.version=2 的三语插件脚手架")
    p_init.add_argument("id", help="插件编号（小写字母、数字与连字符）")
    p_init.add_argument("--dir", default=".", help="生成父目录（默认当前目录）")
    p_init.add_argument("--host", required=True, help="目标站点域名（如 example.com）")
    p_init.add_argument("--name", default=None, help="简体中文显示名称")
    p_init.add_argument("--name-zh-hant", default=None, help="繁体中文显示名称")
    p_init.add_argument("--name-en", default=None, help="英文显示名称")
    p_init.add_argument("--author", default="solen-community", help="作者标识")
    p_init.add_argument("--with-login", action="store_true", help="同时生成原生 login/logout 账号会话模板")
    p_init.add_argument(
        "--runtime",
        default="python",
        choices=["python", "quickjs"],
        help="插件运行时模板（python 或 quickjs TypeScript SDK）",
    )

    p_prev = sub.add_parser("preview", help="校验并预览插件原生 ui.version=1/2 声明式视图")
    p_prev.add_argument("plugin_dir", nargs="?", default=".", help="本地插件目录")
    p_prev.add_argument("--view-json", default=None, help="直接校验静态视图 JSON 文件（不启动插件）")
    p_prev.add_argument("--op", default="browse", choices=["browse", "login"], help="静态预览时的操作类型")
    p_prev.add_argument("--ui-version", type=int, default=2, choices=[1, 2], help="静态预览时的 ui.version")
    p_prev.add_argument("--entry", default=None, help="指定 browse 入口键")
    p_prev.add_argument("--locale", default="zh-Hans", choices=list(SUPPORTED_LOCALES), help="预览语言")
    p_prev.add_argument("--html-out", default=None, help="可选输出离线静态 HTML 预览路径")
    p_prev.add_argument("--sdk", default=None, help="显式指定 solen_plugin.py 路径")

    p_dev = sub.add_parser("dev", help="在隔离临时目录运行插件并开启热重载与脱敏日志控制台")
    p_dev.add_argument("plugin_dir", help="本地插件目录")
    p_dev.add_argument("--sdk", default=None, help="显式指定 solen_plugin.py 路径")
    p_dev.add_argument("--once", action="store_true", help="完成一次握手与脱敏日志输出后立即退出")

    p_pack = sub.add_parser("pack", help="校验源码树并生成确定性 .zip 插件包")
    p_pack.add_argument("plugin_dir", help="本地插件目录")
    p_pack.add_argument("--out-dir", default="dist/local", help="输出目录")
    p_pack.add_argument("--channel", default="stable", help="打包渠道名")

    parsed = parser.parse_args(list(argv) if argv is not None else None)
    match parsed.command:
        case "init":
            return _cmd_init(parsed)
        case "preview":
            return _cmd_preview(parsed)
        case "dev":
            return _cmd_dev(parsed)
        case "pack":
            return _cmd_pack(parsed)
        case _:
            parser.error(f"未知子命令：{parsed.command}")
            return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RegistryError as err:
        sys.stderr.write(f"错误：{err}\n")
        raise SystemExit(1) from None
