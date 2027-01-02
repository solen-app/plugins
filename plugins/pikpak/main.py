"""Solen 官方 PikPak 云离线连接器（协议第 3 版 `provides.cloud`）。"""

from __future__ import annotations

import collections
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING

import solen_plugin
from pikpak_client import (
    DEFAULT_BACKOFF_SECONDS,
    DeviceLoginSession,
    PikPakAccountSession,
    PikPakEndpoints,
    delete_account_record,
    i18n,
    poll_device_token,
    raise_for_rejection,
    request_device_code,
    save_account_record,
    single_line,
)
from pikpak_http import (
    PikPakTransport,
    StdPikPakTransport,
)
from pikpak_proto import (
    ANDROID_PROFILE,
    PikPakEntry,
    PikPakProfile,
    PikPakRejectionError,
    sanitize_path_segment,
    torrent_base64_to_magnet,
    validate_ed2k_uri,
    validate_magnet_uri,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

PLUGIN_ID = "pikpak"
MANIFEST_PATH = Path(__file__).resolve().parent / "plugin.json"

MIN_QR_EXPIRES_SEC = 5
MAX_QR_EXPIRES_SEC = 600
MIN_QR_POLL_MS = 2000
MAX_NOTE_BYTES = 4096
MAX_SINGLE_LINE_NAME_BYTES = 512
MAX_POLL_MESSAGE_BYTES = 1000
MAX_FOLDER_DEPTH = 32
MAX_CLOUD_FILES = 20000
MAX_CLOUD_PATH_BYTES = 2048
SHUTDOWN_REFRESH_WAIT_SEC = 1.5


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    if isinstance(value, int):
        return value != 0
    return False


def _make_action(action_id: str, label: Mapping[str, str], send: list[str]) -> dict[str, object]:
    return {"id": action_id, "label": label["zh-Hans"], "label_i18n": dict(label), "send": send}


def _make_note(message: Mapping[str, str], *, error: bool = False) -> dict[str, object]:
    block: dict[str, object] = {
        "type": "note",
        "text": message["zh-Hans"][:MAX_NOTE_BYTES],
        "text_i18n": {k: v[:MAX_NOTE_BYTES] for k, v in message.items()},
    }
    if error:
        block["tone"] = "error"
    return block


def _render_device_qr_view(flow: DeviceLoginSession, expires_in: int) -> dict[str, object]:
    clamped_exp = max(MIN_QR_EXPIRES_SEC, min(MAX_QR_EXPIRES_SEC, expires_in))
    poll_ms = max(MIN_QR_POLL_MS, flow.interval_sec * 1000)
    safe_code = single_line(flow.user_code, 64, fallback="—")
    safe_url = single_line(flow.verification_url, 512, fallback="https://mypikpak.com/drive/qr-login")
    note_msg = i18n(
        f"使用手机 PikPak 扫描下方二维码，或在系统浏览器打开 {safe_url} 登录并确认授权（授权码：{safe_code}）。",
        f"使用手機 PikPak 掃描下方 QR 碼，或在系統瀏覽器開啟 {safe_url} 登入並確認授權（授權碼：{safe_code}）。",
        f"Scan the QR code with PikPak, or open {safe_url} in your browser to sign in and confirm (code: {safe_code}).",
    )
    caption = i18n(f"设备授权码：{safe_code}", f"裝置授權碼：{safe_code}", f"Device code: {safe_code}")
    title = i18n("登录 PikPak", "登入 PikPak", "Sign in to PikPak")
    blocks: list[dict[str, object]] = [
        _make_note(note_msg),
        {
            "type": "qr",
            "payload": flow.verification_url,
            "expires_in": clamped_exp,
            "poll_ms": poll_ms,
            "caption": caption["zh-Hans"],
            "caption_i18n": caption,
        },
    ]
    actions = [_make_action("refresh_code", i18n("重新获取授权码", "重新取得授權碼", "Get a new code"), [])]
    return {
        "view": {"rev": flow.rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": actions}
    }


def _render_login_error_view(rev: int, error_msg: Mapping[str, str]) -> dict[str, object]:
    title = i18n("登录 PikPak", "登入 PikPak", "Sign in to PikPak")
    blocks = [_make_note(error_msg, error=True)]
    actions = [_make_action("refresh_code", i18n("重新获取授权码", "重新取得授權碼", "Get a new code"), [])]
    return {"view": {"rev": rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": actions}}


def _file_entry_to_wire(entry: PikPakEntry, rel_path: str) -> dict[str, object]:
    wire: dict[str, object] = {
        "id": entry.entry_id,
        "path": rel_path,
        "size": entry.size,
        "complete": entry.complete,
        "trashed": entry.trashed,
    }
    if entry.gcid is not None:
        wire["checksum"] = {"algorithm": "gcid", "value": entry.gcid}
    return wire


class PikPakCloudService:
    """PikPak 协议第 3 版 `provides.cloud` 云离线与设备授权服务。"""

    def __init__(
        self,
        transport_factory: Callable[[], PikPakTransport] = StdPikPakTransport,
        *,
        endpoints: PikPakEndpoints | None = None,
        profile: PikPakProfile = ANDROID_PROFILE,
        backoff_seconds: tuple[float, ...] = DEFAULT_BACKOFF_SECONDS,
    ) -> None:
        """初始化可注入传输层、端点与退避参数的云离线服务实例。"""
        self._transport_factory = transport_factory
        self._endpoints = endpoints or PikPakEndpoints.official()
        self._profile = profile
        self._backoff_seconds = backoff_seconds
        self._lock = threading.Lock()
        self._login_flows: dict[str, DeviceLoginSession] = {}
        self._sessions_by_dir: dict[str, PikPakAccountSession] = {}

    @staticmethod
    def _effective_proxy(ctx: solen_plugin.Context, req: Mapping[str, object]) -> str:
        raw = req.get("proxy")
        if isinstance(raw, str):
            return raw
        return ctx.proxy

    @staticmethod
    def _requested_account_id(ctx: solen_plugin.Context, req: Mapping[str, object]) -> str | None:
        for raw in (req.get("account_id"), req.get("account"), ctx.account_id):
            if isinstance(raw, str) and raw.strip():
                return raw.strip()
        return None

    def _session_for(self, ctx: solen_plugin.Context) -> PikPakAccountSession:
        key = str(Path(ctx.data_dir).resolve())
        with self._lock:
            sess = self._sessions_by_dir.get(key)
            if sess is None:
                sess = PikPakAccountSession(
                    data_dir=ctx.data_dir,
                    endpoints=self._endpoints,
                    transport_factory=self._transport_factory,
                    profile=self._profile,
                    backoff_seconds=self._backoff_seconds,
                )
                self._sessions_by_dir[key] = sess
            return sess

    # --- login & logout ---

    def handle_login(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """处理协议第 2 版官方设备授权扫码与浏览器确认登录（`open` / `poll` / `submit` / `cancel`）。"""
        flow_id = _as_str(req.get("flow")).strip()
        event = _as_str(req.get("event")).strip()
        if not flow_id:
            solen_plugin.fail("other", "login 请求缺少 flow 标识")
        if event == "cancel":
            with self._lock:
                self._login_flows.pop(flow_id, None)
            return {"cancelled": True}

        proxy = self._effective_proxy(ctx, req)
        if event == "open":
            return self._login_open(ctx, flow_id, proxy)
        if event == "poll":
            return self._login_poll(ctx, req, flow_id, proxy)
        if event == "submit":
            return self._login_submit(ctx, req, flow_id, proxy)
        return solen_plugin.fail("other", f"未知的 login 事件：{event}")

    def _start_into_flow(self, flow: DeviceLoginSession, proxy: str, ctx: solen_plugin.Context) -> dict[str, object]:
        try:
            device_id, grant, qr_url = request_device_code(
                self._transport_factory(),
                self._endpoints,
                profile=self._profile,
                proxy=proxy,
                ctx=ctx,
            )
        except solen_plugin.CancelledError:
            raise
        except solen_plugin.PluginError as err:
            flow.rev += 1
            flow.device_code = ""
            detail_text = single_line(err.detail, 240, fallback="网络请求失败")
            return _render_login_error_view(
                flow.rev,
                i18n(
                    f"获取 PikPak 设备授权码失败（{detail_text}）。若在受限网络环境，请先配置代理后点击下方重试。",
                    f"取得 PikPak 裝置授權碼失敗（{detail_text}）。若在受限網路環境，請先設定代理後點擊下方重試。",
                    f"Could not obtain a PikPak device code ({detail_text}). Check proxy settings and retry.",
                ),
            )

        flow.rev += 1
        flow.device_id = device_id
        flow.device_code = grant.device_code
        flow.user_code = grant.user_code
        flow.verification_url = qr_url
        flow.interval_sec = grant.interval
        flow.expires_at_mono = time.monotonic() + float(grant.expires_in)
        flow.next_poll_mono = 0.0
        return _render_device_qr_view(flow, grant.expires_in)

    def _login_open(self, ctx: solen_plugin.Context, flow_id: str, proxy: str) -> dict[str, object]:
        flow = DeviceLoginSession(rev=0, device_id="", profile=self._profile)
        view = self._start_into_flow(flow, proxy, ctx)
        with self._lock:
            self._login_flows[flow_id] = flow
        return view

    def _get_flow(self, flow_id: str, raw_rev: object) -> DeviceLoginSession:
        with self._lock:
            flow = self._login_flows.get(flow_id)
        if flow is None:
            solen_plugin.fail("other", "登录会话不存在或已关闭")
        if not isinstance(raw_rev, int) or isinstance(raw_rev, bool) or raw_rev != flow.rev:
            solen_plugin.fail("other", "登录步骤版本已过期，请重新打开登录")
        return flow

    def _login_poll(
        self,
        ctx: solen_plugin.Context,
        req: Mapping[str, object],
        flow_id: str,
        proxy: str,
    ) -> dict[str, object]:
        flow = self._get_flow(flow_id, req.get("rev"))
        if not flow.device_code:
            solen_plugin.fail("other", "当前登录视图不在等待扫码轮询状态")

        status, record = poll_device_token(
            flow,
            self._transport_factory(),
            self._endpoints,
            proxy=proxy,
            ctx=ctx,
        )
        if status == "pending":
            return {"pending": True}
        if status == "expired":
            flow.rev += 1
            flow.device_code = ""
            return _render_login_error_view(
                flow.rev,
                i18n(
                    "设备授权码已过期，请点击下方按钮重新获取授权码。",
                    "裝置授權碼已過期，請點擊下方按鈕重新取得授權碼。",
                    "The device code has expired. Click below to request a new code.",
                ),
            )
        if status == "denied":
            flow.rev += 1
            flow.device_code = ""
            return _render_login_error_view(
                flow.rev,
                i18n(
                    "浏览器端已拒绝本次授权请求，如需登录请重新获取授权码。",
                    "瀏覽器端已拒絕本次授權請求，如需登入請重新取得授權碼。",
                    "Authorization was declined in the browser. Request a new code to try again.",
                ),
            )

        if record is None:
            solen_plugin.fail("other", "PikPak 授权成功但未返回有效账号记录")
        save_account_record(ctx.data_dir, record)
        with self._lock:
            self._login_flows.pop(flow_id, None)
        return {"account": record.to_public_account()}

    def _login_submit(
        self,
        ctx: solen_plugin.Context,
        req: Mapping[str, object],
        flow_id: str,
        proxy: str,
    ) -> dict[str, object]:
        flow = self._get_flow(flow_id, req.get("rev"))
        action = _as_str(req.get("action")).strip()
        if action == "refresh_code":
            return self._start_into_flow(flow, proxy, ctx)
        return solen_plugin.fail("other", f"未知的登录操作：{action}")

    def handle_logout(self, ctx: solen_plugin.Context, _req: Mapping[str, object]) -> dict[str, object]:
        """作废当前账号内存会话并删除隔离槽中的本地凭据文件。"""
        key = str(Path(ctx.data_dir).resolve())
        with self._lock:
            sess = self._sessions_by_dir.pop(key, None)
            if sess is not None:
                sess.retire_and_delete()
            else:
                delete_account_record(ctx.data_dir)
        return {}

    def flush_on_shutdown(self) -> None:
        """进程关停钩子：有界等待所有活跃账号会话的在途 `refresh_token` 轮换落盘。"""
        with self._lock:
            sessions = list(self._sessions_by_dir.values())
        if not sessions:
            return
        deadline = time.monotonic() + SHUTDOWN_REFRESH_WAIT_SEC
        for sess in sessions:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sess.wait_inflight_refresh(remaining)

    # --- provides.cloud ---

    def handle_cloud_offload(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """提交 `magnet:`、`ed2k://` 或 `.torrent`（`torrent_base64`）离线任务并返回 `job_id`。"""
        scheme = _as_str(req.get("scheme")).strip().lower()
        raw_uri = _as_str(req.get("uri")).strip()
        raw_torrent_b64 = _as_str(req.get("torrent_base64")).strip()
        hint_name = _as_str(req.get("name")).strip()

        resolved_title = hint_name
        if scheme == "magnet":
            offload_url = validate_magnet_uri(raw_uri)
        elif scheme == "ed2k":
            offload_url = validate_ed2k_uri(raw_uri)
        elif scheme == "torrent":
            if raw_torrent_b64:
                offload_url, parsed_title = torrent_base64_to_magnet(raw_torrent_b64, fallback_name=hint_name)
                if parsed_title:
                    resolved_title = parsed_title
            elif raw_uri.lower().startswith("magnet:"):
                offload_url = validate_magnet_uri(raw_uri)
            else:
                solen_plugin.fail("unsupported", "cloud.offload 提交 torrent 时缺少 torrent_base64 数据")
        else:
            solen_plugin.fail("unsupported", f"PikPak 云离线不支持协议类型：{scheme or 'unknown'}")

        sess = self._session_for(ctx)
        acc_id = self._requested_account_id(ctx, req)
        proxy = self._effective_proxy(ctx, req)
        job = sess.submit_offline(offload_url, expected_account_id=acc_id, proxy=proxy, ctx=ctx)

        out: dict[str, object] = {"job_id": job.job_id}
        chosen_name = job.name or resolved_title
        if chosen_name.strip():
            out["name"] = single_line(chosen_name, MAX_SINGLE_LINE_NAME_BYTES)
        return out

    def handle_cloud_poll(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """查询离线任务阶段、进度百分比、关联根 `file_ref` 与失败原因 `message`。"""
        job_id = _as_str(req.get("job_id")).strip()
        if not job_id:
            solen_plugin.fail("other", "cloud.poll 请求缺少 job_id")

        sess = self._session_for(ctx)
        acc_id = self._requested_account_id(ctx, req)
        proxy = self._effective_proxy(ctx, req)
        job = sess.get_job(job_id, expected_account_id=acc_id, proxy=proxy, ctx=ctx)
        if job is None:
            return {"phase": "missing", "progress": 0}

        out: dict[str, object] = {
            "phase": job.phase,
            "progress": job.progress,
        }
        if job.file_id:
            out["file_ref"] = job.file_id
        if job.message.strip():
            out["message"] = single_line(job.message, MAX_POLL_MESSAGE_BYTES)
        return out

    def handle_cloud_files(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """列举已完成离线任务的单文件或递归展开整个文件夹，附带 40 位小写十六进制 `gcid` 摘要。"""
        job_id = _as_str(req.get("job_id")).strip()
        if not job_id:
            solen_plugin.fail("other", "cloud.files 请求缺少 job_id")
        file_ref = _as_str(req.get("file_ref")).strip()

        sess = self._session_for(ctx)
        acc_id = self._requested_account_id(ctx, req)
        proxy = self._effective_proxy(ctx, req)

        if not file_ref:
            job = sess.get_job(job_id, expected_account_id=acc_id, proxy=proxy, ctx=ctx)
            if job is None or not job.file_id:
                return {"is_folder": False, "files": []}
            file_ref = job.file_id

        user_id = sess.ensure_account(acc_id).user_id
        try:
            root_entry = sess.get_entry(file_ref, expected_account_id=acc_id, proxy=proxy, ctx=ctx)
        except PikPakRejectionError as rej:
            if rej.reason in {"not_found", "trashed"}:
                return {"is_folder": False, "files": []}
            raise_for_rejection(rej, user_id)

        if not root_entry.is_folder:
            safe_name = sanitize_path_segment(root_entry.name, fallback=root_entry.entry_id)
            return {
                "root_name": safe_name,
                "is_folder": False,
                "files": [_file_entry_to_wire(root_entry, safe_name)],
            }

        root_name = sanitize_path_segment(root_entry.name, fallback=job_id)
        if root_entry.trashed:
            return {"root_name": root_name, "is_folder": True, "files": []}

        files = self._walk_folder_tree(
            sess,
            root_entry.entry_id,
            expected_account_id=acc_id,
            proxy=proxy,
            ctx=ctx,
        )
        return {
            "root_name": root_name,
            "is_folder": True,
            "files": files,
        }

    def _walk_folder_tree(
        self,
        sess: PikPakAccountSession,
        root_folder_id: str,
        *,
        expected_account_id: str | None,
        proxy: str,
        ctx: solen_plugin.Context,
    ) -> list[dict[str, object]]:
        collected: list[dict[str, object]] = []
        visited_folders: set[str] = {root_folder_id}
        queue: collections.deque[tuple[str, tuple[str, ...]]] = collections.deque([(root_folder_id, ())])

        while queue:
            ctx.check_cancelled()
            folder_id, prefix_parts = queue.popleft()
            if len(prefix_parts) >= MAX_FOLDER_DEPTH:
                solen_plugin.fail("other", f"PikPak 离线目录层级超过 {MAX_FOLDER_DEPTH} 层安全上限")

            children = sess.list_children(
                folder_id,
                expected_account_id=expected_account_id,
                proxy=proxy,
                ctx=ctx,
            )
            used_names: dict[str, int] = {}
            for child in children:
                seg = sanitize_path_segment(child.name, fallback=child.entry_id)
                key_lower = seg.lower()
                dup_idx = used_names.get(key_lower, 0)
                used_names[key_lower] = dup_idx + 1
                if dup_idx > 0:
                    stem, dot, ext = seg.rpartition(".")
                    seg = f"{stem} ({dup_idx}).{ext}" if (dot and stem) else f"{seg} ({dup_idx})"

                rel_parts = (*prefix_parts, seg)
                rel_path = "/".join(rel_parts)
                if len(rel_path.encode("utf-8")) > MAX_CLOUD_PATH_BYTES:
                    solen_plugin.fail("other", f"PikPak 离线文件路径长度超过 {MAX_CLOUD_PATH_BYTES} 字节协议上限")
                if child.is_folder:
                    if child.trashed or child.entry_id in visited_folders:
                        continue
                    visited_folders.add(child.entry_id)
                    queue.append((child.entry_id, rel_parts))
                else:
                    if len(collected) >= MAX_CLOUD_FILES:
                        solen_plugin.fail("other", f"PikPak 离线任务文件数超过 {MAX_CLOUD_FILES} 个上限")
                    collected.append(_file_entry_to_wire(child, rel_path))
        return collected

    def handle_cloud_link(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """获取单文件原文件下载直链（`usage=FETCH`），不附带 PikPak API 鉴权头以免 OSS/CDN 返回 406。"""
        file_id = _as_str(req.get("file_id")).strip()
        if not file_id:
            solen_plugin.fail("other", "cloud.link 请求缺少 file_id")

        sess = self._session_for(ctx)
        acc_id = self._requested_account_id(ctx, req)
        proxy = self._effective_proxy(ctx, req)
        user_id = sess.ensure_account(acc_id).user_id

        try:
            entry = sess.get_entry(file_id, expected_account_id=acc_id, proxy=proxy, ctx=ctx)
        except PikPakRejectionError as rej:
            if rej.reason == "not_found":
                return {"gone": True, "trashed": False}
            if rej.reason == "trashed":
                return {"trashed": True, "gone": False}
            raise_for_rejection(rej, user_id)

        if entry.trashed:
            return {"trashed": True, "gone": False}
        if not entry.web_content_link:
            solen_plugin.fail("unavailable", "PikPak 未返回文件的下载直链（文件可能尚未就绪或受限）")
        return {
            "url": entry.web_content_link,
            "headers": {},
            "trashed": False,
            "gone": False,
        }

    def handle_cloud_cleanup(self, ctx: solen_plugin.Context, req: Mapping[str, object]) -> dict[str, object]:
        """清理云端离线任务记录；当用户在插件设置开启 `delete_cloud_files` 时同步清理对应云端文件。"""
        job_id = _as_str(req.get("job_id")).strip()
        if not job_id:
            return {"cleaned": False}

        delete_files = _as_bool(ctx.settings.get("delete_cloud_files", False))
        sess = self._session_for(ctx)
        acc_id = self._requested_account_id(ctx, req)
        proxy = self._effective_proxy(ctx, req)
        cleaned = sess.delete_tasks(
            (job_id,),
            delete_files=delete_files,
            expected_account_id=acc_id,
            proxy=proxy,
            ctx=ctx,
        )
        return {"cleaned": cleaned}


def create_plugin(
    transport_factory: Callable[[], PikPakTransport] = StdPikPakTransport,
    *,
    endpoints: PikPakEndpoints | None = None,
    backoff_seconds: tuple[float, ...] = DEFAULT_BACKOFF_SECONDS,
) -> tuple[solen_plugin.Plugin, PikPakCloudService]:
    """装配并返回 PikPak 云离线协议第 3 版插件与服务实例。"""
    app = solen_plugin.Plugin.from_manifest(MANIFEST_PATH)
    svc = PikPakCloudService(
        transport_factory,
        endpoints=endpoints,
        backoff_seconds=backoff_seconds,
    )
    app.on_hello(lambda _ctx: None)
    app.on_shutdown(svc.flush_on_shutdown)
    app.register("login", svc.handle_login)
    app.register("logout", svc.handle_logout)
    app.register("cloud.offload", svc.handle_cloud_offload)
    app.register("cloud.poll", svc.handle_cloud_poll)
    app.register("cloud.files", svc.handle_cloud_files)
    app.register("cloud.link", svc.handle_cloud_link)
    app.register("cloud.cleanup", svc.handle_cloud_cleanup)
    return app, svc


plugin, service = create_plugin()


if __name__ == "__main__":
    plugin.run()
