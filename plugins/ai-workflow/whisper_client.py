"""OpenAI 兼容 `/v1/audio/transcriptions` 语音转 `.srt` 字幕客户端。"""

from __future__ import annotations

import contextlib
import json
import mimetypes
import os
import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING

import solen_plugin
from workflow_http import (
    HTTP_FORBIDDEN,
    HTTP_OK,
    HTTP_TOO_MANY_REQUESTS,
    HTTP_UNAUTHORIZED,
    MultipartUploadSpec,
    WorkflowTransport,
    effective_proxy_for,
    normalize_service_url,
    redact_secrets,
)

if TYPE_CHECKING:
    from pathlib import Path

USER_AGENT = "Solen-AI-Workflow-Plugin/0.1.0"


@dataclass(frozen=True)
class WhisperRunSpec:
    """单次语音转 `.srt` 字幕请求参数。"""

    endpoint_url: str
    api_key: str
    bypass_local_proxy: bool
    input_path: Path
    output_dir: Path
    requested_output: Path | None
    model: str
    language: str
    prompt: str
    timeout_minutes: int


def _resolve_transcriptions_url(raw_endpoint: str) -> str:
    base = normalize_service_url(raw_endpoint, label="语音转写服务地址")
    if base.endswith("/v1/audio/transcriptions"):
        return base
    if base.endswith("/v1"):
        return f"{base}/audio/transcriptions"
    return f"{base}/v1/audio/transcriptions"


def _normalize_srt_content(raw_body: bytes, content_type: str) -> str:
    try:
        decoded = raw_body.decode("utf-8-sig")
    except UnicodeDecodeError as err:
        solen_plugin.fail("other", f"语音转写服务返回的字幕不是合法的 UTF-8 文本：{err}", cause=err)
    trimmed = decoded.strip()
    if not trimmed:
        solen_plugin.fail("other", "语音转写服务返回了空字幕内容")
    if "application/json" in content_type.lower() or trimmed.startswith("{"):
        try:
            parsed = json.loads(trimmed)
        except json.JSONDecodeError:
            return decoded.replace("\r\n", "\n").rstrip() + "\n"
        mapped = solen_plugin.as_mapping(parsed)
        if mapped is not None and isinstance(mapped.get("text"), str) and str(mapped["text"]).strip():
            text = str(mapped["text"]).strip()
            return f"1\n00:00:00,000 --> 00:00:10,000\n{text}\n"
        solen_plugin.fail("other", "语音转写服务返回的 JSON 中缺少有效字幕文本")
    return decoded.replace("\r\n", "\n").rstrip() + "\n"


def _choose_srt_output_path(spec: WhisperRunSpec) -> Path:
    if spec.requested_output is not None:
        return spec.requested_output
    stem = spec.input_path.stem or "transcript"
    safe_stem = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in stem)[:80] or "transcript"
    return spec.output_dir / f"{safe_stem}.srt"


def _atomic_write_utf8(dest: Path, text: str) -> int:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{secrets.token_hex(6)}.tmp")
    encoded = text.encode("utf-8")
    try:
        with tmp.open("wb") as wf:
            wf.write(encoded)
            wf.flush()
            os.fsync(wf.fileno())
        tmp.replace(dest)
    except OSError as err:
        with contextlib.suppress(OSError):
            tmp.unlink()
        solen_plugin.fail("disk", f"写入字幕文件失败：{err}", cause=err)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    return len(encoded)


def run_speech_to_srt(
    transport: WorkflowTransport,
    spec: WhisperRunSpec,
    ctx: solen_plugin.Context,
) -> tuple[Path, str]:
    """调用 OpenAI 兼容 `/v1/audio/transcriptions` 接口并原子输出 UTF-8 `.srt` 字幕。"""
    target_url = _resolve_transcriptions_url(spec.endpoint_url)
    proxy = effective_proxy_for(target_url, ctx.proxy, bypass_local=spec.bypass_local_proxy)
    headers = {"User-Agent": USER_AGENT}
    secret_values: tuple[str, ...] = ()
    if spec.api_key.strip():
        headers["Authorization"] = f"Bearer {spec.api_key.strip()}"
        secret_values = (spec.api_key.strip(),)

    fields: list[tuple[str, str]] = [
        ("model", spec.model.strip() or "whisper-1"),
        ("response_format", "srt"),
    ]
    if spec.language.strip():
        fields.append(("language", spec.language.strip()))
    if spec.prompt.strip():
        fields.append(("prompt", spec.prompt.strip()))

    ctx.stage("transcribing")
    ctx.progress_percent(15.0, "正在上传音视频至语音转写服务")
    mime, _ = mimetypes.guess_type(spec.input_path.name)
    resp = transport.upload_multipart(
        MultipartUploadSpec(
            url=target_url,
            file_field="file",
            file_path=spec.input_path,
            filename=spec.input_path.name,
            content_type=mime or "application/octet-stream",
            fields=tuple(fields),
            headers=headers,
            proxy=proxy,
            timeout=max(60.0, float(spec.timeout_minutes) * 60.0),
            secrets=secret_values,
        ),
        ctx=ctx,
    )
    if resp.status != HTTP_OK:
        if resp.status in {HTTP_UNAUTHORIZED, HTTP_FORBIDDEN}:
            solen_plugin.fail("blocked", f"语音转写接口鉴权失败（HTTP {resp.status}），请检查 API Key 设置")
        if resp.status == HTTP_TOO_MANY_REQUESTS:
            solen_plugin.fail("rate_limited", "语音转写接口请求过于频繁（HTTP 429），请稍后重试")
        snippet = redact_secrets(resp.body[:256].decode("utf-8", errors="replace").strip(), secret_values)
        solen_plugin.fail("network", f"语音转写接口返回 HTTP {resp.status}" + (f"：{snippet}" if snippet else ""))

    ctx.progress_percent(85.0, "正在保存 UTF-8 字幕文件")
    srt_text = _normalize_srt_content(resp.body, resp.header("content-type"))
    out_path = _choose_srt_output_path(spec)
    written = _atomic_write_utf8(out_path, srt_text)
    ctx.progress_percent(100.0, "字幕生成完成")
    return out_path, f"已生成 UTF-8 字幕 {out_path.name}（{written:,} B）"
