"""S3 对象存储连接器简/繁/英三语登录配置视图构造器（`ui.version = 2`）。"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

MAX_LABEL_BYTES = 256
MAX_NOTE_BYTES = 4096
ELLIPSIS_BYTES = 3


def i18n(zh_hans: str, zh_hant: str, en: str) -> dict[str, str]:
    """构造简/繁/英三语字典。"""
    return {"zh-Hans": zh_hans, "zh-Hant": zh_hant, "en": en}


def truncate_utf8(text: str, max_bytes: int) -> str:
    """按 UTF-8 字节上限安全截断文本。"""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    if max_bytes <= ELLIPSIS_BYTES:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    cut = encoded[: max_bytes - ELLIPSIS_BYTES].decode("utf-8", errors="ignore").rstrip()
    return f"{cut}..." if cut else "..."


def single_line(text: str, max_bytes: int = MAX_LABEL_BYTES, *, fallback: str = "—") -> str:
    """清洗控制字符与多余空白，满足宿主单行标签约束。"""
    cleaned = "".join(" " if unicodedata.category(ch) == "Cc" else ch for ch in text)
    collapsed = " ".join(cleaned.split())
    if not collapsed:
        return fallback
    return truncate_utf8(collapsed, max_bytes)


def _clean_multiline(text: str) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = "".join(" " if unicodedata.category(ch) == "Cc" and ch not in "\n\t" else ch for ch in normalized)
    return truncate_utf8(cleaned.strip() or "—", MAX_NOTE_BYTES)


def make_note(message: Mapping[str, str], *, error: bool = False) -> dict[str, object]:
    """构造带三语译文的 `note` 块。"""
    block: dict[str, object] = {
        "type": "note",
        "text": _clean_multiline(message["zh-Hans"]),
        "text_i18n": {k: _clean_multiline(v) for k, v in message.items()},
    }
    if error:
        block["tone"] = "error"
    return block


@dataclass(frozen=True)
class LoginFormValues:
    """登录表单非敏感回填值（`secret_access_key` 绝不携带初值）。"""

    endpoint_url: str = ""
    region: str = "us-east-1"
    bucket: str = ""
    access_key_id: str = ""
    address_style: str = "auto"
    root_prefix: str = ""
    display_name: str = ""


def _safe_val(value: str) -> str:
    return single_line(value, MAX_LABEL_BYTES, fallback="") if value.strip() else ""


def render_login_view(
    rev: int,
    *,
    values: LoginFormValues | None = None,
    error_msg: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """渲染 S3 存储连接配置表单（`secret_access_key` 为 `password` 字段，不带初始 `value`）。"""
    cur = values or LoginFormValues()
    blocks: list[dict[str, object]] = []
    if error_msg is not None:
        blocks.append(make_note(error_msg, error=True))
    blocks.append(
        make_note(
            i18n(
                "仅以只读方式连接 S3 兼容对象存储（AWS S3、Cloudflare R2、阿里云 OSS、腾讯云 COS、MinIO）。"
                "下载时自动签发短期预签名直链，长期 Secret Access Key 仅存于本账号隔离目录，永不暴露给下载队列。",
                "僅以唯讀方式連線 S3 相容物件儲存（AWS S3、Cloudflare R2、阿里雲 OSS、騰訊雲 COS、MinIO）。"
                "下載時自動簽發短期預簽章直連，長期 Secret Access Key 僅存於本帳號隔離目錄，永不暴露給下載佇列。",
                "Read-only connector for S3-compatible storage (AWS S3, R2, OSS, COS, MinIO). "
                "Issues short-lived presigned GET URLs; Secret Access Keys stay isolated locally.",
            )
        )
    )

    ep_label = i18n("Endpoint URL（服务端点）", "Endpoint URL（服務端點）", "Endpoint URL")
    ep_ph = i18n(
        "如 https://s3.us-east-1.amazonaws.com 或 http://127.0.0.1:9000",
        "如 https://s3.us-east-1.amazonaws.com 或 http://127.0.0.1:9000",
        "e.g. https://s3.us-east-1.amazonaws.com or http://127.0.0.1:9000",
    )
    reg_label = i18n("Region（区域）", "Region（區域）", "Region")
    reg_ph = i18n(
        "AWS 如 us-east-1，Cloudflare R2 填 auto，OSS 如 oss-cn-hangzhou",
        "AWS 如 us-east-1，Cloudflare R2 填 auto，OSS 如 oss-cn-hangzhou",
        "e.g. us-east-1 (AWS), auto (R2), oss-cn-hangzhou (OSS), ap-guangzhou (COS)",
    )
    bkt_label = i18n("Bucket 名称", "Bucket 名稱", "Bucket Name")
    ak_label = i18n("Access Key ID", "Access Key ID", "Access Key ID")
    sk_label = i18n("Secret Access Key", "Secret Access Key", "Secret Access Key")
    style_label = i18n("寻址风格", "定址風格", "Addressing Style")
    prefix_label = i18n("根目录前缀（可选）", "根目錄前綴（可選）", "Root Prefix (Optional)")
    prefix_ph = i18n("例如 media/videos（留空列出整个桶）", "例如 media/videos（留空列出整個桶）", "e.g. media/videos")
    name_label = i18n("显示名称（可选）", "顯示名稱（可選）", "Display Name (Optional)")

    style_val = cur.address_style if cur.address_style in {"auto", "virtual-hosted", "path-style"} else "auto"
    blocks.append(
        {
            "type": "form",
            "fields": [
                {
                    "type": "text",
                    "key": "endpoint_url",
                    "label": ep_label["zh-Hans"],
                    "label_i18n": ep_label,
                    "placeholder": ep_ph["zh-Hans"],
                    "placeholder_i18n": ep_ph,
                    "value": _safe_val(cur.endpoint_url),
                    "required": True,
                },
                {
                    "type": "text",
                    "key": "region",
                    "label": reg_label["zh-Hans"],
                    "label_i18n": reg_label,
                    "placeholder": reg_ph["zh-Hans"],
                    "placeholder_i18n": reg_ph,
                    "value": _safe_val(cur.region) or "us-east-1",
                    "required": True,
                },
                {
                    "type": "text",
                    "key": "bucket",
                    "label": bkt_label["zh-Hans"],
                    "label_i18n": bkt_label,
                    "value": _safe_val(cur.bucket),
                    "required": True,
                },
                {
                    "type": "text",
                    "key": "access_key_id",
                    "label": ak_label["zh-Hans"],
                    "label_i18n": ak_label,
                    "value": _safe_val(cur.access_key_id),
                    "required": True,
                },
                {
                    "type": "password",
                    "key": "secret_access_key",
                    "label": sk_label["zh-Hans"],
                    "label_i18n": sk_label,
                    "required": True,
                },
                {
                    "type": "enum",
                    "key": "address_style",
                    "label": style_label["zh-Hans"],
                    "label_i18n": style_label,
                    "value": style_val,
                    "options": [
                        {
                            "value": "auto",
                            "label": "自动识别（推荐）",
                            "label_i18n": i18n("自动识别（推荐）", "自動識別（推薦）", "Auto (Recommended)"),
                        },
                        {
                            "value": "virtual-hosted",
                            "label": "Virtual-Hosted（桶名作子域）",
                            "label_i18n": i18n(
                                "Virtual-Hosted（桶名作子域）",
                                "Virtual-Hosted（桶名作子網域）",
                                "Virtual-Hosted (bucket.endpoint)",
                            ),
                        },
                        {
                            "value": "path-style",
                            "label": "Path-Style（路径式，MinIO / R2）",
                            "label_i18n": i18n(
                                "Path-Style（路径式，MinIO / R2）",
                                "Path-Style（路徑式，MinIO / R2）",
                                "Path-Style (endpoint/bucket)",
                            ),
                        },
                    ],
                },
                {
                    "type": "text",
                    "key": "root_prefix",
                    "label": prefix_label["zh-Hans"],
                    "label_i18n": prefix_label,
                    "placeholder": prefix_ph["zh-Hans"],
                    "placeholder_i18n": prefix_ph,
                    "value": _safe_val(cur.root_prefix),
                },
                {
                    "type": "text",
                    "key": "display_name",
                    "label": name_label["zh-Hans"],
                    "label_i18n": name_label,
                    "value": _safe_val(cur.display_name),
                },
            ],
        }
    )

    title = i18n("连接 S3 对象存储", "連線 S3 物件儲存", "Connect S3 Object Storage")
    connect_label = i18n("校验并连接", "校驗並連線", "Verify & Connect")
    actions = [
        {
            "id": "connect",
            "label": connect_label["zh-Hans"],
            "label_i18n": connect_label,
            "send": [
                "endpoint_url",
                "region",
                "bucket",
                "access_key_id",
                "secret_access_key",
                "address_style",
                "root_prefix",
                "display_name",
            ],
        }
    ]
    return {"view": {"rev": rev, "title": title["zh-Hans"], "title_i18n": title, "blocks": blocks, "actions": actions}}
