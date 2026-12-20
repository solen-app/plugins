"""Hugging Face 端点校验、链接解析、GGUF 量化精度分类与 Git LFS SHA-256 提取。"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

import solen_plugin

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

DEFAULT_HF_ENDPOINT = "https://huggingface.co"
KNOWN_HF_HOSTS: frozenset[str] = frozenset({"huggingface.co", "hf-mirror.com"})

RESERVED_HF_OWNERS: frozenset[str] = frozenset(
    {
        "api",
        "assets",
        "avatars",
        "blog",
        "brand",
        "chat",
        "collections",
        "daily_papers",
        "datasets",
        "docs",
        "enterprise",
        "front",
        "inference",
        "inference-endpoints",
        "join",
        "login",
        "logout",
        "models",
        "new",
        "new-dataset",
        "new-space",
        "oauth",
        "organizations",
        "papers",
        "password_reset",
        "posts",
        "pricing",
        "privacy",
        "pro",
        "search",
        "security",
        "settings",
        "spaces",
        "static",
        "tasks",
        "terms",
        "welcome",
    }
)

REPO_SEG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
COMMIT_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DIGEST_PREFIX_RE = re.compile(r"^sha256:([0-9a-fA-F]{64})$")
TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9_]+")
DEFAULT_HTTPS_PORT = 443
MAX_INT64 = (1 << 63) - 1
PAIR_LEN = 2
MIN_TYPED_REPO_PARTS = 3
MIN_FILE_TAIL_PARTS = 2

type RepoType = Literal["model", "dataset", "space"]
type HfUrlKind = Literal["repo_root", "tree", "file"]

_CONFIG_FILENAMES: frozenset[str] = frozenset(
    {
        "config.json",
        "generation_config.json",
        "preprocessor_config.json",
        "special_tokens_map.json",
        "tokenizer.json",
        "tokenizer.model",
        "tokenizer_config.json",
        "vocab.json",
        "merges.txt",
        "chat_template.jinja",
        "readme.md",
        "gitattributes",
        ".gitattributes",
    }
)

_QUANT_BADGES: tuple[tuple[str, str], ...] = (
    ("q4_k_m", "Q4_K_M"),
    ("q4_k_l", "Q4_K_L"),
    ("q4_k_s", "Q4_K_S"),
    ("iq4_xs", "IQ4_XS"),
    ("iq4_nl", "IQ4_NL"),
    ("q4_0", "Q4_0"),
    ("q5_k_m", "Q5_K_M"),
    ("q5_k_l", "Q5_K_L"),
    ("q5_k_s", "Q5_K_S"),
    ("q5_0", "Q5_0"),
    ("q6_k_l", "Q6_K_L"),
    ("q6_k", "Q6_K"),
    ("q8_0", "Q8_0"),
    ("q3_k_m", "Q3_K_M"),
    ("q3_k_l", "Q3_K_L"),
    ("q3_k_s", "Q3_K_S"),
    ("q2_k", "Q2_K"),
    ("iq3_m", "IQ3_M"),
    ("iq3_xs", "IQ3_XS"),
    ("iq2_xxs", "IQ2_XXS"),
    ("bf16", "BF16"),
    ("fp16", "FP16"),
    ("f16", "F16"),
    ("fp32", "FP32"),
    ("f32", "F32"),
)


def has_control_char(text: str) -> bool:
    """判断字符串是否包含任何 Unicode 控制字符（`Cc`，含 `0x00..0x1F`、`0x7F` 及 `0x80..0x9F`）。"""
    return any(unicodedata.category(ch) == "Cc" for ch in text)


def parse_ascii_size(raw: str) -> int | None:
    """解析非负 ASCII 十进制字节长度并校验不超过 64 位有符号整数上限。"""
    trimmed = raw.strip()
    if not trimmed or not trimmed.isascii() or not trimmed.isdigit():
        return None
    val = int(trimmed)
    return val if 0 <= val <= MAX_INT64 else None


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if (
        isinstance(ip_obj, ipaddress.IPv6Address)
        and ip_obj.ipv4_mapped is not None
        and _is_non_public_ip(ip_obj.ipv4_mapped)
    ):
        return True
    return bool(
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
        or ip_obj.is_multicast
    )


def ensure_public_hostname(raw_host: str, *, what: str = "目标地址") -> str:
    """规范化主机名（剥离末尾根点号）并拒绝回环、局域网、链路本地及保留地址。"""
    host = raw_host.strip().lower().rstrip(".")
    if not host or has_control_char(host):
        solen_plugin.fail("other", f"{what}缺少有效主机名")
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".localhost", ".local")):
        solen_plugin.fail("other", f"{what}不允许指向本地回环或局域网主机")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None and _is_non_public_ip(ip_obj):
        solen_plugin.fail("other", f"{what}不允许指向私有、回环或保留 IP 地址")
    return host


def validate_hf_endpoint(raw_endpoint: str) -> str:
    """校验并规范化 Hugging Face 服务端点（强制 `https://`、禁止内嵌凭据/路径/本地私有网段）。"""
    trimmed = raw_endpoint.strip().rstrip("/")
    if not trimmed:
        return DEFAULT_HF_ENDPOINT
    parsed = urllib.parse.urlsplit(trimmed)
    scheme = parsed.scheme.lower()
    raw_host = (parsed.hostname or "").strip()
    if scheme != "https" or not raw_host:
        solen_plugin.fail("other", "Hugging Face 服务端点必须为有效的 https:// 域名地址")
    if parsed.username or parsed.password:
        solen_plugin.fail("other", "服务端点地址不允许内嵌用户名或口令")
    if (parsed.path and parsed.path != "/") or parsed.query or parsed.fragment:
        solen_plugin.fail("other", "服务端点仅填写根域名（如 https://hf-mirror.com），勿附带路径或查询参数")
    host = ensure_public_hostname(raw_host, what="服务端点")

    try:
        port = parsed.port
    except ValueError as err:
        return solen_plugin.fail("other", "服务端点端口无效", cause=err)
    netloc = f"{host}:{port}" if (port and port != DEFAULT_HTTPS_PORT) else host
    return f"https://{netloc}"


def quote_seg(seg: str) -> str:
    """对单段 URL 路径做完全百分号编码。"""
    return urllib.parse.quote(seg, safe="")


def quote_rel_path(rel_path: str) -> str:
    """按斜杠拆分相对路径并逐段百分号编码。"""
    return "/".join(quote_seg(seg) for seg in rel_path.split("/") if seg)


def validate_repo_pair(raw_owner: str, raw_repo: str, *, repo_type: RepoType) -> tuple[str, str]:
    """校验 Hugging Face `<owner>/<repo>` 路径段合法性。"""
    owner = urllib.parse.unquote(raw_owner).strip()
    repo = urllib.parse.unquote(raw_repo).strip()
    if repo.endswith(".git") and len(repo) > len(".git"):
        repo = repo[: -len(".git")]
    if (
        not REPO_SEG_RE.match(owner)
        or not REPO_SEG_RE.match(repo)
        or owner in {".", ".."}
        or repo in {".", ".."}
        or (repo_type == "model" and owner.lower() in RESERVED_HF_OWNERS)
    ):
        solen_plugin.fail("unsupported", f"无效的 Hugging Face 仓库标识：{owner}/{repo}")
    return owner, repo


def clean_rel_segments(raw_tail: Sequence[str], what: str, *, min_len: int = 1) -> tuple[str, ...]:
    """清洗并校验 URL 路径段序列，拦截 `..`、反斜杠与控制字符。"""
    out: list[str] = []
    for raw_seg in raw_tail:
        decoded = urllib.parse.unquote(raw_seg).strip()
        if not decoded or "\\" in decoded or has_control_char(decoded):
            solen_plugin.fail("unsupported", f"无效的 {what} 参数")
        for sub in decoded.split("/"):
            if not sub or sub in {".", ".."}:
                solen_plugin.fail("unsupported", f"{what} 包含非法相对路径段")
            out.append(sub)
    if len(out) < min_len:
        solen_plugin.fail("unsupported", f"缺少有效的 {what} 路径段")
    return tuple(out)


@dataclass(frozen=True)
class HfRepoCoord:
    """唯一标识一个 Hugging Face 仓库的三元组坐标（类型 + 命名空间 + 仓库名）。"""

    repo_type: RepoType
    owner: str
    repo: str

    @property
    def repo_id(self) -> str:
        """返回 `<owner>/<repo>` 标准仓库编号。"""
        return f"{self.owner}/{self.repo}"

    @property
    def api_type_plural(self) -> str:
        """返回 REST API 对应的复数资源段（`models` / `datasets` / `spaces`）。"""
        return f"{self.repo_type}s"

    @property
    def web_prefix(self) -> str:
        """返回网页与 `/resolve/` 路由前缀。"""
        if self.repo_type == "dataset":
            return "datasets/"
        if self.repo_type == "space":
            return "spaces/"
        return ""

    @property
    def display_repo(self) -> str:
        """返回带类型前缀的可读仓库名。"""
        return f"{self.web_prefix}{self.repo_id}"


@dataclass(frozen=True)
class ParsedHfUrl:
    """结构化解析后的 Hugging Face 仓库、目录或单文件链接。"""

    kind: HfUrlKind
    repo_type: RepoType
    owner: str
    repo: str
    raw_tail: tuple[str, ...] = ()

    @property
    def coord(self) -> HfRepoCoord:
        """返回对应的三元组仓库坐标。"""
        return HfRepoCoord(repo_type=self.repo_type, owner=self.owner, repo=self.repo)

    @property
    def repo_id(self) -> str:
        """返回 `<owner>/<repo>` 标准仓库编号。"""
        return f"{self.owner}/{self.repo}"

    @property
    def api_type_plural(self) -> str:
        """返回 Hugging Face REST API 路径对应的复数类型名（`models` / `datasets` / `spaces`）。"""
        return f"{self.repo_type}s"

    @property
    def web_prefix(self) -> str:
        """返回网页与 `/resolve/` 路由前缀（模型为空，数据集为 `datasets/`，Space 为 `spaces/`）。"""
        return self.coord.web_prefix

    @property
    def display_repo(self) -> str:
        """返回带类型前缀的可读仓库名（如 `datasets/HuggingFaceFW/fineweb`）。"""
        return self.coord.display_repo


def build_canonical_resolve_url(
    coord: HfRepoCoord,
    revision: str,
    rel_path: str,
    *,
    endpoint: str = DEFAULT_HF_ENDPOINT,
) -> str:
    """构造锁定到指定 `revision`（优先 40 位 commit SHA）的规范 `/resolve/` 下载链接。"""
    base = endpoint.rstrip("/")
    q_repo_path = f"{coord.web_prefix}{quote_seg(coord.owner)}/{quote_seg(coord.repo)}"
    return f"{base}/{q_repo_path}/resolve/{quote_rel_path(revision)}/{quote_rel_path(rel_path)}"


def _check_allowed_hf_host(scheme: str, host: str, extra_endpoint: str) -> None:
    if scheme not in {"http", "https"} or not host:
        solen_plugin.fail("unsupported", "仅支持 http 或 https 协议的 Hugging Face 链接")
    allowed_hosts = set(KNOWN_HF_HOSTS)
    if extra_endpoint:
        ep_host = (urllib.parse.urlsplit(extra_endpoint).hostname or "").strip().lower()
        if ep_host:
            allowed_hosts.add(ep_host)
    if host not in allowed_hosts:
        solen_plugin.fail("unsupported", f"不支持的 Hugging Face 主机：{host}")


def _extract_repo_coord_and_rest(parts: list[str]) -> tuple[HfRepoCoord, list[str]]:
    if not parts or parts[0].lower() == "api":
        solen_plugin.fail("unsupported", "不支持直接解析 Hugging Face 内部 API 地址")
    repo_type: RepoType = "model"
    idx = 0
    if parts[0] in {"datasets", "spaces"}:
        if len(parts) < MIN_TYPED_REPO_PARTS:
            solen_plugin.fail("unsupported", "缺少有效的 Hugging Face 数据集或 Space 仓库路径")
        repo_type = "dataset" if parts[0] == "datasets" else "space"
        idx = 1
    elif len(parts) < PAIR_LEN:
        solen_plugin.fail("unsupported", "缺少有效的 Hugging Face 模型仓库路径")
    owner, repo = validate_repo_pair(parts[idx], parts[idx + 1], repo_type=repo_type)
    return HfRepoCoord(repo_type=repo_type, owner=owner, repo=repo), parts[idx + 2 :]


def parse_hf_url(raw_url: str, *, extra_endpoint: str = "") -> ParsedHfUrl:
    """解析 `huggingface.co`、`hf-mirror.com` 或用户自定义镜像端点上的模型/数据集链接。"""
    parsed = urllib.parse.urlsplit(raw_url.strip())
    _check_allowed_hf_host(parsed.scheme.lower(), (parsed.hostname or "").strip().lower(), extra_endpoint)
    parts = [seg for seg in parsed.path.split("/") if seg]
    coord, rest = _extract_repo_coord_and_rest(parts)
    if not rest:
        return ParsedHfUrl(kind="repo_root", repo_type=coord.repo_type, owner=coord.owner, repo=coord.repo)

    action = rest[0]
    tail = rest[1:]
    if action == "tree" and tail:
        cleaned = clean_rel_segments(tail, "tree path", min_len=1)
        return ParsedHfUrl(kind="tree", repo_type=coord.repo_type, owner=coord.owner, repo=coord.repo, raw_tail=cleaned)
    if action in {"blob", "resolve", "raw"} and tail:
        cleaned = clean_rel_segments(tail, "file path", min_len=MIN_FILE_TAIL_PARTS)
        return ParsedHfUrl(kind="file", repo_type=coord.repo_type, owner=coord.owner, repo=coord.repo, raw_tail=cleaned)
    return solen_plugin.fail("unsupported", f"不支持的 Hugging Face 页面类型：{action}")


@dataclass(frozen=True)
class ParsedHfRepoInput:
    """`browse` 仓库输入框解析结果（保留原始尾部路径段以支持多段分支名消歧）。"""

    repo_type: RepoType
    owner: str
    repo: str
    source_host: str = ""
    raw_tail: tuple[str, ...] = ()
    tail_is_file: bool = False
    revision_hint: str = ""
    folder_hint: str = ""


def parse_hf_repo_input(raw_input: str, *, extra_endpoint: str = "") -> ParsedHfRepoInput:
    """解析用户在 `browse` 输入框中填写的 `owner/repo`、`datasets/owner/repo` 或完整链接。"""
    text = raw_input.strip()
    if not text:
        solen_plugin.fail("other", "请输入 Hugging Face 仓库标识（如 Qwen/Qwen2.5-7B-Instruct）")
    if text.startswith(("http://", "https://")):
        src_host = (urllib.parse.urlsplit(text).hostname or "").strip().lower().rstrip(".")
        parsed = parse_hf_url(text, extra_endpoint=extra_endpoint)
        is_file = parsed.kind == "file"
        rev_hint = parsed.raw_tail[0] if parsed.raw_tail else ""
        tail_rest = parsed.raw_tail[1:-1] if is_file else parsed.raw_tail[1:]
        folder_hint = "/".join(tail_rest)
        return ParsedHfRepoInput(
            repo_type=parsed.repo_type,
            owner=parsed.owner,
            repo=parsed.repo,
            source_host=src_host,
            raw_tail=parsed.raw_tail,
            tail_is_file=is_file,
            revision_hint=rev_hint,
            folder_hint=folder_hint,
        )

    cleaned = text.strip("/")
    src_host = ""
    for domain in ("huggingface.co/", "hf-mirror.com/"):
        if cleaned.lower().startswith(domain):
            src_host = domain.rstrip("/")
            cleaned = cleaned[len(domain) :]
            break
    segs = [s for s in cleaned.split("/") if s]
    repo_type: RepoType = "model"
    if segs and segs[0] in {"datasets", "spaces"}:
        if len(segs) < MIN_TYPED_REPO_PARTS:
            solen_plugin.fail("other", "请按 datasets/owner/repo 格式输入完整仓库标识")
        repo_type = "dataset" if segs[0] == "datasets" else "space"
        segs = segs[1:]
    if len(segs) < PAIR_LEN:
        solen_plugin.fail("other", "仓库格式无效，请按 owner/repo 格式输入")
    owner, repo = validate_repo_pair(segs[0], segs[1], repo_type=repo_type)
    return ParsedHfRepoInput(repo_type=repo_type, owner=owner, repo=repo, source_host=src_host)


def extract_lfs_sha256(node: Mapping[str, object]) -> str | None:
    """从 Hugging Face Tree / Blobs API 节点的 `lfs` 字段提取规范化 `sha256:<64hex>`。

    注意：非 LFS 文件顶层 `oid` 为 40 位 Git Blob SHA-1，绝不可当作 SHA-256 填入！
    仅读取 `lfs.oid` 或 `lfs.sha256` 中的 64 位十六进制摘要。
    """
    lfs_map = solen_plugin.as_mapping(node.get("lfs"))
    if lfs_map is None:
        return None
    for field_name in ("oid", "sha256"):
        raw_val = lfs_map.get(field_name)
        if not isinstance(raw_val, str):
            continue
        trimmed = raw_val.strip()
        prefixed = DIGEST_PREFIX_RE.match(trimmed)
        if prefixed is not None:
            return f"sha256:{prefixed.group(1).lower()}"
        if HEX64_RE.match(trimmed):
            return f"sha256:{trimmed.lower()}"
    return None


def extract_linked_etag_sha256(raw_etag: str) -> str | None:
    """从 `/resolve/` 响应头 `X-Linked-Etag` 提取 64 位 LFS SHA-256（忽略弱 ETag 或 40 位 Git SHA-1）。"""
    trimmed = raw_etag.strip()
    if trimmed.startswith("W/"):
        return None
    unquoted = trimmed.strip('"').strip()
    if HEX64_RE.match(unquoted):
        return f"sha256:{unquoted.lower()}"
    return None


@dataclass(frozen=True)
class HfFileFilter:
    """模型与数据集文件树筛选条件。"""

    quant_filter: str = "all"
    keyword: str = ""


def matches_hf_filter(rel_path: str, flt: HfFileFilter | None = None) -> bool:
    """判断仓库内相对文件路径是否匹配指定的量化精度/格式类别与关键词。"""
    active = flt or HfFileFilter()
    lower = rel_path.strip().lower()
    if not lower:
        return False
    if active.keyword and active.keyword.lower() not in lower:
        return False
    qf = active.quant_filter
    if qf == "all":
        return True
    return _matches_quant_category(lower, qf)


def _matches_quant_category(lower_path: str, qf: str) -> bool:
    base_name = lower_path.rsplit("/", 1)[-1]
    tokens = {tok for tok in TOKEN_SPLIT_RE.split(lower_path) if tok}
    exact_format_checks: dict[str, bool] = {
        "gguf": base_name.endswith(".gguf"),
        "safetensors": base_name.endswith((".safetensors", ".safetensors.index.json")),
        "parquet": base_name.endswith((".parquet", ".jsonl", ".arrow", ".csv", ".tsv")),
        "configs": base_name in _CONFIG_FILENAMES or base_name.endswith((".json", ".jinja", ".txt", ".md")),
        "q4_k_m": "q4_k_m" in lower_path or "q4_k_l" in lower_path or "q4_k_xl" in lower_path,
        "q4_k_s": any(q in lower_path for q in ("q4_k_s", "q4_0", "q4_1", "iq4_xs", "iq4_nl")),
        "q5_k_m": any(q in lower_path for q in ("q5_k_m", "q5_k_l", "q5_k_s", "q5_0")),
        "q6_k": "q6_k" in lower_path,
        "q8_0": "q8_0" in lower_path,
        "fp16": bool(tokens & {"fp16", "bf16", "f16", "fp32", "f32"})
        or any(tag in base_name for tag in ("fp16", "bf16", "-f16.", "_f16.")),
    }
    return exact_format_checks.get(qf, True)


def format_hf_file_badge(rel_path: str, *, is_lfs: bool) -> str:
    """生成用于多选列表 `detail` 展示的格式与量化标签（如 `GGUF · Q4_K_M · LFS`）。"""
    lower = rel_path.strip().lower()
    base = lower.rsplit("/", 1)[-1]
    badges: list[str] = []
    if base.endswith(".gguf"):
        badges.append("GGUF")
    elif base.endswith(".safetensors"):
        badges.append("Safetensors")
    elif base.endswith(".parquet"):
        badges.append("Parquet")
    elif base.endswith(".onnx"):
        badges.append("ONNX")

    for needle, label in _QUANT_BADGES:
        if needle in lower:
            badges.append(label)
            break

    if is_lfs:
        badges.append("LFS")
    return " · ".join(badges)
