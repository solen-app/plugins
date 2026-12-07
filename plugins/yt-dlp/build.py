"""从已安装的 yt-dlp 解析器生成声明式认领文件 `claims.json`，并用 `plugin-check` 全量核对 `_TESTS`。

用法：
`python build.py [--plugin-check <plugin-check 可执行文件路径>] [--tests-out <claims.tests.json 输出路径>]`
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, cast
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from types import ModuleType

    AstNode = tuple[int, Any]
    AstSeq = Sequence[AstNode]
    State = tuple[str, bool]

rc: Any = importlib.import_module("re._constants")
rp: Any = importlib.import_module("re._parser")

PLUGIN_DIR = Path(__file__).resolve().parent
INLINE_FLAGS_RE = re.compile(r"^(?:\(\?[aiLmsux]+\))+")
HOST_CHARS_RE = re.compile(r"^(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")

MAX_EXPANDED_HOSTS = 64
MAX_REPEAT_INLINE = 4
MAX_CHARSET_RANGE = 12
MAX_CHARSET_LEN = 16
DOUBLE_SLASH = 2
STATIC_CHECK_ROUNDS = 5


class ExtractorClass(Protocol):
    """yt-dlp 解析器类的最小静态协议。"""

    @classmethod
    def ie_key(cls) -> str:
        """解析器名称。"""
        ...

    @classmethod
    def suitable(cls, url: str) -> bool:
        """网址是否由该解析器处理。"""
        ...


def as_dict(value: object) -> dict[str, object] | None:
    """若 `value` 为字典则收敛为字符串键字典。"""
    return cast("dict[str, object]", value) if isinstance(value, dict) else None


def as_seq(value: object) -> Sequence[object]:
    """若 `value` 为列表或元组则收敛为序列。"""
    if isinstance(value, (list, tuple)):
        return cast("Sequence[object]", value)
    return ()


def anchor_start(raw_pattern: str) -> str:
    r"""将 Python `re.match` 开头锚定的正则显式包成 `\A(?:...)`，并转义字符集运算字符。"""
    flag_match = INLINE_FLAGS_RE.match(raw_pattern)
    if flag_match:
        flags = flag_match.group(0)
        body = raw_pattern[flag_match.end() :]
    else:
        flags = ""
        body = raw_pattern
    verbose = "x" in flags
    body = sanitize_char_classes(body, verbose=verbose)
    suffix = "\n)" if verbose else ")"
    return f"{flags}\\A(?:{body}{suffix}"


def _consume_outside_class(pattern: str, idx: int, out: list[str], *, verbose: bool) -> tuple[int, bool]:
    """消费字符集外的一个语法单元，返回 `(新下标, 是否进入字符集)`。"""
    n = len(pattern)
    ch = pattern[idx]
    if verbose and ch == "#":
        end = pattern.find("\n", idx)
        if end == -1:
            out.append(pattern[idx:])
            return n, False
        out.append(pattern[idx : end + 1])
        return end + 1, False
    if ch == "[":
        out.append("[")
        idx += 1
        if idx < n and pattern[idx] == "^":
            out.append("^")
            idx += 1
        if idx < n and pattern[idx] == "]":
            out.append("\\]")
            idx += 1
        return idx, True
    out.append(ch)
    return idx + 1, False


def _consume_inside_class(pattern: str, idx: int, out: list[str]) -> tuple[int, bool]:
    """消费字符集内的一个语法单元，返回 `(新下标, 是否仍在字符集内)`。"""
    ch = pattern[idx]
    if ch == "]":
        out.append("]")
        return idx + 1, False
    if ch == "[":
        out.append("\\[")
        return idx + 1, True
    if ch in ("&", "~", "-") and idx + 1 < len(pattern) and pattern[idx + 1] == ch:
        out.append(f"\\{ch}\\{ch}")
        return idx + 2, True
    out.append(ch)
    return idx + 1, True


def sanitize_char_classes(pattern: str, *, verbose: bool) -> str:
    """将字符集 `[...]` 内的裸 `[`、`&&`、`~~`、`--` 转义为字面量，与 Python `re` 语义对齐。"""
    out: list[str] = []
    n = len(pattern)
    idx = 0
    in_class = False
    while idx < n:
        if pattern[idx] == "\\":
            out.append(pattern[idx : idx + 2])
            idx += 2
        elif in_class:
            idx, in_class = _consume_inside_class(pattern, idx, out)
        else:
            idx, in_class = _consume_outside_class(pattern, idx, out, verbose=verbose)
    return "".join(out)


def split_top_branches(parsed: AstSeq) -> list[AstSeq]:
    """若正则顶层为单个 `BRANCH`（`a|b|c`），拆为各分支独立提取主机。"""
    items = list(parsed)
    if len(items) == 1 and items[0][0] == rc.BRANCH:
        _, (_, branches) = items[0]
        return [list(br) for br in branches]
    return [items]


def expand_host_tokens(nodes: AstSeq, *, limit: int = MAX_EXPANDED_HOSTS) -> list[str] | None:
    """将主机部分的语法树展开为有限个精确主机或 `*.domain` 模式；含开放通配或超上限时返回 `None`。"""
    states = expand_states(nodes, [("", False)], limit=limit)
    if states is None:
        return None
    return list(dict.fromkeys(text for text, _done in states))


def dedup_states(states: Sequence[State]) -> list[State]:
    """保持顺序对 `(text, done)` 去重。"""
    return list(dict.fromkeys(states))


def _step_charset(av: AstSeq, states: list[State]) -> list[State] | None:
    chars = expand_charset(av)
    if chars is None:
        return None
    next_states: list[State] = []
    for text, done in states:
        if done:
            next_states.append((text, True))
        else:
            next_states.extend((text, True) if ch in "/:?#" else (text + ch, False) for ch in chars)
    return dedup_states(next_states)


def _expand_bounded_repeat(
    sub_nodes: AstSeq,
    states: list[State],
    *,
    min_rep: int,
    max_rep: int,
    limit: int,
) -> list[State] | None:
    merged: list[State] = []
    for count in range(min_rep, max_rep + 1):
        cur: list[State] = list(states)
        for _ in range(count):
            nxt = expand_states(sub_nodes, cur, limit=limit)
            if nxt is None or len(nxt) > limit:
                return None
            cur = nxt
        merged.extend(cur)
    return dedup_states(merged)


def _step_repeat(av: tuple[int, int, AstSeq], states: list[State], *, limit: int) -> list[State] | None:
    min_rep, max_rep, sub = av
    sub_nodes = list(sub)
    if max_rep != rc.MAXREPEAT and max_rep <= MAX_REPEAT_INLINE:
        bounded = _expand_bounded_repeat(sub_nodes, states, min_rep=min_rep, max_rep=max_rep, limit=limit)
        if bounded is not None:
            return bounded
    if states == [("", False)] and is_subdomain_prefix_group(sub_nodes):
        return [("", False), ("*.", False)] if min_rep == 0 else [("*.", False)]
    return None


def _step_branch(branches: Sequence[AstSeq], states: list[State], *, limit: int) -> list[State] | None:
    merged: list[State] = []
    for br in branches:
        exp = expand_states(list(br), states, limit=limit)
        if exp is None:
            return None
        merged.extend(exp)
    return dedup_states(merged)


def _step_node(node: AstNode, states: list[State], *, limit: int) -> list[State] | None:
    """推进单个语法树节点。"""
    op, av = node
    result: list[State] | None
    if op == rc.LITERAL:
        ch = chr(av).lower()
        result = (
            [(t, True) for t, _ in states] if ch in "/:?#" else [(t if done else t + ch, done) for t, done in states]
        )
    elif op == rc.IN:
        result = _step_charset(list(av), states)
    elif op == rc.SUBPATTERN:
        expanded = expand_states(list(av[3]), states, limit=limit)
        result = dedup_states(expanded) if expanded is not None else None
    elif op == rc.BRANCH:
        result = _step_branch(list(av[1]), states, limit=limit)
    elif op in (rc.MAX_REPEAT, rc.MIN_REPEAT):
        result = _step_repeat((int(av[0]), int(av[1]), list(av[2])), states, limit=limit)
    elif op in (rc.AT, rc.ASSERT, rc.ASSERT_NOT):
        result = states
    else:
        result = None if any(not done for _, done in states) else states
    return result


def expand_states(nodes: AstSeq, initial: Sequence[State], *, limit: int) -> list[State] | None:
    """推进 `(主机前缀, 是否已遇到路径或端口分隔符)` 状态列表。"""
    states = list(initial)
    for node in nodes:
        if all(done for _, done in states):
            break
        next_states = _step_node(node, states, limit=limit)
        if next_states is None or len(next_states) > limit:
            return None
        states = next_states
    return states


def expand_charset(items: AstSeq) -> list[str] | None:
    """展开小字符集（如 `[a-c12]`），过大或取反集返回 `None`。"""
    chars: list[str] = []
    for op, av in items:
        if op == rc.NEGATE:
            return None
        if op == rc.LITERAL:
            chars.append(chr(av).lower())
        elif op == rc.RANGE:
            lo, hi = av
            if hi - lo > MAX_CHARSET_RANGE:
                return None
            chars.extend(chr(code).lower() for code in range(lo, hi + 1))
        else:
            return None
        if len(chars) > MAX_CHARSET_LEN:
            return None
    return list(dict.fromkeys(chars))


def _has_url_delimiter(nodes: AstSeq) -> bool:
    for op, av in nodes:
        if op == rc.LITERAL and chr(av) in "/:?#":
            return True
        if op == rc.SUBPATTERN and _has_url_delimiter(list(av[3])):
            return True
        if op == rc.BRANCH and any(_has_url_delimiter(list(br)) for br in av[1]):
            return True
        if op in (rc.MAX_REPEAT, rc.MIN_REPEAT) and _has_url_delimiter(list(av[2])):
            return True
    return False


def is_subdomain_prefix_group(sub_nodes: AstSeq) -> bool:
    r"""判断重复组是否为不含路径/端口分隔符且所有分支均以字面量 `.` 结尾的子域名前缀。"""
    nodes = list(sub_nodes)
    if _has_url_delimiter(nodes):
        return False
    while len(nodes) == 1 and nodes[0][0] == rc.SUBPATTERN:
        nodes = list(nodes[0][1][3])
    if not nodes:
        return False
    if len(nodes) == 1 and nodes[0][0] == rc.BRANCH:
        branches = list(nodes[0][1][1])
        return bool(branches) and all(is_subdomain_prefix_group(list(br)) for br in branches)
    last_op, last_av = nodes[-1]
    return bool(last_op == rc.LITERAL and last_av == ord("."))


def find_after_double_slash(nodes: AstSeq) -> list[AstNode] | None:
    """在正则顶层节点序列中定位 `//` 之后、首个路径分隔符 `/` 之前的主机部分节点。"""
    flat: list[AstNode] = []
    flatten_scheme_prefix(nodes, flat)
    slash_run = 0
    for idx, (op, av) in enumerate(flat):
        if op == rc.LITERAL and av == ord("/"):
            slash_run += 1
            if slash_run == DOUBLE_SLASH:
                return extract_until_path(flat[idx + 1 :])
        else:
            slash_run = 0
    return None


def flatten_scheme_prefix(nodes: AstSeq, out: list[AstNode]) -> None:
    """展平开头不带分支的非重复子模式，便于定位 `//`。"""
    for op, av in nodes:
        if op == rc.SUBPATTERN:
            sub_list = list(av[3])
            if not any(child_op == rc.BRANCH for child_op, _ in sub_list):
                flatten_scheme_prefix(sub_list, out)
                continue
        if op in (rc.MAX_REPEAT, rc.MIN_REPEAT):
            _, max_rep, sub = av
            sub_list = list(sub)
            if max_rep == 1 and any(c_op == rc.LITERAL and c_av == ord("/") for c_op, c_av in sub_list):
                flatten_scheme_prefix(sub_list, out)
                continue
        out.append((op, av))


def extract_until_path(nodes: AstSeq) -> list[AstNode]:
    """截取直到路径 `/`、`?`、`#` 或端口 `:...` 之前的节点。"""
    host_nodes: list[AstNode] = []
    for op, av in nodes:
        if op == rc.LITERAL and chr(av) in "/:?#":
            break
        if op in (rc.MAX_REPEAT, rc.MIN_REPEAT):
            sub_list = list(av[2])
            if sub_list and sub_list[0][0] == rc.SUBPATTERN:
                sub_list = list(sub_list[0][1][3])
            if sub_list and sub_list[0][0] == rc.LITERAL and sub_list[0][1] in (ord("/"), ord(":"), ord("?"), ord("#")):
                break
        host_nodes.append((op, av))
    return host_nodes


def hosts_from_branch(branch: AstSeq) -> list[str] | None:
    """从单个正则分支提取精确主机或 `*.domain` 列表；无法可靠收窄为有限合法域名时返回 `None`。"""
    host_nodes = find_after_double_slash(branch)
    if not host_nodes:
        return None
    raw_hosts = expand_host_tokens(host_nodes)
    if not raw_hosts:
        return None
    cleaned: list[str] = []
    for raw in raw_hosts:
        candidate = raw.strip().lower()
        while candidate.startswith("*.*."):
            candidate = "*." + candidate[4:]
        domain_part = candidate.removeprefix("*.")
        if not candidate or "." not in domain_part:
            return None
        if not HOST_CHARS_RE.match(candidate) or ".." in candidate:
            return None
        if candidate not in cleaned:
            cleaned.append(candidate)
    return cleaned or None


@dataclass
class RuleBuilder:
    """收集生成的声明式认领规则及解析器归属关系。"""

    rules: list[dict[str, object]] = field(default_factory=list)
    owner_to_rules: dict[int, list[int]] = field(default_factory=dict)

    def add(self, ie_idx: int, hosts: list[str] | None, pattern: str, *, is_drm: bool) -> None:
        """追加一条认领规则并记录所属解析器下标。"""
        rule: dict[str, object] = {"hosts": hosts} if hosts else {"any_host": True}
        rule["pattern"] = pattern
        if is_drm:
            rule["refuse"] = "drm"
        idx = len(self.rules)
        self.rules.append(rule)
        self.owner_to_rules.setdefault(ie_idx, []).append(idx)


def _add_pattern_rules(builder: RuleBuilder, ie_idx: int, raw_pat: str, *, is_drm: bool) -> None:
    flags_match = INLINE_FLAGS_RE.match(raw_pat)
    flags = flags_match.group(0) if flags_match else ""
    parsed: AstSeq = list(rp.parse(raw_pat))
    branches = split_top_branches(parsed)

    if len(branches) > 1 and not has_group_backref(parsed):
        raw_branches = split_raw_top_level_pipes(raw_pat[len(flags) :], verbose="x" in flags)
        if raw_branches is not None and len(raw_branches) == len(branches):
            for br_ast, br_raw in zip(branches, raw_branches, strict=True):
                builder.add(ie_idx, hosts_from_branch(br_ast), anchor_start(flags + br_raw), is_drm=is_drm)
            return

    all_hosts = _merge_branch_hosts(branches)
    builder.add(ie_idx, all_hosts, anchor_start(raw_pat), is_drm=is_drm)


def _merge_branch_hosts(branches: Sequence[AstSeq]) -> list[str] | None:
    merged: list[str] = []
    for br_ast in branches:
        br_hosts = hosts_from_branch(br_ast)
        if br_hosts is None:
            return None
        for host in br_hosts:
            if host not in merged:
                merged.append(host)
        if len(merged) > MAX_EXPANDED_HOSTS:
            return None
    return merged


def _collect_ie_tests(
    all_classes: Sequence[type[ExtractorClass]],
    unsupported: ModuleType,
    owner_to_rules: Mapping[int, list[int]],
) -> tuple[list[dict[str, str]], dict[str, list[int]]]:
    seen_urls: set[str] = set()
    test_cases: list[dict[str, str]] = []
    url_to_ie_rules: dict[str, list[int]] = {}

    for ie_idx, ie in enumerate(all_classes):
        real: object = getattr(ie, "real_class", ie)
        raw_tests: list[object] = list(as_seq(getattr(real, "_TESTS", ())))
        single_test = as_dict(getattr(real, "_TEST", None))
        if single_test is not None:
            raw_tests.append(single_test)

        for raw_entry in raw_tests:
            entry = as_dict(raw_entry)
            if entry is None:
                continue
            url = entry.get("url")
            if not isinstance(url, str) or not url.startswith(("http://", "https://")):
                continue
            url_to_ie_rules.setdefault(url, []).extend(owner_to_rules.get(ie_idx, []))
            if url not in seen_urls:
                seen_urls.add(url)
                test_cases.append({"url": url, "expect": ground_truth_claim(all_classes, unsupported, url)})

    return test_cases, url_to_ie_rules


def collect_extractors() -> tuple[list[dict[str, object]], list[dict[str, str]], dict[str, list[int]]]:
    """遍历 yt-dlp 解析器，生成初始规则列表与全部 `_TESTS` 测试样例。"""
    yt_globals = importlib.import_module("yt_dlp.globals")
    yt_globals.plugin_dirs.value = []
    extractors = importlib.import_module("yt_dlp.extractor")
    unsupported = importlib.import_module("yt_dlp.extractor.unsupported")

    all_classes: list[type[ExtractorClass]] = [
        ie for ie in extractors.gen_extractor_classes() if getattr(ie, "_ENABLED", True)
    ]
    builder = RuleBuilder()

    for ie_idx, ie in enumerate(all_classes):
        real: type[ExtractorClass] = getattr(ie, "real_class", ie)
        is_drm = issubclass(real, unsupported.KnownDRMIE)
        if not is_drm and (real.ie_key() == "Generic" or issubclass(real, unsupported.UnsupportedInfoExtractor)):
            continue
        raw_valid = getattr(real, "_VALID_URL", None)
        if not raw_valid:
            continue
        patterns = [raw_valid] if isinstance(raw_valid, str) else [p for p in as_seq(raw_valid) if isinstance(p, str)]
        for raw_pat in patterns:
            _add_pattern_rules(builder, ie_idx, raw_pat, is_drm=is_drm)

    test_cases, url_to_ie_rules = _collect_ie_tests(all_classes, unsupported, builder.owner_to_rules)
    return builder.rules, test_cases, url_to_ie_rules


def has_group_backref(parsed: AstSeq) -> bool:
    """语法树中是否含有组反向引用或条件组（拆分分支会改变组号时禁止拆分）。"""
    for op, av in parsed:
        if op in (rc.GROUPREF, rc.GROUPREF_EXISTS):
            return True
        if op == rc.SUBPATTERN and has_group_backref(list(av[3])):
            return True
        if op == rc.BRANCH and any(has_group_backref(list(br)) for br in av[1]):
            return True
        if op in (rc.MAX_REPEAT, rc.MIN_REPEAT) and has_group_backref(list(av[2])):
            return True
        if op in (rc.ASSERT, rc.ASSERT_NOT) and has_group_backref(list(av[1])):
            return True
    return False


def _advance_pipe_scan(body: str, idx: int, *, verbose: bool) -> int:
    """跳过转义字符、字符集 `[...]` 或 verbose 模式行尾注释，返回下一个待扫描下标。"""
    n = len(body)
    ch = body[idx]
    if ch == "\\":
        return min(idx + 2, n)
    if verbose and ch == "#":
        nl = body.find("\n", idx)
        return n if nl == -1 else nl + 1
    if ch == "[":
        cur = idx + 1
        if cur < n and body[cur] == "^":
            cur += 1
        if cur < n and body[cur] == "]":
            cur += 1
        while cur < n:
            if body[cur] == "\\":
                cur += 2
            elif body[cur] == "]":
                return cur + 1
            else:
                cur += 1
        return -1
    return idx


def split_raw_top_level_pipes(body: str, *, verbose: bool) -> list[str] | None:
    """在括号与字符集深度均为 0 处按 `|` 切分原始正则字符串。"""
    parts: list[str] = []
    start = 0
    paren = 0
    idx = 0
    n = len(body)
    while idx < n:
        jumped = _advance_pipe_scan(body, idx, verbose=verbose)
        if jumped < 0:
            return None
        if jumped > idx:
            idx = jumped
            continue
        ch = body[idx]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
            if paren < 0:
                return None
        elif ch == "|" and paren == 0:
            parts.append(body[start:idx])
            start = idx + 1
        idx += 1
    if paren != 0:
        return None
    parts.append(body[start:])
    return parts


def ground_truth_claim(all_classes: Sequence[type[ExtractorClass]], unsupported: ModuleType, url: str) -> str:
    """用 yt-dlp 自身的 `suitable(url)` 计算预期结论。"""
    for ie in all_classes:
        if ie.suitable(url):
            real: type[ExtractorClass] = getattr(ie, "real_class", ie)
            if issubclass(real, unsupported.KnownDRMIE):
                return "drm"
            if real.ie_key() == "Generic" or issubclass(real, unsupported.UnsupportedInfoExtractor):
                return "none"
            return "claim"
    return "none"


def host_matches_rule(host: str, rule: Mapping[str, object]) -> bool:
    """判断小写主机 `host` 是否落在 `rule` 的 `hosts` 范围内。"""
    for raw_pat in as_seq(rule.get("hosts")):
        if not isinstance(raw_pat, str):
            continue
        if raw_pat.startswith("*."):
            domain = raw_pat[2:]
            if host.endswith(f".{domain}") and len(host) > len(domain) + 1:
                return True
        elif host == raw_pat:
            return True
    return False


def write_claims(path: Path, rules: list[dict[str, object]]) -> None:
    """写出格式化的 `claims.json`。"""
    path.write_text(json.dumps(rules, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def run_plugin_check(
    plugin_check_bin: str,
    tests_file: Path,
    site_dir: str,
    qjs_path: str | None,
    *,
    static_only: bool,
) -> dict[str, object]:
    """调用 `plugin-check --json` 并返回解析后的报告。"""
    cmd = [
        plugin_check_bin,
        str(PLUGIN_DIR),
        "--python",
        sys.executable,
        "--site",
        site_dir,
        "--claims-tests",
        str(tests_file),
        "--json",
    ]
    if qjs_path:
        cmd.extend(["--quickjs", qjs_path])
    if static_only:
        cmd.append("--static-claims")
    completed = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if not completed.stdout.strip():
        message = f"plugin-check 运行失败（退出码 {completed.returncode}）：\n{completed.stderr}"
        raise SystemExit(message)
    parsed = as_dict(json.loads(completed.stdout))
    if parsed is None:
        message = f"plugin-check 输出不是对象：{completed.stdout!r}"
        raise SystemExit(message)
    return parsed


def default_quickjs() -> str | None:
    """查找系统 PATH 或仓库 `third_party/runtime/dist` 下已备好的 QuickJS-NG。"""
    found = shutil.which("qjs")
    if found:
        return found
    dist_dir = PLUGIN_DIR.parent.parent / "third_party/runtime/dist"
    for name in ("qjs.exe", "qjs"):
        candidate = dist_dir / name
        if candidate.is_file():
            return str(candidate)
    return None


def mark_mismatch_rules(
    rules: list[dict[str, object]],
    mismatches: Sequence[object],
    url_to_ie_rules: Mapping[str, list[int]],
) -> bool:
    """把静态比对不一致的规则标为 `ask: true`，返回本轮是否有新增标记。"""
    changed = False
    for raw_item in mismatches:
        item = as_dict(raw_item)
        if item is None:
            continue
        r_idx = item.get("rule_index")
        url = str(item.get("url") or "")
        if isinstance(r_idx, int) and not rules[r_idx].get("ask"):
            rules[r_idx]["ask"] = True
            changed = True
            continue
        target_indices = list(url_to_ie_rules.get(url, []))
        if not target_indices:
            host = (urlsplit(url).hostname or "").lower()
            target_indices = [i for i, rule in enumerate(rules) if host_matches_rule(host, rule)]
        for idx in target_indices:
            if not rules[idx].get("ask"):
                rules[idx]["ask"] = True
                changed = True
    return changed


def _as_int(value: object) -> int:
    return int(value) if isinstance(value, (int, float)) else 0


def main() -> int:
    """生成 `claims.json`，通过 `plugin-check` 定位静态差异并自动标上 `ask: true` 后完成全量复核。"""
    parser = argparse.ArgumentParser(description="生成并核对 yt-dlp 插件的 claims.json")
    parser.add_argument(
        "--plugin-check",
        default=os.environ.get("SOLEN_PLUGIN_CHECK"),
        help="plugin-check 可执行文件路径（默认取 SOLEN_PLUGIN_CHECK）",
    )
    parser.add_argument(
        "--quickjs",
        default=os.environ.get("SOLEN_RUNTIME_QUICKJS"),
        help="QuickJS-NG 可执行文件路径（默认取 SOLEN_RUNTIME_QUICKJS）",
    )
    parser.add_argument(
        "--tests-out",
        default=os.environ.get("SOLEN_CLAIMS_TESTS_OUT"),
        help="可选：保存生成的 claims.tests.json 的路径（默认取 SOLEN_CLAIMS_TESTS_OUT）",
    )
    parser.add_argument("--max-ask", type=int, default=30, help="允许标记 ask: true 的规则数上限")
    args = parser.parse_args()
    if not args.plugin_check:
        parser.error("必须通过 --plugin-check 或环境变量 SOLEN_PLUGIN_CHECK 指定 plugin-check 路径")

    yt_dlp_mod = importlib.import_module("yt_dlp")
    site_dir = str(Path(yt_dlp_mod.__file__ or "").resolve().parent.parent)
    rules, test_cases, url_to_ie_rules = collect_extractors()
    claims_path = PLUGIN_DIR / "claims.json"
    write_claims(claims_path, rules)

    with tempfile.TemporaryDirectory(prefix="solen-ytdlp-build-") as temp_str:
        qjs = args.quickjs or default_quickjs()
        tests_path = Path(args.tests_out) if args.tests_out else (Path(temp_str) / "claims.tests.json")
        tests_path.write_text(json.dumps(test_cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        for _ in range(STATIC_CHECK_ROUNDS):
            report = run_plugin_check(args.plugin_check, tests_path, site_dir, qjs, static_only=True)
            mismatches = as_seq(report.get("mismatches"))
            if not mismatches or not mark_mismatch_rules(rules, mismatches, url_to_ie_rules):
                break
            write_claims(claims_path, rules)

        final = run_plugin_check(args.plugin_check, tests_path, site_dir, qjs, static_only=False)
        ask_count = _as_int(final.get("ask_rules"))
        final_mismatches = as_seq(final.get("mismatches"))
        sys.stdout.write(
            f"生成完成：{final.get('total_rules')} 条规则，ask {ask_count} 条，"
            f"核对 {final.get('tested_urls')} 条测试网址（询问进程 {final.get('asked_urls')} 次），"
            f"不一致 {len(final_mismatches)} 条\n"
        )
        if final_mismatches:
            for item in final_mismatches[:20]:
                sys.stderr.write(f"  仍不一致：{item}\n")
            return 1
        if ask_count > args.max_ask:
            sys.stderr.write(f"ask 规则数 {ask_count} 超过上限 {args.max_ask}\n")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
