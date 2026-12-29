"""QuickJS-NG 0.18.0 宿主引导层、协议会话驱动与静态/动态一致性校验器。

与宿主冻结的 QuickJS-NG 启动契约保持 100% 一致：
`qjs --std --memory-limit 262144 -I <bootstrap.js> -m <entry.js> serve`
引导层在插件模块加载前捕获 `std`/`os` 并删除 `globalThis.std`/`os`/`bjson`，
仅向插件暴露受控的 `globalThis.host`（`http` / `crypto` / `kv`）与底层协议桥 `globalThis.__solen_io`。
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    HttpStubHandler = Callable[[Mapping[str, object]], Mapping[str, object]]

QJS_MEMORY_LIMIT_KB = "262144"
DEFAULT_RPC_TIMEOUT_SEC = 15.0
MAX_RANDOM_BYTES = 1024
MAX_STDERR_BYTES = 16 * 1024
ASCII_PRINTABLE_MIN = 0x20
ASCII_DEL = 0x7F

QJS_HOST_BOOTSTRAP_JS = r"""
(function () {
  const _std = globalThis.std;
  const _os = globalThis.os;
  const _scriptArgs = Array.isArray(globalThis.scriptArgs) ? globalThis.scriptArgs.slice() : [];

  delete globalThis.std;
  delete globalThis.os;
  delete globalThis.bjson;

  globalThis.__solen_args = _scriptArgs;

  function _cleanStr(input) {
    let out = "";
    let changed = false;
    for (let i = 0; i < input.length; i += 1) {
      const code = input.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff) {
        if (i + 1 < input.length) {
          const next = input.charCodeAt(i + 1);
          if (next >= 0xdc00 && next <= 0xdfff) {
            out += input[i] + input[i + 1];
            i += 1;
            continue;
          }
        }
        out += "\uFFFD";
        changed = true;
      } else if (code >= 0xdc00 && code <= 0xdfff) {
        out += "\uFFFD";
        changed = true;
      } else {
        out += input[i];
      }
    }
    return changed ? out : input;
  }

  function _sanitizeJson(value, seen) {
    if (value === null || value === undefined) {
      return value;
    }
    const t = typeof value;
    if (t === "number") {
      if (!Number.isFinite(value)) {
        throw new RangeError("协议 JSON 禁止非有限数字");
      }
      return value;
    }
    if (t === "string") {
      return _cleanStr(value);
    }
    if (t === "boolean") {
      return value;
    }
    if (t !== "object") {
      return undefined;
    }
    if (seen.has(value)) {
      throw new TypeError("协议 JSON 存在循环引用");
    }
    seen.add(value);
    try {
      if (Array.isArray(value)) {
        return value.map(function (item) {
          const cleaned = _sanitizeJson(item, seen);
          return cleaned === undefined ? null : cleaned;
        });
      }
      const out = {};
      for (const key of Object.keys(value)) {
        const cleaned = _sanitizeJson(value[key], seen);
        if (cleaned !== undefined) {
          out[_cleanStr(key)] = cleaned;
        }
      }
      return out;
    } finally {
      seen.delete(value);
    }
  }

  function _encodeAsciiJson(value) {
    const raw = JSON.stringify(_sanitizeJson(value, new Set()));
    let out = "";
    for (let i = 0; i < raw.length; i += 1) {
      const code = raw.charCodeAt(i);
      if (code <= 0x7f) {
        out += raw[i];
      } else {
        out += "\\u" + code.toString(16).padStart(4, "0");
      }
    }
    return out;
  }

  function _decodeUtf8(bytes) {
    let out = "";
    let i = 0;
    const len = bytes.length;
    while (i < len) {
      const b0 = bytes[i++];
      if (b0 < 0x80) {
        out += String.fromCharCode(b0);
      } else if ((b0 & 0xe0) === 0xc0 && i < len) {
        const b1 = bytes[i++];
        if ((b1 & 0xc0) === 0x80) {
          const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
          out += cp >= 0x80 ? String.fromCharCode(cp) : "\uFFFD";
        } else {
          out += "\uFFFD";
          i -= 1;
        }
      } else if ((b0 & 0xf0) === 0xe0 && i + 1 < len) {
        const b1 = bytes[i];
        const b2 = bytes[i + 1];
        if ((b1 & 0xc0) === 0x80 && (b2 & 0xc0) === 0x80) {
          const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
          if (cp >= 0x800 && (cp < 0xd800 || cp > 0xdfff)) {
            out += String.fromCharCode(cp);
            i += 2;
          } else {
            out += "\uFFFD";
          }
        } else {
          out += "\uFFFD";
        }
      } else if ((b0 & 0xf8) === 0xf0 && i + 2 < len) {
        const b1 = bytes[i];
        const b2 = bytes[i + 1];
        const b3 = bytes[i + 2];
        if ((b1 & 0xc0) === 0x80 && (b2 & 0xc0) === 0x80 && (b3 & 0xc0) === 0x80) {
          const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
          if (cp >= 0x10000 && cp <= 0x10ffff) {
            out += String.fromCodePoint(cp);
            i += 3;
          } else {
            out += "\uFFFD";
          }
        } else {
          out += "\uFFFD";
        }
      } else {
        out += "\uFFFD";
      }
    }
    return out;
  }

  function _bytesToBase64(bytes) {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const b0 = bytes[i];
      const has1 = i + 1 < bytes.length;
      const has2 = i + 2 < bytes.length;
      const b1 = has1 ? bytes[i + 1] : 0;
      const b2 = has2 ? bytes[i + 2] : 0;
      const triple = (b0 << 16) | (b1 << 8) | b2;
      out += alphabet[(triple >> 18) & 63];
      out += alphabet[(triple >> 12) & 63];
      out += has1 ? alphabet[(triple >> 6) & 63] : "=";
      out += has2 ? alphabet[triple & 63] : "=";
    }
    return out;
  }

  function _normalizeBinaryInput(data) {
    if (typeof data === "string") {
      return { utf8: _cleanStr(data) };
    }
    if (data instanceof Uint8Array) {
      return { base64: _bytesToBase64(data) };
    }
    if (data && typeof data === "object") {
      return data;
    }
    return { utf8: String(data) };
  }

  let _nextCallId = 1;
  const _pendingHostCalls = new Map();
  let _pluginLineHandler = null;
  const _bufferedPluginLines = [];
  let _stdinStarted = false;

  function _writeLine(line) {
    _std.out.puts(line + "\n");
    _std.out.flush();
  }

  function _dispatchIncomingLine(line) {
    if (line === null) {
      for (const [, pending] of _pendingHostCalls) {
        pending.reject(new Error("宿主通道已关闭"));
      }
      _pendingHostCalls.clear();
      if (_pluginLineHandler) {
        _pluginLineHandler(null);
      } else {
        _bufferedPluginLines.push(null);
      }
      return;
    }
    const trimmed = line.trim();
    if (trimmed.length > 0 && trimmed[0] === "{") {
      try {
        const obj = JSON.parse(trimmed);
        if (obj && typeof obj === "object" && obj.host_reply && typeof obj.host_reply === "object") {
          const reply = obj.host_reply;
          const pending = _pendingHostCalls.get(reply.call_id);
          if (pending) {
            _pendingHostCalls.delete(reply.call_id);
            if ("error" in reply && reply.error) {
              const err = new Error(reply.error.message || "宿主调用失败");
              err.name = reply.error.kind || "HostError";
              pending.reject(err);
            } else {
              pending.resolve(reply.ok);
            }
          }
          return;
        }
      } catch (_e) {
        // 非法 JSON 交由插件协议层按规范报错
      }
    }
    if (_pluginLineHandler) {
      _pluginLineHandler(line);
    } else {
      _bufferedPluginLines.push(line);
    }
  }

  function _ensureStdinReader() {
    if (_stdinStarted) {
      return;
    }
    _stdinStarted = true;
    const buf = new ArrayBuffer(4096);
    const view = new Uint8Array(buf);
    let pending = [];

    function flushLines() {
      let start = 0;
      for (let i = 0; i < pending.length; i += 1) {
        if (pending[i] === 0x0a) {
          const end = i > start && pending[i - 1] === 0x0d ? i - 1 : i;
          const slice = new Uint8Array(pending.slice(start, end));
          start = i + 1;
          _dispatchIncomingLine(_decodeUtf8(slice));
        }
      }
      if (start > 0) {
        pending = pending.slice(start);
      }
    }

    const eintr = typeof _os.EINTR === "number" ? -_os.EINTR : -4;
    const defaultEagain = _os.platform === "darwin" ? -35 : -11;
    const eagain = typeof _os.EAGAIN === "number" ? -_os.EAGAIN : defaultEagain;

    _os.setReadHandler(0, function () {
      const n = _os.read(0, buf, 0, view.byteLength);
      if (n < 0 && (n === eintr || n === eagain)) {
        return;
      }
      if (n <= 0) {
        _os.setReadHandler(0, null);
        if (pending.length > 0) {
          const rest = new Uint8Array(pending);
          pending = [];
          _dispatchIncomingLine(_decodeUtf8(rest));
        }
        _dispatchIncomingLine(null);
        return;
      }
      for (let i = 0; i < n; i += 1) {
        pending.push(view[i]);
      }
      flushLines();
    });
  }

  function _closeStdinReader() {
    if (_stdinStarted) {
      _os.setReadHandler(0, null);
    }
    for (const [, pending] of _pendingHostCalls) {
      pending.reject(new Error("宿主通道已关闭"));
    }
    _pendingHostCalls.clear();
  }

  function _callHost(service, method, params) {
    _ensureStdinReader();
    const callId = _nextCallId++;
    return new Promise(function (resolve, reject) {
      _pendingHostCalls.set(callId, { resolve, reject });
      _writeLine(
        _encodeAsciiJson({
          host_call: {
            call_id: callId,
            service: service,
            method: method,
            params: params,
          },
        }),
      );
    });
  }

  globalThis.__solen_io = Object.freeze({
    onLine: function (handler) {
      _pluginLineHandler = handler;
      _ensureStdinReader();
      while (_bufferedPluginLines.length > 0) {
        const next = _bufferedPluginLines.shift();
        handler(next);
      }
    },
    writeLine: _writeLine,
    writeErr: function (text) {
      _std.err.puts(String(text));
      _std.err.flush();
    },
    exit: function (code) {
      _std.exit(code);
    },
    close: _closeStdinReader,
  });

  const httpApi = Object.freeze({
    request: function (req) {
      return _callHost("http", "request", req);
    },
    get: function (url, init) {
      return _callHost("http", "request", Object.assign({}, init || {}, { url: url, method: "GET" }));
    },
    post: function (url, init) {
      return _callHost("http", "request", Object.assign({}, init || {}, { url: url, method: "POST" }));
    },
  });

  const cryptoApi = Object.freeze({
    digest: function (algorithm, data) {
      return _callHost("crypto", "digest", {
        algorithm: algorithm,
        data: _normalizeBinaryInput(data),
      });
    },
    hmac: function (algorithm, key, data) {
      return _callHost("crypto", "hmac", {
        algorithm: algorithm,
        key: _normalizeBinaryInput(key),
        data: _normalizeBinaryInput(data),
      });
    },
    randomBytes: function (length) {
      return _callHost("crypto", "randomBytes", { length: length });
    },
  });

  const kvApi = Object.freeze({
    get: function (key) {
      return _callHost("kv", "get", { key: String(key) });
    },
    set: function (key, value) {
      return _callHost("kv", "set", { key: String(key), value: value });
    },
    delete: function (key) {
      return _callHost("kv", "delete", { key: String(key) });
    },
    list: function (prefix) {
      return _callHost("kv", "list", prefix !== undefined ? { prefix: String(prefix) } : {});
    },
  });

  globalThis.host = Object.freeze({
    http: httpApi,
    crypto: cryptoApi,
    kv: kvApi,
  });
})();
"""


class QjsCheckError(RuntimeError):
    """QuickJS-NG 插件运行或协议校验失败。"""


def _as_dict(value: object) -> dict[str, object] | None:
    if not isinstance(value, dict):
        return None
    return {str(k): v for k, v in cast("dict[object, object]", value).items()}


def _as_list(value: object) -> list[object]:
    if isinstance(value, list):
        return cast("list[object]", value)
    if isinstance(value, tuple):
        return list(cast("tuple[object, ...]", value))
    return []


def find_quickjs_binary(solen_core: Path | None = None) -> Path | None:
    """按环境变量、主仓库随带目录与 PATH 顺序查找 QuickJS-NG 可执行文件。"""
    exe_name = "qjs.exe" if sys.platform == "win32" else "qjs"
    env_bin = os.environ.get("SOLEN_QJS_BIN")
    if env_bin:
        cand = Path(env_bin)
        if cand.is_file():
            return cand.resolve()

    repo_root = Path(__file__).resolve().parent.parent
    candidates: list[Path] = []
    if solen_core is not None:
        candidates.append(solen_core / "third_party/runtime/dist" / exe_name)
    env_core = os.environ.get("SOLEN_CORE_DIR")
    if env_core:
        candidates.append(Path(env_core) / "third_party/runtime/dist" / exe_name)
    candidates.extend(
        [
            repo_root.parent / "solen/third_party/runtime/dist" / exe_name,
            repo_root.parent / "hs-dlx/third_party/runtime/dist" / exe_name,
        ]
    )
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()

    from_path = shutil.which(exe_name) or shutil.which("qjs")
    return Path(from_path).resolve() if from_path else None


MAX_DOMAIN_LEN = 253
MAX_LABEL_LEN = 63
ASCII_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
FORBIDDEN_QJS_SPECIFIERS: tuple[str, ...] = ("qjs:os", "qjs:std", "qjs:bjson")
FORBIDDEN_QJS_SYNTAX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("动态 import()", re.compile(r"\bimport\s*\(")),
    ("外部 import/export ... from 语句", re.compile(r"\b(?:import|export)\b[^;]*\bfrom\s*\"\"")),
    ("eval() 动态求值", re.compile(r"\beval\s*\(")),
    ("Function 构造器动态求值", re.compile(r"\bFunction\s*\(")),
)


def _scan_template_chunk(code: str, pos: int, out: list[str], depths: list[int]) -> int:
    n = len(code)
    out.append('""')
    while pos < n:
        ch = code[pos]
        if ch == "\\":
            pos += 2
            continue
        if ch == "`":
            return pos + 1
        if ch == "$" and pos + 1 < n and code[pos + 1] == "{":
            depths.append(1)
            out.append(" ( ")
            return pos + 2
        pos += 1
    return pos


def _skip_js_comment_or_quote(code: str, pos: int, out: list[str]) -> int | None:
    n = len(code)
    ch = code[pos]
    nxt = code[pos + 1] if pos + 1 < n else ""
    if ch == "/" and nxt == "/":
        pos += 2
        while pos < n and code[pos] != "\n":
            pos += 1
        out.append("\n")
        return pos
    if ch == "/" and nxt == "*":
        pos += 2
        while pos + 1 < n and not (code[pos] == "*" and code[pos + 1] == "/"):
            pos += 1
        out.append(" ")
        return pos + 2
    if ch in {'"', "'"}:
        pos += 1
        while pos < n and code[pos] != ch:
            pos += 2 if code[pos] == "\\" else 1
        out.append('""')
        return pos + 1
    return None


def _strip_js_comments_and_strings(code: str) -> str:
    out: list[str] = []
    depths: list[int] = []
    i = 0
    n = len(code)
    while i < n:
        skipped = _skip_js_comment_or_quote(code, i, out)
        if skipped is not None:
            i = skipped
            continue
        ch = code[i]
        if ch == "`":
            i = _scan_template_chunk(code, i + 1, out, depths)
            continue
        if depths and ch == "{":
            depths[-1] += 1
        elif depths and ch == "}":
            depths[-1] -= 1
            if depths[-1] == 0:
                depths.pop()
                out.append(" ) ")
                i = _scan_template_chunk(code, i + 1, out, depths)
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def assert_safe_quickjs_entry(entry_path: Path) -> None:
    """在启动 QuickJS-NG 前静态拦截 `qjs:os`/`qjs:std` 导入与动态代码求值，防范校验阶段逃逸。"""
    source = entry_path.read_text(encoding="utf-8")
    for spec in FORBIDDEN_QJS_SPECIFIERS:
        if spec in source:
            msg = f"QuickJS 插件入口禁止引用内置模块 {spec!r}：{entry_path.name}"
            raise QjsCheckError(msg)
    stripped = _strip_js_comments_and_strings(source)
    for label, pattern in FORBIDDEN_QJS_SYNTAX_PATTERNS:
        if pattern.search(stripped):
            msg = f"QuickJS 插件入口包含禁止语法（{label}）：{entry_path.name}"
            raise QjsCheckError(msg)


def is_valid_host_pattern(raw: str) -> bool:
    """校验主机模式（精确 ASCII 域名如 `api.example.com` 或严格子域通配 `*.example.org`，禁止 IP 通配）。"""
    if not raw or not raw.isascii() or any(ch.isspace() for ch in raw):
        return False
    wildcard = raw.startswith("*.")
    domain = raw[2:] if wildcard else raw
    if (
        not domain
        or len(domain) > MAX_DOMAIN_LEN
        or "*" in domain
        or "/" in domain
        or ":" in domain
        or "?" in domain
        or "#" in domain
        or "@" in domain
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in domain
    ):
        return False
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        return not wildcard
    labels = domain.split(".")
    return all(len(label) <= MAX_LABEL_LEN and ASCII_LABEL_RE.match(label) is not None for label in labels)


def host_matches_pattern(host: str, pattern: str) -> bool:
    """判断小写主机名是否命中单个主机模式。"""
    lower_host = host.lower()
    lower_pat = pattern.lower()
    if lower_pat.startswith("*."):
        suffix = lower_pat[1:]
        return lower_host.endswith(suffix) and len(lower_host) > len(suffix)
    return lower_host == lower_pat


def host_matches_allowlist(host: str, allowlist: Sequence[str]) -> bool:
    """判断主机名是否命中 `network` 域名白名单。"""
    return any(host_matches_pattern(host, pat) for pat in allowlist)


def _decode_crypto_bytes(raw: object) -> bytes:
    if isinstance(raw, str):
        return raw.encode("utf-8")
    obj = _as_dict(raw)
    if obj is None:
        return b""
    if isinstance(obj.get("utf8"), str):
        return str(obj["utf8"]).encode("utf-8")
    if isinstance(obj.get("hex"), str):
        return bytes.fromhex(str(obj["hex"]))
    if isinstance(obj.get("base64"), str):
        return base64.b64decode(str(obj["base64"]))
    return b""


@dataclass
class QjsRpcResult:
    """单次向 QuickJS-NG 插件发送协议请求的终态结果与中间通知。"""

    req_id: int
    ok: dict[str, object] | None
    error: dict[str, object] | None
    stages: list[str] = field(default_factory=list)
    progresses: list[dict[str, object]] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)


class QjsPluginSession:
    """真实 QuickJS-NG 0.18.0 插件子进程协议会话（支持并发请求、取消与 `host.*` 反向帧）。"""

    def __init__(
        self,
        plugin_dir: Path,
        *,
        qjs_bin: Path,
        entry_rel: str,
        network_allowlist: Sequence[str] = (),
        http_handler: HttpStubHandler | None = None,
    ) -> None:
        """初始化 QuickJS-NG 插件会话（默认按 `network_allowlist` 最小权限拒绝未声明域名）。"""
        self.plugin_dir = plugin_dir.resolve()
        self.qjs_bin = qjs_bin.resolve()
        self.entry_rel = entry_rel
        self.network_allowlist = list(network_allowlist)
        self.http_handler = http_handler
        self._tmp = tempfile.TemporaryDirectory(prefix="solen-qjs-")
        self.data_dir = Path(self._tmp.name) / "data"
        self.cache_dir = Path(self._tmp.name) / "cache"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.kv_store: dict[str, object] = {}
        self.http_calls: list[dict[str, object]] = []
        self._proc: subprocess.Popen[str] | None = None
        self._host_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, tuple[queue.Queue[QjsRpcResult], list[str], list[dict[str, object]], list[str]]] = {}
        self._next_id = 1
        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._stderr_chunks: list[str] = []
        self._stderr_bytes = 0
        self._reader_error: str | None = None

    def start(self) -> None:
        """以宿主一致命令行拉起 `qjs --std --memory-limit 262144 -I <bootstrap> -m <entry> serve`。"""
        entry_path = (self.plugin_dir / self.entry_rel).resolve()
        if not entry_path.is_relative_to(self.plugin_dir) or not entry_path.is_file():
            msg = f"QuickJS 入口文件不存在或越界：{self.entry_rel}"
            raise QjsCheckError(msg)
        assert_safe_quickjs_entry(entry_path)

        bootstrap_path = Path(self._tmp.name) / "solen_plugin_qjs.js"
        bootstrap_path.write_text(QJS_HOST_BOOTSTRAP_JS, encoding="utf-8")

        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(Path(self._tmp.name)),
        }
        self._proc = subprocess.Popen(
            [
                str(self.qjs_bin),
                "--std",
                "--memory-limit",
                QJS_MEMORY_LIMIT_KB,
                "-I",
                str(bootstrap_path),
                "-m",
                str(entry_path),
                "serve",
            ],
            cwd=self.data_dir,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            start_new_session=True,
        )
        self._stdout_thread = threading.Thread(target=self._read_stdout_loop, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stderr_thread.start()

    def _drain_stderr(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        while True:
            chunk = proc.stderr.read(1024)
            if not chunk:
                break
            if self._stderr_bytes < MAX_STDERR_BYTES:
                remain = MAX_STDERR_BYTES - self._stderr_bytes
                self._stderr_chunks.append(chunk[:remain])
                self._stderr_bytes += len(chunk[:remain])

    def _write_json_line(self, payload: Mapping[str, object]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            msg = "QuickJS 进程未启动或 stdin 已关闭"
            raise QjsCheckError(msg)
        line = json.dumps(payload, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n"
        with self._write_lock:
            proc.stdin.write(line)
            proc.stdin.flush()

    def _handle_host_call(self, call_obj: Mapping[str, object]) -> None:
        call_id = call_obj.get("call_id")
        service = str(call_obj.get("service") or "")
        method = str(call_obj.get("method") or "")
        params = _as_dict(call_obj.get("params")) or {}
        try:
            result = self._execute_host_service(service, method, params)
            with contextlib.suppress(QjsCheckError, OSError):
                self._write_json_line({"host_reply": {"call_id": call_id, "ok": result}})
        except (QjsCheckError, OSError, ValueError, KeyError, TypeError) as err:
            with contextlib.suppress(QjsCheckError, OSError):
                self._write_json_line(
                    {
                        "host_reply": {
                            "call_id": call_id,
                            "error": {"kind": "network", "message": str(err)},
                        }
                    }
                )

    def _execute_host_service(self, service: str, method: str, params: Mapping[str, object]) -> object:
        if service == "http" and method == "request":
            return self._handle_host_http(params)
        if service == "crypto":
            return self._handle_host_crypto(method, params)
        if service == "kv":
            return self._handle_host_kv(method, params)
        msg = f"未知宿主服务调用：{service}.{method}"
        raise QjsCheckError(msg)

    def _handle_host_http(self, params: Mapping[str, object]) -> Mapping[str, object]:
        url = str(params.get("url") or "").strip()
        if "\\" in url or any(ord(ch) < ASCII_PRINTABLE_MIN or ord(ch) == ASCII_DEL for ch in url):
            msg = f"非法 HTTP URL（禁止反斜杠与控制字符）：{url!r}"
            raise QjsCheckError(msg)
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            msg = f"非法 HTTP URL：{url!r}"
            raise QjsCheckError(msg)
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            msg = "HTTP URL 禁止在主机段携带 userinfo 凭据"
            raise QjsCheckError(msg)
        if not host_matches_allowlist(parsed.hostname, self.network_allowlist):
            msg = f"域名 {parsed.hostname} 不在插件 network 白名单内"
            raise QjsCheckError(msg)
        with self._host_lock:
            self.http_calls.append(dict(params))
        if self.http_handler is None:
            msg = f"校验模式未开放真实外网请求：{url}"
            raise QjsCheckError(msg)
        return self.http_handler(params)

    def _handle_host_crypto(self, method: str, params: Mapping[str, object]) -> object:
        if method == "digest":
            algo = str(params.get("algorithm") or "")
            raw = _decode_crypto_bytes(params.get("data"))
            if algo == "md5":
                return hashlib.md5(raw, usedforsecurity=False).hexdigest()
            if algo == "sha1":
                return hashlib.sha1(raw, usedforsecurity=False).hexdigest()
            if algo == "sha256":
                return hashlib.sha256(raw).hexdigest()
            msg = f"不支持的摘要算法：{algo!r}"
            raise QjsCheckError(msg)
        if method == "hmac":
            algo = str(params.get("algorithm") or "")
            key = _decode_crypto_bytes(params.get("key"))
            data = _decode_crypto_bytes(params.get("data"))
            if algo == "sha1":
                digest = hmac.new(key, data, hashlib.sha1).digest()
            elif algo == "sha256":
                digest = hmac.new(key, data, hashlib.sha256).digest()
            else:
                msg = f"不支持的 HMAC 算法：{algo!r}"
                raise QjsCheckError(msg)
            return {
                "hex": digest.hex(),
                "base64": base64.b64encode(digest).decode("ascii"),
            }
        if method == "randomBytes":
            raw_len = params.get("length")
            if isinstance(raw_len, bool) or not isinstance(raw_len, int) or not (1 <= raw_len <= MAX_RANDOM_BYTES):
                msg = f"randomBytes 长度非法：{raw_len!r}"
                raise QjsCheckError(msg)
            return secrets.token_hex(raw_len)
        msg = f"未知 crypto 方法：{method!r}"
        raise QjsCheckError(msg)

    def _handle_host_kv(self, method: str, params: Mapping[str, object]) -> object:
        with self._host_lock:
            if method == "get":
                key = str(params.get("key") or "")
                return self.kv_store.get(key)
            if method == "set":
                key = str(params.get("key") or "")
                self.kv_store[key] = params.get("value")
                return None
            if method == "delete":
                key = str(params.get("key") or "")
                return self.kv_store.pop(key, None) is not None
            if method == "list":
                prefix = params.get("prefix")
                keys = sorted(self.kv_store)
                if isinstance(prefix, str) and prefix:
                    return [k for k in keys if k.startswith(prefix)]
                return keys
        msg = f"未知 kv 方法：{method!r}"
        raise QjsCheckError(msg)

    def _read_stdout_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            for raw_line in proc.stdout:
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                if not line.isascii():
                    self._reader_error = f"插件输出了非 ASCII 协议行：{line[:120]!r}"
                    break
                obj = _as_dict(json.loads(line))
                if obj is None:
                    self._reader_error = f"插件输出了非对象 JSON：{line[:120]!r}"
                    break
                host_call = _as_dict(obj.get("host_call"))
                if host_call is not None:
                    threading.Thread(target=self._handle_host_call, args=(host_call,), daemon=True).start()
                    continue
                self._route_protocol_message(obj, line)
        except (QjsCheckError, OSError, ValueError, json.JSONDecodeError) as err:
            self._reader_error = str(err)
        finally:
            self._fail_all_pending()

    def _route_protocol_message(self, obj: Mapping[str, object], raw_line: str) -> None:
        raw_id = obj.get("id", 0)
        req_id = int(raw_id) if isinstance(raw_id, (int, float)) and not isinstance(raw_id, bool) else 0
        with self._pending_lock:
            entry = self._pending.get(req_id)
            if entry is None:
                return
            result_q, stages, progresses, raw_lines = entry
            raw_lines.append(raw_line)
            if isinstance(obj.get("stage"), str):
                stages.append(str(obj["stage"]))
                return
            prog_obj = _as_dict(obj.get("progress"))
            if prog_obj is not None:
                progresses.append(prog_obj)
                return
            if "ok" in obj or "error" in obj:
                self._pending.pop(req_id, None)
                result_q.put(
                    QjsRpcResult(
                        req_id=req_id,
                        ok=_as_dict(obj.get("ok")),
                        error=_as_dict(obj.get("error")),
                        stages=stages,
                        progresses=progresses,
                        raw_lines=raw_lines,
                    )
                )

    def _fail_all_pending(self) -> None:
        stderr_out = "".join(self._stderr_chunks).strip()
        reason = self._reader_error or f"QuickJS 进程已退出（stderr: {stderr_out}）"
        with self._pending_lock:
            pending_items = list(self._pending.items())
            self._pending.clear()
        for req_id, (result_q, stages, progresses, raw_lines) in pending_items:
            result_q.put(
                QjsRpcResult(
                    req_id=req_id,
                    ok=None,
                    error={"kind": "crashed", "message": reason},
                    stages=stages,
                    progresses=progresses,
                    raw_lines=raw_lines,
                )
            )

    def send_async(
        self, payload: Mapping[str, object], *, req_id: int | None = None
    ) -> tuple[int, queue.Queue[QjsRpcResult]]:
        """异步发送单条协议请求并返回 `(req_id, 结果队列)`（支持并发发送 `cancel`）。"""
        actual_id = req_id if req_id is not None else self._next_id
        if req_id is None:
            self._next_id += 1
        result_q: queue.Queue[QjsRpcResult] = queue.Queue(maxsize=1)
        with self._pending_lock:
            self._pending[actual_id] = (result_q, [], [], [])
        full = dict(payload)
        full["id"] = actual_id
        self._write_json_line(full)
        return actual_id, result_q

    def request(
        self,
        payload: Mapping[str, object],
        *,
        req_id: int | None = None,
        timeout: float = DEFAULT_RPC_TIMEOUT_SEC,
    ) -> QjsRpcResult:
        """同步发送协议请求并等待终态响应。"""
        actual_id, result_q = self.send_async(payload, req_id=req_id)
        try:
            res = result_q.get(timeout=timeout)
        except queue.Empty as err:
            msg = f"QuickJS 请求 id={actual_id} op={payload.get('op')!r} 超时（>{timeout}s）"
            raise QjsCheckError(msg) from err
        if self._reader_error:
            raise QjsCheckError(self._reader_error)
        return res

    def hello(
        self,
        *,
        settings: Mapping[str, object] | None = None,
        contracts: Mapping[str, Sequence[int]] | None = None,
    ) -> QjsRpcResult:
        """发送标准协议第 3 版 `hello` 握手请求（`id: 0`）。"""
        hello_contracts = (
            dict(contracts)
            if contracts is not None
            else {
                "claims": [1],
                "storage": [1],
                "generic": [1],
                "video": [1],
                "torrent": [1],
                "postprocess": [1],
                "cloud": [1],
            }
        )
        return self.request(
            {
                "op": "hello",
                "protocol": 3,
                "data_dir": str(self.data_dir),
                "cache_dir": str(self.cache_dir),
                "settings": dict(settings or {}),
                "contracts": hello_contracts,
                "proxy": "",
            },
            req_id=0,
        )

    def shutdown_and_close(self) -> int | None:
        """先发送 `shutdown` 协议消息等待优雅退出，再关闭管道与清理临时目录，返回退出码。"""
        exit_code: int | None = None
        proc = self._proc
        try:
            if proc is not None:
                if proc.poll() is None:
                    with contextlib.suppress(QjsCheckError, OSError):
                        self.request({"op": "shutdown"}, timeout=3.0)
                    try:
                        exit_code = proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        if proc.stdin is not None:
                            with contextlib.suppress(OSError):
                                proc.stdin.close()
                        try:
                            exit_code = proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            exit_code = proc.wait(timeout=3.0)
                else:
                    exit_code = proc.returncode
                self._proc = None
                for pipe in (proc.stdin, proc.stdout, proc.stderr):
                    if pipe is not None:
                        with contextlib.suppress(OSError):
                            pipe.close()
                if self._stdout_thread is not None:
                    self._stdout_thread.join(timeout=1.0)
                if self._stderr_thread is not None:
                    self._stderr_thread.join(timeout=1.0)
        finally:
            self._proc = None
            self._tmp.cleanup()
        return exit_code


def _expand_all_claim_rules(plugin_dir: Path, manifest: Mapping[str, object]) -> list[dict[str, object]]:
    rules: list[dict[str, object]] = []
    raw_claims = manifest.get("claims")
    if isinstance(raw_claims, str):
        claims_file = plugin_dir / raw_claims
        raw_list = _as_list(json.loads(claims_file.read_text(encoding="utf-8")))
        rules.extend(item for item in (_as_dict(c) for c in raw_list) if item is not None)
    elif raw_claims is not None:
        rules.extend(item for item in (_as_dict(c) for c in _as_list(raw_claims)) if item is not None)

    provides = _as_dict(manifest.get("provides"))
    claims_spec = _as_dict(provides.get("claims")) if provides is not None else None
    if claims_spec is not None:
        hosts = [h for h in _as_list(claims_spec.get("hosts")) if isinstance(h, str) and h.strip()]
        patterns = [p for p in _as_list(claims_spec.get("patterns")) if isinstance(p, str) and p.strip()]
        base: dict[str, object] = {}
        if hosts:
            base["hosts"] = hosts
        if bool(claims_spec.get("any_host", False)):
            base["any_host"] = True
        if isinstance(claims_spec.get("refuse"), str) and claims_spec["refuse"]:
            base["refuse"] = claims_spec["refuse"]
        if bool(claims_spec.get("ask", False)):
            base["ask"] = True
        if not patterns:
            rules.append(base)
        else:
            rules.extend({**base, "pattern": pat} for pat in patterns)
    return rules


def _eval_claim_url(
    url: str,
    rules: Sequence[Mapping[str, object]],
    session: QjsPluginSession,
) -> tuple[str, bool]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return "none", False
    hostname = parsed.hostname.lower()
    for rule in rules:
        any_host = bool(rule.get("any_host", False))
        hosts = [str(h) for h in _as_list(rule.get("hosts")) if isinstance(h, str)]
        if not any_host and not host_matches_allowlist(hostname, hosts):
            continue
        raw_pat = rule.get("pattern")
        if isinstance(raw_pat, str) and raw_pat and re.search(raw_pat, url) is None:
            continue
        if bool(rule.get("ask", False)):
            resp = session.request({"op": "claim", "url": url})
            if resp.ok is None:
                msg = f"claim 询问失败：{resp.error}"
                raise QjsCheckError(msg)
            return str(resp.ok.get("claim") or "none"), True
        if rule.get("refuse") == "drm":
            return "drm", False
        return "claim", False
    return "none", False


def _verify_qjs_hello(
    session: QjsPluginSession,
    *,
    plugin_id: str,
    expected_version: str,
    manifest_ops: set[str],
) -> None:
    hello_res = session.hello()
    if hello_res.ok is None:
        msg = f"QuickJS 插件 {plugin_id} hello 握手失败：{hello_res.error}"
        raise QjsCheckError(msg)
    if hello_res.ok.get("id") != plugin_id:
        msg = f"QuickJS hello 返回 id={hello_res.ok.get('id')!r} 与清单 {plugin_id!r} 不一致"
        raise QjsCheckError(msg)
    if hello_res.ok.get("version") != expected_version:
        msg = f"QuickJS hello 返回 version={hello_res.ok.get('version')!r} 与清单 {expected_version!r} 不一致"
        raise QjsCheckError(msg)
    ack_ops = {str(op) for op in _as_list(hello_res.ok.get("ops")) if isinstance(op, str)}
    missing_ops = sorted(manifest_ops - ack_ops)
    if missing_ops:
        msg = f"QuickJS hello 返回 ops 缺少清单声明的操作：{missing_ops}"
        raise QjsCheckError(msg)


def _run_qjs_claims_tests(
    plugin_dir: Path,
    rules: Sequence[Mapping[str, object]],
    session: QjsPluginSession,
    *,
    max_ask: int,
) -> tuple[int, int]:
    tests_file = plugin_dir / "claims.tests.json"
    if not tests_file.is_file():
        return 0, 0
    tested_urls = 0
    asked_urls = 0
    raw_cases = _as_list(json.loads(tests_file.read_text(encoding="utf-8")))
    for idx, raw_case in enumerate(raw_cases):
        case = _as_dict(raw_case)
        if case is None:
            msg = f"claims.tests.json[{idx}] 须为 JSON 对象"
            raise QjsCheckError(msg)
        url = str(case.get("url") or "")
        expected = str(case.get("expect") or "")
        actual, did_ask = _eval_claim_url(url, rules, session)
        tested_urls += 1
        if did_ask:
            asked_urls += 1
            if asked_urls > max_ask:
                msg = f"claims.tests.json 触发 ask 次数超过上限 {max_ask}"
                raise QjsCheckError(msg)
        if actual != expected:
            msg = f"claims.tests.json[{idx}] ({url}) 预期 {expected!r}，实际 {actual!r}"
            raise QjsCheckError(msg)
    return tested_urls, asked_urls


def run_quickjs_plugin_check(
    plugin_dir: Path,
    qjs_bin: Path,
    manifest: Mapping[str, object],
    *,
    max_ask: int = 30,
) -> dict[str, object]:
    """用真实 QuickJS-NG 0.18.0 对纯 QuickJS 插件执行握手、认领测试与优雅关停校验。"""
    plugin_id = str(manifest.get("id") or "")
    expected_version = str(manifest.get("version") or "")
    entry_rel = str(manifest.get("entry") or "")
    network = [str(h) for h in _as_list(manifest.get("network")) if isinstance(h, str)]
    manifest_ops = {str(op) for op in _as_list(manifest.get("ops")) if isinstance(op, str)}

    rules = _expand_all_claim_rules(plugin_dir, manifest)
    ask_rules = sum(1 for r in rules if bool(r.get("ask", False)))

    session = QjsPluginSession(
        plugin_dir,
        qjs_bin=qjs_bin,
        entry_rel=entry_rel,
        network_allowlist=network,
    )
    tested_urls = 0
    asked_urls = 0
    try:
        session.start()
        _verify_qjs_hello(
            session,
            plugin_id=plugin_id,
            expected_version=expected_version,
            manifest_ops=manifest_ops,
        )
        tested_urls, asked_urls = _run_qjs_claims_tests(plugin_dir, rules, session, max_ask=max_ask)
    finally:
        exit_code = session.shutdown_and_close()

    if exit_code not in (0, None):
        msg = f"QuickJS 插件 {plugin_id} shutdown 后退出码非 0：{exit_code}"
        raise QjsCheckError(msg)

    return {
        "plugin_id": plugin_id,
        "version": expected_version,
        "isolated": False,
        "isolation": "QuickJS-NG 静态与协议校验（未启 OS 沙盒）",
        "total_rules": len(rules),
        "ask_rules": ask_rules,
        "tested_urls": tested_urls,
        "asked_urls": asked_urls,
        "legacy_compatible": False,
        "mismatches": [],
    }
