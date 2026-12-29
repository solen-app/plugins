// Built with @solen/plugin-sdk (target: es2023, QuickJS-NG ESM)
// solen-sdk:abort.js
var SolenAbortSignalImpl = class {
  _aborted = false;
  _reason = void 0;
  _listeners = [];
  get aborted() {
    return this._aborted;
  }
  get reason() {
    return this._reason;
  }
  addEventListener(type, listener, options) {
    if (type !== "abort") {
      return;
    }
    if (this._aborted) {
      listener();
      return;
    }
    for (const entry of this._listeners) {
      if (entry.listener === listener) {
        return;
      }
    }
    this._listeners.push({ listener, once: Boolean(options?.once) });
  }
  removeEventListener(type, listener) {
    if (type !== "abort") {
      return;
    }
    const idx = this._listeners.findIndex((entry) => entry.listener === listener);
    if (idx >= 0) {
      this._listeners.splice(idx, 1);
    }
  }
  throwIfAborted() {
    if (this._aborted) {
      if (this._reason instanceof Error) {
        throw this._reason;
      }
      const err = new Error(typeof this._reason === "string" ? this._reason : "操作已取消");
      err.name = "AbortError";
      throw err;
    }
  }
  _trigger(reason) {
    if (this._aborted) {
      return;
    }
    this._aborted = true;
    this._reason = reason;
    const snapshot = this._listeners.slice();
    this._listeners.length = 0;
    for (const entry of snapshot) {
      try {
        entry.listener();
      } catch {
      }
    }
  }
};
var SolenAbortController = class {
  signal;
  _signalImpl;
  constructor() {
    this._signalImpl = new SolenAbortSignalImpl();
    this.signal = this._signalImpl;
  }
  abort(reason) {
    const finalReason = reason !== void 0 ? reason : new Error("已取消");
    this._signalImpl._trigger(finalReason);
  }
};

// solen-sdk:json.js
function cleanString(input) {
  let out = "";
  let changed = false;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 55296 && code <= 56319) {
      if (i + 1 < input.length) {
        const next = input.charCodeAt(i + 1);
        if (next >= 56320 && next <= 57343) {
          out += input[i] + input[i + 1];
          i += 1;
          continue;
        }
      }
      out += "�";
      changed = true;
    } else if (code >= 56320 && code <= 57343) {
      out += "�";
      changed = true;
    } else {
      out += input[i];
    }
  }
  return changed ? out : input;
}
function sanitizeJsonValue(value, seen) {
  if (value === null || value === void 0) {
    return value;
  }
  const t = typeof value;
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new RangeError(`协议 JSON 禁止序列化非有限数字：${String(value)}`);
    }
    return value;
  }
  if (t === "bigint") {
    throw new TypeError("协议 JSON 不支持 BigInt，请转为有限整数或字符串");
  }
  if (t === "string") {
    return cleanString(value);
  }
  if (t === "boolean") {
    return value;
  }
  if (t !== "object") {
    return void 0;
  }
  const obj = value;
  if (seen.has(obj)) {
    throw new TypeError("协议 JSON 存在循环引用");
  }
  const maybeToJson = obj.toJSON;
  if (typeof maybeToJson === "function") {
    seen.add(obj);
    try {
      return sanitizeJsonValue(maybeToJson.call(obj), seen);
    } finally {
      seen.delete(obj);
    }
  }
  seen.add(obj);
  try {
    if (Array.isArray(obj)) {
      return obj.map((item) => {
        const cleaned = sanitizeJsonValue(item, seen);
        return cleaned === void 0 ? null : cleaned;
      });
    }
    const record = obj;
    const result = {};
    for (const key of Object.keys(record)) {
      const cleaned = sanitizeJsonValue(record[key], seen);
      if (cleaned !== void 0) {
        result[cleanString(key)] = cleaned;
      }
    }
    return result;
  } finally {
    seen.delete(obj);
  }
}
function encodeAsciiJson(value) {
  const sanitized = sanitizeJsonValue(value, /* @__PURE__ */ new Set());
  const raw = JSON.stringify(sanitized);
  if (raw === void 0) {
    throw new TypeError("协议消息顶层不能序列化为 undefined");
  }
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code <= 127) {
      out += raw[i];
    } else {
      out += "\\u" + code.toString(16).padStart(4, "0");
    }
  }
  return out;
}

// solen-sdk:errors.js
var SENSITIVE_HEADER_PATTERNS = [
  /((?:["'])?authorization(?:["'])?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:bearer|basic|token)\s+[^\s,;'"`}\]]+|\[REDACTED\]|[^\s,;'"`}\]]+)/gi,
  /((?:["'])?(?:set-)?cookie(?:["'])?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\[REDACTED\]|[^\r\n,}]+)/gi,
  /(["']?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|otp|session[_-]?id)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\[REDACTED\]|[^\s,&;'"}\]]+)/gi,
  /([?&](?:token|key|api_key|apikey|access_token|password|passwd|secret|auth|sig|signature)=)(?:\[REDACTED\]|[^&#\s]+)/gi,
  /(https?:\/\/)([^/\s?#@]+@)/gi
];
function redactSecrets(text) {
  let out = cleanString(text);
  for (let i = 0; i < SENSITIVE_HEADER_PATTERNS.length; i += 1) {
    const pattern = SENSITIVE_HEADER_PATTERNS[i];
    if (i === SENSITIVE_HEADER_PATTERNS.length - 1) {
      out = out.replace(pattern, "$1[REDACTED]@");
    } else {
      out = out.replace(pattern, "$1[REDACTED]");
    }
  }
  return out;
}
function mapCodeToWireKind(code) {
  switch (code) {
    case "auth":
      return { kind: "login", defaultReason: "auth" };
    case "network":
      return { kind: "network" };
    case "rate_limit":
      return { kind: "rate_limited" };
    case "invalid_input":
      return { kind: "other", defaultReason: "invalid_input" };
    case "not_found":
      return { kind: "unavailable", defaultReason: "not_found" };
    case "unsupported":
      return { kind: "unsupported" };
    case "cancelled":
      return { kind: "cancelled" };
    case "account_required":
      return { kind: "account_required", defaultReason: "missing" };
    case "drm":
      return { kind: "drm" };
    case "blocked":
      return { kind: "blocked" };
    case "geo":
      return { kind: "geo" };
    case "changed":
      return { kind: "changed" };
    case "other":
      return { kind: "other" };
  }
}
var PluginError = class _PluginError extends Error {
  code;
  reason;
  accountId;
  constructor(code, message, options) {
    const safeMessage = redactSecrets(message || code);
    super(safeMessage);
    this.name = "PluginError";
    this.code = code;
    if (options?.reason !== void 0) {
      this.reason = redactSecrets(options.reason);
    }
    if (options?.accountId !== void 0) {
      this.accountId = cleanString(options.accountId);
    }
    if (options?.cause !== void 0) {
      this.cause = options.cause;
    }
  }
  /**
   * 序列化为宿主协议 `WireError` 对象。
   */
  toWire(proxyToRedact) {
    const mapped = mapCodeToWireKind(this.code);
    let message = redactSecrets(this.message);
    let reason = this.reason !== void 0 ? redactSecrets(this.reason) : mapped.defaultReason;
    if (proxyToRedact && proxyToRedact.length > 0) {
      const needle = proxyToRedact.replace(/\/+$/, "");
      if (needle.length > 0) {
        message = message.split(needle).join("<redacted>");
        if (reason !== void 0) {
          reason = reason.split(needle).join("<redacted>");
        }
      }
    }
    const payload = {
      kind: mapped.kind,
      message
    };
    if (reason !== void 0 && reason.length > 0) {
      payload.reason = reason;
    }
    if (this.accountId !== void 0 && this.accountId.length > 0) {
      payload.account_id = this.accountId;
    }
    return payload;
  }
  static auth(message, options) {
    return new _PluginError("auth", message, options);
  }
  static accountRequired(message, reason = "missing", accountId) {
    return new _PluginError("account_required", message, { reason, accountId });
  }
  static network(message, options) {
    return new _PluginError("network", message, options);
  }
  static rateLimit(message, options) {
    return new _PluginError("rate_limit", message, options);
  }
  static invalidInput(message, options) {
    return new _PluginError("invalid_input", message, options);
  }
  static notFound(message, options) {
    return new _PluginError("not_found", message, options);
  }
  static unsupported(message, options) {
    return new _PluginError("unsupported", message, options);
  }
  static cancelled(message = "已取消") {
    return new _PluginError("cancelled", message);
  }
};
function errorToWire(err, proxyToRedact) {
  if (err instanceof PluginError) {
    return err.toWire(proxyToRedact);
  }
  if (err instanceof Error && err.name === "AbortError") {
    return PluginError.cancelled(err.message || "已取消").toWire(proxyToRedact);
  }
  const rawMessage = err instanceof Error ? err.message || err.name : String(err);
  return new PluginError("other", rawMessage || "插件执行失败").toWire(proxyToRedact);
}

// solen-sdk:runtime.js
var PROTOCOL_V3 = 3;
var CONTRACT_VERSION_1 = 1;
function getGlobals() {
  return globalThis;
}
function isPlainRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function extractReqId(req) {
  const raw = req["id"];
  if (typeof raw === "number" && Number.isFinite(raw) && raw >= 0) {
    return Math.trunc(raw);
  }
  return 0;
}
function extractDeclaredContracts(provides) {
  const out = {};
  const entries = [
    ["claims", provides.claims],
    ["storage", provides.storage],
    ["generic", provides.generic],
    ["video", provides.video],
    ["torrent", provides.torrent],
    ["postprocess", provides.postprocess],
    ["cloud", provides.cloud]
  ];
  for (const [name, spec] of entries) {
    if (spec === void 0) {
      continue;
    }
    const ver = spec.version;
    if (typeof ver === "number" && Number.isInteger(ver) && ver >= 1) {
      out[name] = ver;
    } else if (name === "claims") {
      out[name] = CONTRACT_VERSION_1;
    }
  }
  return out;
}
function negotiateContracts(declared, req) {
  const hostContracts = req["contracts"];
  if (!isPlainRecord(hostContracts)) {
    return { contracts: { ...declared } };
  }
  const negotiated = {};
  for (const [name, version] of Object.entries(declared)) {
    const rawSupported = hostContracts[name];
    if (rawSupported === void 0) {
      continue;
    }
    const supported = Array.isArray(rawSupported) ? rawSupported.filter((v) => typeof v === "number" && Number.isInteger(v)) : [];
    if (!supported.includes(version)) {
      return { error: `宿主不支持契约 ${name} 第 ${version} 版` };
    }
    negotiated[name] = version;
  }
  return { contracts: negotiated };
}
function createUnavailableHost() {
  const fail = (api) => {
    throw new PluginError("unsupported", `宿主未注入 ${api}，请使用 Solen QuickJS-NG 运行时或测试驱动器`);
  };
  return {
    http: {
      request: () => fail("host.http.request"),
      get: () => fail("host.http.get"),
      post: () => fail("host.http.post")
    },
    crypto: {
      digest: () => fail("host.crypto.digest"),
      hmac: () => fail("host.crypto.hmac"),
      randomBytes: () => fail("host.crypto.randomBytes")
    },
    kv: {
      get: () => fail("host.kv.get"),
      set: () => fail("host.kv.set"),
      delete: () => fail("host.kv.delete"),
      list: () => fail("host.kv.list")
    }
  };
}
function decodeUtf8Bytes(bytes) {
  let out = "";
  let i = 0;
  const len = bytes.length;
  while (i < len) {
    const b0 = bytes[i++];
    if (b0 < 128) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 224) === 192 && i < len) {
      const b1 = bytes[i++];
      if ((b1 & 192) === 128) {
        const cp = (b0 & 31) << 6 | b1 & 63;
        out += cp >= 128 ? String.fromCharCode(cp) : "�";
      } else {
        out += "�";
        i -= 1;
      }
    } else if ((b0 & 240) === 224 && i + 1 < len) {
      const b1 = bytes[i];
      const b2 = bytes[i + 1];
      if ((b1 & 192) === 128 && (b2 & 192) === 128) {
        const cp = (b0 & 15) << 12 | (b1 & 63) << 6 | b2 & 63;
        if (cp >= 2048 && (cp < 55296 || cp > 57343)) {
          out += String.fromCharCode(cp);
          i += 2;
        } else {
          out += "�";
        }
      } else {
        out += "�";
      }
    } else if ((b0 & 248) === 240 && i + 2 < len) {
      const b1 = bytes[i];
      const b2 = bytes[i + 1];
      const b3 = bytes[i + 2];
      if ((b1 & 192) === 128 && (b2 & 192) === 128 && (b3 & 192) === 128) {
        const cp = (b0 & 7) << 18 | (b1 & 63) << 12 | (b2 & 63) << 6 | b3 & 63;
        if (cp >= 65536 && cp <= 1114111) {
          out += String.fromCodePoint(cp);
          i += 3;
        } else {
          out += "�";
        }
      } else {
        out += "�";
      }
    } else {
      out += "�";
    }
  }
  return out;
}
function createQjsStdIoBridge(std, os) {
  const bridge = {
    writeLine(line) {
      std.out.puts(line + "\n");
      std.out.flush();
    },
    writeErr(text) {
      std.err.puts(text);
      std.err.flush();
    },
    exit(code) {
      std.exit(code);
    }
  };
  if (os && typeof os.setReadHandler === "function" && typeof os.read === "function") {
    bridge.onLine = (handler) => {
      const chunkBuf = new ArrayBuffer(4096);
      const chunkView = new Uint8Array(chunkBuf);
      let pending = [];
      const flushCompleteLines = () => {
        let start = 0;
        for (let i = 0; i < pending.length; i += 1) {
          if (pending[i] === 10) {
            const end = i > start && pending[i - 1] === 13 ? i - 1 : i;
            const lineBytes = new Uint8Array(pending.slice(start, end));
            start = i + 1;
            handler(decodeUtf8Bytes(lineBytes));
          }
        }
        if (start > 0) {
          pending = pending.slice(start);
        }
      };
      const eintr = typeof os.EINTR === "number" ? -os.EINTR : -4;
      const defaultEagain = os.platform === "darwin" ? -35 : -11;
      const eagain = typeof os.EAGAIN === "number" ? -os.EAGAIN : defaultEagain;
      os.setReadHandler(0, () => {
        const n = os.read(0, chunkBuf, 0, chunkView.byteLength);
        if (n < 0 && (n === eintr || n === eagain)) {
          return;
        }
        if (n <= 0) {
          os.setReadHandler(0, null);
          if (pending.length > 0) {
            const rest = new Uint8Array(pending);
            pending = [];
            handler(decodeUtf8Bytes(rest));
          }
          handler(null);
          return;
        }
        for (let i = 0; i < n; i += 1) {
          pending.push(chunkView[i]);
        }
        flushCompleteLines();
      });
    };
    bridge.close = () => {
      os.setReadHandler(0, null);
    };
  } else {
    bridge.readLine = () => std.in.getline();
  }
  return bridge;
}
function definePlugin(definition) {
  if (!definition.id || definition.id.trim().length === 0) {
    throw new RangeError("插件 id 不能为空");
  }
  if (!definition.version || definition.version.trim().length === 0) {
    throw new RangeError("插件 version 不能为空");
  }
  const ops = Object.keys(definition.handlers).filter((key) => typeof definition.handlers[key] === "function");
  if (ops.length === 0) {
    throw new RangeError("definePlugin 至少需要注册一个操作处理函数");
  }
  const declaredContracts = extractDeclaredContracts(definition.provides);
  const serve = async (options) => {
    const globals = getGlobals();
    const io = options?.io ?? globals.__solen_io ?? (globals.std ? createQjsStdIoBridge(globals.std, globals.os) : void 0);
    if (!io) {
      throw new PluginError("unsupported", "未检测到协议 I/O 桥（__solen_io 或 qjs --std），请通过 Solen 运行时或 createTestHarness 运行");
    }
    const host = options?.host ?? globals.host ?? createUnavailableHost();
    const state = {
      greeted: false,
      greetingInProgress: false,
      sessionMode: definition.sessionMode ?? "stateless",
      dataDir: "",
      cacheDir: "",
      settings: {},
      accountId: null,
      proxy: "",
      speedLimit: null,
      shuttingDown: false,
      channelClosed: false
    };
    const activeTerminalSent = /* @__PURE__ */ new Set();
    const inflight = /* @__PURE__ */ new Map();
    const pendingTasks = /* @__PURE__ */ new Set();
    const sendIntermediate = (reqId, payload) => {
      if (state.channelClosed || state.shuttingDown || activeTerminalSent.has(reqId)) {
        return;
      }
      io.writeLine(encodeAsciiJson(payload));
    };
    const sendTerminal = (reqId, payload, trackInflight = false) => {
      if (state.channelClosed) {
        return;
      }
      if (trackInflight) {
        if (activeTerminalSent.has(reqId)) {
          return;
        }
        activeTerminalSent.add(reqId);
      }
      io.writeLine(encodeAsciiJson(payload));
    };
    const makeContext = (reqId, req, controller) => {
      const rawAccount = req["account_id"] ?? req["account"];
      const accountId = typeof rawAccount === "string" && rawAccount.length > 0 ? rawAccount : state.accountId;
      let instanceId = null;
      let instanceObj = null;
      const rawInstance = req["instance"];
      if (typeof rawInstance === "string" && rawInstance.length > 0) {
        instanceId = rawInstance;
        instanceObj = { id: rawInstance };
      } else if (isPlainRecord(rawInstance)) {
        instanceObj = rawInstance;
        const rawInstId = rawInstance["id"];
        instanceId = typeof rawInstId === "string" && rawInstId.length > 0 ? rawInstId : null;
      }
      const rawProxy = req["proxy"];
      const reqProxy = typeof rawProxy === "string" ? rawProxy : state.proxy;
      return {
        reqId,
        settings: Object.freeze({ ...state.settings }),
        accountId,
        instanceId,
        instance: instanceObj ? Object.freeze({ ...instanceObj }) : null,
        proxy: reqProxy,
        dataDir: state.dataDir,
        cacheDir: state.cacheDir,
        signal: controller.signal,
        host,
        reportStage(stage) {
          sendIntermediate(reqId, { id: reqId, stage });
        },
        reportProgress(progress) {
          sendIntermediate(reqId, { id: reqId, progress });
        },
        checkCancelled() {
          if (controller.signal.aborted) {
            throw PluginError.cancelled();
          }
        }
      };
    };
    const handleHello = async (reqId, req) => {
      state.greetingInProgress = true;
      try {
        const expectedProto = definition.protocol ?? PROTOCOL_V3;
        if ("protocol" in req && req["protocol"] !== expectedProto) {
          sendTerminal(reqId, {
            id: reqId,
            error: new PluginError("unsupported", `不支持的协议版本：${String(req["protocol"])}（期望 ${expectedProto}）`).toWire(state.proxy)
          });
          return false;
        }
        if (definition.uiVersion !== void 0 && definition.uiVersion !== null && Array.isArray(req["ui_versions"]) && !req["ui_versions"].includes(definition.uiVersion)) {
          sendTerminal(reqId, {
            id: reqId,
            error: new PluginError("unsupported", `宿主不支持界面协议第 ${definition.uiVersion} 版`).toWire(state.proxy)
          });
          return false;
        }
        if (typeof req["data_dir"] === "string") {
          state.dataDir = req["data_dir"];
        }
        if (typeof req["cache_dir"] === "string") {
          state.cacheDir = req["cache_dir"];
        }
        if (isPlainRecord(req["settings"])) {
          state.settings = { ...req["settings"] };
        }
        if (typeof req["proxy"] === "string") {
          state.proxy = req["proxy"];
        }
        if (typeof req["speed_limit"] === "number" && Number.isFinite(req["speed_limit"]) && req["speed_limit"] > 0) {
          state.speedLimit = Math.trunc(req["speed_limit"]);
        }
        const rawSession = req["session"];
        if (isPlainRecord(rawSession)) {
          if (rawSession["mode"] === "multiplex" || rawSession["mode"] === "stateless") {
            state.sessionMode = rawSession["mode"];
          }
          if (typeof rawSession["account_id"] === "string" && rawSession["account_id"].length > 0) {
            state.accountId = rawSession["account_id"];
          }
        }
        const negotiated = negotiateContracts(declaredContracts, req);
        if ("error" in negotiated) {
          sendTerminal(reqId, {
            id: reqId,
            error: new PluginError("unsupported", negotiated.error).toWire(state.proxy)
          });
          return false;
        }
        const controller = new SolenAbortController();
        const ctx = makeContext(reqId, req, controller);
        let pkgVersion;
        if (definition.onHello) {
          try {
            const maybeVer = await definition.onHello(ctx);
            if (typeof maybeVer === "string" && maybeVer.length > 0) {
              pkgVersion = maybeVer;
            }
          } catch (err) {
            sendTerminal(reqId, { id: reqId, error: errorToWire(err, state.proxy) });
            return false;
          }
        }
        state.greeted = true;
        const okBody = {
          id: definition.id,
          version: definition.version,
          protocol: expectedProto,
          ops: [...ops],
          session: state.sessionMode
        };
        if (definition.uiVersion !== void 0 && definition.uiVersion !== null) {
          okBody["ui_version"] = definition.uiVersion;
        }
        if (Object.keys(negotiated.contracts).length > 0) {
          okBody["contracts"] = negotiated.contracts;
        }
        if (pkgVersion !== void 0) {
          okBody["package_version"] = pkgVersion;
        }
        sendTerminal(reqId, { id: reqId, ok: okBody });
        return true;
      } finally {
        state.greetingInProgress = false;
      }
    };
    const handleBusinessOp = async (reqId, op, req) => {
      const handler = definition.handlers[op];
      if (typeof handler !== "function") {
        sendTerminal(reqId, {
          id: reqId,
          error: PluginError.unsupported(`不支持的操作：${op}`).toWire(state.proxy)
        });
        return;
      }
      const controller = new SolenAbortController();
      inflight.set(reqId, controller);
      const ctx = makeContext(reqId, req, controller);
      try {
        ctx.checkCancelled();
        const fn = handler;
        const result = await fn(ctx, req);
        if (controller.signal.aborted) {
          sendTerminal(reqId, {
            id: reqId,
            error: PluginError.cancelled().toWire(ctx.proxy)
          }, true);
          return;
        }
        sendTerminal(reqId, { id: reqId, ok: result }, true);
      } catch (err) {
        sendTerminal(reqId, { id: reqId, error: errorToWire(err, ctx.proxy) }, true);
      } finally {
        inflight.delete(reqId);
        activeTerminalSent.delete(reqId);
      }
    };
    let finishLoop = null;
    const loopDone = new Promise((resolve) => {
      finishLoop = resolve;
    });
    const shutdownAll = async (reqId) => {
      if (state.shuttingDown) {
        return;
      }
      state.shuttingDown = true;
      for (const ctrl of inflight.values()) {
        ctrl.abort(PluginError.cancelled("插件正在关闭"));
      }
      if (definition.onShutdown) {
        try {
          await definition.onShutdown();
        } catch {
        }
      }
      if (reqId !== void 0) {
        sendTerminal(reqId, { id: reqId, ok: {} });
      }
      state.channelClosed = true;
      io.close?.();
      finishLoop?.();
    };
    const dispatchLine = (rawLine) => {
      if (rawLine === null) {
        void shutdownAll();
        return;
      }
      const trimmed = rawLine.trim();
      if (trimmed.length === 0) {
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch (err) {
        io.writeLine(encodeAsciiJson({
          id: 0,
          error: new PluginError("invalid_input", `无法解析 JSON 请求：${String(err)}`).toWire(state.proxy)
        }));
        return;
      }
      if (!isPlainRecord(parsed)) {
        io.writeLine(encodeAsciiJson({
          id: 0,
          error: PluginError.invalidInput("请求消息须为 JSON 对象").toWire(state.proxy)
        }));
        return;
      }
      const reqId = extractReqId(parsed);
      const op = typeof parsed["op"] === "string" ? parsed["op"] : "";
      if (op === "shutdown") {
        const task2 = shutdownAll(reqId);
        pendingTasks.add(task2);
        void task2.finally(() => pendingTasks.delete(task2));
        return;
      }
      if (!state.greeted) {
        if (op !== "hello") {
          sendTerminal(reqId, {
            id: reqId,
            error: PluginError.invalidInput(`首条消息须为 hello，收到 ${op || "(空)"}`).toWire(state.proxy)
          });
          return;
        }
        if (state.greetingInProgress) {
          sendTerminal(reqId, {
            id: reqId,
            error: PluginError.invalidInput("hello 握手正在进行中").toWire(state.proxy)
          });
          return;
        }
        const task2 = handleHello(reqId, parsed).then((ok) => {
          if (!ok) {
            state.channelClosed = true;
            io.close?.();
            finishLoop?.();
          }
        });
        pendingTasks.add(task2);
        void task2.finally(() => pendingTasks.delete(task2));
        return;
      }
      if (op === "cancel") {
        const rawTarget = parsed["target_id"];
        if (typeof rawTarget === "number" && Number.isFinite(rawTarget)) {
          const targetCtrl = inflight.get(Math.trunc(rawTarget));
          targetCtrl?.abort(PluginError.cancelled());
        }
        sendTerminal(reqId, { id: reqId, ok: { cancelled: true } });
        return;
      }
      if (op === "control") {
        if (typeof parsed["proxy"] === "string") {
          state.proxy = parsed["proxy"];
        }
        if ("speed_limit" in parsed) {
          const rawLim = parsed["speed_limit"];
          state.speedLimit = typeof rawLim === "number" && Number.isFinite(rawLim) && rawLim > 0 ? Math.trunc(rawLim) : null;
        }
        const snapshot = {
          proxy: state.proxy,
          speedLimit: state.speedLimit
        };
        definition.onControl?.(snapshot);
        sendTerminal(reqId, { id: reqId, ok: {} });
        return;
      }
      if (op === "hello") {
        sendTerminal(reqId, {
          id: reqId,
          error: PluginError.invalidInput("重复的 hello 握手").toWire(state.proxy)
        });
        return;
      }
      const task = handleBusinessOp(reqId, op, parsed);
      pendingTasks.add(task);
      void task.finally(() => pendingTasks.delete(task));
    };
    if (typeof io.onLine === "function") {
      io.onLine(dispatchLine);
      await loopDone;
      if (pendingTasks.size > 0) {
        await Promise.allSettled(Array.from(pendingTasks));
      }
      return;
    }
    if (typeof io.readLine === "function") {
      while (!state.shuttingDown) {
        const line = await io.readLine();
        if (line === null) {
          await shutdownAll();
          break;
        }
        dispatchLine(line);
        if (pendingTasks.size > 0) {
          await Promise.allSettled(Array.from(pendingTasks));
        }
      }
      return;
    }
    throw new PluginError("unsupported", "SolenIoBridge 必须实现 onLine 或 readLine");
  };
  const autoServe = (options) => {
    const globals = getGlobals();
    const args = globals.__solen_args ?? globals.scriptArgs ?? [];
    if (args.includes("serve")) {
      return serve(options);
    }
    return void 0;
  };
  return {
    definition,
    ops: Object.freeze([...ops]),
    declaredContracts: Object.freeze({ ...declaredContracts }),
    serve,
    autoServe
  };
}

// solen-sdk:ui.js
function downloadItems(items) {
  if (items.length === 0) {
    throw new RangeError("claims.resolve_url 的 download 列表不能为空");
  }
  return { download: items.map((item) => ({ ...item })) };
}
function openVideo(workId, instance) {
  const ref = { work_id: workId };
  if (instance !== void 0) {
    ref.instance = instance;
  }
  return { open: { video: ref } };
}

// index.ts
var DEFAULT_API_BASE = "https://api.demo-media.example/v1";
var CATEGORIES = [
  { id: "movie", label: "电影", kind: "movie" },
  { id: "series", label: "剧集", kind: "series" },
  { id: "doc", label: "纪录片", kind: "doc" }
];
function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function normalizeApiBase(raw) {
  if (typeof raw !== "string") {
    return DEFAULT_API_BASE;
  }
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (trimmed.length === 0) {
    return DEFAULT_API_BASE;
  }
  if (!/^https:\/\/[a-z0-9.-]+(?::\d{1,5})?(?:\/[^\s?#]*)?$/i.test(trimmed)) {
    throw PluginError.invalidInput("实例接口地址须为合法的 https:// 地址");
  }
  return trimmed;
}
function resolveInstanceApi(ctx) {
  if (ctx.instance && typeof ctx.instance["api"] === "string") {
    return normalizeApiBase(ctx.instance["api"]);
  }
  if (typeof ctx.settings["default_api"] === "string") {
    return normalizeApiBase(ctx.settings["default_api"]);
  }
  return DEFAULT_API_BASE;
}
function parseWork(raw) {
  if (!isRecord(raw)) {
    return null;
  }
  const id = typeof raw["id"] === "string" ? raw["id"].trim() : "";
  const title = typeof raw["title"] === "string" ? raw["title"].trim() : "";
  if (!id || !title) {
    return null;
  }
  const work = {
    id,
    title,
    kind: typeof raw["kind"] === "string" && raw["kind"].trim() ? raw["kind"].trim() : "movie"
  };
  if (typeof raw["year"] === "number" && Number.isInteger(raw["year"])) {
    work.year = raw["year"];
  }
  if (typeof raw["region"] === "string" && raw["region"].trim()) {
    work.region = raw["region"].trim();
  }
  if (typeof raw["language"] === "string" && raw["language"].trim()) {
    work.language = raw["language"].trim();
  }
  if (typeof raw["poster"] === "string" && raw["poster"].startsWith("https://")) {
    work.poster = raw["poster"];
  }
  if (typeof raw["summary"] === "string" && raw["summary"].trim()) {
    work.summary = raw["summary"].trim();
  }
  if (typeof raw["episodes_total"] === "number" && Number.isInteger(raw["episodes_total"])) {
    work.episodes_total = raw["episodes_total"];
  }
  return work;
}
function buildQuery(params) {
  const parts = [];
  for (const [key, val] of Object.entries(params)) {
    if (val === void 0 || val === null) {
      continue;
    }
    const text = String(val);
    if (text.length === 0) {
      continue;
    }
    parts.push(`${encodeURIComponent(key)}=${encodeURIComponent(text)}`);
  }
  return parts.length > 0 ? `?${parts.join("&")}` : "";
}
async function fetchJsonChecked(ctx, url) {
  ctx.checkCancelled();
  const resp = await ctx.host.http.get(url, {
    responseType: "json",
    timeoutMs: 15e3,
    headers: { Accept: "application/json" }
  });
  ctx.checkCancelled();
  if (resp.status === 401 || resp.status === 403) {
    throw PluginError.auth(`来源拒绝访问（HTTP ${resp.status}）`);
  }
  if (resp.status === 404) {
    throw PluginError.notFound("目标资源不存在");
  }
  if (resp.status === 429) {
    throw PluginError.rateLimit("来源请求过于频繁，请稍后重试");
  }
  if (resp.status < 200 || resp.status >= 300) {
    throw PluginError.network(`来源接口返回异常状态码 HTTP ${resp.status}`);
  }
  if (!isRecord(resp.json)) {
    throw PluginError.network("来源接口返回的 JSON 结构无效");
  }
  return resp.json;
}
var plugin = definePlugin({
  id: "ts-multi-instance",
  version: "0.1.0",
  protocol: 3,
  sessionMode: "multiplex",
  provides: {
    claims: {
      version: 1,
      hosts: ["demo-media.example", "*.demo-media.example"],
      patterns: [
        "^https://(?:[a-z0-9-]+\\.)*demo-media\\.example/(?:work|direct)/[a-zA-Z0-9_-]+"
      ]
    },
    video: {
      version: 1,
      search: true,
      browse: true,
      instances: {
        import: "lines",
        fields: [
          { type: "text", key: "api", label: "接口地址", required: true },
          { type: "text", key: "name", label: "来源名称" },
          { type: "toggle", key: "adult", label: "成人内容" }
        ]
      }
    }
  },
  handlers: {
    async "claims.resolve_url"(ctx, req) {
      ctx.checkCancelled();
      ctx.reportStage("resolving");
      const url = typeof req.url === "string" ? req.url.trim() : "";
      const workMatch = /^https:\/\/(?:[a-z0-9-]+\.)*demo-media\.example\/work\/([a-zA-Z0-9_-]+)/i.exec(url);
      if (workMatch) {
        const workId = workMatch[1];
        return openVideo(workId, ctx.instanceId ?? void 0);
      }
      const directMatch = /^https:\/\/(?:[a-z0-9-]+\.)*demo-media\.example\/direct\/([a-zA-Z0-9_-]+)/i.exec(url);
      if (directMatch) {
        const itemId = directMatch[1];
        const digest = await ctx.host.crypto.digest("sha256", `direct:${itemId}`);
        return downloadItems([
          {
            id: itemId,
            title: `示例媒体 ${itemId}`,
            url: `https://cdn.demo-media.example/files/${itemId}.mp4`,
            expected_checksum: `sha256:${digest}`
          }
        ]);
      }
      throw PluginError.unsupported("仅支持 demo-media.example 的 /work/ 与 /direct/ 链接");
    },
    async "video.validate_instance"(ctx, req) {
      ctx.checkCancelled();
      ctx.reportStage("validating");
      const rawApi = typeof req.fields["api"] === "string" ? req.fields["api"].trim() : "";
      const customName = typeof req.fields["name"] === "string" ? req.fields["name"].trim() : "";
      let apiBase;
      try {
        apiBase = normalizeApiBase(rawApi);
      } catch (err) {
        return { ok: false, reason: err instanceof Error ? err.message : "接口地址格式不合法" };
      }
      if (!rawApi) {
        return { ok: false, reason: "接口地址不能为空" };
      }
      try {
        const payload = await fetchJsonChecked(ctx, `${apiBase}/health`);
        if (payload["ok"] !== true) {
          return { ok: false, reason: "接口健康检查未返回 ok=true" };
        }
        const remoteName = typeof payload["name"] === "string" ? payload["name"].trim() : "";
        const resolvedName = customName || remoteName || "Demo Media Source";
        await ctx.host.kv.set(`instance_last_ok:${apiBase}`, resolvedName);
        return { ok: true, name: resolvedName };
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        return { ok: false, reason };
      }
    },
    async "video.categories"(ctx) {
      ctx.checkCancelled();
      return { categories: [...CATEGORIES] };
    },
    async "video.search"(ctx, req) {
      ctx.checkCancelled();
      const q = typeof req.q === "string" ? req.q.trim() : "";
      if (!q) {
        throw PluginError.invalidInput("搜索关键词不能为空");
      }
      const apiBase = resolveInstanceApi(ctx);
      ctx.reportStage("searching");
      const query = buildQuery({ q, cursor: req.cursor });
      const data = await fetchJsonChecked(ctx, `${apiBase}/search${query}`);
      const rawItems = Array.isArray(data["works"]) ? data["works"] : [];
      const works = rawItems.map((item) => parseWork(item)).filter((item) => item !== null);
      const next = typeof data["next"] === "string" && data["next"].length > 0 ? data["next"] : void 0;
      return next !== void 0 ? { works, next } : { works };
    },
    async "video.browse"(ctx, req) {
      ctx.checkCancelled();
      const category = typeof req.category === "string" ? req.category.trim() : "";
      if (!category) {
        throw PluginError.invalidInput("浏览分类不能为空");
      }
      const apiBase = resolveInstanceApi(ctx);
      ctx.reportStage("browsing");
      const query = buildQuery({
        category,
        year: req.year,
        region: req.region,
        sort: req.sort,
        cursor: req.cursor
      });
      const data = await fetchJsonChecked(ctx, `${apiBase}/browse${query}`);
      const rawItems = Array.isArray(data["works"]) ? data["works"] : [];
      const works = rawItems.map((item) => parseWork(item)).filter((item) => item !== null);
      const next = typeof data["next"] === "string" && data["next"].length > 0 ? data["next"] : void 0;
      return next !== void 0 ? { works, next } : { works };
    },
    async "video.detail"(ctx, req) {
      ctx.checkCancelled();
      const workId = typeof req.work_id === "string" ? req.work_id.trim() : "";
      if (!workId) {
        throw PluginError.invalidInput("work_id 不能为空");
      }
      const apiBase = resolveInstanceApi(ctx);
      ctx.reportStage("loading_detail");
      const data = await fetchJsonChecked(ctx, `${apiBase}/works/${encodeURIComponent(workId)}`);
      const work = parseWork(data["work"]);
      if (!work) {
        throw PluginError.notFound(`找不到作品：${workId}`);
      }
      const rawLines = Array.isArray(data["lines"]) ? data["lines"] : [];
      const lines = [];
      for (const rawLine of rawLines) {
        if (!isRecord(rawLine)) {
          continue;
        }
        const lineId = typeof rawLine["id"] === "string" ? rawLine["id"].trim() : "";
        const lineName = typeof rawLine["name"] === "string" ? rawLine["name"].trim() : "";
        if (!lineId || !lineName) {
          continue;
        }
        const rawEps = Array.isArray(rawLine["episodes"]) ? rawLine["episodes"] : [];
        const episodes = rawEps.filter(isRecord).map((ep) => ({
          id: typeof ep["id"] === "string" ? ep["id"].trim() : "",
          name: typeof ep["name"] === "string" ? ep["name"].trim() : ""
        })).filter((ep) => ep.id.length > 0 && ep.name.length > 0);
        const line = { id: lineId, name: lineName, episodes };
        if (rawLine["format"] === "m3u8" || rawLine["format"] === "mp4") {
          line.format = rawLine["format"];
        }
        if (typeof rawLine["quality"] === "string" && rawLine["quality"].trim()) {
          line.quality = rawLine["quality"].trim();
        }
        lines.push(line);
      }
      const detail = { work, lines };
      return detail;
    },
    async "video.resolve"(ctx, req) {
      ctx.checkCancelled();
      const episodeId = typeof req.episode_id === "string" ? req.episode_id.trim() : "";
      if (!episodeId) {
        throw PluginError.invalidInput("episode_id 不能为空");
      }
      const apiBase = resolveInstanceApi(ctx);
      ctx.reportStage("resolving_stream");
      const data = await fetchJsonChecked(ctx, `${apiBase}/episodes/${encodeURIComponent(episodeId)}`);
      const streamUrl = typeof data["url"] === "string" ? data["url"].trim() : "";
      if (!streamUrl.startsWith("https://")) {
        throw PluginError.network("解析出的媒体流地址不是合法 https:// 链接");
      }
      const kind = data["kind"] === "hls" ? "hls" : "file";
      const result = {
        url: streamUrl,
        kind
      };
      if (isRecord(data["headers"])) {
        const headers = {};
        for (const [k, v] of Object.entries(data["headers"])) {
          if (typeof v === "string") {
            headers[k] = v;
          }
        }
        if (Object.keys(headers).length > 0) {
          result.headers = headers;
        }
      }
      return result;
    }
  }
});
plugin.autoServe();
var index_default = plugin;
export {
  index_default as default
};
