/**
 * Solen QuickJS-NG 协议第 3 版运行时驱动器：
 * - 优先接入宿主引导层注入的 `globalThis.__solen_io` 与 `globalThis.host`；
 * - 若在 `qjs --std` 下直接启动则回退到基于 `os.setReadHandler` 的非阻塞行循环（支持并发 cancel）；
 * - 严格按行输出纯 ASCII JSON（`\uXXXX` 转义、拒绝 NaN/Infinity），支持 hello 契约协商、
 *   stage/progress 通知、cancel -> AbortSignal 协作取消、control 动态代理/限速与 shutdown 优雅关停。
 */

import { SolenAbortController } from "./abort.js";
import { PluginError, errorToWire } from "./errors.js";
import { encodeAsciiJson } from "./json.js";
import type {
  ControlSnapshot,
  HostApi,
  PluginContext,
  PluginDefinition,
  PluginHandlers,
  ProgressReport,
  ProvidesSpec,
  SessionMode,
} from "./types.js";

const PROTOCOL_V3 = 3;
const CONTRACT_VERSION_1 = 1;

/**
 * 宿主引导层（`-I solen_plugin_qjs.js`）或测试驱动器注入的底层行收发桥接口。
 */
export interface SolenIoBridge {
  /** 注册非阻塞行到达回调（传入 `null` 表示 EOF），存在时优先用于支持并发 cancel。 */
  onLine?(handler: (line: string | null) => void): void;
  /** 读取下一行协议 JSON（返回 `null` 表示 EOF）。 */
  readLine?(): string | null | Promise<string | null>;
  /** 写入一行纯 ASCII JSON 帧（不需要包含末尾换行，由桥接层追加 `\n` 并 flush）。 */
  writeLine(line: string): void;
  /** 输出诊断日志到 stderr。 */
  writeErr?(text: string): void;
  /** 主动退出进程。 */
  exit?(code: number): void;
  /** 关闭底层读监听（例如 `os.setReadHandler(0, null)`），供 `shutdown` 后优雅释放事件循环。 */
  close?(): void;
}

interface QjsStdFile {
  puts(text: string): void;
  flush(): void;
  getline(): string | null;
}

interface QjsStdGlobal {
  in: QjsStdFile;
  out: QjsStdFile;
  err: QjsStdFile;
  exit(code: number): never;
}

interface QjsOsGlobal {
  platform?: string;
  EINTR?: number;
  EAGAIN?: number;
  read(fd: number, buffer: ArrayBuffer, offset: number, length: number): number;
  setReadHandler(fd: number, handler: (() => void) | null): void;
}

interface SolenRuntimeGlobals {
  host?: HostApi;
  __solen_io?: SolenIoBridge;
  __solen_args?: readonly string[];
  scriptArgs?: readonly string[];
  std?: QjsStdGlobal;
  os?: QjsOsGlobal;
}

function getGlobals(): SolenRuntimeGlobals {
  return globalThis as unknown as SolenRuntimeGlobals;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function extractReqId(req: Record<string, unknown>): number {
  const raw = req["id"];
  if (typeof raw === "number" && Number.isFinite(raw) && raw >= 0) {
    return Math.trunc(raw);
  }
  return 0;
}

function extractDeclaredContracts(provides: ProvidesSpec): Record<string, number> {
  const out: Record<string, number> = {};
  const entries: readonly [string, { version?: number } | undefined][] = [
    ["claims", provides.claims],
    ["storage", provides.storage],
    ["generic", provides.generic],
    ["video", provides.video],
    ["torrent", provides.torrent],
    ["postprocess", provides.postprocess],
    ["cloud", provides.cloud],
  ];
  for (const [name, spec] of entries) {
    if (spec === undefined) {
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

function negotiateContracts(
  declared: Record<string, number>,
  req: Record<string, unknown>,
): { contracts: Record<string, number> } | { error: string } {
  const hostContracts = req["contracts"];
  if (!isPlainRecord(hostContracts)) {
    return { contracts: { ...declared } };
  }
  const negotiated: Record<string, number> = {};
  for (const [name, version] of Object.entries(declared)) {
    const rawSupported = hostContracts[name];
    if (rawSupported === undefined) {
      // 宿主尚未通告某份冻结契约时不阻断握手
      continue;
    }
    const supported = Array.isArray(rawSupported)
      ? rawSupported.filter((v): v is number => typeof v === "number" && Number.isInteger(v))
      : [];
    if (!supported.includes(version)) {
      return { error: `宿主不支持契约 ${name} 第 ${version} 版` };
    }
    negotiated[name] = version;
  }
  return { contracts: negotiated };
}

function createUnavailableHost(): HostApi {
  const fail = (api: string): never => {
    throw new PluginError("unsupported", `宿主未注入 ${api}，请使用 Solen QuickJS-NG 运行时或测试驱动器`);
  };
  return {
    http: {
      request: () => fail("host.http.request"),
      get: () => fail("host.http.get"),
      post: () => fail("host.http.post"),
    },
    crypto: {
      digest: () => fail("host.crypto.digest"),
      hmac: () => fail("host.crypto.hmac"),
      randomBytes: () => fail("host.crypto.randomBytes"),
    },
    kv: {
      get: () => fail("host.kv.get"),
      set: () => fail("host.kv.set"),
      delete: () => fail("host.kv.delete"),
      list: () => fail("host.kv.list"),
    },
  };
}

/**
 * 纯 JS UTF-8 字节数组解码器（不依赖 Web TextDecoder，兼容 QuickJS-NG 0.18.0）。
 */
export function decodeUtf8Bytes(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  const len = bytes.length;
  while (i < len) {
    const b0 = bytes[i++]!;
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0 && i < len) {
      const b1 = bytes[i++]!;
      if ((b1 & 0xc0) === 0x80) {
        const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
        out += cp >= 0x80 ? String.fromCharCode(cp) : "\uFFFD";
      } else {
        out += "\uFFFD";
        i -= 1;
      }
    } else if ((b0 & 0xf0) === 0xe0 && i + 1 < len) {
      const b1 = bytes[i]!;
      const b2 = bytes[i + 1]!;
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
      const b1 = bytes[i]!;
      const b2 = bytes[i + 1]!;
      const b3 = bytes[i + 2]!;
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

function createQjsStdIoBridge(std: QjsStdGlobal, os?: QjsOsGlobal): SolenIoBridge {
  const bridge: SolenIoBridge = {
    writeLine(line: string): void {
      std.out.puts(line + "\n");
      std.out.flush();
    },
    writeErr(text: string): void {
      std.err.puts(text);
      std.err.flush();
    },
    exit(code: number): void {
      std.exit(code);
    },
  };

  if (os && typeof os.setReadHandler === "function" && typeof os.read === "function") {
    bridge.onLine = (handler: (line: string | null) => void): void => {
      const chunkBuf = new ArrayBuffer(4096);
      const chunkView = new Uint8Array(chunkBuf);
      let pending: number[] = [];

      const flushCompleteLines = (): void => {
        let start = 0;
        for (let i = 0; i < pending.length; i += 1) {
          if (pending[i] === 0x0a) {
            const end = i > start && pending[i - 1] === 0x0d ? i - 1 : i;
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
          pending.push(chunkView[i]!);
        }
        flushCompleteLines();
      });
    };
    bridge.close = (): void => {
      os.setReadHandler(0, null);
    };
  } else {
    bridge.readLine = (): string | null => std.in.getline();
  }

  return bridge;
}

export interface ServeOptions {
  io?: SolenIoBridge;
  host?: HostApi;
}

interface SessionRuntimeState {
  greeted: boolean;
  greetingInProgress: boolean;
  sessionMode: SessionMode;
  dataDir: string;
  cacheDir: string;
  settings: Record<string, unknown>;
  accountId: string | null;
  proxy: string;
  speedLimit: number | null;
  shuttingDown: boolean;
  channelClosed: boolean;
}

/**
 * 协议第 3 版插件实例（由 `definePlugin` 返回），支持在真实运行时 `serve()` 或在 `createTestHarness` 中单测。
 */
export interface SolenPlugin {
  readonly definition: PluginDefinition;
  readonly ops: readonly string[];
  readonly declaredContracts: Readonly<Record<string, number>>;
  serve(options?: ServeOptions): Promise<void>;
  autoServe(options?: ServeOptions): Promise<void> | undefined;
}

/**
 * 定义协议第 3 版 QuickJS-NG 插件。
 */
export function definePlugin(definition: PluginDefinition): SolenPlugin {
  if (!definition.id || definition.id.trim().length === 0) {
    throw new RangeError("插件 id 不能为空");
  }
  if (!definition.version || definition.version.trim().length === 0) {
    throw new RangeError("插件 version 不能为空");
  }
  const ops = Object.keys(definition.handlers).filter(
    (key) => typeof definition.handlers[key as keyof PluginHandlers] === "function",
  );
  if (ops.length === 0) {
    throw new RangeError("definePlugin 至少需要注册一个操作处理函数");
  }
  const declaredContracts = extractDeclaredContracts(definition.provides);

  const serve = async (options?: ServeOptions): Promise<void> => {
    const globals = getGlobals();
    const io =
      options?.io ??
      globals.__solen_io ??
      (globals.std ? createQjsStdIoBridge(globals.std, globals.os) : undefined);
    if (!io) {
      throw new PluginError(
        "unsupported",
        "未检测到协议 I/O 桥（__solen_io 或 qjs --std），请通过 Solen 运行时或 createTestHarness 运行",
      );
    }
    const host = options?.host ?? globals.host ?? createUnavailableHost();

    const state: SessionRuntimeState = {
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
      channelClosed: false,
    };

    const activeTerminalSent = new Set<number>();
    const inflight = new Map<number, SolenAbortController>();
    const pendingTasks = new Set<Promise<void>>();

    const sendIntermediate = (reqId: number, payload: Record<string, unknown>): void => {
      if (state.channelClosed || state.shuttingDown || activeTerminalSent.has(reqId)) {
        return;
      }
      io.writeLine(encodeAsciiJson(payload));
    };

    const sendTerminal = (reqId: number, payload: Record<string, unknown>, trackInflight = false): void => {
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

    const makeContext = (
      reqId: number,
      req: Record<string, unknown>,
      controller: SolenAbortController,
    ): PluginContext => {
      const rawAccount = req["account_id"] ?? req["account"];
      const accountId =
        typeof rawAccount === "string" && rawAccount.length > 0 ? rawAccount : state.accountId;

      let instanceId: string | null = null;
      let instanceObj: Record<string, unknown> | null = null;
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
        reportStage(stage: string): void {
          sendIntermediate(reqId, { id: reqId, stage });
        },
        reportProgress(progress: ProgressReport): void {
          sendIntermediate(reqId, { id: reqId, progress });
        },
        checkCancelled(): void {
          if (controller.signal.aborted) {
            throw PluginError.cancelled();
          }
        },
      };
    };

    const handleHello = async (reqId: number, req: Record<string, unknown>): Promise<boolean> => {
      state.greetingInProgress = true;
      try {
        const expectedProto = definition.protocol ?? PROTOCOL_V3;
        if ("protocol" in req && req["protocol"] !== expectedProto) {
          sendTerminal(reqId, {
            id: reqId,
            error: new PluginError(
              "unsupported",
              `不支持的协议版本：${String(req["protocol"])}（期望 ${expectedProto}）`,
            ).toWire(state.proxy),
          });
          return false;
        }
        if (
          definition.uiVersion !== undefined &&
          definition.uiVersion !== null &&
          Array.isArray(req["ui_versions"]) &&
          !req["ui_versions"].includes(definition.uiVersion)
        ) {
          sendTerminal(reqId, {
            id: reqId,
            error: new PluginError(
              "unsupported",
              `宿主不支持界面协议第 ${definition.uiVersion} 版`,
            ).toWire(state.proxy),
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
            error: new PluginError("unsupported", negotiated.error).toWire(state.proxy),
          });
          return false;
        }

        const controller = new SolenAbortController();
        const ctx = makeContext(reqId, req, controller);
        let pkgVersion: string | undefined;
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
        const okBody: Record<string, unknown> = {
          id: definition.id,
          version: definition.version,
          protocol: expectedProto,
          ops: [...ops],
          session: state.sessionMode,
        };
        if (definition.uiVersion !== undefined && definition.uiVersion !== null) {
          okBody["ui_version"] = definition.uiVersion;
        }
        if (Object.keys(negotiated.contracts).length > 0) {
          okBody["contracts"] = negotiated.contracts;
        }
        if (pkgVersion !== undefined) {
          okBody["package_version"] = pkgVersion;
        }
        sendTerminal(reqId, { id: reqId, ok: okBody });
        return true;
      } finally {
        state.greetingInProgress = false;
      }
    };

    const handleBusinessOp = async (
      reqId: number,
      op: string,
      req: Record<string, unknown>,
    ): Promise<void> => {
      const handler = definition.handlers[op as keyof PluginHandlers];
      if (typeof handler !== "function") {
        sendTerminal(reqId, {
          id: reqId,
          error: PluginError.unsupported(`不支持的操作：${op}`).toWire(state.proxy),
        });
        return;
      }
      const controller = new SolenAbortController();
      inflight.set(reqId, controller);
      const ctx = makeContext(reqId, req, controller);
      try {
        ctx.checkCancelled();
        const fn = handler as (c: PluginContext, r: Record<string, unknown>) => unknown | Promise<unknown>;
        const result = await fn(ctx, req);
        if (controller.signal.aborted) {
          sendTerminal(
            reqId,
            {
              id: reqId,
              error: PluginError.cancelled().toWire(ctx.proxy),
            },
            true,
          );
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

    let finishLoop: (() => void) | null = null;
    const loopDone = new Promise<void>((resolve) => {
      finishLoop = resolve;
    });

    const shutdownAll = async (reqId?: number): Promise<void> => {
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
          // 关闭钩子异常不阻断退出
        }
      }
      if (reqId !== undefined) {
        sendTerminal(reqId, { id: reqId, ok: {} });
      }
      state.channelClosed = true;
      io.close?.();
      finishLoop?.();
    };

    const dispatchLine = (rawLine: string | null): void => {
      if (rawLine === null) {
        void shutdownAll();
        return;
      }
      const trimmed = rawLine.trim();
      if (trimmed.length === 0) {
        return;
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch (err) {
        io.writeLine(
          encodeAsciiJson({
            id: 0,
            error: new PluginError("invalid_input", `无法解析 JSON 请求：${String(err)}`).toWire(state.proxy),
          }),
        );
        return;
      }
      if (!isPlainRecord(parsed)) {
        io.writeLine(
          encodeAsciiJson({
            id: 0,
            error: PluginError.invalidInput("请求消息须为 JSON 对象").toWire(state.proxy),
          }),
        );
        return;
      }

      const reqId = extractReqId(parsed);
      const op = typeof parsed["op"] === "string" ? parsed["op"] : "";

      if (op === "shutdown") {
        const task = shutdownAll(reqId);
        pendingTasks.add(task);
        void task.finally(() => pendingTasks.delete(task));
        return;
      }

      if (!state.greeted) {
        if (op !== "hello") {
          sendTerminal(reqId, {
            id: reqId,
            error: PluginError.invalidInput(`首条消息须为 hello，收到 ${op || "(空)"}`).toWire(state.proxy),
          });
          return;
        }
        if (state.greetingInProgress) {
          sendTerminal(reqId, {
            id: reqId,
            error: PluginError.invalidInput("hello 握手正在进行中").toWire(state.proxy),
          });
          return;
        }
        const task = handleHello(reqId, parsed).then((ok) => {
          if (!ok) {
            state.channelClosed = true;
            io.close?.();
            finishLoop?.();
          }
        });
        pendingTasks.add(task);
        void task.finally(() => pendingTasks.delete(task));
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
          state.speedLimit =
            typeof rawLim === "number" && Number.isFinite(rawLim) && rawLim > 0
              ? Math.trunc(rawLim)
              : null;
        }
        const snapshot: ControlSnapshot = {
          proxy: state.proxy,
          speedLimit: state.speedLimit,
        };
        definition.onControl?.(snapshot);
        sendTerminal(reqId, { id: reqId, ok: {} });
        return;
      }

      if (op === "hello") {
        sendTerminal(reqId, {
          id: reqId,
          error: PluginError.invalidInput("重复的 hello 握手").toWire(state.proxy),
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

  const autoServe = (options?: ServeOptions): Promise<void> | undefined => {
    const globals = getGlobals();
    const args = globals.__solen_args ?? globals.scriptArgs ?? [];
    if (args.includes("serve")) {
      return serve(options);
    }
    return undefined;
  };

  return {
    definition,
    ops: Object.freeze([...ops]),
    declaredContracts: Object.freeze({ ...declaredContracts }),
    serve,
    autoServe,
  };
}
