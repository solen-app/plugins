/**
 * `@solen/plugin-sdk/testing`：零外部依赖的离线协议测试驱动器（兼容 Node/Vitest 与 QuickJS-NG）。
 */

import { PluginError } from "./errors.js";
import type { SolenIoBridge, SolenPlugin } from "./runtime.js";
import type {
  HostApi,
  HostCrypto,
  HostDigestAlgorithm,
  HostDigestInput,
  HostHmacAlgorithm,
  HostHmacInput,
  HostHmacResult,
  HostHttpRequest,
  HostHttpResponse,
  HostKv,
  ProgressReport,
} from "./types.js";

export type MockHttpHandler = (
  req: HostHttpRequest,
) => HostHttpResponse | Promise<HostHttpResponse>;

export interface MockHostOptions {
  /** 允许的 `network` 域名白名单（留空表示测试不限制，提供时与宿主规则一致校验）。 */
  network?: readonly string[];
  /** HTTP 请求模拟处理器。 */
  onHttp?: MockHttpHandler;
  /** 初始 KV 存储内容。 */
  initialKv?: Record<string, unknown>;
  /** 可选自定义加密实现（默认提供确定性纯 JS 测试摘要/随机实现）。 */
  crypto?: Partial<HostCrypto>;
}

export interface RecordedHttpCall {
  readonly request: HostHttpRequest;
}

export interface MockHostHandle {
  readonly host: HostApi;
  readonly httpCalls: readonly RecordedHttpCall[];
  readonly kvStore: Map<string, unknown>;
}

function extractHostFromUrl(url: string): string | null {
  const trimmed = url.trim();
  if (trimmed.includes("\\") || /[\u0000-\u001f\u007f]/.test(trimmed)) {
    return null;
  }
  const match = /^https?:\/\/([^/?#]+)/i.exec(trimmed);
  if (!match) {
    return null;
  }
  const authority = match[1]!;
  if (authority.includes("@")) {
    return null;
  }
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    return close > 0 ? authority.slice(0, close + 1).toLowerCase() : null;
  }
  const colonIdx = authority.indexOf(":");
  const host = colonIdx >= 0 ? authority.slice(0, colonIdx) : authority;
  return host.length > 0 ? host.toLowerCase() : null;
}

/**
 * 校验主机是否命中清单 `network` 域名白名单（`example.com` 精确匹配，`*.example.com` 严格子域匹配）。
 */
export function matchesNetworkAllowlist(host: string, allowlist: readonly string[]): boolean {
  const lowerHost = host.toLowerCase();
  for (const rawPattern of allowlist) {
    const pattern = rawPattern.trim().toLowerCase();
    if (pattern.startsWith("*.")) {
      const domain = pattern.slice(2);
      if (lowerHost.endsWith("." + domain) && lowerHost.length > domain.length + 1) {
        return true;
      }
    } else if (lowerHost === pattern) {
      return true;
    }
  }
  return false;
}

function normalizeInputToString(data: HostDigestInput | HostHmacInput): string {
  if (typeof data === "string") {
    return data;
  }
  if (data instanceof Uint8Array) {
    return Array.from(data)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  if ("utf8" in data && typeof data.utf8 === "string") {
    return data.utf8;
  }
  if ("hex" in data && typeof data.hex === "string") {
    return data.hex;
  }
  if ("base64" in data && typeof data.base64 === "string") {
    return data.base64;
  }
  return "";
}

function simpleDeterministicHex(seed: string, length: number): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < seed.length; i += 1) {
    const c = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
  }
  let out = "";
  let step = 0;
  while (out.length < length) {
    h1 = Math.imul(h1 ^ (step + 0x27d4eb2d), 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ h1, 0x165667b1) >>> 0;
    out += h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0");
    step += 1;
  }
  return out.slice(0, length);
}

/**
 * 创建离线测试用 `HostApi`（支持 `network` 域名白名单拦截、HTTP 桩与内存 KV）。
 */
export function createMockHost(options?: MockHostOptions): MockHostHandle {
  const httpCalls: RecordedHttpCall[] = [];
  const kvStore = new Map<string, unknown>(Object.entries(options?.initialKv ?? {}));
  let randomCounter = 1;

  const doRequest = async (req: HostHttpRequest): Promise<HostHttpResponse> => {
    const hostname = extractHostFromUrl(req.url);
    if (!hostname) {
      throw PluginError.invalidInput(`非法 HTTP URL：${req.url}`);
    }
    if (options?.network !== undefined && !matchesNetworkAllowlist(hostname, options.network)) {
      throw PluginError.unsupported(`域名 ${hostname} 不在插件 network 白名单内`);
    }
    httpCalls.push({ request: { ...req } });
    if (!options?.onHttp) {
      throw PluginError.network(`测试环境未配置 HTTP 桩处理器：${req.url}`);
    }
    return await options.onHttp(req);
  };

  const kv: HostKv = {
    async get<T = unknown>(key: string): Promise<T | null> {
      return kvStore.has(key) ? (kvStore.get(key) as T) : null;
    },
    async set(key: string, value: unknown): Promise<void> {
      kvStore.set(key, value);
    },
    async delete(key: string): Promise<boolean> {
      return kvStore.delete(key);
    },
    async list(prefix?: string): Promise<string[]> {
      const keys = Array.from(kvStore.keys()).sort();
      return prefix ? keys.filter((k) => k.startsWith(prefix)) : keys;
    },
  };

  const crypto: HostCrypto = {
    async digest(algorithm: HostDigestAlgorithm, data: HostDigestInput): Promise<string> {
      if (options?.crypto?.digest) {
        return options.crypto.digest(algorithm, data);
      }
      const hexLen = algorithm === "md5" ? 32 : algorithm === "sha1" ? 40 : 64;
      return simpleDeterministicHex(`${algorithm}:${normalizeInputToString(data)}`, hexLen);
    },
    async hmac(
      algorithm: HostHmacAlgorithm,
      key: HostHmacInput,
      data: HostHmacInput,
    ): Promise<HostHmacResult> {
      if (options?.crypto?.hmac) {
        return options.crypto.hmac(algorithm, key, data);
      }
      const hexLen = algorithm === "sha1" ? 40 : 64;
      const hex = simpleDeterministicHex(
        `hmac-${algorithm}:${normalizeInputToString(key)}:${normalizeInputToString(data)}`,
        hexLen,
      );
      return { hex, base64: `mock-b64-${hex.slice(0, 16)}` };
    },
    async randomBytes(length: number): Promise<string> {
      if (options?.crypto?.randomBytes) {
        return options.crypto.randomBytes(length);
      }
      if (!Number.isInteger(length) || length < 1 || length > 1024) {
        throw PluginError.invalidInput(`randomBytes 长度非法：${length}`);
      }
      const hex = simpleDeterministicHex(`rand:${randomCounter++}:${length}`, length * 2);
      return hex;
    },
  };

  const host: HostApi = {
    http: {
      request: doRequest,
      get(url: string, init?: Omit<HostHttpRequest, "url" | "method">): Promise<HostHttpResponse> {
        return doRequest({ ...init, url, method: "GET" });
      },
      post(url: string, init?: Omit<HostHttpRequest, "url" | "method">): Promise<HostHttpResponse> {
        return doRequest({ ...init, url, method: "POST" });
      },
    },
    crypto,
    kv,
  };

  return { host, httpCalls, kvStore };
}

export interface HarnessCallResult {
  readonly id: number;
  readonly ok?: unknown;
  readonly error?: { kind: string; message: string; reason?: string; account_id?: string };
  readonly stages: readonly string[];
  readonly progresses: readonly ProgressReport[];
  readonly rawLines: readonly string[];
}

export interface TestHarnessOptions {
  host?: HostApi;
  mockHost?: MockHostOptions;
  settings?: Record<string, unknown>;
  dataDir?: string;
  cacheDir?: string;
  proxy?: string;
  contracts?: Record<string, number[]>;
}

export interface PluginTestHarness {
  readonly mockHost: MockHostHandle | null;
  readonly helloAck: Record<string, unknown>;
  call(op: string, payload?: Record<string, unknown>): Promise<HarnessCallResult>;
  sendRaw(message: Record<string, unknown>): {
    readonly id: number;
    readonly promise: Promise<HarnessCallResult>;
  };
  cancel(targetId: number): Promise<HarnessCallResult>;
  control(update: { proxy?: string; speed_limit?: number | null }): Promise<HarnessCallResult>;
  shutdown(): Promise<HarnessCallResult>;
}

interface PendingFrameTracker {
  stages: string[];
  progresses: ProgressReport[];
  rawLines: string[];
  resolve: (result: HarnessCallResult) => void;
}

/**
 * 为任意 `definePlugin(...)` 实例创建端到端内存协议测试驱动器（真实走 ASCII JSON 行编码、握手、取消与控制面）。
 */
export async function createTestHarness(
  plugin: SolenPlugin,
  options?: TestHarnessOptions,
): Promise<PluginTestHarness> {
  const mockHandle = options?.host ? null : createMockHost(options?.mockHost);
  const host = options?.host ?? mockHandle!.host;

  let lineReceiver: ((line: string | null) => void) | null = null;
  const queuedBeforeReady: (string | null)[] = [];
  const trackers = new Map<number, PendingFrameTracker>();
  let nextId = 1;

  const io: SolenIoBridge = {
    onLine(handler: (line: string | null) => void): void {
      lineReceiver = handler;
      while (queuedBeforeReady.length > 0) {
        const next = queuedBeforeReady.shift()!;
        handler(next);
      }
    },
    writeLine(line: string): void {
      for (let i = 0; i < line.length; i += 1) {
        if (line.charCodeAt(i) > 0x7f) {
          throw new Error(`协议输出包含非 ASCII 字符（位置 ${i}）：${line}`);
        }
      }
      const parsed = JSON.parse(line) as Record<string, unknown>;
      const id = typeof parsed["id"] === "number" ? parsed["id"] : 0;
      const tracker = trackers.get(id);
      if (!tracker) {
        return;
      }
      tracker.rawLines.push(line);
      if (typeof parsed["stage"] === "string") {
        tracker.stages.push(parsed["stage"]);
        return;
      }
      if (parsed["progress"] !== undefined) {
        tracker.progresses.push(parsed["progress"] as ProgressReport);
        return;
      }
      if ("ok" in parsed || "error" in parsed) {
        trackers.delete(id);
        tracker.resolve({
          id,
          ok: parsed["ok"],
          error: parsed["error"] as HarnessCallResult["error"],
          stages: tracker.stages,
          progresses: tracker.progresses,
          rawLines: tracker.rawLines,
        });
      }
    },
  };

  const servePromise = plugin.serve({ io, host });

  const sendRaw = (message: Record<string, unknown>): { id: number; promise: Promise<HarnessCallResult> } => {
    const id = typeof message["id"] === "number" ? message["id"] : nextId++;
    const full = { ...message, id };
    const promise = new Promise<HarnessCallResult>((resolve) => {
      trackers.set(id, { stages: [], progresses: [], rawLines: [], resolve });
    });
    const encoded = JSON.stringify(full);
    if (lineReceiver) {
      lineReceiver(encoded);
    } else {
      queuedBeforeReady.push(encoded);
    }
    return { id, promise };
  };

  const helloReq: Record<string, unknown> = {
    id: 0,
    op: "hello",
    protocol: 3,
    data_dir: options?.dataDir ?? "/tmp/solen-test/data",
    cache_dir: options?.cacheDir ?? "/tmp/solen-test/cache",
    settings: options?.settings ?? {},
    proxy: options?.proxy ?? "",
    contracts: options?.contracts ?? {
      claims: [1],
      storage: [1],
      generic: [1],
      video: [1],
      torrent: [1],
      postprocess: [1],
      cloud: [1],
    },
  };
  const helloRes = await sendRaw(helloReq).promise;
  if (!helloRes.ok || typeof helloRes.ok !== "object") {
    throw new Error(`hello 握手失败：${JSON.stringify(helloRes.error)}`);
  }

  return {
    mockHost: mockHandle,
    helloAck: helloRes.ok as Record<string, unknown>,
    call(op: string, payload?: Record<string, unknown>): Promise<HarnessCallResult> {
      return sendRaw({ ...(payload ?? {}), op }).promise;
    },
    sendRaw,
    cancel(targetId: number): Promise<HarnessCallResult> {
      return sendRaw({ op: "cancel", target_id: targetId }).promise;
    },
    control(update: { proxy?: string; speed_limit?: number | null }): Promise<HarnessCallResult> {
      return sendRaw({ op: "control", ...update }).promise;
    },
    async shutdown(): Promise<HarnessCallResult> {
      const res = await sendRaw({ op: "shutdown" }).promise;
      await servePromise;
      return res;
    },
  };
}
