/**
 * 零依赖协作取消原语（兼容标准 AbortSignal 语义，适配无 Web API 的 QuickJS-NG 0.18.0 环境）。
 */

export type AbortListener = () => void;

export interface AbortListenerOptions {
  once?: boolean;
}

/**
 * 与 Web 标准 `AbortSignal` 兼容的只读取消信号接口。
 */
export interface SolenAbortSignal {
  readonly aborted: boolean;
  readonly reason: unknown;
  addEventListener(type: "abort", listener: AbortListener, options?: AbortListenerOptions): void;
  removeEventListener(type: "abort", listener: AbortListener): void;
  throwIfAborted(): void;
}

interface ListenerEntry {
  listener: AbortListener;
  once: boolean;
}

class SolenAbortSignalImpl implements SolenAbortSignal {
  private _aborted = false;
  private _reason: unknown = undefined;
  private readonly _listeners: ListenerEntry[] = [];

  get aborted(): boolean {
    return this._aborted;
  }

  get reason(): unknown {
    return this._reason;
  }

  addEventListener(type: "abort", listener: AbortListener, options?: AbortListenerOptions): void {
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

  removeEventListener(type: "abort", listener: AbortListener): void {
    if (type !== "abort") {
      return;
    }
    const idx = this._listeners.findIndex((entry) => entry.listener === listener);
    if (idx >= 0) {
      this._listeners.splice(idx, 1);
    }
  }

  throwIfAborted(): void {
    if (this._aborted) {
      if (this._reason instanceof Error) {
        throw this._reason;
      }
      const err = new Error(typeof this._reason === "string" ? this._reason : "操作已取消");
      err.name = "AbortError";
      throw err;
    }
  }

  _trigger(reason: unknown): void {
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
        // 单个回调异常不得阻断其余取消回调传播
      }
    }
  }
}

/**
 * 协作取消控制器：由协议运行时在收到宿主 `cancel` 或 `shutdown` 时触发。
 */
export class SolenAbortController {
  readonly signal: SolenAbortSignal;
  private readonly _signalImpl: SolenAbortSignalImpl;

  constructor() {
    this._signalImpl = new SolenAbortSignalImpl();
    this.signal = this._signalImpl;
  }

  abort(reason?: unknown): void {
    const finalReason = reason !== undefined ? reason : new Error("已取消");
    this._signalImpl._trigger(finalReason);
  }
}
