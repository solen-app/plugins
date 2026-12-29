/**
 * 结构化插件协议错误与敏感信息脱敏。
 */

import { cleanString } from "./json.js";

/**
 * SDK 语义化错误码（同时支持协议原生细类错误码）。
 */
export type PluginErrorCode =
  | "auth"
  | "network"
  | "rate_limit"
  | "invalid_input"
  | "not_found"
  | "unsupported"
  | "cancelled"
  | "account_required"
  | "drm"
  | "blocked"
  | "geo"
  | "changed"
  | "other";

/**
 * 宿主协议 `account_required` 错误的细分原因。
 */
export type AccountRequiredReason = "missing" | "expired" | "forbidden";

/**
 * 线上 JSON `error` 字段结构，严格对齐宿主 `WireError`。
 */
export interface WireErrorPayload {
  kind: string;
  message: string;
  reason?: string;
  account_id?: string;
}

export interface PluginErrorOptions {
  reason?: string;
  accountId?: string;
  cause?: unknown;
}

const SENSITIVE_HEADER_PATTERNS: readonly RegExp[] = [
  /((?:["'])?authorization(?:["'])?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:bearer|basic|token)\s+[^\s,;'"`}\]]+|\[REDACTED\]|[^\s,;'"`}\]]+)/gi,
  /((?:["'])?(?:set-)?cookie(?:["'])?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\[REDACTED\]|[^\r\n,}]+)/gi,
  /(["']?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|otp|session[_-]?id)["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\[REDACTED\]|[^\s,&;'"}\]]+)/gi,
  /([?&](?:token|key|api_key|apikey|access_token|password|passwd|secret|auth|sig|signature)=)(?:\[REDACTED\]|[^&#\s]+)/gi,
  /(https?:\/\/)([^/\s?#@]+@)/gi,
];

/**
 * 对错误与诊断文本中的凭据片段（Authorization、Cookie、URL userinfo、Token、API Key、Password 等）执行脱敏。
 */
export function redactSecrets(text: string): string {
  let out = cleanString(text);
  for (let i = 0; i < SENSITIVE_HEADER_PATTERNS.length; i += 1) {
    const pattern = SENSITIVE_HEADER_PATTERNS[i]!;
    if (i === SENSITIVE_HEADER_PATTERNS.length - 1) {
      out = out.replace(pattern, "$1[REDACTED]@");
    } else {
      out = out.replace(pattern, "$1[REDACTED]");
    }
  }
  return out;
}

function mapCodeToWireKind(code: PluginErrorCode): { kind: string; defaultReason?: string } {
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

/**
 * 插件主动抛出的结构化协议错误。
 */
export class PluginError extends Error {
  readonly code: PluginErrorCode;
  readonly reason?: string;
  readonly accountId?: string;

  constructor(code: PluginErrorCode, message: string, options?: PluginErrorOptions) {
    const safeMessage = redactSecrets(message || code);
    super(safeMessage);
    this.name = "PluginError";
    this.code = code;
    if (options?.reason !== undefined) {
      this.reason = redactSecrets(options.reason);
    }
    if (options?.accountId !== undefined) {
      this.accountId = cleanString(options.accountId);
    }
    if (options?.cause !== undefined) {
      (this as { cause?: unknown }).cause = options.cause;
    }
  }

  /**
   * 序列化为宿主协议 `WireError` 对象。
   */
  toWire(proxyToRedact?: string): WireErrorPayload {
    const mapped = mapCodeToWireKind(this.code);
    let message = redactSecrets(this.message);
    let reason = this.reason !== undefined ? redactSecrets(this.reason) : mapped.defaultReason;
    if (proxyToRedact && proxyToRedact.length > 0) {
      const needle = proxyToRedact.replace(/\/+$/, "");
      if (needle.length > 0) {
        message = message.split(needle).join("<redacted>");
        if (reason !== undefined) {
          reason = reason.split(needle).join("<redacted>");
        }
      }
    }
    const payload: WireErrorPayload = {
      kind: mapped.kind,
      message,
    };
    if (reason !== undefined && reason.length > 0) {
      payload.reason = reason;
    }
    if (this.accountId !== undefined && this.accountId.length > 0) {
      payload.account_id = this.accountId;
    }
    return payload;
  }

  static auth(message: string, options?: PluginErrorOptions): PluginError {
    return new PluginError("auth", message, options);
  }

  static accountRequired(
    message: string,
    reason: AccountRequiredReason = "missing",
    accountId?: string,
  ): PluginError {
    return new PluginError("account_required", message, { reason, accountId });
  }

  static network(message: string, options?: PluginErrorOptions): PluginError {
    return new PluginError("network", message, options);
  }

  static rateLimit(message: string, options?: PluginErrorOptions): PluginError {
    return new PluginError("rate_limit", message, options);
  }

  static invalidInput(message: string, options?: PluginErrorOptions): PluginError {
    return new PluginError("invalid_input", message, options);
  }

  static notFound(message: string, options?: PluginErrorOptions): PluginError {
    return new PluginError("not_found", message, options);
  }

  static unsupported(message: string, options?: PluginErrorOptions): PluginError {
    return new PluginError("unsupported", message, options);
  }

  static cancelled(message = "已取消"): PluginError {
    return new PluginError("cancelled", message);
  }
}

/**
 * 将任意未知异常规整为可安全发送给宿主的 `WireErrorPayload`。
 */
export function errorToWire(err: unknown, proxyToRedact?: string): WireErrorPayload {
  if (err instanceof PluginError) {
    return err.toWire(proxyToRedact);
  }
  if (err instanceof Error && err.name === "AbortError") {
    return PluginError.cancelled(err.message || "已取消").toWire(proxyToRedact);
  }
  const rawMessage = err instanceof Error ? err.message || err.name : String(err);
  return new PluginError("other", rawMessage || "插件执行失败").toWire(proxyToRedact);
}
