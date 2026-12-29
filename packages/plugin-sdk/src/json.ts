/**
 * 纯 ASCII 协议 JSON 编码器：
 * - 拒绝 `NaN` / `Infinity` / `-Infinity`（与 Python `allow_nan=False` 对齐）；
 * - 将孤立 UTF-16 代理项替换为 U+FFFD，确保输出严格合法的 JSON / UTF-8；
 * - 将全部非 ASCII 字符（码点 > 0x7F）转义为 `\uXXXX`，保障 stdout 逐行纯 ASCII。
 */

/**
 * 将孤立 UTF-16 代理项替换为 Unicode 替代符 U+FFFD。
 */
export function cleanString(input: string): string {
  let out = "";
  let changed = false;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < input.length) {
        const next = input.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          out += input[i]! + input[i + 1]!;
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
      out += input[i]!;
    }
  }
  return changed ? out : input;
}

function sanitizeJsonValue(value: unknown, seen: Set<object>): unknown {
  if (value === null || value === undefined) {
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
    return cleanString(value as string);
  }
  if (t === "boolean") {
    return value;
  }
  if (t !== "object") {
    return undefined;
  }
  const obj = value as object;
  if (seen.has(obj)) {
    throw new TypeError("协议 JSON 存在循环引用");
  }
  const maybeToJson = (obj as { toJSON?: unknown }).toJSON;
  if (typeof maybeToJson === "function") {
    seen.add(obj);
    try {
      return sanitizeJsonValue((maybeToJson as () => unknown).call(obj), seen);
    } finally {
      seen.delete(obj);
    }
  }
  seen.add(obj);
  try {
    if (Array.isArray(obj)) {
      return obj.map((item) => {
        const cleaned = sanitizeJsonValue(item, seen);
        return cleaned === undefined ? null : cleaned;
      });
    }
    const record = obj as Record<string, unknown>;
    const result: Record<string, unknown> = {};
    for (const key of Object.keys(record)) {
      const cleaned = sanitizeJsonValue(record[key], seen);
      if (cleaned !== undefined) {
        result[cleanString(key)] = cleaned;
      }
    }
    return result;
  } finally {
    seen.delete(obj);
  }
}

/**
 * 将协议消息对象编码为单行纯 ASCII JSON 字符串（不含尾部换行符）。
 */
export function encodeAsciiJson(value: unknown): string {
  const sanitized = sanitizeJsonValue(value, new Set<object>());
  const raw = JSON.stringify(sanitized);
  if (raw === undefined) {
    throw new TypeError("协议消息顶层不能序列化为 undefined");
  }
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code <= 0x7f) {
      out += raw[i]!;
    } else {
      out += "\\u" + code.toString(16).padStart(4, "0");
    }
  }
  return out;
}
