/**
 * 原生声明式界面（`UiField` / `UiBlock` / `UiView`）类型安全构建器与协议第 3 版结果辅助函数。
 */

import type {
  ClaimsResolveUrlResponse,
  DownloadItem,
  NoteTone,
  PostprocessRunResponse,
  Translations,
  UiAction,
  UiBlock,
  UiBoolField,
  UiEnumField,
  UiEnumOption,
  UiField,
  UiFormBlock,
  UiListBlock,
  UiListItem,
  UiMultiListBlock,
  UiNavigationBlock,
  UiNoteBlock,
  UiOtpField,
  UiPasswordField,
  UiQrBlock,
  UiTextField,
  UiView,
} from "./types.js";

const UI_KEY_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/;

function assertValidUiKey(key: string, what: string): void {
  if (!UI_KEY_PATTERN.test(key)) {
    throw new RangeError(`${what} "${key}" 不合法，须匹配 ^[a-z0-9][a-z0-9_-]{0,63}$`);
  }
}

export interface NoteOptions {
  text_i18n?: Translations;
  tone?: NoteTone;
}

export interface TextFieldOptions {
  label_i18n?: Translations;
  placeholder?: string;
  placeholder_i18n?: Translations;
  value?: string;
  required?: boolean;
}

export interface BoolFieldOptions {
  label_i18n?: Translations;
  value?: boolean;
  required?: boolean;
}

export interface EnumFieldOptions {
  label_i18n?: Translations;
  required?: boolean;
  on_change?: string;
}

export interface OtpFieldOptions {
  label_i18n?: Translations;
  length?: number;
  required?: boolean;
}

export interface PasswordFieldOptions {
  label_i18n?: Translations;
  placeholder?: string;
  placeholder_i18n?: Translations;
  required?: boolean;
}

export interface QrOptions {
  expires_in?: number;
  poll_ms?: number;
  caption?: string;
  caption_i18n?: Translations;
}

export interface ActionOptions {
  label_i18n?: Translations;
  send?: string[];
}

export interface ViewOptions {
  title_i18n?: Translations;
  blocks: UiBlock[];
  actions?: UiAction[];
}

/**
 * 原生声明式界面类型安全构建器（`otp` 与 `password` 在类型层面禁止携带初值）。
 */
export const ui = {
  note(text: string, options?: NoteOptions): UiNoteBlock {
    const block: UiNoteBlock = { type: "note", text };
    if (options?.text_i18n !== undefined) {
      block.text_i18n = options.text_i18n;
    }
    if (options?.tone !== undefined) {
      block.tone = options.tone;
    }
    return block;
  },

  text(key: string, label: string, options?: TextFieldOptions): UiTextField {
    assertValidUiKey(key, "text.key");
    const field: UiTextField = {
      type: "text",
      key,
      label,
      value: options?.value ?? "",
    };
    if (options?.label_i18n !== undefined) {
      field.label_i18n = options.label_i18n;
    }
    if (options?.placeholder !== undefined) {
      field.placeholder = options.placeholder;
    }
    if (options?.placeholder_i18n !== undefined) {
      field.placeholder_i18n = options.placeholder_i18n;
    }
    if (options?.required !== undefined) {
      field.required = options.required;
    }
    return field;
  },

  bool(key: string, label: string, options?: BoolFieldOptions): UiBoolField {
    assertValidUiKey(key, "bool.key");
    const field: UiBoolField = {
      type: "bool",
      key,
      label,
      value: options?.value ?? false,
    };
    if (options?.label_i18n !== undefined) {
      field.label_i18n = options.label_i18n;
    }
    if (options?.required !== undefined) {
      field.required = options.required;
    }
    return field;
  },

  enum(
    key: string,
    label: string,
    options: UiEnumOption[],
    value: string,
    extra?: EnumFieldOptions,
  ): UiEnumField {
    assertValidUiKey(key, "enum.key");
    if (options.length === 0) {
      throw new RangeError(`enum 字段 "${key}" 的 options 不能为空`);
    }
    if (!options.some((opt) => opt.value === value)) {
      throw new RangeError(`enum 字段 "${key}" 的初值 "${value}" 不在 options 中`);
    }
    const field: UiEnumField = {
      type: "enum",
      key,
      label,
      options,
      value,
    };
    if (extra?.label_i18n !== undefined) {
      field.label_i18n = extra.label_i18n;
    }
    if (extra?.required !== undefined) {
      field.required = extra.required;
    }
    if (extra?.on_change !== undefined) {
      assertValidUiKey(extra.on_change, "enum.on_change");
      field.on_change = extra.on_change;
    }
    return field;
  },

  otp(key: string, label: string, options?: OtpFieldOptions): UiOtpField {
    assertValidUiKey(key, "otp.key");
    const field: UiOtpField = {
      type: "otp",
      key,
      label,
    };
    if (options?.label_i18n !== undefined) {
      field.label_i18n = options.label_i18n;
    }
    if (options?.length !== undefined) {
      if (!Number.isInteger(options.length) || options.length < 4 || options.length > 12) {
        throw new RangeError(`otp.length 须为 4..=12 之间的整数，收到 ${options.length}`);
      }
      field.length = options.length;
    }
    if (options?.required !== undefined) {
      field.required = options.required;
    }
    return field;
  },

  password(key: string, label: string, options?: PasswordFieldOptions): UiPasswordField {
    assertValidUiKey(key, "password.key");
    const field: UiPasswordField = {
      type: "password",
      key,
      label,
    };
    if (options?.label_i18n !== undefined) {
      field.label_i18n = options.label_i18n;
    }
    if (options?.placeholder !== undefined) {
      field.placeholder = options.placeholder;
    }
    if (options?.placeholder_i18n !== undefined) {
      field.placeholder_i18n = options.placeholder_i18n;
    }
    if (options?.required !== undefined) {
      field.required = options.required;
    }
    return field;
  },

  form(fields: UiField[]): UiFormBlock {
    if (fields.length === 0) {
      throw new RangeError("form 块的 fields 不能为空");
    }
    return { type: "form", fields };
  },

  list(
    key: string,
    label: string,
    items: UiListItem[],
    value: string,
    label_i18n?: Translations,
  ): UiListBlock {
    assertValidUiKey(key, "list.key");
    const block: UiListBlock = { type: "list", key, label, items, value };
    if (label_i18n !== undefined) {
      block.label_i18n = label_i18n;
    }
    return block;
  },

  navigation(spec: Omit<UiNavigationBlock, "type">): UiNavigationBlock {
    assertValidUiKey(spec.key, "navigation.key");
    assertValidUiKey(spec.action, "navigation.action");
    return { type: "navigation", ...spec };
  },

  multiList(spec: Omit<UiMultiListBlock, "type">): UiMultiListBlock {
    assertValidUiKey(spec.key, "multi_list.key");
    return { type: "multi_list", ...spec };
  },

  qr(payload: string, options?: QrOptions): UiQrBlock {
    const expiresIn = options?.expires_in ?? 120;
    const rawPoll = options?.poll_ms ?? 2000;
    if (!Number.isInteger(expiresIn) || expiresIn < 5 || expiresIn > 600) {
      throw new RangeError(`qr.expires_in 须为 5..=600 秒之间的整数，收到 ${expiresIn}`);
    }
    if (!Number.isFinite(rawPoll) || rawPoll < 0) {
      throw new RangeError(`qr.poll_ms 须为非负有限数值，收到 ${rawPoll}`);
    }
    const pollMs = Math.max(Math.trunc(rawPoll), 1000);
    const block: UiQrBlock = {
      type: "qr",
      payload,
      expires_in: expiresIn,
      poll_ms: pollMs,
    };
    if (options?.caption !== undefined) {
      block.caption = options.caption;
    }
    if (options?.caption_i18n !== undefined) {
      block.caption_i18n = options.caption_i18n;
    }
    return block;
  },

  action(id: string, label: string, options?: ActionOptions): UiAction {
    assertValidUiKey(id, "action.id");
    const send = options?.send ?? [];
    for (const key of send) {
      assertValidUiKey(key, "action.send[]");
    }
    const act: UiAction = { id, label, send };
    if (options?.label_i18n !== undefined) {
      act.label_i18n = options.label_i18n;
    }
    return act;
  },

  view(rev: number, title: string, options: ViewOptions): UiView {
    if (!Number.isInteger(rev) || rev < 1) {
      throw new RangeError(`view.rev 须为正整数，收到 ${rev}`);
    }
    if (options.blocks.length === 0 || options.blocks.length > 16) {
      throw new RangeError(`view.blocks 数量须在 1..=16 之间，当前为 ${options.blocks.length}`);
    }
    const actions = options.actions ?? [];
    if (actions.length > 4) {
      throw new RangeError(`view.actions 最多允许 4 个按钮，当前为 ${actions.length}`);
    }
    const view: UiView = {
      rev,
      title,
      blocks: options.blocks,
      actions,
    };
    if (options.title_i18n !== undefined) {
      view.title_i18n = options.title_i18n;
    }
    return view;
  },
};

// ---------------------------------------------------------------------------
// 协议第 3 版契约响应构造器（与 solen_plugin.py 保持一致）
// ---------------------------------------------------------------------------

export function downloadItems(items: readonly DownloadItem[]): ClaimsResolveUrlResponse {
  if (items.length === 0) {
    throw new RangeError("claims.resolve_url 的 download 列表不能为空");
  }
  return { download: items.map((item) => ({ ...item })) };
}

export function openVideo(workId: string, instance?: string): ClaimsResolveUrlResponse {
  const ref: { work_id: string; instance?: string } = { work_id: workId };
  if (instance !== undefined) {
    ref.instance = instance;
  }
  return { open: { video: ref } };
}

export function openStorage(root: string, path: string, account?: string): ClaimsResolveUrlResponse {
  const ref: { root: string; path: string; account?: string } = { root, path };
  if (account !== undefined) {
    ref.account = account;
  }
  return { open: { storage: ref } };
}

export function openGeneric(target: string, account?: string): ClaimsResolveUrlResponse {
  const ref: { target: string; account?: string } = { target };
  if (account !== undefined) {
    ref.account = account;
  }
  return { open: { generic: ref } };
}

export function postprocessOutput(
  output: string,
  options?: { warnings?: readonly string[]; summary?: string },
): PostprocessRunResponse {
  const result: PostprocessRunResponse = { output };
  if (options?.warnings !== undefined && options.warnings.length > 0) {
    result.warnings = [...options.warnings];
  }
  if (options?.summary !== undefined) {
    result.summary = options.summary;
  }
  return result;
}
