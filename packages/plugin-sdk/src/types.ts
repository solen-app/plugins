/**
 * Solen 插件协议第 3 版（QuickJS-NG 运行时）完整 TypeScript 类型契约。
 */

import type { SolenAbortSignal } from "./abort.js";

// ---------------------------------------------------------------------------
// 通用多语言与运行时基础类型
// ---------------------------------------------------------------------------

export type LocaleKey = "zh-Hans" | "zh-Hant" | "en";
export type Translations = Partial<Record<LocaleKey, string>>;

export type RuntimeKind = "python" | "quickjs";
export type PermissionKind = "browser-cookies" | "any-host";
export type SessionMode = "stateless" | "multiplex";
export type SessionScope = "account" | "plugin";

export type ProgressReport =
  | { bytes: number | null; total: number | null }
  | { percent: number; detail?: string };

// ---------------------------------------------------------------------------
// 宿主注入的 globalThis.host API（QuickJS-NG 线协议）
// ---------------------------------------------------------------------------

export interface HostHttpRequest {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  bodyBase64?: string;
  timeoutMs?: number;
  followRedirects?: boolean;
  responseType?: "text" | "json" | "bytes";
}

export interface HostHttpResponse {
  status: number;
  headers: Record<string, string>;
  url: string;
  text?: string;
  json?: unknown;
  bodyBase64?: string;
}

export interface HostHttp {
  request(req: HostHttpRequest): Promise<HostHttpResponse>;
  get(url: string, init?: Omit<HostHttpRequest, "url" | "method">): Promise<HostHttpResponse>;
  post(url: string, init?: Omit<HostHttpRequest, "url" | "method">): Promise<HostHttpResponse>;
}

export type HostDigestAlgorithm = "md5" | "sha1" | "sha256";
export type HostHmacAlgorithm = "sha1" | "sha256";
export type HostDigestInput = string | Uint8Array | { base64: string } | { hex: string };
export type HostHmacInput = string | Uint8Array | { utf8?: string; hex?: string; base64?: string };

export interface HostHmacResult {
  hex: string;
  base64: string;
}

export interface HostCrypto {
  digest(algorithm: HostDigestAlgorithm, data: HostDigestInput): Promise<string>;
  hmac(algorithm: HostHmacAlgorithm, key: HostHmacInput, data: HostHmacInput): Promise<HostHmacResult>;
  randomBytes(length: number): Promise<string>;
}

export interface HostKv {
  get<T = unknown>(key: string): Promise<T | null>;
  set(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<boolean>;
  list(prefix?: string): Promise<string[]>;
}

export interface HostApi {
  readonly http: HostHttp;
  readonly crypto: HostCrypto;
  readonly kv: HostKv;
}

// ---------------------------------------------------------------------------
// 原生声明式界面 UiView / UiField 类型（用于 login / 实例配置表单）
// ---------------------------------------------------------------------------

export type NoteTone = "normal" | "error";

export interface UiEnumOption {
  value: string;
  label: string;
  label_i18n?: Translations;
}

export interface UiTextField {
  type: "text";
  key: string;
  label: string;
  label_i18n?: Translations;
  placeholder?: string;
  placeholder_i18n?: Translations;
  value: string;
  required?: boolean;
}

export interface UiBoolField {
  type: "bool";
  key: string;
  label: string;
  label_i18n?: Translations;
  value: boolean;
  required?: boolean;
}

export interface UiToggleField {
  type: "toggle";
  key: string;
  label: string;
  label_i18n?: Translations;
  value?: boolean;
  required?: boolean;
}

export interface UiEnumField {
  type: "enum";
  key: string;
  label: string;
  label_i18n?: Translations;
  options: UiEnumOption[];
  value: string;
  required?: boolean;
  on_change?: string;
}

/** `otp` 禁止携带初值 `value`。 */
export interface UiOtpField {
  type: "otp";
  key: string;
  label: string;
  label_i18n?: Translations;
  length?: number;
  required?: boolean;
}

/** `password` 禁止携带初值 `value`。 */
export interface UiPasswordField {
  type: "password";
  key: string;
  label: string;
  label_i18n?: Translations;
  placeholder?: string;
  placeholder_i18n?: Translations;
  required?: boolean;
}

export type UiField =
  | UiTextField
  | UiBoolField
  | UiEnumField
  | UiOtpField
  | UiPasswordField;

/** `instances.fields` 允许使用 `toggle` 简写以及省略初始 `value`。 */
export type InstanceFieldSpec =
  | Omit<UiTextField, "value"> & { value?: string }
  | Omit<UiBoolField, "value"> & { value?: boolean }
  | UiToggleField
  | Omit<UiEnumField, "value"> & { value?: string }
  | UiPasswordField;

export interface UiListItem {
  id: string;
  title: string;
  title_i18n?: Translations;
  detail?: string;
  detail_i18n?: Translations;
  avatar_jpeg?: string;
  avatar_pending?: boolean;
  caption?: string;
}

export interface UiAction {
  id: string;
  label: string;
  label_i18n?: Translations;
  send: string[];
}

export interface UiNoteBlock {
  type: "note";
  text: string;
  text_i18n?: Translations;
  tone?: NoteTone;
}

export interface UiFormBlock {
  type: "form";
  fields: UiField[];
}

export interface UiListBlock {
  type: "list";
  key: string;
  label: string;
  label_i18n?: Translations;
  items: UiListItem[];
  value: string;
}

export interface UiNavigationBlock {
  type: "navigation";
  key: string;
  label: string;
  label_i18n?: Translations;
  items: UiListItem[];
  value?: string;
  pending?: boolean;
  more?: boolean;
  reuse?: boolean;
  action: string;
  tools?: UiAction[];
}

export interface UiMultiListBlock {
  type: "multi_list";
  key: string;
  label: string;
  label_i18n?: Translations;
  items: UiListItem[];
  value: string[];
  more?: boolean;
}

export interface UiQrBlock {
  type: "qr";
  payload: string;
  expires_in: number;
  poll_ms: number;
  caption?: string;
  caption_i18n?: Translations;
}

export type UiBlock =
  | UiNoteBlock
  | UiFormBlock
  | UiListBlock
  | UiNavigationBlock
  | UiMultiListBlock
  | UiQrBlock;

export interface UiView {
  rev: number;
  title: string;
  title_i18n?: Translations;
  blocks: UiBlock[];
  actions: UiAction[];
}

export interface AccountMeta {
  id: string;
  name: string;
  handle?: string;
  detail?: string;
  detail_i18n?: Translations;
}

// ---------------------------------------------------------------------------
// 封闭 Attrs 词表（15 个固定键）与受控图片
// ---------------------------------------------------------------------------

export type AttrKey =
  | "size"
  | "duration"
  | "updated_at"
  | "year"
  | "episodes"
  | "files"
  | "seeders"
  | "leechers"
  | "downloads"
  | "likes"
  | "stars"
  | "resolution"
  | "language"
  | "region"
  | "license";

export interface Attrs {
  /** 字节大小（非负整数）。 */
  size?: number;
  /** 时长，单位秒（非负整数）。 */
  duration?: number;
  /** 更新时间（ISO 8601 字符串）。 */
  updated_at?: string;
  /** 年份（非负整数）。 */
  year?: number;
  /** 分集数（非负整数）。 */
  episodes?: number;
  /** 文件数（非负整数）。 */
  files?: number;
  /** 做种数（非负整数）。 */
  seeders?: number;
  /** 下载人数（非负整数）。 */
  leechers?: number;
  /** 下载次数（非负整数）。 */
  downloads?: number;
  /** 点赞数（非负整数）。 */
  likes?: number;
  /** 星标数（非负整数）。 */
  stars?: number;
  /** 分辨率标签（如 `2160p`）。 */
  resolution?: string;
  /** 语言代码（BCP 47）。 */
  language?: string;
  /** 地区标签。 */
  region?: string;
  /** 开源许可证（SPDX）。 */
  license?: string;
}

export type ImageAspect = "poster" | "wide" | "square" | "icon";

export interface ContractImage {
  /** 仅允许 `https://` 或 `cache://` 相对路径。 */
  url: string;
  aspect: ImageAspect;
}

export type IdentityKey = "infohash" | "sha256" | "imdb" | "tmdb" | "douban";
export type Identities = Partial<Record<IdentityKey, string>>;

// ---------------------------------------------------------------------------
// 契约 1：claims（粘贴解析）
// ---------------------------------------------------------------------------

export interface ClaimsContractSpec {
  version?: 1;
  hosts?: string[];
  patterns?: string[];
  any_host?: boolean;
  refuse?: "drm";
  ask?: boolean;
}

export interface DownloadItem {
  url: string;
  id?: string;
  title?: string;
  headers?: Record<string, string>;
  size?: number;
  duration?: number;
  expected_checksum?: string;
}

export type ContainerRef =
  | { video: { instance?: string; work_id: string } }
  | { storage: { account?: string; root: string; path: string } }
  | { generic: { account?: string; target: string } };

export interface ClaimsResolveUrlRequest {
  url: string;
  proxy?: string;
  account_id?: string | null;
  instance?: string | Record<string, unknown>;
  cookies?: Cookie[];
  site?: string | null;
}

export type ClaimsResolveUrlResponse =
  | { download: DownloadItem[] }
  | { open: ContainerRef };

// ---------------------------------------------------------------------------
// 契约 2：storage（位置与存储源）
// ---------------------------------------------------------------------------

export interface StorageContractSpec {
  version: 1;
  accounts?: boolean;
}

export type StorageRootKind = "folder" | "chat" | "group" | "topic";

export interface StorageRoot {
  id: string;
  name: string;
  kind: StorageRootKind;
  thumb?: string;
}

export interface StorageEntry {
  name: string;
  path: string;
  dir: boolean;
  size?: number;
  mtime?: string;
  mime?: string;
  duration?: number;
  resolution?: string;
  thumb?: string;
}

export interface StorageRootsRequest {
  account?: string | null;
  account_id?: string | null;
  proxy?: string;
}

export interface StorageRootsResponse {
  roots: StorageRoot[];
}

export interface StorageListRequest {
  account?: string | null;
  account_id?: string | null;
  root: string;
  path: string;
  cursor?: string | null;
  proxy?: string;
}

export interface StorageListResponse {
  entries: StorageEntry[];
  next?: string;
}

export interface StorageResolveRequest {
  account?: string | null;
  account_id?: string | null;
  root: string;
  path: string;
  proxy?: string;
}

export interface StorageResolveResponse {
  url: string;
  headers?: Record<string, string>;
}

// ---------------------------------------------------------------------------
// 契约 3：generic（通用列表与搜索）
// ---------------------------------------------------------------------------

export type GenericFilterKind = "select" | "multi" | "toggle";

export interface GenericFilterOption {
  id: string;
  label: string;
  label_i18n?: Translations;
}

export interface GenericFilter {
  id: string;
  label: string;
  label_i18n?: Translations;
  type: GenericFilterKind;
  options?: GenericFilterOption[];
  value?: string | string[] | boolean;
}

export interface GenericListEntrySpec {
  id: string;
  title: string;
  title_i18n?: Translations;
  requires_account?: boolean;
}

export interface GenericContractSpec {
  version: 1;
  search?: { filters?: GenericFilter[] };
  lists?: GenericListEntrySpec[];
}

export type GenericViewKind = "rows" | "grid" | "chips";
export type GenericSelectMode = "none" | "multi";

export interface GenericHeader {
  title: string;
  subtitle?: string;
  description?: string;
  image?: ContractImage;
  attrs?: Attrs;
}

export interface GenericPathCrumb {
  label: string;
  target: string;
}

export interface GenericTabOption {
  id: string;
  label: string;
  count?: number;
}

export interface GenericTabs {
  label?: string;
  value: string;
  options: GenericTabOption[];
}

export interface GenericSortOption {
  id: string;
  label: string;
}

export interface GenericSort {
  value: string;
  options: GenericSortOption[];
}

export type GenericItemOpen =
  | {
      kind: "download";
      url?: string;
      headers?: Record<string, string>;
      expected_checksum?: string;
    }
  | { kind: "page"; target: string }
  | { kind: "expand"; target: string };

export interface GenericItem {
  id: string;
  title: string;
  subtitle?: string;
  image?: ContractImage;
  badges?: string[];
  attrs?: Attrs;
  identities?: Identities;
  open: GenericItemOpen;
  preselect?: boolean;
}

export interface GenericSection {
  title?: string;
  caption?: string;
  view?: GenericViewKind;
  items?: GenericItem[];
  collapsed?: boolean;
  count?: number;
}

export interface GenericPage {
  title: string;
  header?: GenericHeader;
  path?: GenericPathCrumb[];
  tabs?: GenericTabs;
  filters?: GenericFilter[];
  sort?: GenericSort;
  view: GenericViewKind;
  columns?: AttrKey[];
  select?: GenericSelectMode;
  sections: GenericSection[];
  next_cursor?: string;
  subscribe?: { label: string };
}

export interface GenericSearchRequest {
  q: string;
  filters?: Record<string, unknown>;
  cursor?: string | null;
  account_id?: string | null;
  proxy?: string;
}

export interface GenericListRequest {
  target: string;
  cursor?: string | null;
  tab?: string | null;
  filters?: Record<string, unknown>;
  sort?: string | null;
  account_id?: string | null;
  proxy?: string;
}

// ---------------------------------------------------------------------------
// 契约 4：video（影视与多源实例）
// ---------------------------------------------------------------------------

export type InstanceImportMode = "lines" | "json";

export interface InstancesSpec {
  import?: InstanceImportMode;
  fields: InstanceFieldSpec[];
}

export interface VideoContractSpec {
  version: 1;
  search?: boolean;
  browse?: boolean;
  instances?: InstancesSpec;
}

export type VideoCategoryKind = "movie" | "series" | "anime" | "doc" | "variety" | "other";

export interface VideoCategory {
  id: string;
  label: string;
  kind: VideoCategoryKind;
}

export interface VideoIdentities {
  tmdb?: string;
  douban?: string;
  imdb?: string;
}

export interface VideoWork {
  id: string;
  title: string;
  year?: number;
  kind: string;
  region?: string;
  language?: string;
  poster?: string;
  summary?: string;
  episodes_total?: number;
  identities?: VideoIdentities;
}

export type VideoLineFormat = "m3u8" | "mp4";

export interface VideoEpisode {
  id: string;
  name: string;
}

export interface VideoLine {
  id: string;
  name: string;
  format?: VideoLineFormat;
  quality?: string;
  episodes: VideoEpisode[];
}

export interface VideoCategoriesRequest {
  instance?: string | Record<string, unknown>;
  proxy?: string;
}

export interface VideoCategoriesResponse {
  categories: VideoCategory[];
}

export interface VideoSearchRequest {
  instance?: string | Record<string, unknown>;
  q: string;
  cursor?: string | null;
  proxy?: string;
}

export interface VideoWorksPage {
  works: VideoWork[];
  next?: string;
}

export interface VideoBrowseRequest {
  instance?: string | Record<string, unknown>;
  category: string;
  year?: number | string | null;
  region?: string | null;
  sort?: string | null;
  cursor?: string | null;
  proxy?: string;
}

export interface VideoDetailRequest {
  instance?: string | Record<string, unknown>;
  work_id: string;
  proxy?: string;
}

export interface VideoDetailResponse {
  work: VideoWork;
  lines: VideoLine[];
}

export type VideoResolveKind = "hls" | "file";

export interface VideoResolveRequest {
  instance?: string | Record<string, unknown>;
  episode_id: string;
  proxy?: string;
}

export interface VideoResolveResponse {
  url: string;
  headers?: Record<string, string>;
  kind: VideoResolveKind;
}

export interface ValidateInstanceRequest {
  fields: Record<string, unknown>;
  proxy?: string;
}

export type ValidateInstanceResponse =
  | { ok: true; name: string }
  | { ok: false; reason: string };

// ---------------------------------------------------------------------------
// 契约 5：torrent（种子搜索与同构多源实例）
// ---------------------------------------------------------------------------

export interface TorrentContractSpec {
  version: 1;
  files?: boolean;
  instances?: InstancesSpec;
}

export interface TorrentSearchItem {
  name: string;
  infohash: string;
  size: number;
  seeders: number;
  leechers: number;
  files_count?: number;
  published_at?: string;
}

export interface TorrentSearchRequest {
  instance?: string | Record<string, unknown>;
  q: string;
  category?: string | null;
  sort?: string | null;
  cursor?: string | null;
  proxy?: string;
}

export interface TorrentSearchResponse {
  torrents: TorrentSearchItem[];
  next?: string;
}

export interface TorrentFilesRequest {
  instance?: string | Record<string, unknown>;
  infohash: string;
  proxy?: string;
}

export interface TorrentFileEntry {
  path: string;
  size: number;
}

export interface TorrentFilesResponse {
  files: TorrentFileEntry[];
}

// ---------------------------------------------------------------------------
// 契约 6：postprocess（沙盒成品后处理）
// ---------------------------------------------------------------------------

export type PostprocessMediaKind = "video" | "audio" | "subtitle" | "any";

export interface PostprocessParamOption {
  value: string;
  label: string;
  label_i18n?: Translations;
}

export type PostprocessParamSpec =
  | {
      type: "select";
      key: string;
      label: string;
      label_i18n?: Translations;
      options: PostprocessParamOption[];
      default: string;
    }
  | {
      type: "bool";
      key: string;
      label: string;
      label_i18n?: Translations;
      default?: boolean;
    }
  | {
      type: "int";
      key: string;
      label: string;
      label_i18n?: Translations;
      default: number;
      min?: number;
      max?: number;
      step?: number;
    }
  | {
      type: "float";
      key: string;
      label: string;
      label_i18n?: Translations;
      default: number;
      min?: number;
      max?: number;
      step?: number;
    }
  | {
      type: "string";
      key: string;
      label: string;
      label_i18n?: Translations;
      default?: string;
      placeholder?: string;
      placeholder_i18n?: Translations;
    };

export interface PostprocessActionSpec {
  id: string;
  title: string;
  title_i18n?: Translations;
  description?: string;
  description_i18n?: Translations;
  badge?: string;
  badge_i18n?: Translations;
  input_kinds?: PostprocessMediaKind[];
  extensions?: string[];
  mime_types?: string[];
  lossless?: boolean;
  output_ext?: string;
  params?: PostprocessParamSpec[];
}

export interface PostprocessContractSpec {
  version: 1;
  actions: PostprocessActionSpec[];
}

export interface PostprocessRunRequest {
  action: string;
  input: string;
  output_dir: string;
  params: Record<string, unknown>;
}

export interface PostprocessRunResponse {
  output: string;
  warnings?: string[];
  summary?: string;
}

// ---------------------------------------------------------------------------
// 契约 7：cloud（云离线协议）
// ---------------------------------------------------------------------------

export type CloudOffloadScheme = "magnet" | "ed2k" | "torrent";
export type CloudTaskStatus = "queued" | "running" | "ready" | "failed";
export type CloudHashKind = "md5" | "sha1" | "sha256" | "gcid";

export interface CloudContractSpec {
  version: 1;
  offload_schemes?: CloudOffloadScheme[];
  accounts?: boolean;
}

export interface CloudOffloadRequest {
  url?: string;
  torrent_base64?: string;
  account_id?: string | null;
  proxy?: string;
}

export interface CloudOffloadResponse {
  task_id: string;
  status: CloudTaskStatus;
  name?: string;
}

export interface CloudPollRequest {
  task_id: string;
  account_id?: string | null;
  proxy?: string;
}

export interface CloudPollResponse {
  status: CloudTaskStatus;
  progress?: number;
  total_bytes?: number;
  done_bytes?: number;
  message?: string;
}

export interface CloudFileEntry {
  id: string;
  path: string;
  size: number;
  dir?: boolean;
  hash?: string;
  hash_kind?: CloudHashKind;
}

export interface CloudFilesRequest {
  task_id: string;
  cursor?: string | null;
  account_id?: string | null;
  proxy?: string;
}

export interface CloudFilesResponse {
  files: CloudFileEntry[];
  next?: string;
}

export interface CloudLinkRequest {
  task_id: string;
  file_id: string;
  account_id?: string | null;
  proxy?: string;
}

export interface CloudLinkResponse {
  url: string;
  headers?: Record<string, string>;
  expires_at?: number;
}

export interface CloudCleanupRequest {
  task_id: string;
  account_id?: string | null;
  proxy?: string;
}

export interface CloudCleanupResponse {
  cleaned: boolean;
}

// ---------------------------------------------------------------------------
// 登录 / 登出与经典认领 / 设置项操作
// ---------------------------------------------------------------------------

export interface Cookie {
  domain: string;
  include_subdomains: boolean;
  path: string;
  secure: boolean;
  expires: number | null;
  name: string;
  value: string;
}

export type LoginEvent = "open" | "submit" | "poll" | "cancel";

export interface LoginRequest {
  flow: string;
  event: LoginEvent;
  rev?: number;
  action?: string;
  values?: Record<string, unknown>;
  proxy?: string;
}

export type LoginResponse =
  | { view: UiView }
  | { pending: true }
  | { account: AccountMeta }
  | { cancelled: true };

export interface LogoutRequest {
  account_id: string;
  proxy?: string;
}

export type LogoutResponse = Record<string, never>;

export interface ClaimRequest {
  url: string;
}

export interface ClaimResponse {
  claim: "claim" | "drm" | "none";
}

export interface OptionsRequest {
  key: string;
}

export interface OptionItem {
  value: string;
  label: string;
  label_i18n?: Translations;
  enabled?: boolean;
  reason?: string | null;
  reason_i18n?: Translations;
}

export interface OptionsResponse {
  options: OptionItem[];
}

// ---------------------------------------------------------------------------
// 插件清单与操作映射
// ---------------------------------------------------------------------------

export interface ProvidesSpec {
  claims?: ClaimsContractSpec;
  storage?: StorageContractSpec;
  generic?: GenericContractSpec;
  video?: VideoContractSpec;
  torrent?: TorrentContractSpec;
  postprocess?: PostprocessContractSpec;
  cloud?: CloudContractSpec;
}

export interface PluginManifest {
  protocol: 3;
  id: string;
  min_solen_version: string;
  name: string;
  name_i18n?: Translations;
  badge?: string;
  icon?: string;
  version: string;
  description?: string;
  description_i18n?: Translations;
  author?: string;
  entry: string;
  ops: readonly string[];
  runtimes: readonly RuntimeKind[];
  network?: readonly string[];
  permissions?: readonly PermissionKind[];
  session?: { mode: SessionMode; scope?: SessionScope };
  ui?: { version: 1 | 2; entries?: readonly Record<string, unknown>[] };
  provides: ProvidesSpec;
}

/**
 * 单次协议请求的执行上下文。
 */
export interface PluginContext {
  readonly reqId: number;
  readonly settings: Readonly<Record<string, unknown>>;
  readonly accountId: string | null;
  readonly instanceId: string | null;
  readonly instance: Readonly<Record<string, unknown>> | null;
  readonly proxy: string;
  readonly dataDir: string;
  readonly cacheDir: string;
  readonly signal: SolenAbortSignal;
  readonly host: HostApi;
  reportStage(stage: string): void;
  reportProgress(progress: ProgressReport): void;
  checkCancelled(): void;
}

export type HandlerFn<TReq, TRes> = (
  ctx: PluginContext,
  req: TReq,
) => TRes | Promise<TRes>;

/**
 * 协议第 3 版全量强类型操作处理函数映射。
 */
export interface PluginHandlers {
  "claims.resolve_url"?: HandlerFn<ClaimsResolveUrlRequest, ClaimsResolveUrlResponse>;
  "storage.roots"?: HandlerFn<StorageRootsRequest, StorageRootsResponse>;
  "storage.list"?: HandlerFn<StorageListRequest, StorageListResponse>;
  "storage.resolve"?: HandlerFn<StorageResolveRequest, StorageResolveResponse>;
  "generic.search"?: HandlerFn<GenericSearchRequest, GenericPage>;
  "generic.list"?: HandlerFn<GenericListRequest, GenericPage>;
  "video.categories"?: HandlerFn<VideoCategoriesRequest, VideoCategoriesResponse>;
  "video.search"?: HandlerFn<VideoSearchRequest, VideoWorksPage>;
  "video.browse"?: HandlerFn<VideoBrowseRequest, VideoWorksPage>;
  "video.detail"?: HandlerFn<VideoDetailRequest, VideoDetailResponse>;
  "video.resolve"?: HandlerFn<VideoResolveRequest, VideoResolveResponse>;
  "video.validate_instance"?: HandlerFn<ValidateInstanceRequest, ValidateInstanceResponse>;
  "torrent.search"?: HandlerFn<TorrentSearchRequest, TorrentSearchResponse>;
  "torrent.files"?: HandlerFn<TorrentFilesRequest, TorrentFilesResponse>;
  "torrent.validate_instance"?: HandlerFn<ValidateInstanceRequest, ValidateInstanceResponse>;
  "postprocess.run"?: HandlerFn<PostprocessRunRequest, PostprocessRunResponse>;
  "cloud.offload"?: HandlerFn<CloudOffloadRequest, CloudOffloadResponse>;
  "cloud.poll"?: HandlerFn<CloudPollRequest, CloudPollResponse>;
  "cloud.files"?: HandlerFn<CloudFilesRequest, CloudFilesResponse>;
  "cloud.link"?: HandlerFn<CloudLinkRequest, CloudLinkResponse>;
  "cloud.cleanup"?: HandlerFn<CloudCleanupRequest, CloudCleanupResponse>;
  login?: HandlerFn<LoginRequest, LoginResponse>;
  logout?: HandlerFn<LogoutRequest, LogoutResponse>;
  claim?: HandlerFn<ClaimRequest, ClaimResponse>;
  options?: HandlerFn<OptionsRequest, OptionsResponse>;
}

export interface ControlSnapshot {
  readonly proxy: string;
  readonly speedLimit: number | null;
}

export interface PluginDefinition {
  readonly id: string;
  readonly version: string;
  readonly protocol?: 3;
  readonly uiVersion?: 1 | 2 | null;
  readonly sessionMode?: SessionMode;
  readonly provides: ProvidesSpec;
  readonly handlers: PluginHandlers;
  readonly onHello?: (ctx: PluginContext) => void | string | Promise<void | string>;
  readonly onControl?: (update: ControlSnapshot) => void;
  readonly onShutdown?: () => void | Promise<void>;
}
