import {
  PluginError,
  definePlugin,
  downloadItems,
  openVideo,
  type PluginContext,
  type VideoCategory,
  type VideoDetailResponse,
  type VideoLine,
  type VideoWork,
} from "@solen/plugin-sdk";

const DEFAULT_API_BASE = "https://api.demo-media.example/v1";

const CATEGORIES: readonly VideoCategory[] = [
  { id: "movie", label: "电影", kind: "movie" },
  { id: "series", label: "剧集", kind: "series" },
  { id: "doc", label: "纪录片", kind: "doc" },
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizeApiBase(raw: unknown): string {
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

function resolveInstanceApi(ctx: PluginContext): string {
  if (ctx.instance && typeof ctx.instance["api"] === "string") {
    return normalizeApiBase(ctx.instance["api"]);
  }
  if (typeof ctx.settings["default_api"] === "string") {
    return normalizeApiBase(ctx.settings["default_api"]);
  }
  return DEFAULT_API_BASE;
}

function parseWork(raw: unknown): VideoWork | null {
  if (!isRecord(raw)) {
    return null;
  }
  const id = typeof raw["id"] === "string" ? raw["id"].trim() : "";
  const title = typeof raw["title"] === "string" ? raw["title"].trim() : "";
  if (!id || !title) {
    return null;
  }
  const work: VideoWork = {
    id,
    title,
    kind: typeof raw["kind"] === "string" && raw["kind"].trim() ? raw["kind"].trim() : "movie",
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

function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const parts: string[] = [];
  for (const [key, val] of Object.entries(params)) {
    if (val === undefined || val === null) {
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

async function fetchJsonChecked(ctx: PluginContext, url: string): Promise<Record<string, unknown>> {
  ctx.checkCancelled();
  const resp = await ctx.host.http.get(url, {
    responseType: "json",
    timeoutMs: 15000,
    headers: { Accept: "application/json" },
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

const plugin = definePlugin({
  id: "ts-multi-instance",
  version: "0.1.0",
  protocol: 3,
  sessionMode: "multiplex",
  provides: {
    claims: {
      version: 1,
      hosts: ["demo-media.example", "*.demo-media.example"],
      patterns: [
        "^https://(?:[a-z0-9-]+\\.)*demo-media\\.example/(?:work|direct)/[a-zA-Z0-9_-]+",
      ],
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
          { type: "toggle", key: "adult", label: "成人内容" },
        ],
      },
    },
  },
  handlers: {
    async "claims.resolve_url"(ctx, req) {
      ctx.checkCancelled();
      ctx.reportStage("resolving");
      const url = typeof req.url === "string" ? req.url.trim() : "";
      const workMatch = /^https:\/\/(?:[a-z0-9-]+\.)*demo-media\.example\/work\/([a-zA-Z0-9_-]+)/i.exec(url);
      if (workMatch) {
        const workId = workMatch[1]!;
        return openVideo(workId, ctx.instanceId ?? undefined);
      }
      const directMatch = /^https:\/\/(?:[a-z0-9-]+\.)*demo-media\.example\/direct\/([a-zA-Z0-9_-]+)/i.exec(url);
      if (directMatch) {
        const itemId = directMatch[1]!;
        const digest = await ctx.host.crypto.digest("sha256", `direct:${itemId}`);
        return downloadItems([
          {
            id: itemId,
            title: `示例媒体 ${itemId}`,
            url: `https://cdn.demo-media.example/files/${itemId}.mp4`,
            expected_checksum: `sha256:${digest}`,
          },
        ]);
      }
      throw PluginError.unsupported("仅支持 demo-media.example 的 /work/ 与 /direct/ 链接");
    },

    async "video.validate_instance"(ctx, req) {
      ctx.checkCancelled();
      ctx.reportStage("validating");
      const rawApi = typeof req.fields["api"] === "string" ? req.fields["api"].trim() : "";
      const customName = typeof req.fields["name"] === "string" ? req.fields["name"].trim() : "";
      let apiBase: string;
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
      const works = rawItems
        .map((item) => parseWork(item))
        .filter((item): item is VideoWork => item !== null);
      const next = typeof data["next"] === "string" && data["next"].length > 0 ? data["next"] : undefined;
      return next !== undefined ? { works, next } : { works };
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
        cursor: req.cursor,
      });
      const data = await fetchJsonChecked(ctx, `${apiBase}/browse${query}`);
      const rawItems = Array.isArray(data["works"]) ? data["works"] : [];
      const works = rawItems
        .map((item) => parseWork(item))
        .filter((item): item is VideoWork => item !== null);
      const next = typeof data["next"] === "string" && data["next"].length > 0 ? data["next"] : undefined;
      return next !== undefined ? { works, next } : { works };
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
      const lines: VideoLine[] = [];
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
        const episodes = rawEps
          .filter(isRecord)
          .map((ep) => ({
            id: typeof ep["id"] === "string" ? ep["id"].trim() : "",
            name: typeof ep["name"] === "string" ? ep["name"].trim() : "",
          }))
          .filter((ep) => ep.id.length > 0 && ep.name.length > 0);
        const line: VideoLine = { id: lineId, name: lineName, episodes };
        if (rawLine["format"] === "m3u8" || rawLine["format"] === "mp4") {
          line.format = rawLine["format"];
        }
        if (typeof rawLine["quality"] === "string" && rawLine["quality"].trim()) {
          line.quality = rawLine["quality"].trim();
        }
        lines.push(line);
      }
      const detail: VideoDetailResponse = { work, lines };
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
      const result: { url: string; headers?: Record<string, string>; kind: "hls" | "file" } = {
        url: streamUrl,
        kind,
      };
      if (isRecord(data["headers"])) {
        const headers: Record<string, string> = {};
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
    },
  },
});

plugin.autoServe();
export default plugin;
