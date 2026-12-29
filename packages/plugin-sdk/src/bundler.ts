/**
 * `@solen/plugin-sdk/bundler`：基于 esbuild 的 QuickJS-NG 单文件 ESM 确定性打包与脚手架工具。
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const BUNDLE_BANNER = "// Built with @solen/plugin-sdk (target: es2023, QuickJS-NG ESM)\n";

export interface BundleOptions {
  /** TypeScript / JavaScript 插件入口文件路径（如 `src/index.ts`）。 */
  entry: string;
  /** 输出单文件 ESM 路径（如 `main.js`）。 */
  outFile: string;
  /** 是否开启代码压缩（默认 `false`，保持可读性与 PR diff 清晰）。 */
  minify?: boolean;
  /** 若为 `true`，不写入磁盘，仅返回构建内容与校验结果。 */
  dryRun?: boolean;
}

export interface BundleResult {
  readonly entry: string;
  readonly outFile: string;
  readonly code: string;
  readonly bytes: number;
  readonly sha256: string;
}

function defaultSdkDistDir(): string {
  return dirname(fileURLToPath(import.meta.url));
}

function createSdkAndSandboxPlugin(): esbuild.Plugin {
  const sdkDistDir = defaultSdkDistDir();
  return {
    name: "solen-plugin-sdk-sandbox",
    setup(build): void {
      build.onResolve({ filter: /^@solen\/plugin-sdk$/ }, () => ({
        path: "index.js",
        namespace: "solen-sdk",
      }));
      build.onResolve({ filter: /^@solen\/plugin-sdk\/testing$/ }, () => ({
        path: "testing.js",
        namespace: "solen-sdk",
      }));
      build.onResolve({ filter: /^\.\.?\//, namespace: "solen-sdk" }, (args) => {
        const resolved = resolve(sdkDistDir, dirname(args.importer), args.path);
        const rel = resolved.startsWith(sdkDistDir) ? resolved.slice(sdkDistDir.length + 1) : basename(resolved);
        return { path: rel.replace(/\\/g, "/"), namespace: "solen-sdk" };
      });
      build.onLoad({ filter: /.*/, namespace: "solen-sdk" }, (args) => {
        const fullPath = resolve(sdkDistDir, args.path);
        return {
          contents: readFileSync(fullPath, "utf8"),
          loader: "js",
          resolveDir: dirname(fullPath),
        };
      });
      build.onResolve({ filter: /^(?:node|qjs):/ }, (args) => ({
        errors: [
          {
            text: `QuickJS-NG 插件禁止导入宿主/运行时内置模块 "${args.path}"，请改用 globalThis.host 能力`,
          },
        ],
      }));
      build.onResolve({ filter: /^[^./]/ }, (args) => {
        if (args.kind === "entry-point") {
          return null;
        }
        return {
          errors: [
            {
              text: `QuickJS-NG 单文件插件禁止引用未授权外部模块 "${args.path}"`,
            },
          ],
        };
      });
    },
  };
}

function assertZeroExternalOrDynamicImports(metafile: esbuild.Metafile): void {
  const forbidden: string[] = [];
  for (const output of Object.values(metafile.outputs)) {
    for (const imp of output.imports) {
      forbidden.push(`${imp.kind}:${imp.path || "(dynamic)"}`);
    }
  }
  if (forbidden.length > 0) {
    throw new Error(`打包产物包含禁止的外部或动态模块导入（QuickJS-NG 沙盒不可加载）：${forbidden.join(", ")}`);
  }
}

function stripJsCommentsAndStrings(code: string): string {
  let out = "";
  let i = 0;
  const templateBraceDepths: number[] = [];

  const scanTemplateChunk = (): void => {
    out += '""';
    while (i < code.length) {
      const c = code[i]!;
      if (c === "\\") {
        i += 2;
        continue;
      }
      if (c === "`") {
        i += 1;
        return;
      }
      if (c === "$" && code[i + 1] === "{") {
        i += 2;
        templateBraceDepths.push(1);
        out += " ( ";
        return;
      }
      i += 1;
    }
  };

  while (i < code.length) {
    const ch = code[i]!;
    const next = code[i + 1];
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < code.length && code[i] !== "\n") {
        i += 1;
      }
      out += "\n";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < code.length && !(code[i] === "*" && code[i + 1] === "/")) {
        i += 1;
      }
      i += 2;
      out += " ";
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      while (i < code.length && code[i] !== quote) {
        if (code[i] === "\\") {
          i += 2;
        } else {
          i += 1;
        }
      }
      i += 1;
      out += '""';
      continue;
    }
    if (ch === "`") {
      i += 1;
      scanTemplateChunk();
      continue;
    }
    if (templateBraceDepths.length > 0) {
      if (ch === "{") {
        templateBraceDepths[templateBraceDepths.length - 1] =
          templateBraceDepths[templateBraceDepths.length - 1]! + 1;
      } else if (ch === "}") {
        const rem = templateBraceDepths[templateBraceDepths.length - 1]! - 1;
        if (rem === 0) {
          templateBraceDepths.pop();
          i += 1;
          out += " ) ";
          scanTemplateChunk();
          continue;
        }
        templateBraceDepths[templateBraceDepths.length - 1] = rem;
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

function assertNoDynamicImportCall(code: string): void {
  const stripped = stripJsCommentsAndStrings(code);
  if (/\bimport\s*\(/.test(stripped)) {
    throw new Error("QuickJS-NG 插件禁止使用动态 import(...) 表达式");
  }
  if (/\b(?:import|export)\b[^;]*\bfrom\s*""/.test(stripped)) {
    throw new Error("QuickJS-NG 单文件打包产物禁止残留 import/export ... from 语句");
  }
}

/**
 * 将 TypeScript / JavaScript 插件确定性打包为单文件自包含 ESM（target `es2023`，零外部依赖）。
 */
export async function buildPluginBundle(options: BundleOptions): Promise<BundleResult> {
  const entry = resolve(options.entry);
  const outFile = resolve(options.outFile);
  if (!existsSync(entry)) {
    throw new Error(`找不到插件源码入口文件：${entry}`);
  }

  const entryDir = dirname(entry);
  const entryRel = basename(entry);
  const built = await esbuild.build({
    absWorkingDir: entryDir,
    entryPoints: [entryRel],
    bundle: true,
    write: false,
    metafile: true,
    format: "esm",
    platform: "neutral",
    mainFields: ["module", "main"],
    target: "es2023",
    charset: "utf8",
    legalComments: "none",
    treeShaking: true,
    minify: Boolean(options.minify),
    sourcemap: false,
    plugins: [createSdkAndSandboxPlugin()],
  });

  if (built.metafile) {
    assertZeroExternalOrDynamicImports(built.metafile);
  }
  const output = built.outputFiles[0];
  if (!output) {
    throw new Error("esbuild 未生成任何输出文件");
  }

  const normalizedBody = output.text.replace(/\r\n/g, "\n").trimEnd() + "\n";
  const code = BUNDLE_BANNER + normalizedBody;
  assertNoDynamicImportCall(code);

  const rawBytes = Buffer.from(code, "utf8");
  const sha256 = createHash("sha256").update(rawBytes).digest("hex");

  if (!options.dryRun) {
    mkdirSync(dirname(outFile), { recursive: true });
    writeFileSync(outFile, rawBytes);
  }

  return {
    entry,
    outFile,
    code,
    bytes: rawBytes.byteLength,
    sha256,
  };
}

export interface BundleCheckResult {
  readonly matches: boolean;
  readonly expectedSha256: string;
  readonly actualSha256: string | null;
  readonly outFile: string;
}

/**
 * 核对磁盘现有 `main.js` 与从源码重新确定性构建的字节完全一致。
 */
export async function checkPluginBundle(options: Omit<BundleOptions, "dryRun">): Promise<BundleCheckResult> {
  const built = await buildPluginBundle({ ...options, dryRun: true });
  if (!existsSync(built.outFile)) {
    return {
      matches: false,
      expectedSha256: built.sha256,
      actualSha256: null,
      outFile: built.outFile,
    };
  }
  const existing = readFileSync(built.outFile);
  const actualSha256 = createHash("sha256").update(existing).digest("hex");
  return {
    matches: actualSha256 === built.sha256,
    expectedSha256: built.sha256,
    actualSha256,
    outFile: built.outFile,
  };
}

export interface TsScaffoldOptions {
  pluginId: string;
  targetDir: string;
  host: string;
  nameZh: string;
  nameZhHant: string;
  nameEn: string;
  author?: string;
}

const PLUGIN_ID_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

/**
 * 生成基于 `@solen/plugin-sdk` 的协议第 3 版 QuickJS-NG TypeScript 插件模板目录。
 */
export function scaffoldTsPlugin(options: TsScaffoldOptions): string {
  if (!PLUGIN_ID_RE.test(options.pluginId)) {
    throw new RangeError(`插件编号 "${options.pluginId}" 不合法（须匹配 ^[a-z0-9][a-z0-9-]{0,31}$）`);
  }
  const host = options.host.trim().toLowerCase();
  if (!host || host.includes("/") || host.includes(" ") || !host.includes(".")) {
    throw new RangeError(`目标域名 "${options.host}" 不合法（例如 api.example.com）`);
  }
  const pluginDir = resolve(options.targetDir, options.pluginId);
  mkdirSync(resolve(pluginDir, "src"), { recursive: true });

  const escapedHost = host.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const manifest = {
    protocol: 3,
    id: options.pluginId,
    min_solen_version: "0.9.0",
    name: options.nameZh,
    name_i18n: {
      "zh-Hant": options.nameZhHant,
      en: options.nameEn,
    },
    version: "0.1.0",
    description: `基于 QuickJS-NG 与 @solen/plugin-sdk 接入 ${host}`,
    description_i18n: {
      "zh-Hant": `基於 QuickJS-NG 與 @solen/plugin-sdk 接入 ${host}`,
      en: `QuickJS-NG plugin for ${host} built with @solen/plugin-sdk`,
    },
    author: options.author ?? "solen-community",
    entry: "main.js",
    ops: ["claims.resolve_url", "generic.search", "generic.list"],
    runtimes: ["quickjs"],
    network: [host, `*.${host}`],
    permissions: [],
    provides: {
      claims: {
        version: 1,
        hosts: [host, `*.${host}`],
        patterns: [`^https://(?:[a-z0-9-]+\\.)*${escapedHost}/item/[a-zA-Z0-9_-]+`],
      },
      generic: {
        version: 1,
        search: { filters: [] },
        lists: [
          {
            id: "featured",
            title: "精选内容",
            title_i18n: { "zh-Hant": "精選內容", en: "Featured" },
          },
        ],
      },
    },
  };

  writeFileSync(resolve(pluginDir, "plugin.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");

  const indexTs = `import { PluginError, definePlugin, downloadItems } from "@solen/plugin-sdk";

const HOST = ${JSON.stringify(host)};

const plugin = definePlugin({
  id: ${JSON.stringify(options.pluginId)},
  version: "0.1.0",
  provides: {
    claims: {
      version: 1,
      hosts: [HOST, "*." + HOST],
    },
    generic: {
      version: 1,
      search: { filters: [] },
      lists: [{ id: "featured", title: "精选内容" }],
    },
  },
  handlers: {
    async "claims.resolve_url"(ctx, req) {
      ctx.checkCancelled();
      ctx.reportStage("resolving");
      const match = /\\/item\\/([a-zA-Z0-9_-]+)/.exec(req.url);
      if (!match) {
        throw PluginError.unsupported("不支持的链接路径");
      }
      const itemId = match[1]!;
      return downloadItems([
        {
          id: itemId,
          title: \`资源 \${itemId}\`,
          url: \`https://\${HOST}/download/\${itemId}.mp4\`,
        },
      ]);
    },

    async "generic.search"(ctx, req) {
      ctx.checkCancelled();
      return {
        title: \`搜索：\${req.q}\`,
        view: "rows",
        sections: [
          {
            title: "匹配结果",
            items: [
              {
                id: "demo-1",
                title: \`示例结果（\${req.q}）\`,
                open: {
                  kind: "download",
                  url: \`https://\${HOST}/download/demo-1.mp4\`,
                },
              },
            ],
          },
        ],
      };
    },

    async "generic.list"(ctx, req) {
      ctx.checkCancelled();
      return {
        title: req.target === "featured" ? "精选内容" : req.target,
        view: "rows",
        sections: [
          {
            items: [
              {
                id: "featured-1",
                title: "精选示例",
                open: {
                  kind: "download",
                  url: \`https://\${HOST}/download/featured-1.mp4\`,
                },
              },
            ],
          },
        ],
      };
    },
  },
});

plugin.autoServe();
export default plugin;
`;

  writeFileSync(resolve(pluginDir, "src/index.ts"), indexTs, "utf8");

  const tsconfig = {
    compilerOptions: {
      target: "ES2023",
      module: "ESNext",
      moduleResolution: "Bundler",
      strict: true,
      noUncheckedIndexedAccess: true,
      noEmit: true,
      skipLibCheck: true,
    },
    include: ["src/**/*.ts"],
  };
  writeFileSync(resolve(pluginDir, "tsconfig.json"), JSON.stringify(tsconfig, null, 2) + "\n", "utf8");

  const claimsTests = [
    { url: `https://${host}/item/demo-001`, expect: "claim" },
    { url: `https://www.${host}/item/demo-002`, expect: "claim" },
    { url: `https://${host}/about`, expect: "none" },
    { url: "https://unrelated.example.invalid/item/demo-001", expect: "none" },
  ];
  writeFileSync(resolve(pluginDir, "claims.tests.json"), JSON.stringify(claimsTests, null, 2) + "\n", "utf8");

  writeFileSync(
    resolve(pluginDir, "README.md"),
    `# ${options.nameZh}（\`${options.pluginId}\`）\n\n基于 QuickJS-NG 与 \`@solen/plugin-sdk\` 编写的协议第 3 版插件。\n\n## 构建\n\n\`\`\`bash\nnpx solen-plugin-build build --entry src/index.ts --out main.js\n\`\`\`\n`,
    "utf8",
  );
  writeFileSync(
    resolve(pluginDir, "CHANGELOG.md"),
    "## [0.1.0]\n- 初始版本：基于 @solen/plugin-sdk 与 QuickJS-NG 实现协议第 3 版能力\n",
    "utf8",
  );

  return pluginDir;
}
