/**
 * `solen-plugin-build` 命令行入口：单文件确定性打包、构建一致性校验与 TypeScript 模板初始化。
 */

import { resolve } from "node:path";
import { buildPluginBundle, checkPluginBundle, scaffoldTsPlugin } from "./bundler.js";

function usage(): string {
  return [
    "用法：",
    "  solen-plugin-build build --entry <src/index.ts> --out <main.js> [--minify]",
    "  solen-plugin-build check --entry <src/index.ts> --out <main.js> [--minify]",
    "  solen-plugin-build init <plugin-id> --dir <parent> --host <domain> [--name <中文名>] [--name-zh-hant <繁體名>] [--name-en <English>] [--author <作者>]",
  ].join("\n");
}

function readFlag(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx < 0 || idx + 1 >= args.length) {
    return undefined;
  }
  return args[idx + 1];
}

export async function runCli(argv: readonly string[]): Promise<number> {
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help") {
    process.stdout.write(usage() + "\n");
    return cmd ? 0 : 2;
  }

  if (cmd === "build") {
    const entry = readFlag(argv, "--entry") ?? "src/index.ts";
    const outFile = readFlag(argv, "--out") ?? "main.js";
    const minify = argv.includes("--minify");
    const result = await buildPluginBundle({ entry, outFile, minify });
    process.stdout.write(
      `[构建完成] ${result.outFile} (${result.bytes} B, sha256=${result.sha256})\n`,
    );
    return 0;
  }

  if (cmd === "check") {
    const entry = readFlag(argv, "--entry") ?? "src/index.ts";
    const outFile = readFlag(argv, "--out") ?? "main.js";
    const minify = argv.includes("--minify");
    const check = await checkPluginBundle({ entry, outFile, minify });
    if (!check.matches) {
      process.stderr.write(
        `[构建不一致] ${check.outFile}\n  期望 sha256: ${check.expectedSha256}\n  当前 sha256: ${check.actualSha256 ?? "(文件不存在)"}\n  请运行 solen-plugin-build build 重新生成产物。\n`,
      );
      return 1;
    }
    process.stdout.write(`[构建一致] ${check.outFile} (sha256=${check.expectedSha256})\n`);
    return 0;
  }

  if (cmd === "init") {
    const pluginId = argv[1];
    if (!pluginId || pluginId.startsWith("-")) {
      process.stderr.write("缺少插件编号参数\n" + usage() + "\n");
      return 2;
    }
    const host = readFlag(argv, "--host");
    if (!host) {
      process.stderr.write("缺少必填参数 --host\n" + usage() + "\n");
      return 2;
    }
    const targetDir = readFlag(argv, "--dir") ?? ".";
    const nameZh = readFlag(argv, "--name") ?? pluginId;
    const nameZhHant = readFlag(argv, "--name-zh-hant") ?? nameZh;
    const nameEn = readFlag(argv, "--name-en") ?? pluginId;
    const author = readFlag(argv, "--author") ?? "solen-community";
    const created = scaffoldTsPlugin({
      pluginId,
      targetDir,
      host,
      nameZh,
      nameZhHant,
      nameEn,
      author,
    });
    const built = await buildPluginBundle({
      entry: resolve(created, "src/index.ts"),
      outFile: resolve(created, "main.js"),
    });
    process.stdout.write(`[已初始化并构建] ${created} -> ${built.outFile} (${built.bytes} B)\n`);
    return 0;
  }

  process.stderr.write(`未知子命令：${cmd}\n` + usage() + "\n");
  return 2;
}
