import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  PluginError,
  SolenAbortController,
  decodeUtf8Bytes,
  definePlugin,
  downloadItems,
  encodeAsciiJson,
  openVideo,
  redactSecrets,
  ui,
} from "../dist/index.js";
import { buildPluginBundle, checkPluginBundle, scaffoldTsPlugin } from "../dist/bundler.js";
import { createMockHost, createTestHarness } from "../dist/testing.js";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const REPO_ROOT = resolve(HERE, "../../..");

test("encodeAsciiJson escapes non-ASCII, cleans lone surrogates, and rejects NaN/Infinity", () => {
  const encoded = encodeAsciiJson({
    title: "测试标题 🎬",
    lone: "a\uD800b",
    nested: [1, true, null],
  });
  for (let i = 0; i < encoded.length; i += 1) {
    assert.ok(encoded.charCodeAt(i) <= 0x7f, `expected pure ASCII at ${i}`);
  }
  const decoded = JSON.parse(encoded);
  assert.equal(decoded.title, "测试标题 🎬");
  assert.equal(decoded.lone, "a\uFFFDb");

  assert.throws(() => encodeAsciiJson({ value: Number.NaN }), /非有限数字/);
  assert.throws(() => encodeAsciiJson({ value: Number.POSITIVE_INFINITY }), /非有限数字/);
});

test("PluginError maps semantic error codes to host WireError and redacts secrets", () => {
  const rateErr = PluginError.rateLimit("429 Authorization: Bearer secret_token_123");
  assert.deepEqual(rateErr.toWire(), {
    kind: "rate_limited",
    message: "429 Authorization: [REDACTED]",
  });

  const authErr = PluginError.auth("Cookie: sid=topsecret; token=xyz");
  assert.equal(authErr.toWire().kind, "login");
  assert.ok(!authErr.toWire().message.includes("topsecret"));

  const notFound = PluginError.notFound("missing");
  assert.deepEqual(notFound.toWire(), {
    kind: "unavailable",
    message: "missing",
    reason: "not_found",
  });

  const invalid = PluginError.invalidInput("bad url via http://user:pass@127.0.0.1:7890/");
  const redacted = invalid.toWire("http://user:pass@127.0.0.1:7890/");
  assert.equal(redacted.kind, "other");
  assert.equal(redacted.reason, "invalid_input");
  assert.ok(!redacted.message.includes("user:pass"));

  assert.equal(
    redactSecrets("https://example.test/a?api_key=abc123&x=1"),
    "https://example.test/a?api_key=[REDACTED]&x=1",
  );

  // JSON 引号键 Authorization/Cookie、URL userinfo 与 PluginError.reason 均脱敏
  const jsonLeak = redactSecrets('{"Authorization": "Bearer sk-12345", "Cookie": "sid=abc"}');
  assert.ok(!jsonLeak.includes("sk-12345"));
  assert.ok(!jsonLeak.includes("sid=abc"));
  assert.equal(redactSecrets(jsonLeak), jsonLeak);
  const userinfoLeak = redactSecrets("failed: https://alice:s3cr3t@api.example.com/v1");
  assert.ok(!userinfoLeak.includes("s3cr3t"));
  assert.equal(
    redactSecrets("https://api.example.com?email=alice@example.com"),
    "https://api.example.com?email=alice@example.com",
  );
  const reasonWire = new PluginError("other", "fail", { reason: "token=secret123" }).toWire();
  assert.ok(!String(reasonWire.reason).includes("secret123"));

  // UTF-8 非法 3/4 字节序列不得吞噬后续合法 ASCII
  assert.equal(decodeUtf8Bytes(new Uint8Array([0xe2, 0x22, 0x7d])), '\uFFFD"}');
  assert.equal(decodeUtf8Bytes(new Uint8Array([0xf0, 0x90, 0x22, 0x7d])), '\uFFFD\uFFFD"}');
  assert.equal(JSON.parse(encodeAsciiJson({ d: new Date("2026-12-29T00:00:00.000Z") })).d, "2026-12-29T00:00:00.000Z");
});

test("ui builder validates keys and enforces secret fields have no initial values", () => {
  const view = ui.view(1, "登录账号", {
    title_i18n: { "zh-Hant": "登入帳號", en: "Sign in" },
    blocks: [
      ui.note("请输入凭据"),
      ui.form([
        ui.text("endpoint", "服务器地址", { value: "https://api.example.com" }),
        ui.password("token", "访问令牌", { required: true }),
        ui.otp("code", "验证码", { length: 6 }),
      ]),
      ui.qr("otpauth://demo", { expires_in: 120, poll_ms: 500 }),
    ],
    actions: [ui.action("submit", "登录", { send: ["endpoint", "token", "code"] })],
  });
  assert.equal(view.rev, 1);
  assert.equal(view.blocks.length, 3);
  const qrBlock = view.blocks[2];
  assert.equal(qrBlock?.type, "qr");
  assert.equal(qrBlock.poll_ms, 1000);
  const formBlock = view.blocks[1];
  assert.equal(formBlock?.type, "form");
  assert.equal("value" in (formBlock.fields[1] ?? {}), false);
  assert.equal("value" in (formBlock.fields[2] ?? {}), false);

  assert.throws(() => ui.text("BAD KEY!", "非法"), /不合法/);
  assert.throws(() => ui.qr("x", { expires_in: 2 }), /5\.\.=600/);
  assert.throws(() => ui.qr("x", { expires_in: Number.NaN }), /整数/);
  assert.throws(() => ui.otp("code", "验证码", { length: 2 }), /4\.\.=12/);
});

test("createTestHarness executes hello, stages, cancel -> AbortSignal, control, and network allowlist", async () => {
  let releasePending = () => {};
  const waited = new Promise((resolveWait) => {
    releasePending = resolveWait;
  });
  let observedAbort = false;

  const plugin = definePlugin({
    id: "unit-demo",
    version: "0.1.0",
    sessionMode: "multiplex",
    provides: {
      claims: { version: 1, hosts: ["api.unit.example"] },
      video: { version: 1, search: true, browse: false },
    },
    handlers: {
      async "claims.resolve_url"(ctx, req) {
        ctx.reportStage("resolving");
        if (req.url.includes("/work/")) {
          return openVideo("w-1", ctx.instanceId ?? undefined);
        }
        return downloadItems([{ url: "https://api.unit.example/file.mp4", title: "测试" }]);
      },
      async "video.categories"() {
        return { categories: [{ id: "movie", label: "电影", kind: "movie" }] };
      },
      async "video.search"(ctx, req) {
        ctx.reportStage("searching");
        if (req.q === "block-until-cancel") {
          await new Promise((resolveOp) => {
            ctx.signal.addEventListener("abort", () => {
              observedAbort = true;
              resolveOp();
            });
            void waited.then(resolveOp);
          });
          ctx.checkCancelled();
        }
        const res = await ctx.host.http.get(`https://api.unit.example/search?q=${encodeURIComponent(req.q)}`, {
          responseType: "json",
        });
        const body = res.json;
        return { works: body.works };
      },
      async "video.detail"() {
        return { work: { id: "w-1", title: "示例", kind: "movie" }, lines: [] };
      },
      async "video.resolve"() {
        return { url: "https://api.unit.example/play.m3u8", kind: "hls" };
      },
    },
  });

  const harness = await createTestHarness(plugin, {
    mockHost: {
      network: ["api.unit.example"],
      onHttp(req) {
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          url: req.url,
          json: { works: [{ id: "w-1", title: "测试电影", kind: "movie" }] },
        };
      },
    },
  });

  assert.equal(harness.helloAck["id"], "unit-demo");
  assert.equal(harness.helloAck["protocol"], 3);

  const claimRes = await harness.call("claims.resolve_url", {
    url: "https://api.unit.example/work/w-1",
    instance: { id: "inst-a", api: "https://api.unit.example" },
  });
  assert.deepEqual(claimRes.ok, { open: { video: { work_id: "w-1", instance: "inst-a" } } });
  assert.deepEqual(claimRes.stages, ["resolving"]);

  const searchRes = await harness.call("video.search", { q: "solen" });
  assert.equal(searchRes.ok.works.length, 1);

  // 测试协作取消 cancel -> AbortSignal
  const pending = harness.sendRaw({ op: "video.search", q: "block-until-cancel" });
  const cancelAck = await harness.cancel(pending.id);
  assert.deepEqual(cancelAck.ok, { cancelled: true });
  const abortedResult = await pending.promise;
  releasePending();
  assert.equal(observedAbort, true);
  assert.equal(abortedResult.error?.kind, "cancelled");

  // 测试 network 白名单拦截：含 default-deny 空数组与反斜杠/userinfo 绕过
  const mock = createMockHost({ network: ["api.unit.example"] });
  await assert.rejects(
    () => mock.host.http.get("https://evil.example/leak"),
    /不在插件 network 白名单内/,
  );
  await assert.rejects(
    () => mock.host.http.get("https://evil.com\\@api.unit.example/v1"),
    /非法 HTTP URL/,
  );
  const denyAllMock = createMockHost({ network: [] });
  await assert.rejects(
    () => denyAllMock.host.http.get("https://api.unit.example/v1"),
    /不在插件 network 白名单内/,
  );

  // 测试 AbortController 基础语义
  const ctrl = new SolenAbortController();
  assert.equal(ctrl.signal.aborted, false);
  ctrl.abort("stop");
  assert.equal(ctrl.signal.aborted, true);
  assert.throws(() => ctrl.signal.throwIfAborted(), /stop/);

  const ctrlAck = await harness.control({ proxy: "http://127.0.0.1:7890", speed_limit: 1024 });
  assert.deepEqual(ctrlAck.ok, {});

  const shutAck = await harness.shutdown();
  assert.deepEqual(shutAck.ok, {});
});

test("bundler produces deterministic zero-import ESM bundle and scaffoldTsPlugin works", async () => {
  const work = mkdtempSync(join(tmpdir(), "solen-ts-sdk-"));
  try {
    const pluginDir = scaffoldTsPlugin({
      pluginId: "demo-ts",
      targetDir: work,
      host: "api.demo.example",
      nameZh: "演示插件",
      nameZhHant: "示範外掛",
      nameEn: "Demo TS",
    });
    const entry = join(pluginDir, "src/index.ts");
    const out = join(pluginDir, "main.js");
    const first = await buildPluginBundle({ entry, outFile: out });
    const second = await buildPluginBundle({ entry, outFile: out });
    assert.equal(first.sha256, second.sha256);
    assert.equal(readFileSync(out, "utf8"), first.code);

    const check = await checkPluginBundle({ entry, outFile: out });
    assert.equal(check.matches, true);
    assert.equal(check.expectedSha256, first.sha256);

    // 跨不同 cwd 执行 check，产物须保持 100% 字节一致
    const prevCwd = process.cwd();
    try {
      process.chdir(pluginDir);
      const checkFromPluginDir = await checkPluginBundle({ entry: "src/index.ts", outFile: "main.js" });
      assert.equal(checkFromPluginDir.matches, true);
      assert.equal(checkFromPluginDir.expectedSha256, first.sha256);
    } finally {
      process.chdir(prevCwd);
    }

    // 禁止静态或动态导入 qjs:os / node:fs / 外部裸模块
    const evilEntry = join(pluginDir, "src/evil.ts");
    writeFileSync(evilEntry, 'export async function boom() { return await import("qjs:os"); }\n', "utf8");
    await assert.rejects(
      () => buildPluginBundle({ entry: evilEntry, outFile: join(pluginDir, "evil.js") }),
      /禁止|qjs:os/,
    );
    writeFileSync(evilEntry, 'const x = "qjs:os"; export async function boom() { return await import(x); }\n', "utf8");
    await assert.rejects(
      () => buildPluginBundle({ entry: evilEntry, outFile: join(pluginDir, "evil.js") }),
      /禁止使用动态 import/,
    );
    writeFileSync(
      evilEntry,
      'const s = ["qjs", "os"].join(":"); export function boom() { return `${import(s)}`; }\n',
      "utf8",
    );
    await assert.rejects(
      () => buildPluginBundle({ entry: evilEntry, outFile: join(pluginDir, "evil.js") }),
      /禁止使用动态 import/,
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("examples/ts-multi-instance builds deterministically with zero external imports", async () => {
  const entry = resolve(REPO_ROOT, "examples/ts-multi-instance/src/index.ts");
  const out = resolve(REPO_ROOT, "examples/ts-multi-instance/main.js");
  const check = await checkPluginBundle({ entry, outFile: out });
  assert.equal(
    check.matches,
    true,
    `examples/ts-multi-instance/main.js 与源码构建结果不一致（expected=${check.expectedSha256}, actual=${check.actualSha256}）`,
  );
});
