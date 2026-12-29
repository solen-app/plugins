---
name: solen-plugin-review
description: 对 Solen 插件仓库（solen-app/plugins）及第三方插件 PR 执行自动化安全、协议合规、权限增量、锁包完整性、三语覆盖与凭据脱敏审查。当需要审核插件上架 PR、核查版本升级权限增量、检测合规红线或排查 XML/子进程/凭据安全风险时使用。
---

# Solen 插件安全与合规审查规范（`solen-plugin-review`）

本 Skill 为 `solen-app/plugins` 维护者与审查代理提供标准化的自动化 + 人工复核双层审计流程，确保所有上架插件 100% 公开合规、最小权限、可复现打包且兼容多版本宿主。

## 1. 一键运行自动化审查器

在 `solen-app/plugins` 仓库根目录执行（已集成入 `scripts/check.sh`）：

```bash
# 1. 审查全仓 plugins/* 下全部正式插件
uv run python scripts/plugin_review.py

# 2. 审查单个待上架插件目录，并对比线上基准 index-v2.json 检测权限增量
uv run python scripts/plugin_review.py plugins/<id> \
  --prev-index-v2-file dist/index-v2.json \
  --json

# 3. 严格模式：任何高危权限增量（browser-cookies / any-host / 新增认领域名）也阻断退出
uv run python scripts/plugin_review.py plugins/<id> \
  --prev-index-v2-file dist/index-v2.json \
  --fail-on-high

# 4. 运行全仓质量门（含格式、lint、严格类型检查、零抑制注释、安全合规审查与全部单测）
SOLEN_CORE_DIR=../solen bash scripts/check.sh
```

## 2. 自动化审查四大防线

| 审查维度 | 检查内容与判定标准 | 违规级别 |
|---|---|---|
| **协议与契约自洽** | `plugin.json` 的 `protocol`（1/2/3）、`min_solen_version` 下限（协议 3 ≥ `0.7.12`、`provides.postprocess` ≥ `0.8.1`、`provides.torrent.instances` ≥ `0.9.0`）、`provides` 与 `ops` 匹配、目录名与 `id` 一致、非空 `README.md` | `error`（阻断） |
| **合规红线与代码安全** | 禁止原生二进制与符号链接；拦截绕过 DRM/VIP 限速/CMS 采集接口特征；零内置站点连接器（`provides.torrent` / `provides.video`）严禁硬编码非 RFC 2606 保留的第三方站点域名；AST 拦截 `eval`/`exec`/`compile`/`__import__`、`os.system`、`subprocess(..., shell=True)`、运行期未授权子进程、`pickle`/`marshal`、未防 XXE 的 `xml.etree.ElementTree`/`minidom`/`sax` 及静态检查抑制注释 | `error`（阻断） |
| **权限增量审计** | 对比基准 `index.json` / `index-v2.json` 计算 `diff_plugin_permissions`：凡新增 `browser-cookies`、`any-host`、`any_host: true` 或扩大认领域名范围，立即输出高危审计告警 | `high`（高危人工复核） |
| **锁包、三语与凭据脱敏** | `locks/*.json` 仅允许 `https://files.pythonhosted.org/packages/` 预编译 `.whl` 且具备完整 64 位小写 `sha256` 与正整数 `size`；协议 ≥ 2/3 插件强制检查 `zh-Hans` / `zh-Hant` / `en` 三语覆盖；AST 扫描 `fail()` / 日志 / `account` 返回值严禁未脱敏输出 `password` / `secret_access_key` / `api_key` / `token` 等敏感字段 | `error`（阻断） |

## 3. 人工复核清单（针对冻结提交）

自动化审查全绿后，审查者须阅读**冻结提交**（`git show <sha>`，不读工作区未提交草稿），逐项核对以下逻辑层不变量：

1. **只读与沙盒边界**：
   - `provides.storage` 插件仅发送安全只读方法（`GET` / `HEAD` / `PROPFIND`），不开放上传、改名、删除；
   - `provides.postprocess` 插件严格只读 `input`、绝不覆写源件、全部产物原子写入宿主传入的 `.solen-pp-tmp-*` 目录，且收到 `op: "cancel"` 时及时中止后端任务。
2. **凭据与签名隔离**：
   - 长期密钥（Secret Access Key、API Key、密码）仅存于账号槽 `account.json`（`0o600`）或宿主 `secret` 设置，绝不写入 `account` 返回值、`storage.resolve` 的 `headers` 或任何错误消息；
   - 签名/预签名实现（如 AWS SigV4）须严格按 RFC 3986 编码与查询参数排序，跨源重定向须剥离敏感头或直接拒绝。
3. **XML 与输入边界**：
   - 解析远端 XML 时必须使用 `xml.parsers.expat` 并注册 `StartDoctypeDeclHandler` / `EntityDeclHandler` 拒绝 DTD/实体声明，同时限制体积与节点深度；
   - 分页游标须满足宿主 `<= 256` 字节上限，`infohash` 等标识符须严格规范化并过滤非法条目。
4. **多版本宿主兼容**：
   - 核对 `index-v2.json` 按 `(protocol, min_solen_version, ui_version)` 分层保留历史兼容包，确认 `0.6.x`（`index.json`）与 `0.7.x`/`0.8.x` 旧宿主解析索引永不报错。

## 4. 常见违规与修复指引

- **`unsafe-xml-parser`**：将 `xml.etree.ElementTree` / `minidom` 替换为 `xml.parsers.expat`，并在调用 `Parse` 前用正则及 `StartDoctypeDeclHandler` 双重拒绝 `<!DOCTYPE` / `<!ENTITY`。
- **`unredacted-secret-leak`**：所有进入 `solen_plugin.fail()` 或日志的异常/响应片段须先经 `redact_secrets(text, secret_values)` 脱敏，或改为仅输出结构化错误码与状态码。
- **`zero-site-hardcoded-domain`**：移除所有真实第三方站点域名，文档与单测统一改用 `.example`（RFC 2606）或 `127.0.0.1` 本地模拟服务。
- **`permission-escalation`**：确认是否确需申请该权限；如非必要立即收敛权限声明，如确属必须须在 PR 说明中写明理由与回退策略，供宿主弹窗向用户展示二次确认。
