# S3 对象存储

纯 Python 标准库实现的 S3 兼容对象存储只读连接器（`protocol: 3` / `provides.storage`），内置标准 AWS Signature Version 4（`SigV4`）请求头签名与短期预签名 GET 直链生成，支持多套存储桶账号隔离，并由 Solen 宿主多连接分段引擎并发高速下载与断点续传。

**插件 0.1.0 需要 Solen 0.7.12 或更高版本。** 零第三方依赖，仅支持只读操作（`GET` / `HEAD`），绝不上传、改名、覆盖或删除远端对象。

## 主流 S3 兼容存储配置矩阵

| 服务商 | Endpoint URL 示例 | Region 示例 | 推荐寻址风格 | 说明 |
|---|---|---|---|---|
| **AWS S3** | `https://s3.us-east-1.amazonaws.com` | `us-east-1` / `ap-northeast-1` | `auto`（自动 `virtual-hosted`） | 支持标准区域端点，建议分配仅含 `s3:ListBucket` 与 `s3:GetObject` 的最小只读 IAM 策略 |
| **Cloudflare R2** | `https://<account-id>.r2.cloudflarestorage.com` | `auto` | `auto`（自动 `path-style`） | Region 固定填写 `auto`，支持 R2 只读 API Token |
| **阿里云 OSS** | `https://oss-cn-hangzhou.aliyuncs.com` | `oss-cn-hangzhou` | `auto`（自动 `virtual-hosted`） | 支持 S3 兼容 SigV4 签名，建议使用 RAM 只读 AccessKey |
| **腾讯云 COS** | `https://cos.ap-guangzhou.myqcloud.com` | `ap-guangzhou` | `auto`（自动 `virtual-hosted`） | Region 填地域简称（如 `ap-guangzhou` / `ap-shanghai`），建议 CAM 只读子账号 |
| **MinIO / 自建对象存储** | `http://127.0.0.1:9000` 或 `https://minio.example` | `us-east-1`（或自定义区域） | `path-style`（`auto` 对 IP/localhost 自动选 `path-style`） | 支持自定义端口与可选根目录前缀 |

## 安全与只读边界

- **连接校验**：提交连接配置时仅发起一次轻量 `ListObjectsV2(max-keys=1)` 校验凭据与桶可达性。
- **零长期密钥暴露**：`storage.resolve` 签发 3600 秒有效期的 SigV4 Query Presigned GET 直链，`headers` 为空，Secret Access Key 绝不离开本账号隔离目录；直链过期时宿主自动重新调用刷新并无缝断点续传。
- **XML 防护**：Expat 解析 `ListObjectsV2` 响应前显式拦截 `<!DOCTYPE` 与 `<!ENTITY`，防范 XXE 与实体膨胀攻击。
