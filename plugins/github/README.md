# GitHub

免登录浏览与下载公开仓库的 Release 安装包、分支与标签源码归档、仓库单文件及 Git LFS 大文件；支持按操作系统与芯片架构跨版本筛选多选，并自动提取官方 SHA-256 校验值完成核验。

**需要 Solen 0.7.2 或更高版本。** 零第三方依赖，在操作系统沙盒隔离下运行。

## 直接粘贴链接下载

复制以下任一 GitHub 链接并粘贴到 Solen：

- **仓库主页**：`https://github.com/<owner>/<repo>`（若存在正式 Release，直接弹出最新正式版主安装包与默认分支源码 `.zip` 批量预览；若无正式 Release，直接下载默认分支源码 `.zip`）
- **发行版与单资产**：`.../releases`、`.../releases/latest`、`.../releases/tag/<tag>`、`.../releases/download/<tag>/<file>`、`.../releases/assets/<id>`（以及对应的 `api.github.com/repos/.../releases/...` 链接）
- **分支与标签源码**：`.../tree/<ref>`（自动识别含斜杠的分支或标签名，下载对应源码 `.zip`）、`.../tags`、`.../archive/.../*.zip|tar.gz`、`.../zipball/<ref>`、`.../tarball/<ref>`
- **仓库子目录批量下载**：`https://github.com/<owner>/<repo>/tree/<ref>/<subpath>`（自动列出该目录下的文件进入宿主批量勾选预览）
- **单文件与 Git LFS 大文件**：`https://github.com/<owner>/<repo>/blob/<ref>/<path>` 或 `.../raw/<ref>/<path>`（自动转换为真实文件内容而非 HTML 网页；若为 Git LFS 指针，自动经 Git LFS Batch 接口换取真实对象存储直链并填入 LFS `sha256` 校验值）

## 浏览仓库（发行版 / 分支源码 / 标签源码）

1. 在 Solen「插件」页打开 **GitHub**，点击「浏览仓库」（公开仓库无需登录；已登录账号还可打开「已星标仓库」从个人 Star 列表点选仓库）。
2. 输入 `owner/repo`（如 `solen-app/solen`）或粘贴任意 GitHub 仓库链接。
3. 通过首栏导航在三类内容源之间切换：
   - **发行版**：按具体版本或「跨版本全部资产」浏览，支持按操作系统（macOS / Windows / Linux）、芯片架构（arm64 / x64）、资产范围（含源码归档 / 主安装包 / 全部含校验签名）与关键词即时筛选，每个版本同步提供 `Source code (.zip)` 与 `Source code (.tar.gz)` 可选条目。
   - **分支源码**：分页浏览全部分支（默认分支置顶标 `default`），按 `ZIP` / `TAR.GZ` / `全部` 格式与分支名筛选并多选下载。
   - **标签源码**：分页浏览全部 Git 标签（附短提交哈希），按归档格式与标签名筛选并多选下载。

## 自动 SHA-256 校验与凭据隔离

- **自动 SHA-256 核验**：Release 资产优先提取官方 `digest`（`sha256:...`），缺失时自动解析同版本伴随 `.sha256` 或 `SHA256SUMS` 清单；Git LFS 文件自动填入指针 `oid sha256:...`；普通小文件自动填入内容 SHA-256。
- **可选令牌与账号登录**：支持在「账号」区使用 Personal Access Token 或 OAuth Device Flow 扫码登录（也可在设置项配置 PAT 提升匿名接口配额至每小时 5,000 次）。
- **零令牌外泄**：受限资产、源码归档与 LFS 对象均在沙盒内换取不含个人令牌的短期预签名直链或在沙盒内流式下载，个人令牌不会落入宿主任务数据库、日志或诊断包。
