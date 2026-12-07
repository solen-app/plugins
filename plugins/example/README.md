# 示例站点插件（`example`）

演示 Solen 插件协议第 1 版的最小完整插件，零第三方依赖，在操作系统沙盒隔离下运行。

## 覆盖的协议能力

- **声明式认领与动态确认（`claims` + `claim`）**：演示精确主机、各级子域通配、`refuse: "drm"` 直接拒绝以及 `ask: true` 动态询问。
- **媒体、直播、重定向与列表解析（`resolve`）**：支持点播格式（`media`）、直播 HLS 流（`live: "live"`）、分享地址跳转（`redirect`）与播放列表条目（`entries`）。
- **插件代下与断点续传（`download`）**：对标有 `download: "plugin"` 的格式以 `.part` 临时文件续传并上报字节进度。
- **动态设置项可选项（`options`）**：返回 `choice` 类型设置项 `line` 的可选线路列表。
