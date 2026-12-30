# Changelog

All notable changes to **MengDeck** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-30

### 新增功能 / Features

- **多协议 API 调试工作台**：原生支持 HTTP、GraphQL、SSE、WebSocket 与 gRPC 五协议调试；统一 10 模式 Body 编辑器、Params/Headers/Auth/Assertions/Extract/Settings 完整面板、74 条内置函数与 12 语种 Faker `${...}` 自动联想，以及 51 种跨协议调用代码生成器。
- **统一多项目 Mock 网关**：本地单端口多项目挂载（`/mock/<local_route_slug>`）、热重载、响应一键转存与智能模板化（`Templatize`）、`Schema Diff` 及最多 50 份 Stub 快照回滚。
- **HTTP/HTTPS 全功能网络抓包代理**：支持 macOS / Windows / Linux 系统代理自动接管与上游代理链、ECDSA P-256 MITM HTTPS 解密、免装系统证书抓包浏览器、Fiddler 式拦截发送/拦截接收断点、`MapLocalMock` / `MapLocalFile` / `MapRemote` / `Rewrite` 改包规则、手机局域网扫码抓包、弱网限速、WebSocket 逐帧检视、应用进程维度与书签、6 色会话标记与多选批操作、以及脱敏 HAR 1.2 导入导出。
- **数据银行、三段式场景与隔离压测**：支持 MySQL / PostgreSQL / SQLite / Redis 数据源管理、变量集合、`Setup / Main / Teardown` 三段式场景编排，以及通过独立 `simmock-cli worker` 子进程执行的隔离高并发压测。
- **双轨环境与 SimMock Server 同步**：显式隔离 `local`（本机专用）与 `server`（可云同步）环境，支持 `smu_` Token / PKCE 登录及个人空间与项目三路增量哈希同步。
- **桌面端体验与安全架构**：单主密钥 OS 钥匙串信封（macOS 迁移至现代 `SecItem*` API 配合 `vault-os.enc` AES-256-GCM 缓存，消除重复授权弹窗）、唯一纯文本存储目录、统一通知中心、三端离线内嵌字体及 Windows/Linux 一体式标题菜单栏。
- **内置签名自动更新与全平台发布流水线**：接入 `tauri-plugin-updater`（Ed25519 签名校验、下载进度、跳过版本、离线降级手动下载与更新前优雅关闭系统代理/Mock 服务）；提供零依赖版本控制脚本 `scripts/release.mjs`、5 平台 GitHub Actions 打包签名流水线及 `latest.json` 自动生成。

### 问题修复 / Bug Fixes

- **capture**：修复上游代理不可达时批量重放长时间阻塞全局 `busy` 锁的问题；新增连接复用、HTTP/2 支持、RFC 9110/9113 hop-by-hop 头剥离、实时进度事件与中途取消能力。
- **keyring**：修复应用启动与云项目列表自动刷新反复触发 macOS 钥匙串授权弹窗的问题，支持非交互读取与拒绝后友好降级提示。
- **windows**：修复 `MapLocal` 目录护栏、临时路径校验及 PKCE 431 TCP 关闭问题。

### 安全加固 / Security

- **零 JS 沙箱**：全线禁用 `pm.*`、`eval()` 与 `new Function()`，脚本逻辑统一基于 `minijinja` 沙箱与原生结构化步骤。
- **零 Secret 泄露**：敏感凭据与同步令牌仅存于系统钥匙串（或 `0600` 加密回退文件），绝不写入 Git 工作区、同步报文或导出 HAR。
- **匿名自动更新签名**：仅将随机生成的 Ed25519 公钥写入客户端配置，私钥仅存放于 GitHub Actions 加密 Secret。
