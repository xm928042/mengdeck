# MengDeck

[English](README.en.md) | 简体中文

**MengDeck** 是一个开源、跨平台的多协议本地 API 调试、动态 Mock 与性能压测桌面工作台，基于 **Rust + Tauri + `simmock-core` + Vue 3 (TypeScript)** 从零构建。

> **定位与协作**：`MengDeck` 既是可完全离线独立运行的 Git 友好桌面工作台，也可作为 **SimMock Server** 的本地伴侣端（Local Companion），支持 Local / Server 双轨环境三路哈希同步。

## 核心架构

- **原生进程内 `simmock-core` 内核（零解释器双轨）**：
  - `src-tauri/` 直接内嵌 `simmock-core` 共享 Rust 内核（`simmock-faker`、`simmock-template`、`simmock-matcher`、`simmock-protocol`、`simmock-runner`），无需任何外部脚本解释器或独立控制面进程。
  - 原生支持 **HTTP / GraphQL / SSE / WebSocket / gRPC** 全协议调试与本地单端口多协议 Mock 服务器，以及零 JS 沙箱的可视化前后置步骤（Step Pipeline）与声明式断言。
- **纯文本 Git 友好工作区 + 应用私有 SQLite (WAL)**：
  - 工作区目录中的纯文本 JSON / `.proto` 资产是唯一真源（便于 Git 版本控制与团队 Code Review）。
  - 应用私有 SQLite（WAL 模式）仅用于高速搜索索引缓存、实时流量与请求日志、Stub 快照历史（最多保留 50 份）及三路同步基线。
- **独立轻量压测子进程隔离**：
  - 高并发性能压测通过独立 Rust 子进程 `simmock-cli worker --stdio-ipc` 执行，隔离 CPU/内存与连接池资源，确保桌面 UI 与本地 Mock 服务持续流畅；工作区目录与计划模型亦直接兼容 `simmock-cli load --remote-workers` 分布式集群压测与 `simmock-cli worker --grpc-listen` 无头节点。
- **全新自研 MengDeck 五区工作台前端 (`frontend/`)**：
  - 采用 **Vue 3 + TypeScript + Pinia + vue-i18n + lucide-vue-next + Monaco Editor**，100% 原生自研轻量组件，无重型第三方 UI 框架包袱。
  - **默认个人存储区与个人请求树**：启动即进入 `[个人空间]`，在 `<storage_root>/requests/`、`environments/` 与 `bank/` 下直接管理请求目录树（CRUD/重命名/拖拽排序）、`local`（本机专用）/`server`（可云同步）双轨环境及个人数据源，无需先建工作区。
  - **多协议调试与统一网关 Mock 项目中心 (`Mock Hub`)**：支持 HTTP / GraphQL / SSE / WebSocket / gRPC 全协议调试、`pre_steps` / `post_steps` 步骤、`persisted_mutations` 集合回写与统一 10 模式 Body 下拉；**Mock 项目中心**支持按来源筛选（全部 / 仅本地 / 已同步 / 仅云端）、查看真实同步基线状态、基于 `local_route_slug` 共存挂载 (`/mock/<local_route_slug>`)、热重载提示、建议空闲端口与二次确认删除。
  - **双轨环境与增量同步 (`Environment Manager` & `Sync`)**：支持 `smu_` Token / PKCE 登录与三路增量同步（含 **「拉取并合并」** 真落盘与 `protocol.secret_plaintext_forbidden` 一键迁入钥匙串并重试），严格隔离 `local` 环境与 `managed_by_server` 服务端只读数据源预设。
  - **数据银行工作台 (`Data Bank`)**：管理个人与项目 MySQL / PostgreSQL / SQLite / Redis 数据源（密码写入结构化 OS 钥匙串槽位，回退加密文件时显式预警并支持一键迁回系统钥匙串）、变量集合（变量标识 `^[a-zA-Z_][a-zA-Z0-9_]*$` 用于 `${vars.<set>.<标识>}` + 说明字段）与可执行 SQL / Redis / HTTP 操作。
  - **三段式场景编排与隔离压测（维持 D-01）**：场景与压测资产保留在项目目录，未绑定项目时直接提供 **「选择目标 Mock 项目」** 下拉选择器一键绑定进入。
  - **可折叠实时流量与持久化日志抽屉 (`Live Traffic & SQLite WAL`)**：支持实时流量暂停/缓冲与 SQLite WAL 持久化日志检索、协议/命中来源/状态分档/关键字四维筛选、分栏详情检视（含响应 `Schema Diff`）、一键复制 `cURL`、`Save as Stub` 及 `Templatize` 动态模板化生成 Stub。
  - 遵循 Dark-First 与高对比度 Light 双主题令牌体系（`Inter` + `JetBrains Mono`），所有核心前景色与协议徽标满足 WCAG >= 4.5:1。

## 安全模型

- **零 Secret 泄露红线**：环境变量密钥、数据源密码、AI Key 与服务端同步凭据统一存储于 **OS 钥匙串**（macOS Keychain / Windows Credential Manager / Linux Secret Service；无 Secret Service 时降级为应用私有目录 `0600` 加密文件），前端永不缓存或明文回显，绝不落盘至 Git 工作区或 Web Storage。
- **桌面出站策略（`OutboundPolicy`）**：默认放行 `127.0.0.1` 与局域网联调目标，同时保留用户可配置外呼黑名单；仅拦截 Mock 透传代理打回自身监听端口的递归自循环，明确放行调试 Runner 与压测 Worker 主动发往本机 Mock 端口的请求。
- **零 JS 沙箱红线**：不嵌入任何 JS 引擎（无 `pm.*` 执行、`eval()` 或 `new Function()`），前后置逻辑统一基于 `minijinja` 沙箱表达式与原生结构化步骤。

## 本地开发与验证

### 快捷启动脚本

```bash
# 启动原生 Tauri 桌面工作台（前端 Vite HMR @ 127.0.0.1:5273 + Rust 宿主）
./scripts/dev-desktop.sh

# 启动纯浏览器预览模式（内置零写盘内存 Demo 适配器，便于纯 UI 迭代）
./scripts/dev-web.sh

# 端口可用 DESKTOP_PORT 覆盖；默认 5273 与 simmock-server 前端 5173 错开，
# 因此 server 与 desktop 两套开发环境可以同时启动、互不冲突。
```

### 前端类型检查、单元测试与生产构建

```bash
cd frontend
npm install
./node_modules/.bin/vue-tsc --noEmit
npm test
npm run build
```

### Rust 宿主检查与测试

```bash
cd src-tauri
cargo check --all-targets --locked
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
```

## 文档

- 英文 README：[README.en.md](README.en.md)
- 用户手册：[docs/USER_MANUAL.md](docs/USER_MANUAL.md)
- 设计系统规范：[design-system/mengdeck/MASTER.md](design-system/mengdeck/MASTER.md)
