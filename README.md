<div align="center">

<img src="frontend/public/favicon.svg" alt="MengDeck Logo" width="76" height="76" />

# MengDeck

**本地优先的多协议 API 调试 · 可编程 Mock 服务 · HTTP/HTTPS 抓包 · 隔离性能压测桌面工作台**

[![Latest Release](https://img.shields.io/github/v/release/xm928042/mengdeck?label=Release&color=2563eb)](https://github.com/xm928042/mengdeck/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/xm928042/mengdeck/ci.yml?label=CI)](https://github.com/xm928042/mengdeck/actions/workflows/ci.yml)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows%20%7C%20Linux-0f766e)](#下载与安装)
[![Stack](https://img.shields.io/badge/Built%20with-Rust%20%2B%20Tauri%20%2B%20Vue%203-ea580c)](#技术架构)
[![License](https://img.shields.io/github/license/xm928042/mengdeck?label=License)](https://github.com/xm928042/mengdeck)

[English](README.en.md) | 简体中文 · [下载安装](#下载与安装) · [核心能力](#核心能力全景) · [技术架构](#技术架构) · [用户手册](docs/USER_MANUAL.md)

</div>

---

**MengDeck** 是一个从零构建的跨平台桌面工作台，基于 **Rust + Tauri + `simmock-core` + Vue 3 (TypeScript)** 打造。它既可以完全离线作为 Git 友好的独立接口开发工具运行，也可以作为 **SimMock Server** 的本地伴侣端（Local Companion），通过双轨环境与三路哈希比对与团队平台双向同步。

## 核心能力全景

| 模块 | 核心特性 |
| :--- | :--- |
| **五协议 API 调试器** | 原生支持 **HTTP / GraphQL / SSE / WebSocket / HTTP/2 gRPC**；统一 10 模式 Body 编辑器；完整的 Params / Headers / Auth / Assertions / Extract / Settings 面板；内置 **74 条**函数与 **12 语种** Faker `${...}` 智能联想（含 `faker_cn.`/`faker_jp.` 等别名纠偏）；**51 种**跨协议调用代码生成器；支持 Postman / OpenAPI / cURL / HAR / `.proto` / `websocat` 导入导出与全局撤销重做。 |
| **统一多项目 Mock 网关** | 本地单端口多项目共存挂载（`/mock/<local_route_slug>`）、热重载与建议空闲端口提示；在 API 调用获得响应后可一键 **「转存到 Mock 服务」** 或 **「智能模板化（`Templatize`）」**；内置 `Schema Diff`、`$set/$if/$switch/$raw/repeat()` 模板指令及最多 **50 份** Stub 快照历史回滚。 |
| **HTTP/HTTPS 网络抓包代理** | 独立抓包代理（默认 `127.0.0.1:8888`），支持 macOS / Windows / Linux 系统代理自动接管、异常退出快照恢复与上游代理链自动串接；ECDSA P-256 根 CA 证书 **HTTPS MITM 解密**与免装系统证书 **「抓包浏览器」**；Fiddler 式 **「拦截发送 / 拦截接收」** 断点编辑；`MapLocalMock` / `MapLocalFile` / `MapRemote` / `Rewrite` 改包规则；手机局域网扫码抓包、弱网限速、WebSocket 逐帧检视、**应用进程维度**与侧栏书签、**6 色会话标记**与多选批量操作、**连接复用与中途取消的高并发重放**，以及敏感头自动脱敏的 HAR 1.2 导入导出。 |
| **数据银行与隔离压测** | 管理个人及项目级 MySQL / PostgreSQL / SQLite / Redis 数据源（密码写入 OS 钥匙串槽位）与变量集合（`${vars.<set>.<symbol>}`）；项目级三段式场景编排（`Setup` / `Main` / `Teardown`，维持 D-01）；性能压测通过独立 Rust 子进程 `simmock-cli worker --stdio-ipc` 执行，彻底隔离 UI 与 Mock 服务资源。 |
| **双轨环境与云端同步** | 显式隔离 `local`（本机私密，永不上传云端）与 `server`（可云同步）双轨环境；支持 `smu_` Token / 浏览器 PKCE 登录 **SimMock Server**，执行个人空间与项目的三路增量哈希同步、冲突裁决与明文密钥阻断引导修复。 |
| **桌面体验与自动更新** | 唯一本地纯文本存储目录（默认 `~/Documents/MengDeck`）；三端统一离线自托管 `Inter` + `Noto Sans SC Variable` + `JetBrains Mono` 字体；macOS 原生菜单栏与 Windows/Linux `34px` 一体式标题菜单栏；统一通知中心；内置基于 **Ed25519 签名校验**的桌面端自动更新（支持启动静默检查、下载进度、跳过版本及更新前优雅关闭系统代理/Mock 服务）。 |

## 下载与安装

| 平台 | 架构 | 安装包 / 便携包 | 说明 |
| :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`arm64`) | [`MengDeck-macos-arm64.dmg`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-macos-arm64.dmg) | 适用于 M1 / M2 / M3 / M4 系列 Mac |
| **macOS** | Intel (`x64`) | [`MengDeck-macos-x64.dmg`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-macos-x64.dmg) | 适用于 Intel 芯片 Mac |
| **Windows** | `x64` | [`MengDeck-windows-x64-setup.exe`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64-setup.exe) · [`MSI`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64.msi) · [`绿色便携包`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64-portable.zip) | NSIS 安装版支持应用内自动更新 |
| **Windows** | `arm64` | [`MengDeck-windows-arm64-setup.exe`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64-setup.exe) · [`MSI`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64.msi) · [`绿色便携包`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64-portable.zip) | 适用于 Windows 11 ARM 设备 |
| **Linux** | `x64` | [`MengDeck-linux-x64.AppImage`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.AppImage) · [`DEB`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.deb) · [`RPM`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.rpm) | AppImage 支持应用内自动更新 |

> 历史版本与完整更新说明请前往 [GitHub Releases](https://github.com/xm928042/mengdeck/releases) 查看；完整性校验文件 `SHA256SUMS.txt` 与签名更新清单 `latest.json` 均随每次 Release 一并提供。

### 首次启动提示

- **macOS**：若系统提示未识别开发者，请右键 `MengDeck.app` 选择「打开」，或在终端执行 `xattr -dr com.apple.quarantine /Applications/MengDeck.app`。
- **Windows**：若出现 SmartScreen 提示，请点击「更多信息」→「仍要运行」；便携版请保持 `MengDeck.exe` 与 `simmock-cli.exe` 位于同一目录。
- **应用内自动更新**：可通过菜单栏 `检查更新…`、`关于 MengDeck` 或 `设置 → 通用 → 版本与自动更新` 检查并下载更新。

## 技术架构

- **原生进程内 `simmock-core` 内核**：`src-tauri/` 直接内嵌上游纯 Rust `simmock-core`（`simmock-faker` / `simmock-template` / `simmock-matcher` / `simmock-protocol` / `simmock-runner`），无任何外部脚本解释器双轨。
- **纯文本真源 + SQLite WAL 运行缓存**：项目与个人请求以纯文本 JSON / `.proto` 落盘，天然适合 Git 版本控制；应用私有 SQLite（WAL）仅保存搜索索引、实时流量日志、快照历史、同步基线与非敏感应用设置。
- **单主密钥 OS 钥匙串信封**：环境变量密钥、数据源密码与同步令牌统一加密保存于应用私有 `0600` 信封文件 `vault-os.enc`（AES-256-GCM），操作系统钥匙串仅保存单个主密钥并支持会话内缓存与非交互读取。
- **零 JS 沙箱 & 零 Secret 泄露**：严禁嵌入任何 JS 引擎（无 `pm.*` / `eval()` / `new Function()`），前后置逻辑统一基于 `minijinja` 沙箱与结构化步骤；桌面出站策略默认放行本地联调地址并防透传代理自循环。

```text
~/Documents/MengDeck/             # 唯一本地存储根目录（可在设置中迁移）
├── mengdeck.workspace.json       # 存储区元信息（零明文密钥）
├── environments/                 # 个人运行环境（local / server 双轨）
├── requests/                     # API 调用个人请求集合树
├── bank/                         # 个人数据银行变量集合与数据源引用
├── datasets/                     # CSV 参数化数据集
└── projects/<project_code>/      # 独立 Mock 项目目录（与 Server 1:1 双向同步）
    ├── simmock.project.json
    ├── apis/ · environments/ · bank/ · scenarios/ · load_plans/ · assets/
```

## 本地开发与验证

```bash
# 启动原生 Tauri 桌面工作台（Vite HMR @ 127.0.0.1:5273 + Rust 宿主）
./scripts/dev-desktop.sh

# 启动纯浏览器 UI 预览模式（内置零写盘内存 Demo 适配器）
./scripts/dev-web.sh

# 前端类型检查、单元测试与生产构建
cd frontend && npm ci && npm run typecheck && npm test && npm run build

# Rust 宿主编译、静态检查与测试
cd src-tauri && cargo check --all-targets --locked && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked --no-fail-fast
```

## 文档

- 英文 README：[README.en.md](README.en.md)
- 用户手册：[docs/USER_MANUAL.md](docs/USER_MANUAL.md)
- 设计系统规范：[design-system/mengdeck/MASTER.md](design-system/mengdeck/MASTER.md)
