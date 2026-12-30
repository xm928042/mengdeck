<div align="center">

<img src="frontend/public/favicon.svg" alt="MengDeck Logo" width="84" height="84" />

# MengDeck

**新一代开源跨平台 API 调试 · 本地 Mock 服务 · HTTP/HTTPS 抓包一体化桌面工作台**

[![Latest Release](https://img.shields.io/github/v/release/xm928042/mengdeck?label=Release&color=2563eb)](https://github.com/xm928042/mengdeck/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/xm928042/mengdeck/ci.yml?label=CI)](https://github.com/xm928042/mengdeck/actions/workflows/ci.yml)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows%20%7C%20Linux-0f766e)](#下载与安装)
[![License](https://img.shields.io/github/license/xm928042/mengdeck?label=License)](https://github.com/xm928042/mengdeck)

简体中文 | [English](README.en.md) · [关于](#关于) · [API 服务](#api-服务) · [Mock 服务](#mock-服务) · [抓包工具](#抓包工具) · [下载与安装](#下载与安装) · [用户手册](docs/USER_MANUAL.md)

</div>

---

## 关于

**MengDeck = API 调试工具 + 本地 Mock 服务 + HTTP/HTTPS 抓包工具**

MengDeck 是一款面向开发者的开源跨平台桌面工作台，原生支持 macOS、Windows 和 Linux。无需注册登录、完全离线可用、无广告，帮助你在一个轻量的窗口里完成接口调试、本地模拟与流量排查。

![MengDeck 工作台首页](arts/home.png)

## 目录

- [关于](#关于)
- [API 服务](#api-服务)
- [Mock 服务](#mock-服务)
- [抓包工具](#抓包工具)
- [轻量、本地优先与安全](#轻量本地优先与安全)
- [下载与安装](#下载与安装)
- [文档与本地开发](#文档与本地开发)

---

# API 服务

在一个简洁清爽的多标签编辑器中完成常见接口的调试、验证与代码导出：

- **多协议原生调试**：支持 HTTP、GraphQL、SSE、WebSocket 与 gRPC，无需在多个工具间来回切换。
- **完整的请求与响应编排**：内置 Params、Headers、Auth、多种 Body 模式、断言、变量提取与耗时瀑布图。
- **智能变量与动态数据**：输入 `${...}` 即可触发变量、内置函数与多语种 Faker 数据联想。
- **一键生成调用代码**：支持 51 种跨语言、跨协议的请求代码片段导出。
- **主流格式导入导出**：支持 Postman、OpenAPI、cURL、HAR、`.proto` 与 `websocat` 集合快速迁移。
- **与 Mock 无缝衔接**：拿到接口响应后可一键「转存到 Mock 服务」，立即沉淀为本地调试桩。

![API 服务调试](arts/api.png)

---

# Mock 服务

在本地快速启动多项目共存的 Mock 服务，让前后端联调不再互相阻塞：

- **统一网关与独立端口**：既可在单个本地端口下同时挂载多个项目，也可按需为单个项目开启独立端口，热重载实时生效。
- **灵活的匹配与响应分身**：支持按 Header、Query、Body 条件配置多份响应分身（Stubs），并可自定义状态码、响应头与延迟策略。
- **动态响应模板**：内置模板表达式与多语种 Faker 数据生成，无需手写冗长静态 JSON，并支持实时预览渲染结果。
- **智能模板化与结构比对**：可从真实响应一键生成动态模板（Templatize），并通过 Schema Diff 快速核对字段变化。
- **历史快照安全回滚**：自动保留最多 50 份 Stub 快照，随时对比和回滚，改错也不慌。

![Mock 服务](arts/mock.png)

---

# 抓包工具

独立内置的高效代理抓包工作台，开箱即用排查桌面端、浏览器与移动端流量：

- **一键系统代理接管**：支持 macOS、Windows、Linux 系统代理自动切换与异常退出恢复，并自动串联现有上游代理。
- **HTTPS 解密与免装证书浏览器**：支持根 CA 证书安装与 HTTPS 解密，同时提供免装系统证书的「抓包浏览器」，临时调试更省心。
- **双向断点改包**：Fiddler 式「拦截发送 / 拦截接收」，实时修改请求与响应内容后再放行。
- **丰富的改包规则**：内置 MapLocal（Mock / 本地文件）、MapRemote 与 Rewrite 规则，轻松模拟异常与边缘场景。
- **局域网手机抓包与弱网模拟**：支持扫码配置手机代理、弱网限速以及 WebSocket 逐帧消息检视。
- **高效分析与安全分享**：支持按域名 / 应用分组过滤、多色标记、连接复用的高并发批量重放，以及敏感请求头自动脱敏的 HAR 1.2 导入导出。

![HTTP/HTTPS 抓包工具](arts/capture.png)

---

# 轻量、本地优先与安全

- **原生低占用**：基于 Rust + Tauri 构建，启动快、内存占用低，常驻后台也轻巧流畅。
- **免登录纯离线可用**：无需注册账号或连接云端，开箱即可完整使用 API 调试、Mock 与抓包核心功能。
- **纯文本 Git 友好存储**：所有项目与请求定义默认保存在本地纯文本目录（`~/Documents/MengDeck`，可在设置中迁移），结构清晰、方便纳入版本管理。
- **系统钥匙串加密保护**：环境密钥、密码与令牌等敏感凭据统一交由操作系统钥匙串加密保护，不以明文写入工作区文件。

---

# 下载与安装

| 平台 | 架构 | 安装包 / 便携包 | 说明 |
| :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`arm64`) | [`MengDeck-macos-arm64.dmg`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-macos-arm64.dmg) | 适用于 M1 / M2 / M3 / M4 系列 Mac |
| **macOS** | Intel (`x64`) | [`MengDeck-macos-x64.dmg`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-macos-x64.dmg) | 适用于 Intel 芯片 Mac |
| **Windows** | `x64` | [`MengDeck-windows-x64-setup.exe`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64-setup.exe) · [`MSI`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64.msi) · [`绿色便携包`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64-portable.zip) | NSIS 安装版支持应用内自动更新 |
| **Windows** | `arm64` | [`MengDeck-windows-arm64-setup.exe`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64-setup.exe) · [`MSI`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64.msi) · [`绿色便携包`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64-portable.zip) | 适用于 Windows 11 ARM 设备 |
| **Linux** | `x64` | [`MengDeck-linux-x64.AppImage`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.AppImage) · [`DEB`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.deb) · [`RPM`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.rpm) | AppImage 支持应用内自动更新 |

> 历史版本与完整更新说明请前往 [GitHub Releases](https://github.com/xm928042/mengdeck/releases) 查看；校验文件 `SHA256SUMS.txt` 与签名更新清单 `latest.json` 均随每次 Release 一并提供。

### 首次启动与自动更新提示

- **macOS**：若系统提示未识别开发者，请右键 `MengDeck.app` 选择「打开」，或在终端执行 `xattr -dr com.apple.quarantine /Applications/MengDeck.app`。
- **Windows**：若出现 SmartScreen 提示，请点击「更多信息」→「仍要运行」；便携版请保持 `MengDeck.exe` 与 `simmock-cli.exe` 位于同一目录。
- **应用内自动更新**：可通过菜单栏「检查更新…」、「关于 MengDeck」或「设置 → 通用 → 版本与自动更新」检查并获取新版本。

---

# 文档与本地开发

- 英文 README：[README.en.md](README.en.md)
- 用户手册：[docs/USER_MANUAL.md](docs/USER_MANUAL.md)

```bash
# 启动原生 Tauri 桌面工作台（Vite HMR @ 127.0.0.1:5273 + Rust 宿主）
./scripts/dev-desktop.sh

# 启动纯浏览器 UI 预览模式（内置内存演示数据）
./scripts/dev-web.sh

# 前端类型检查、测试与构建
cd frontend && npm ci && npm run typecheck && npm test && npm run build

# Rust 宿主检查与测试
cd src-tauri && cargo check --all-targets --locked && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked --no-fail-fast
```
