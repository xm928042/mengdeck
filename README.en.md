<div align="center">

<img src="frontend/public/favicon.svg" alt="MengDeck Logo" width="84" height="84" />

# MengDeck

**Open-Source Cross-Platform API Client · Local Mock Server · HTTP/HTTPS Traffic Capture Workbench**

[![Latest Release](https://img.shields.io/github/v/release/xm928042/mengdeck?label=Release&color=2563eb)](https://github.com/xm928042/mengdeck/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/xm928042/mengdeck/ci.yml?label=CI)](https://github.com/xm928042/mengdeck/actions/workflows/ci.yml)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows%20%7C%20Linux-0f766e)](#installation)
[![License](https://img.shields.io/github/license/xm928042/mengdeck?label=License)](https://github.com/xm928042/mengdeck)

[简体中文](README.md) | English · [About](#about) · [API Client](#api-client) · [Mock Server](#mock-server) · [Traffic Capture](#traffic-capture) · [Installation](#installation) · [User Manual](docs/USER_MANUAL.md)

</div>

---

## About

**MengDeck = API Client + Local Mock Server + HTTP/HTTPS Traffic Capture**

MengDeck is an open-source, cross-platform desktop workbench built for macOS, Windows, and Linux. No sign-in required, fully usable offline, and ad-free—debug APIs, serve local mocks, and inspect network traffic inside one lightweight app.

![MengDeck Home](arts/en/home.png)

## Contents

- [About](#about)
- [API Client](#api-client)
- [Mock Server](#mock-server)
- [Traffic Capture](#traffic-capture)
- [Lightweight, Local-First & Private](#lightweight-local-first--private)
- [Installation](#installation)
- [Documentation & Development](#documentation--development)

---

# API Client

Send, inspect, and organize requests in a clean multi-tab workspace:

- **Multi-Protocol Support**: Debug HTTP, GraphQL, SSE, WebSocket, and gRPC natively in one place.
- **Complete Request & Response Editors**: Params, Headers, Auth, multiple Body modes, assertions, variable extraction, and timing waterfalls.
- **Variables & Dynamic Data**: Type `${...}` for autocomplete across variables, built-in functions, and multilingual Faker generators.
- **Code Generation**: Export requests in 51 languages and protocol client snippets.
- **Easy Import & Export**: Migrate collections from Postman, OpenAPI, cURL, HAR, `.proto`, and `websocat`.
- **Save Straight to Mock**: Turn any API response into a reusable local Mock route in a single click.

![API Client](arts/en/api.png)

---

# Mock Server

Spin up multi-project local mocks instantly so frontend and backend work never block each other:

- **Unified Gateway & Standalone Ports**: Mount multiple projects on a single local port or dedicate a standalone port per project, with instant hot reload.
- **Conditional Stubs**: Match by Header, Query, or Body conditions across multiple response stubs with custom status codes, headers, and latency strategies.
- **Dynamic Response Templates**: Combine template expressions and multilingual Faker helpers to generate realistic payloads with live preview rendering.
- **Smart Templatize & Schema Diff**: Convert real responses into dynamic templates and compare contract changes at a glance.
- **Snapshot History & Rollback**: Keep up to 50 rolling stub snapshots so every change is reversible.

![Mock Server](arts/en/mock.png)

---

# Traffic Capture

Built-in HTTP/HTTPS debugging proxy ready for desktop apps, browsers, and mobile devices:

- **One-Click System Proxy**: Automatically toggle and restore system proxies on macOS, Windows, and Linux with upstream proxy chaining.
- **HTTPS Decryption & Capture Browser**: Decrypt HTTPS traffic with a local root CA, or launch the built-in Capture Browser without installing a system certificate.
- **Request & Response Breakpoints**: Pause outgoing requests or incoming responses, inspect and edit payloads, then forward them cleanly.
- **Traffic Rewrite Rules**: Built-in MapLocal (Mock / local file), MapRemote, and Rewrite rules for reproducing edge cases fast.
- **Mobile LAN Capture & Throttling**: Scan a QR code to proxy phones on your LAN, simulate slow networks, and inspect WebSocket frames.
- **Fast Inspection & Safe Sharing**: Filter by domain or app process, apply color labels, run connection-reusing batch replays, and import/export HAR 1.2 files with automatic header redaction.

![Traffic Capture](arts/en/capture.png)

---

# Lightweight, Local-First & Private

- **Native Low Footprint**: Built with Rust + Tauri for fast startup and modest memory usage.
- **No Account, Works Offline**: Open and use API debugging, Mock serving, and Traffic Capture immediately with zero cloud sign-in.
- **Plain-Text Git-Friendly Workspace**: Projects and requests are stored as clean plain-text files (`~/Documents/MengDeck` by default, movable in Settings) that fit naturally into Git.
- **OS Keychain Secret Protection**: Sensitive tokens, passwords, and environment secrets are encrypted via the OS keychain—never written in plaintext into workspace files.

---

# Installation

| Platform | Architecture | Installer / Archive | Notes |
| :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`arm64`) | [`MengDeck-macos-arm64.dmg`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-macos-arm64.dmg) | For M1 / M2 / M3 / M4 Macs |
| **macOS** | Intel (`x64`) | [`MengDeck-macos-x64.dmg`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-macos-x64.dmg) | For Intel-based Macs |
| **Windows** | `x64` | [`MengDeck-windows-x64-setup.exe`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64-setup.exe) · [`MSI`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64.msi) · [`Portable ZIP`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64-portable.zip) | NSIS supports in-app auto-update |
| **Windows** | `arm64` | [`MengDeck-windows-arm64-setup.exe`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64-setup.exe) · [`MSI`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64.msi) · [`Portable ZIP`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64-portable.zip) | Windows 11 on ARM |
| **Linux** | `x64` | [`MengDeck-linux-x64.AppImage`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.AppImage) · [`DEB`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.deb) · [`RPM`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.rpm) | AppImage supports in-app auto-update |

> See [GitHub Releases](https://github.com/xm928042/mengdeck/releases) for release history and notes. Integrity checksums (`SHA256SUMS.txt`) and signed update metadata (`latest.json`) accompany every release.

### First Launch & Auto-Update Tips

- **macOS**: If macOS blocks an unnotarized build, right-click `MengDeck.app` → **Open**, or run `xattr -dr com.apple.quarantine /Applications/MengDeck.app`.
- **Windows**: Click **More info** → **Run anyway** if SmartScreen prompts. Keep `MengDeck.exe` and `simmock-cli.exe` in the same folder for portable builds.
- **In-App Auto-Updates**: Check from **Check for Updates…**, **About MengDeck**, or **Settings → General → Version & Auto-Update**.

---

# Documentation & Development

- Simplified Chinese README: [README.md](README.md)
- User Manual: [docs/USER_MANUAL.md](docs/USER_MANUAL.md)

```bash
# Launch native Tauri desktop app (Vite HMR @ 127.0.0.1:5273 + Rust host)
./scripts/dev-desktop.sh

# Launch browser-only UI preview (in-memory demo data)
./scripts/dev-web.sh

# Frontend typecheck, tests & production build
cd frontend && npm ci && npm run typecheck && npm test && npm run build

# Rust host checks & tests
cd src-tauri && cargo check --all-targets --locked && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked --no-fail-fast
```
