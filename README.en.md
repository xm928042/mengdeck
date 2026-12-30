<div align="center">

<img src="frontend/public/favicon.svg" alt="MengDeck Logo" width="76" height="76" />

# MengDeck

**Local-First Multi-Protocol API Debugger · Programmable Mock Server · HTTP/HTTPS Capture Proxy · Isolated Load Runner**

[![Latest Release](https://img.shields.io/github/v/release/xm928042/mengdeck?label=Release&color=2563eb)](https://github.com/xm928042/mengdeck/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/xm928042/mengdeck/ci.yml?label=CI)](https://github.com/xm928042/mengdeck/actions/workflows/ci.yml)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows%20%7C%20Linux-0f766e)](#downloads--installation)
[![Stack](https://img.shields.io/badge/Built%20with-Rust%20%2B%20Tauri%20%2B%20Vue%203-ea580c)](#architecture)
[![License](https://img.shields.io/github/license/xm928042/mengdeck?label=License)](https://github.com/xm928042/mengdeck)

English | [简体中文](README.md) · [Downloads](#downloads--installation) · [Features](#feature-overview) · [Architecture](#architecture) · [User Manual](docs/USER_MANUAL.md)

</div>

---

**MengDeck** is a cross-platform desktop workbench built from scratch with **Rust + Tauri + `simmock-core` + Vue 3 (TypeScript)**. It runs fully offline as a standalone Git-friendly developer workstation and also serves as the **Local Companion** for **SimMock Server**, syncing dual-track `local` and `server` environments via three-way content hashing.

## Feature Overview

| Module | Key Capabilities |
| :--- | :--- |
| **Five-Protocol API Debugger** | Native **HTTP / GraphQL / SSE / WebSocket / HTTP/2 gRPC** debugging; unified 10-mode Body editor; full Params / Headers / Auth / Assertions / Extract / Settings editors; **74 built-in functions** and **12-locale** Faker `${...}` autocomplete with smart alias correction; **51 cross-protocol** code snippet generators; Postman / OpenAPI / cURL / HAR / `.proto` / `websocat` import-export and global undo/redo. |
| **Unified Multi-Project Mock Hub** | Single-port local coexistence routing (`/mock/<local_route_slug>`), hot-reload notices, and free-port suggestions; one-click **Save to Mock** and dynamic **Templatize** from API responses; `Schema Diff`, `$set/$if/$switch/$raw/repeat()` directives, and rolling **50-snapshot** stub rollback. |
| **HTTP/HTTPS Traffic Capture Proxy** | Independent proxy listener (default `127.0.0.1:8888`) with one-click macOS / Windows / Linux system proxy takeover, crash-recovery snapshots, and automatic upstream proxy chaining; ECDSA P-256 **HTTPS MITM** decryption plus a zero-install-cert **Capture Browser**; Fiddler-style **Request / Response Breakpoints**; `MapLocalMock` / `MapLocalFile` / `MapRemote` / `Rewrite` rules; LAN mobile QR capture, network throttling, frame-by-frame WebSocket inspection, **app-process grouping** with bookmarks, **6-color session marks** with multi-select batch actions, **connection-reusing & cancellable replay**, and redacted HAR 1.2 export. |
| **Data Bank & Isolated Load Testing** | Personal and project MySQL / PostgreSQL / SQLite / Redis datasources (secrets stored in OS keychain slots) and variable sets (`${vars.<set>.<symbol>}`); project-scoped three-phase scenarios (`Setup` / `Main` / `Teardown`, D-01); high-concurrency load tests isolated inside a child `simmock-cli worker --stdio-ipc` process. |
| **Dual-Track Environments & Sync** | Strict isolation between `local` (device-only, never uploaded) and `server` (cloud-syncable) environments; `smu_` token and browser PKCE login for **SimMock Server** with three-way incremental hash sync, conflict resolution, and guided secret remediation. |
| **Desktop Polish & Auto-Update** | Single plain-text storage root (default `~/Documents/MengDeck`); bundled offline `Inter` + `Noto Sans SC Variable` + `JetBrains Mono` typography; native macOS menu bar and unified `34px` Windows/Linux window menu bar; unified notification center; **Ed25519-signed in-app auto-updates** with silent startup checks, download progress, version skipping, and graceful proxy/server shutdown before restart. |

## Downloads & Installation

| Platform | Architecture | Installer / Archive | Notes |
| :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`arm64`) | [`MengDeck-macos-arm64.dmg`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-macos-arm64.dmg) | For M1 / M2 / M3 / M4 Macs |
| **macOS** | Intel (`x64`) | [`MengDeck-macos-x64.dmg`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-macos-x64.dmg) | For Intel-based Macs |
| **Windows** | `x64` | [`MengDeck-windows-x64-setup.exe`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64-setup.exe) · [`MSI`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64.msi) · [`Portable ZIP`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-x64-portable.zip) | NSIS supports in-app auto-update |
| **Windows** | `arm64` | [`MengDeck-windows-arm64-setup.exe`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64-setup.exe) · [`MSI`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64.msi) · [`Portable ZIP`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-windows-arm64-portable.zip) | Windows 11 on ARM |
| **Linux** | `x64` | [`MengDeck-linux-x64.AppImage`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.AppImage) · [`DEB`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.deb) · [`RPM`](https://github.com/xm928042/mengdeck/releases/latest/download/MengDeck-linux-x64.rpm) | AppImage supports in-app auto-update |

> See [GitHub Releases](https://github.com/xm928042/mengdeck/releases) for release history and notes. Integrity checksums (`SHA256SUMS.txt`) and signed update metadata (`latest.json`) are attached to every release.

### First Launch Notes

- **macOS**: For unnotarized builds, right-click `MengDeck.app` → **Open**, or run `xattr -dr com.apple.quarantine /Applications/MengDeck.app`.
- **Windows**: Click **More info** → **Run anyway** if SmartScreen prompts. Keep `MengDeck.exe` and `simmock-cli.exe` in the same folder for portable builds.
- **In-App Auto-Updates**: Check from the menu bar (**Check for Updates…**), **About MengDeck**, or **Settings → General → Version & Auto-Update**.

## Architecture

- **In-Process `simmock-core` Kernel**: `src-tauri/` embeds the upstream pure Rust `simmock-core` crates directly—zero Node/Python sidecar runtime.
- **Plain-Text Source of Truth + SQLite WAL**: Workspace definitions live as plain-text JSON / `.proto` files for clean Git review; app-private SQLite (`WAL`) caches indexes, traffic logs, snapshots, sync baselines, and non-sensitive settings.
- **Single-Master-Key OS Keychain Envelope**: Secrets are AES-256-GCM encrypted in `vault-os.enc` (`0600`), while the OS keychain stores only a single master key with in-memory session caching and non-interactive reads.
- **Zero JS Sandbox & Zero Plaintext Secrets**: No embedded JS engine (`pm.*`, `eval()`, `new Function()`); all expressions run in a sandboxed `minijinja` runtime. Desktop outbound policy permits local targets while blocking mock passthrough self-loops.

```text
~/Documents/MengDeck/             # Single local storage root (movable in Settings)
├── mengdeck.workspace.json       # Storage metadata (zero plaintext secrets)
├── environments/                 # Personal environments (local / server dual-track)
├── requests/                     # Personal API request collection tree
├── bank/                         # Personal variable sets & datasource references
├── datasets/                     # CSV parameterization datasets
└── projects/<project_code>/      # Mock projects (1:1 bidirectional sync with Server)
    ├── simmock.project.json
    ├── apis/ · environments/ · bank/ · scenarios/ · load_plans/ · assets/
```

## Local Development & Verification

```bash
# Launch native Tauri desktop app (Vite HMR @ 127.0.0.1:5273 + Rust host)
./scripts/dev-desktop.sh

# Launch browser-only preview mode (zero-write in-memory demo adapter)
./scripts/dev-web.sh

# Frontend typecheck, unit tests & production build
cd frontend && npm ci && npm run typecheck && npm test && npm run build

# Rust host checks, clippy & tests
cd src-tauri && cargo check --all-targets --locked && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked --no-fail-fast
```

## Documentation

- Simplified Chinese README: [README.md](README.md)
- User Manual: [docs/USER_MANUAL.md](docs/USER_MANUAL.md)
- Design System Specification: [design-system/mengdeck/MASTER.md](design-system/mengdeck/MASTER.md)
