# MengDeck 桌面端自动更新、版本控制与全平台发布流水线 产品需求文档（PRD）

> **功能标识**：`release-pipeline-and-desktop-updater`  
> **创建日期**：`2026-12-30`  
> **状态**：`已锁版`  
> **涉及仓库**：`mengdeck`  
> **关联架构章节**：[simmock-architecture.md](file:///Users/zhouxiongwang/Documents/SimMock-Workspace/docs/architecture/simmock-architecture.md)

---

## 1. 背景与问题定义

- **要解决的真实痛点**：
  1. `mengdeck` 仓库的 `README.md` / `README.en.md` 仍停留在早期阶段，未覆盖抓包代理、单主密钥钥匙串信封、统一通知中心、桌面端自动更新及下载安装说明。
  2. GitHub 仓库尚无正式发布的 Release（仅存在旧草稿 `SimMock Desktop v1.0.0`），缺少统一的版本同步工具、自动化 `CHANGELOG.md` 维护、跨平台签名清单（`latest.json`）及发布后 README 自动同步机制。
  3. 桌面应用缺乏内置版本检查、更新说明展示、进度下载与优雅关停重启更新能力，用户升级只能手工到 GitHub 查找安装包。
- **目标用户与使用场景**：
  - 桌面端终端用户：在应用内自动感知新版本、查看变更说明、一键签名校验更新并安全重启（不遗留系统代理）。
  - 仓库维护者与 CI 流水线：通过单一命令完成版本号递增、变更日志生成、文档同步、校验、提交与打标签，触发全平台打包并自动发布正式 Release 与更新清单。
- **核心价值与成功指标**：
  - 全仓版本清单（`tauri.conf.json`、`Cargo.toml`、`Cargo.lock`、`frontend/package.json`、`frontend/package-lock.json`、`CHANGELOG.md`、中英文 README 发布区块）100% 自动同步并在 CI 强制校验。
  - GitHub Actions 一次 tag 推送自动完成 macOS（arm64/x64）、Windows（x64/arm64）、Linux（x64）五目标构建、Ed25519 更新包签名、`latest.json`、`SHA256SUMS.txt` 及正式 Release 发布。
  - 零个人信息、零私钥入库，零 Apple 私有证书泄露风险。

---

## 2. 目标与非目标（Scope & Non-Goals）

### 2.1 本期目标（Goals）
- 编写覆盖当前全量真实能力的中文 `README.md` 与英文 `README.en.md`，并预留自动同步标记区块（`<!-- RELEASE_META:START --> ... <!-- RELEASE_META:END -->`）。
- 建立零外部依赖的 Node 22 版本与发布工具 `scripts/release.mjs` 与清单生成脚本 `scripts/generate-updater-manifest.mjs`，配合 `CHANGELOG.md` 与 `.github/release.yml` 形成完整发布闭环。
- 升级 `.github/workflows/release.yml`、`.github/workflows/ci.yml` 并新增 `.github/workflows/sync-release-docs.yml`，实现 tag 校验、五平台签名打包、`latest.json` 生成、正式 Release 发布与 README 自动同步。
- 集成 `tauri-plugin-updater` 桌面端自动更新能力（Rust 宿主 + 原生菜单 + 前端 Pinia Store + 关于弹窗 + 设置页 + 状态栏提醒），支持 Ed25519 签名验证、下载进度、跳过版本、离线/未签名降级手动下载及更新前优雅关闭本地服务与系统代理。
- 使用匿名随机生成的 Ed25519 更新密钥对（仅公钥入库 `tauri.conf.json`，私钥仅通过 stdin 写入 GitHub Secret `TAURI_SIGNING_PRIVATE_KEY` 并在本机 `0600` 备份）。

### 2.2 明确非目标（Non-Goals）
- 不改造 `simmock-core` 或 `simmock-server` 的发布流水线（本次聚焦 `mengdeck`）。
- 不绑定个人 Apple 开发者证书或公证凭据（仅在 CI 中预留可选环境变量，未来接入企业或个人 `Developer ID Application` 证书时零改代码生效）。
- 不引入第三方 SaaS 更新托管服务器（直接基于 GitHub Public Releases 静态 `latest.json`）。

---

## 3. 核心用户故事与端到端流程

### 3.1 用户故事
- 作为 **MengDeck 桌面用户**，我希望在启动时静默检测新版本，并在「关于 MengDeck」、「设置 → 通用」、菜单栏「检查更新…」或状态栏提示中查看纯文本更新说明、一键下载并校验签名后重启应用，以便安全快捷地保持最新版本。
- 作为 **MengDeck 维护者**，我希望运行 `node scripts/release.mjs <patch|minor|major|X.Y.Z> --push` 即可自动同步全部版本清单、生成变更日志、更新 README、创建带注释 tag 并触发五平台自动打包发布，以便零遗漏完成每次发版。
- 作为 **离线或无法完成自动更新的用户**，我希望在网络异常、清单缺失或签名验证失败时得到清晰中英双语提示，并可一键跳转到 GitHub Releases 页面手动下载对应平台安装包与 `SHA256SUMS.txt`。

### 3.2 端到端业务流程与状态机

```mermaid
flowchart TD
    A["维护者执行 scripts/release.mjs"] --> B["同步清单 + 生成 CHANGELOG + 更新 README 区块"]
    B --> C["内置 --check 校验通过并推送 tag"]
    C --> D["GitHub Actions 五平台构建并 Ed25519 签名"]
    D --> E["生成 latest.json + release-notes.md + SHA256SUMS.txt"]
    E --> F["发布正式 GitHub Release 并同步 README"]
    F --> G["桌面端启动静默检查 / 用户手动检查"]
    G --> H{"存在新版本且未跳过?"}
    H -->|"否"| I["保持当前状态 / 提示已是最新"]
    H -->|"是"| J["展示纯文本更新说明 + 状态栏提示"]
    J --> K["下载更新包并校验 Ed25519 签名"]
    K -->|"成功"| L["优雅关闭 Mock 与抓包系统代理后重启安装"]
    K -->|"失败"| M["双语错误提示 + 外链跳转 GitHub Releases"]
```

---

## 4. 详细功能需求规格（Functional Requirements）

| 编号 | 需求模块 | 详细规则（前置条件、输入、处理逻辑、输出与默认行为） |
| :--- | :--- | :--- |
| `FR-01` | 版本单一真源同步 | `scripts/release.mjs` 支持 `--check`、`--sync-docs` 与 `<patch\|minor\|major\|X.Y.Z>`（含 `--dry-run` / `--push` / `--no-tag` / `--no-commit`），同步并校验 `tauri.conf.json`、`Cargo.toml`、`Cargo.lock`（仅 `mengdeck` 包）、`frontend/package.json`、`frontend/package-lock.json`、`CHANGELOG.md` 与中英文 README 发布区块；不得改动 `simmock-*` 远端 Git `source`。 |
| `FR-02` | 更新清单与发布说明 | `scripts/generate-updater-manifest.mjs` 扫描五平台签名包（macOS arm64/x64 按架构重命名避免覆盖、Windows x64/arm64 NSIS、Linux AppImage），生成标准 `latest.json` 与包含 `CHANGELOG.md` 条目、平台下载矩阵与校验说明的 `release-notes.md`。 |
| `FR-03` | CI/CD 流水线 | `ci.yml` 执行 `release.mjs --check` 与发布工具测试；`release.yml` 在 tag 推送时强制校验 tag 一致性，具备私钥时动态开启 `createUpdaterArtifacts: true`，默认发布正式 Release（tag 含 `-` 自动标为 Pre-release）；`sync-release-docs.yml` 在正式 Release 发布后自动回写 README 并带 `[skip ci]` 防循环。 |
| `FR-04` | 宿主自动更新模块 | Rust `updater.rs` 持久化 `UpdaterSettings` 至 `app_settings` 表，提供 `app_get_version_info`、`app_update_settings`、`app_check_for_updates`、`app_install_update` 四个 IPC 命令及 `app:update-progress` 进度事件；安装前必须先执行 `shutdown_all_services` 清理抓包系统代理与本地 Mock 服务。 |
| `FR-05` | 自动更新防重入与跳过 | 宿主使用 `AtomicBool` 防重入并发检查/安装；用户可跳过指定版本（静默检查返回 `available_skipped` 并隐藏横幅/通知，手动检查仍强制展示）。 |
| `FR-06` | 前端版本注入与交互 | Vite 在构建时读取 `package.json` 注入 `__APP_VERSION__`（单测环境安全回退）；提供 `AboutModal` 更新详情面板、`SettingsModal` 通用页「版本与自动更新」设置、`StatusBar` 更新提示胶囊及 macOS / Windows / Linux 菜单栏「检查更新…」入口。 |
| `FR-07` | 降级与安全渲染 | 更新说明仅以纯文本安全渲染（严禁 `v-html`）；离线、404、签名校验失败或非 Tauri 浏览器预览模式均不阻塞启动，手动检查返回友好双语错误并提供外链下载入口。 |

### 4.1 桌面端交互规格（`mengdeck`）
- **菜单栏**：macOS 应用菜单（紧随「关于 MengDeck」）与 Windows/Linux 帮助菜单（位于「关于 MengDeck」上方）新增「检查更新…」 / `Check for Updates…`。
- **关于弹窗（`AboutModal.vue`）**：显示版本号、平台与架构、上次检查时间，以及软件更新状态区（检查更新、纯文本更新说明、下载并重启更新、跳过此版本、下载进度条、打开发行页面）。
- **设置弹窗（`SettingsModal.vue` 通用页）**：新增「版本与自动更新」紧凑分组（当前版本、启动自动检查开关、上次检查时间、立即检查更新、查看 GitHub Releases）。
- **状态栏（`StatusBar.vue`）**：仅当存在未跳过的新版本时显示克制的更新胶囊，点击打开 `AboutModal`。

### 4.2 服务端与团队协作规格（`simmock-server`）
- 本期不涉及服务端代码或接口变更。

### 4.3 CLI 行为规格（发布脚本）
- `node scripts/release.mjs --check [--tag vX.Y.Z]`：不一致或缺失时非零退出并打印差异详情。
- `node scripts/release.mjs --sync-docs [--version X.Y.Z] [--date YYYY-MM-DD]`：幂等刷新 `README.md` 与 `README.en.md` 发布区块。
- `node scripts/release.mjs <patch|minor|major|X.Y.Z> [--dry-run] [--push] [--no-tag] [--no-commit]`：完成递增、文档与日志生成、校验及可选提交/打标/推送。
- `node scripts/generate-updater-manifest.mjs --version <X.Y.Z> --tag <vX.Y.Z> --repo <owner/repo> --assets-dir <dir> --changelog <file> --out-manifest <file> --out-notes <file>`。

---

## 5. 协议、数据契约与三仓职责分工

### 5.1 上游共享内核（`simmock-core`）
- 不涉及改动；继续锁定既有远端 Git `rev`，严禁提交缺失 `source` 字段的 `Cargo.lock`。

### 5.2 桌面端宿主与存储（`mengdeck`）
- **应用配置表 `app_settings`**：新增键 `updater_settings`，仅保存非敏感 JSON（`auto_check_on_startup`、`skipped_version`、`last_checked_at`）。
- **IPC 契约**：`HOST_IPC_COMMANDS` 由 `178` 增至 `182`，新增 `app_get_version_info`、`app_update_settings`、`app_check_for_updates`、`app_install_update`；新增事件 `app:update-progress`。
- **更新密钥**：随机 Ed25519 密钥对在仓库外生成（无密码），仅公钥写入 `src-tauri/tauri.conf.json`，私钥仅通过 stdin 写入 GitHub Secret `TAURI_SIGNING_PRIVATE_KEY` 并在用户主目录 `~/.tauri/mengdeck-updater.key` 以 `0600` 备份。

### 5.3 服务端存储与接口（`simmock-server`）
- 不涉及改动。

---

## 6. 边界条件、异常处理与错误文案

| 场景类别 | 具体边界用例 | 预期系统行为与双语提示规范 |
| :--- | :--- | :--- |
| **网络离线 / 404** | 无网络或尚未发布 `latest.json` | 启动静默检查不弹错误通知；手动检查返回中英双语提示并保留「打开发行页面」外链。 |
| **签名校验失败** | `latest.json` 或安装包被篡改 / 公钥不匹配 | `tauri-plugin-updater` 拒绝安装并抛出校验错误，应用不重启，提示用户前往 GitHub 核对 `SHA256SUMS.txt`。 |
| **更新中关停保护** | 开启系统代理或 Mock 服务时执行更新重启 | `install_pending_update` 先调用 `shutdown_all_services` 恢复系统代理并停用本地监听，再调用 `app.restart()`。 |
| **并发重复触发** | 快速连续点击检查更新或安装 | 宿主 `busy` 原子锁拦截并给出结构化双语繁忙提示。 |
| **构建产物缺失** | 某一平台 CI 未产出 `.sig` 或目标架构文件 | 清单生成脚本容错跳过缺失平台，仅写入真实存在且带签名的平台条目。 |
| **Cargo.lock 漂移** | 根目录 `[patch]` 污染 `Cargo.lock` | 发版与 `Cargo.toml` 变更前脱离 `[patch]` 生成并通过 CI 同款 Python 远端 `source` 校验。 |

---

## 7. 安全、权限与性能约束

- **零 Secret 与零个人信息泄露**：Ed25519 更新密钥随机生成且不含任何邮箱、姓名、路径等个人元数据；私钥绝不打印至终端、绝不写入仓库文件。仅公钥写入 `tauri.conf.json` 与仓库配置。
- **零 `v-html` / 零 JS 沙箱**：更新日志一律纯文本渲染；发布脚本全部使用零依赖原生 Node 22 ESM。
- **权限最小化**：`capabilities/default.json` 不追加高危通用 shell 权限，更新操作仅通过受控的 4 个 Rust `updater` IPC 命令暴露。
- **启动性能**：启动自动检查延迟 `3500ms` 且异步非阻塞，完全不拖慢首屏渲染与个人工作区加载。

---

## 8. 验收标准与测试矩阵（Acceptance Criteria & Test Matrix）

- **风险定档**：`T2`（自动更新、Ed25519 签名、发布流水线与 IPC 契约）。
- **自动化验证清单**：
  - [ ] `mengdeck/src-tauri`：`cargo check --all-targets --locked`、`cargo clippy --all-targets --locked -- -D warnings`、`cargo test --locked --no-fail-fast` 全绿（含 `updater.rs`、`menu.rs` 单测）。
  - [ ] `mengdeck/src-tauri/Cargo.lock`：通过 `ci.yml` 同款 Python 远端 `source` 校验脚本。
  - [ ] `mengdeck/frontend`：`vue-tsc --noEmit`、`npm test`（42 个脚本，含新增 `updater-store.test.mts`、更新的 `host-client.test.mts` 与 `app-menu-bar.test.mts`、及 `workbench-hygiene.test.mts`）、`npm run build` 全绿。
  - [ ] `mengdeck/scripts`：`node --test scripts/release-tools.test.mjs` 与 `node scripts/release.mjs --check --tag v1.0.0` 全绿。
  - [ ] YAML 语法检查通过（`.github/**/*.yml`）。
  - [ ] 安全审计确认仓库内无私钥、无 `.key`、无个人证书信息泄露。

---

## 9. 依赖、风险与拓扑交付计划

- **交付顺序**：
  1. 脱离根目录 `[patch]` 刷新 `Cargo.lock` 并提交前置修复（Commit 1）。
  2. 生成匿名 Ed25519 密钥对并将私钥写入 GitHub Secret `TAURI_SIGNING_PRIVATE_KEY`。
  3. 落地 Rust 自动更新模块、菜单、IPC、前端 Store/UI、中英文文案及单测。
  4. 落地 `scripts/release.mjs`、`scripts/generate-updater-manifest.mjs`、`CHANGELOG.md`、`.github/release.yml`、工作流升级与中英文 README / 用户手册。
  5. 执行全量验证门禁与安全审计，提交 Commit 2 并推送 `main`。
  6. 删除旧草稿 `SimMock Desktop v1.0.0`，创建并推送 `v1.0.0` 正式 tag，确认 GitHub Actions 正常触发。
- **已知风险与缓解措施**：
  - macOS 安装包当前未配置 Apple `Developer ID` 公证证书，首次打开可能提示未识别开发者；已在 README、Release Notes 与用户手册清晰说明右键打开/移除隔离属性步骤，同时在 CI 预留签名与公证 Secrets。
  - Tauri `windows` / `linux` / `macos` `createUpdaterArtifacts` 依赖私钥存在；未配置私钥的 Fork 构建不会强制开启，避免第三方贡献构建失败。
