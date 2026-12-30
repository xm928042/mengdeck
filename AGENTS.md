# MengDeck — Agent Guide

> 默认使用简体中文回复。跨仓总纲见上级工作区 [AGENTS.md](../AGENTS.md)。

## 版本控制与发布流程（推送 / 打包发布必遵）

1. **极简 README 与无版本号产物铁律**：
   - `README.md` 与 `README.en.md` 仅展示产品定位、永久无版本号下载直链（`releases/latest/download/MengDeck-*`）、架构与开发命令；**严禁**在 README 中写死版本号、发布日期、更新日志或发布运维长文。
   - **全部更新日志统一写入 `CHANGELOG.md`**，由流水线自动发布至 GitHub Releases 说明页。
   - **安装包与更新包命名一律不带版本号**：
     - macOS：`MengDeck-macos-arm64.dmg` / `MengDeck-macos-x64.dmg` / `MengDeck-macos-{arm64,x64}.app.tar.gz`（+ `.sig`）
     - Windows：`MengDeck-windows-{x64,arm64}-setup.exe`（+ `.sig`）/ `.msi` / `-portable.zip`
     - Linux：`MengDeck-linux-x64.AppImage`（+ `.sig`）/ `.deb` / `.rpm`
2. **版本清单真源（严禁手工只改单个文件）**：
   - 使用零依赖脚本统一维护 `src-tauri/tauri.conf.json`、`src-tauri/Cargo.toml`、`src-tauri/Cargo.lock`（仅 `mengdeck` 包）、`frontend/package.json`、`frontend/package-lock.json` 与 `CHANGELOG.md`：
     ```bash
     node scripts/release.mjs --check                # 校验一致性
     node scripts/release.mjs patch --dry-run        # 预览变更日志与新版本
     node scripts/release.mjs patch --push           # 同步清单 + 生成 CHANGELOG + 提交 + 打 tag + 推送
     ```
3. **`Cargo.lock` 远端锁定红线**：
   - 上级工作区根目录 `.cargo/config.toml` 若启用了 `[patch]`，提交或发版前必须脱离 `[patch]` 刷新并验证 `src-tauri/Cargo.lock` 中 5 个 `simmock-*` 包全部保留 `source = "git+https://github.com/xm928042/simmock-core.git?rev=..."`。
4. **GitHub Actions 与签名安全护栏**：
   - macOS runner 统一使用 `macos-latest`（勿使用已退役的 `macos-14`）。
   - 执行 `tauri build` 前必须 `unset` / 移除所有为空字符串的可选密钥变量（`APPLE_*`、`TAURI_SIGNING_PRIVATE_KEY*`），避免 Tauri 误触发 PKCS#12 签名报错。
   - 更新密钥 `TAURI_SIGNING_PRIVATE_KEY` 仅存 GitHub Secret 与本机 `0600` 备份，严禁入库或打印到日志；仓库内严禁出现个人邮箱或 Apple 证书文件。
5. **本地验证门禁**：
   ```bash
   cd frontend && npm run typecheck && npm test && npm run build
   cd ../src-tauri && cargo check --all-targets --locked && cargo clippy --all-targets --locked -- -D warnings && cargo test --locked --no-fail-fast
   cd .. && node scripts/release.mjs --check && node --test scripts/release-tools.test.mjs
   ```
   > 涉及 `#[cfg(target_os = "macos")]` 的常量或辅助函数必须加对应 `#[cfg(...)]` 条件，避免 Linux CI Clippy `-D dead_code` 失败。
