#!/usr/bin/env node
/**
 * 扫描无版本号命名的多平台签名打包产物，直接基于 Git 提交历史生成
 * Tauri Updater 标准 `latest.json` 与 GitHub Release `release-notes.md`（零 CHANGELOG.md 依赖）。
 */

import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

import {
  collectCommitsForRelease,
  groupCommitsForReleaseNotes,
  parseSemver,
} from './release.mjs'

const PLATFORM_MATCHERS = [
  { key: 'darwin-aarch64', match: (name) => /^MengDeck-macos-arm64\.app\.tar\.gz$/i.test(name) },
  { key: 'darwin-x86_64', match: (name) => /^MengDeck-macos-x64\.app\.tar\.gz$/i.test(name) },
  { key: 'windows-x86_64', match: (name) => /^MengDeck-windows-x64-setup\.exe$/i.test(name) },
  { key: 'windows-aarch64', match: (name) => /^MengDeck-windows-arm64-setup\.exe$/i.test(name) },
  { key: 'linux-x86_64', match: (name) => /^MengDeck-linux-x64\.AppImage$/i.test(name) },
]

const INSTALLER_LABELS = [
  { match: (name) => /^MengDeck-macos-arm64\.dmg$/i.test(name), zh: 'macOS Apple Silicon（M1 / M2 / M3 / M4）', en: 'macOS Apple Silicon (M1 / M2 / M3 / M4)' },
  { match: (name) => /^MengDeck-macos-x64\.dmg$/i.test(name), zh: 'macOS Intel 芯片', en: 'macOS Intel' },
  { match: (name) => /^MengDeck-windows-x64-setup\.exe$/i.test(name), zh: 'Windows x64 安装版（支持应用内自动更新）', en: 'Windows x64 installer (supports in-app auto-update)' },
  { match: (name) => /^MengDeck-windows-arm64-setup\.exe$/i.test(name), zh: 'Windows ARM64 安装版（支持应用内自动更新）', en: 'Windows ARM64 installer (supports in-app auto-update)' },
  { match: (name) => /^MengDeck-linux-x64\.AppImage$/i.test(name), zh: 'Linux x64 AppImage（支持应用内自动更新）', en: 'Linux x64 AppImage (supports in-app auto-update)' },
  { match: (name) => /^MengDeck-linux-x64\.deb$/i.test(name), zh: 'Linux x64 DEB（Debian / Ubuntu）', en: 'Linux x64 DEB (Debian / Ubuntu)' },
]

export function buildUpdaterManifest({ version, tag, repo, assetsDir, notes = '', pubDate = null }) {
  const cleanVersion = parseSemver(version).raw
  const cleanTag = tag || `v${cleanVersion}`
  const files = existsSync(assetsDir) ? readdirSync(assetsDir) : []
  const platforms = {}

  for (const matcher of PLATFORM_MATCHERS) {
    const assetName = files.find((file) => !file.endsWith('.sig') && matcher.match(file))
    if (!assetName) continue
    const sigName = `${assetName}.sig`
    const sigPath = path.join(assetsDir, sigName)
    if (!existsSync(sigPath)) continue
    const signature = readFileSync(sigPath, 'utf8').trim()
    if (!signature) continue
    platforms[matcher.key] = {
      signature,
      url: `https://github.com/${repo}/releases/download/${cleanTag}/${encodeURIComponent(assetName)}`,
    }
  }

  return {
    version: cleanVersion,
    notes: String(notes ?? '').trim(),
    pub_date: pubDate || new Date().toISOString(),
    platforms,
  }
}

export function buildReleaseNotes({ version, tag, repo, assetsDir, notesBody = '', prevTag = null, hasManifest = false }) {
  const cleanVersion = parseSemver(version).raw
  const cleanTag = tag || `v${cleanVersion}`
  const baseUrl = `https://github.com/${repo}/releases/download/${cleanTag}`
  const allFiles = existsSync(assetsDir) ? readdirSync(assetsDir) : []
  const userInstallers = allFiles
    .filter(
      (f) =>
        !f.endsWith('.sig') &&
        !f.endsWith('.app.tar.gz') &&
        f !== 'SHA256SUMS.txt' &&
        f !== 'latest.json',
    )
    .sort()

  const labelFor = (file, lang) => {
    const found = INSTALLER_LABELS.find((item) => item.match(file))
    return found ? found[lang] : ''
  }

  const lines = [`# MengDeck ${cleanTag}`, '']
  const body = String(notesBody ?? '').trim()
  if (body) {
    lines.push(body, '')
  } else {
    lines.push(`发布版本 \`${cleanTag}\`。`, '')
  }

  if (prevTag) {
    lines.push(`**完整变更对比**：https://github.com/${repo}/compare/${prevTag}...${cleanTag}`, '')
  }

  lines.push('## 下载安装包', '')
  if (userInstallers.length > 0) {
    for (const file of userInstallers) {
      const desc = labelFor(file, 'zh')
      lines.push(
        desc
          ? `- ${desc}：[\`${file}\`](${baseUrl}/${encodeURIComponent(file)})`
          : `- [\`${file}\`](${baseUrl}/${encodeURIComponent(file)})`,
      )
    }
  } else {
    lines.push('- （未检测到可列出的安装包资产）')
  }
  lines.push('')

  lines.push('## 首次启动与自动更新', '')
  lines.push(`- 完整性校验：[\`SHA256SUMS.txt\`](${baseUrl}/SHA256SUMS.txt)`)
  if (hasManifest) {
    lines.push(`- 应用内自动更新：已嵌入 Ed25519 签名的 [\`latest.json\`](${baseUrl}/latest.json)（已安装旧版本可在菜单栏「检查更新…」或「关于 MengDeck」中一键升级）`)
  }
  lines.push('- **macOS 首次打开**：若系统提示未识别开发者，请右键 `MengDeck.app` 选择「打开」，或在终端执行 `xattr -dr com.apple.quarantine /Applications/MengDeck.app`。')
  lines.push('- **Windows SmartScreen 提示**：点击「更多信息」→「仍要运行」。')
  lines.push('')

  lines.push('<details>', '<summary>English Release Notes</summary>', '')
  lines.push('### Downloads', '')
  if (userInstallers.length > 0) {
    for (const file of userInstallers) {
      const desc = labelFor(file, 'en')
      lines.push(
        desc
          ? `- ${desc}: [\`${file}\`](${baseUrl}/${encodeURIComponent(file)})`
          : `- [\`${file}\`](${baseUrl}/${encodeURIComponent(file)})`,
      )
    }
  } else {
    lines.push('- (No installer assets found)')
  }
  lines.push('')
  lines.push('### Verification & First Launch', '')
  lines.push(`- Checksums: [\`SHA256SUMS.txt\`](${baseUrl}/SHA256SUMS.txt)`)
  if (hasManifest) {
    lines.push(`- In-app auto-update manifest (Ed25519 signed): [\`latest.json\`](${baseUrl}/latest.json)`)
  }
  lines.push('- **macOS**: If blocked as unnotarized, right-click `MengDeck.app` → **Open**, or run `xattr -dr com.apple.quarantine /Applications/MengDeck.app`.')
  lines.push('- **Windows**: Click **More info** → **Run anyway** if SmartScreen prompts.')
  if (prevTag) {
    lines.push(`- **Full Changelog**: https://github.com/${repo}/compare/${prevTag}...${cleanTag}`)
  }
  lines.push('', '</details>', '')
  return lines.join('\n')
}

function parseArgs(argv) {
  const opts = {
    version: '',
    tag: '',
    repo: 'xm928042/mengdeck',
    repoDir: process.cwd(),
    assetsDir: 'release-assets',
    notes: '',
    outManifest: 'release-assets/latest.json',
    outNotes: 'release-notes.md',
  }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--version') opts.version = argv[++i] ?? ''
    else if (arg === '--tag') opts.tag = argv[++i] ?? ''
    else if (arg === '--repo') opts.repo = argv[++i] ?? ''
    else if (arg === '--repo-dir') opts.repoDir = argv[++i] ?? process.cwd()
    else if (arg === '--assets-dir') opts.assetsDir = argv[++i] ?? ''
    else if (arg === '--notes') opts.notes = argv[++i] ?? ''
    else if (arg === '--out-manifest') opts.outManifest = argv[++i] ?? ''
    else if (arg === '--out-notes') opts.outNotes = argv[++i] ?? ''
    else throw new Error(`未知参数: ${arg}`)
  }
  return opts
}

function main() {
  const opts = parseArgs(process.argv.slice(2))
  if (!opts.version) {
    throw new Error('缺少 --version 参数')
  }
  const cleanVersion = parseSemver(opts.version).raw
  const tag = opts.tag || `v${cleanVersion}`

  let prevTag = null
  let notesBody = opts.notes.trim()
  if (!notesBody) {
    const collected = collectCommitsForRelease(opts.repoDir, tag)
    prevTag = collected.prevTag
    notesBody = groupCommitsForReleaseNotes(collected.commits)
  }

  const manifest = buildUpdaterManifest({
    version: cleanVersion,
    tag,
    repo: opts.repo,
    assetsDir: opts.assetsDir,
    notes: notesBody,
  })
  const platformCount = Object.keys(manifest.platforms).length
  if (platformCount > 0) {
    writeFileSync(opts.outManifest, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')
    console.log(`OK: 已生成 ${opts.outManifest}（覆盖 ${platformCount} 个签名平台: ${Object.keys(manifest.platforms).join(', ')}）`)
  } else {
    console.log('WARN: 未检测到带 .sig 签名的更新包，跳过生成 latest.json')
  }

  const releaseNotes = buildReleaseNotes({
    version: cleanVersion,
    tag,
    repo: opts.repo,
    assetsDir: opts.assetsDir,
    notesBody,
    prevTag,
    hasManifest: platformCount > 0,
  })
  writeFileSync(opts.outNotes, releaseNotes, 'utf8')
  console.log(`OK: 已生成 ${opts.outNotes}`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main()
}
