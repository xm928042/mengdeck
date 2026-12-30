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
  const files = existsSync(assetsDir)
    ? readdirSync(assetsDir).filter((f) => !f.endsWith('.sig') && f !== 'SHA256SUMS.txt' && f !== 'latest.json').sort()
    : []

  const lines = [`# MengDeck ${cleanTag}`, '']
  const body = String(notesBody ?? '').trim()
  if (body) {
    lines.push(body, '')
  } else {
    lines.push(`发布版本 \`${cleanTag}\`。`, '')
  }

  if (prevTag) {
    lines.push(`**Full Changelog**: https://github.com/${repo}/compare/${prevTag}...${cleanTag}`, '')
  }

  lines.push('## 下载与安装包 / Downloads', '')
  if (files.length > 0) {
    for (const file of files) {
      lines.push(`- [\`${file}\`](${baseUrl}/${encodeURIComponent(file)})`)
    }
  } else {
    lines.push('- （未检测到可列出的安装包资产）')
  }
  lines.push('')

  lines.push('## 校验与自动更新 / Verification & Auto-Update', '')
  lines.push(`- 文件完整性校验：[\`SHA256SUMS.txt\`](${baseUrl}/SHA256SUMS.txt)`)
  if (hasManifest) {
    lines.push(`- Ed25519 签名更新清单：[\`latest.json\`](${baseUrl}/latest.json)（已安装旧版本可通过应用内「关于 MengDeck → 检查更新」或菜单栏「检查更新…」自动升级）`)
  }
  lines.push('- **macOS 首次打开提示**：若安装包尚未经 Apple 公证导致系统拦截，请右键应用图标选择「打开」，或在终端执行 `xattr -dr com.apple.quarantine /Applications/MengDeck.app`。')
  lines.push('- **Windows SmartScreen 提示**：若提示未识别发布者，请点击「更多信息」→「仍要运行」。')
  lines.push('')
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
