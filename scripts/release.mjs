#!/usr/bin/env node
/**
 * MengDeck 统一版本控制与 CHANGELOG 生成工具（零外部依赖，Node 22+）。
 *
 * 约定：
 * - 版本号只维护在清单文件与 CHANGELOG.md 中；README 保持极简且使用无版本号 `releases/latest/download/...` 永久链接。
 *
 * 用法：
 *   node scripts/release.mjs --check [--tag vX.Y.Z]
 *   node scripts/release.mjs <patch|minor|major|X.Y.Z> [--dry-run] [--push] [--no-tag] [--no-commit]
 */

import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/

export function parseSemver(raw) {
  const clean = String(raw ?? '').trim().replace(/^v/, '')
  const m = SEMVER_RE.exec(clean)
  if (!m) {
    throw new Error(`非法 SemVer 版本号: "${raw}"`)
  }
  return {
    raw: clean,
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ?? null,
  }
}

export function bumpVersion(current, target) {
  const cur = parseSemver(current)
  if (target === 'patch') {
    return `${cur.major}.${cur.minor}.${cur.patch + 1}`
  }
  if (target === 'minor') {
    return `${cur.major}.${cur.minor + 1}.0`
  }
  if (target === 'major') {
    return `${cur.major + 1}.0.0`
  }
  return parseSemver(target).raw
}

export function updateCargoTomlVersion(content, nextVersion) {
  const pkgIdx = content.indexOf('[package]')
  if (pkgIdx < 0) throw new Error('src-tauri/Cargo.toml 缺少 [package] 段')
  const nextSectionIdx = content.indexOf('\n[', pkgIdx + '[package]'.length)
  const endIdx = nextSectionIdx < 0 ? content.length : nextSectionIdx
  const head = content.slice(0, pkgIdx)
  const pkgSection = content.slice(pkgIdx, endIdx)
  const tail = content.slice(endIdx)
  if (!/^version\s*=\s*"[^"]+"/m.test(pkgSection)) {
    throw new Error('src-tauri/Cargo.toml [package] 段缺少 version 字段')
  }
  return head + pkgSection.replace(/^version\s*=\s*"[^"]+"/m, `version = "${nextVersion}"`) + tail
}

export function readCargoTomlVersion(content) {
  const pkgIdx = content.indexOf('[package]')
  if (pkgIdx < 0) return null
  const nextSectionIdx = content.indexOf('\n[', pkgIdx + '[package]'.length)
  const pkgSection = content.slice(pkgIdx, nextSectionIdx < 0 ? content.length : nextSectionIdx)
  const m = /^version\s*=\s*"([^"]+)"/m.exec(pkgSection)
  return m ? m[1] : null
}

/**
 * 仅更新 Cargo.lock 中 `name = "mengdeck"` 的 version 字段，绝不触碰 `simmock-*` 的 source 字段。
 */
export function updateCargoLockMengdeckVersion(content, nextVersion) {
  const blocks = content.split(/(?=^\[\[package\]\])/m)
  let updated = false
  const out = blocks.map((block) => {
    if (/^name\s*=\s*"mengdeck"\s*$/m.test(block)) {
      if (!/^version\s*=\s*"[^"]+"/m.test(block)) {
        throw new Error('Cargo.lock 中的 mengdeck 包缺少 version 字段')
      }
      updated = true
      return block.replace(/^version\s*=\s*"[^"]+"/m, `version = "${nextVersion}"`)
    }
    return block
  })
  if (!updated) {
    throw new Error('Cargo.lock 中未找到 name = "mengdeck" 的包记录')
  }
  return out.join('')
}

export function readCargoLockMengdeckVersion(content) {
  const blocks = content.split(/(?=^\[\[package\]\])/m)
  for (const block of blocks) {
    if (/^name\s*=\s*"mengdeck"\s*$/m.test(block)) {
      const m = /^version\s*=\s*"([^"]+)"/m.exec(block)
      return m ? m[1] : null
    }
  }
  return null
}

export function updatePackageLockVersion(content, nextVersion) {
  const data = JSON.parse(content)
  data.version = nextVersion
  if (data.packages && typeof data.packages === 'object' && data.packages['']) {
    data.packages[''].version = nextVersion
  }
  return `${JSON.stringify(data, null, 2)}\n`
}

export function hasChangelogSection(changelog, version) {
  const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  return new RegExp(`^##\\s+\\[${escaped}\\]`, 'm').test(changelog)
}

export function extractChangelogSection(changelog, version) {
  const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const re = new RegExp(`^##\\s+\\[${escaped}\\][^\\n]*\\n([\\s\\S]*?)(?=^##\\s+\\[|(?![\\s\\S]))`, 'm')
  const m = re.exec(changelog)
  return m ? m[1].trim() : ''
}

export function groupCommitsForChangelog(commits) {
  const groups = {
    feat: [],
    fix: [],
    perf: [],
    security: [],
    docs: [],
    other: [],
  }
  for (const raw of commits) {
    const line = raw.trim()
    if (!line || line.includes('[skip ci]') || /^chore\(release\):/i.test(line)) continue
    const m = /^(feat|fix|perf|sec|security|docs|refactor|chore|test|ci)(?:\(([^)]+)\))?(!)?:\s*(.+)$/i.exec(line)
    if (!m) {
      groups.other.push(line)
      continue
    }
    const kind = m[1].toLowerCase()
    const scope = m[2] ? `**${m[2]}**: ` : ''
    const breaking = m[3] ? '[BREAKING] ' : ''
    const entry = `${breaking}${scope}${m[4].trim()}`
    if (kind === 'feat') groups.feat.push(entry)
    else if (kind === 'fix') groups.fix.push(entry)
    else if (kind === 'perf') groups.perf.push(entry)
    else if (kind === 'sec' || kind === 'security') groups.security.push(entry)
    else if (kind === 'docs') groups.docs.push(entry)
    else groups.other.push(`${kind}${m[2] ? `(${m[2]})` : ''}: ${m[4].trim()}`)
  }

  const sections = []
  const push = (title, items) => {
    if (items.length > 0) {
      sections.push(`### ${title}\n\n${items.map((item) => `- ${item}`).join('\n')}`)
    }
  }
  push('新增功能 / Features', groups.feat)
  push('问题修复 / Bug Fixes', groups.fix)
  push('安全加固 / Security', groups.security)
  push('性能优化 / Performance', groups.perf)
  push('文档更新 / Documentation', groups.docs)
  push('其他维护 / Maintenance', groups.other)
  return sections.length > 0 ? sections.join('\n\n') : '### 其他维护 / Maintenance\n\n- 常规版本维护与依赖更新。'
}

export function prependChangelogSection(changelog, version, date, body) {
  if (hasChangelogSection(changelog, version)) {
    return changelog
  }
  const section = `## [${version}] - ${date}\n\n${body.trim()}\n`
  const firstHeaderIdx = changelog.search(/^##\s+\[/m)
  if (firstHeaderIdx >= 0) {
    return `${changelog.slice(0, firstHeaderIdx)}${section}\n${changelog.slice(firstHeaderIdx)}`
  }
  return `${changelog.trimEnd()}\n\n${section}`
}

function todayIsoDate() {
  return new Date().toISOString().slice(0, 10)
}

function collectCommitsSinceLastTag(rootDir) {
  let lastTag = ''
  try {
    lastTag = execFileSync('git', ['describe', '--tags', '--abbrev=0', '--match', 'v*'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim()
  } catch {
    lastTag = ''
  }
  const range = lastTag ? `${lastTag}..HEAD` : 'HEAD'
  try {
    const out = execFileSync('git', ['log', range, '--pretty=format:%s', '--no-merges'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    return out.split('\n').filter(Boolean)
  } catch {
    return []
  }
}

export function checkConsistency(rootDir, expectedTag = null) {
  const tauriConfPath = path.join(rootDir, 'src-tauri/tauri.conf.json')
  const cargoTomlPath = path.join(rootDir, 'src-tauri/Cargo.toml')
  const cargoLockPath = path.join(rootDir, 'src-tauri/Cargo.lock')
  const pkgJsonPath = path.join(rootDir, 'frontend/package.json')
  const pkgLockPath = path.join(rootDir, 'frontend/package-lock.json')
  const changelogPath = path.join(rootDir, 'CHANGELOG.md')

  const versions = {
    'src-tauri/tauri.conf.json': String(JSON.parse(readFileSync(tauriConfPath, 'utf8')).version ?? ''),
    'src-tauri/Cargo.toml': readCargoTomlVersion(readFileSync(cargoTomlPath, 'utf8')) ?? '',
    'src-tauri/Cargo.lock': readCargoLockMengdeckVersion(readFileSync(cargoLockPath, 'utf8')) ?? '',
    'frontend/package.json': String(JSON.parse(readFileSync(pkgJsonPath, 'utf8')).version ?? ''),
    'frontend/package-lock.json': String(JSON.parse(readFileSync(pkgLockPath, 'utf8')).version ?? ''),
  }

  const baseVersion = versions['src-tauri/tauri.conf.json']
  const errors = []
  try {
    parseSemver(baseVersion)
  } catch (err) {
    errors.push(err.message)
  }

  for (const [file, ver] of Object.entries(versions)) {
    if (ver !== baseVersion) {
      errors.push(`${file} 版本为 "${ver}"，与 src-tauri/tauri.conf.json ("${baseVersion}") 不一致`)
    }
  }

  if (expectedTag) {
    const cleanTag = expectedTag.trim().replace(/^v/, '')
    if (cleanTag !== baseVersion) {
      errors.push(`发布标签 "${expectedTag}" 与清单版本 "${baseVersion}" 不一致`)
    }
  }

  if (!existsSync(changelogPath)) {
    errors.push('缺少 CHANGELOG.md')
  } else {
    const changelog = readFileSync(changelogPath, 'utf8')
    if (!hasChangelogSection(changelog, baseVersion)) {
      errors.push(`CHANGELOG.md 缺少 [${baseVersion}] 章节`)
    }
  }

  return { ok: errors.length === 0, version: baseVersion, versions, errors }
}

function parseArgs(argv) {
  const opts = {
    check: false,
    dryRun: false,
    push: false,
    noTag: false,
    noCommit: false,
    tag: null,
    date: null,
    target: null,
  }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--check') opts.check = true
    else if (arg === '--dry-run') opts.dryRun = true
    else if (arg === '--push') opts.push = true
    else if (arg === '--no-tag') opts.noTag = true
    else if (arg === '--no-commit') opts.noCommit = true
    else if (arg === '--tag') opts.tag = argv[++i] ?? ''
    else if (arg === '--date') opts.date = argv[++i] ?? ''
    else if (!arg.startsWith('-') && !opts.target) opts.target = arg
    else throw new Error(`未知参数: ${arg}`)
  }
  return opts
}

function main() {
  const scriptDir = path.dirname(fileURLToPath(import.meta.url))
  const rootDir = path.resolve(scriptDir, '..')
  const opts = parseArgs(process.argv.slice(2))

  if (opts.check) {
    const res = checkConsistency(rootDir, opts.tag)
    if (!res.ok) {
      console.error('版本一致性校验失败：')
      for (const e of res.errors) console.error(`  - ${e}`)
      process.exit(1)
    }
    console.log(`OK: 所有清单与 CHANGELOG 均已锁定至 ${res.version}`)
    return
  }

  if (!opts.target) {
    console.error('请提供 --check 或目标版本（patch | minor | major | X.Y.Z）')
    process.exit(1)
  }

  if (!opts.dryRun) {
    const dirty = execFileSync('git', ['status', '--porcelain'], { cwd: rootDir, encoding: 'utf8' }).trim()
    if (dirty) {
      console.error('工作区存在未提交改动，请先提交或使用 --dry-run 预览：\n' + dirty)
      process.exit(1)
    }
  }

  const tauriConfPath = path.join(rootDir, 'src-tauri/tauri.conf.json')
  const cargoTomlPath = path.join(rootDir, 'src-tauri/Cargo.toml')
  const cargoLockPath = path.join(rootDir, 'src-tauri/Cargo.lock')
  const pkgJsonPath = path.join(rootDir, 'frontend/package.json')
  const pkgLockPath = path.join(rootDir, 'frontend/package-lock.json')
  const changelogPath = path.join(rootDir, 'CHANGELOG.md')

  const tauriConf = JSON.parse(readFileSync(tauriConfPath, 'utf8'))
  const nextVersion = bumpVersion(tauriConf.version, opts.target)
  const date = opts.date || todayIsoDate()
  const commits = collectCommitsSinceLastTag(rootDir)
  const changelogBody = groupCommitsForChangelog(commits)

  if (opts.dryRun) {
    console.log(`[dry-run] 当前版本: ${tauriConf.version} -> 目标版本: ${nextVersion} (${date})`)
    console.log(`[dry-run] 将生成 CHANGELOG.md 章节 (${commits.length} 条提交):\n`)
    console.log(`## [${nextVersion}] - ${date}\n\n${changelogBody}`)
    return
  }

  tauriConf.version = nextVersion
  writeFileSync(tauriConfPath, `${JSON.stringify(tauriConf, null, 2)}\n`, 'utf8')
  writeFileSync(cargoTomlPath, updateCargoTomlVersion(readFileSync(cargoTomlPath, 'utf8'), nextVersion), 'utf8')
  writeFileSync(cargoLockPath, updateCargoLockMengdeckVersion(readFileSync(cargoLockPath, 'utf8'), nextVersion), 'utf8')

  const pkgJson = JSON.parse(readFileSync(pkgJsonPath, 'utf8'))
  pkgJson.version = nextVersion
  writeFileSync(pkgJsonPath, `${JSON.stringify(pkgJson, null, 2)}\n`, 'utf8')
  writeFileSync(pkgLockPath, updatePackageLockVersion(readFileSync(pkgLockPath, 'utf8'), nextVersion), 'utf8')

  const curChangelog = existsSync(changelogPath) ? readFileSync(changelogPath, 'utf8') : '# Changelog\n'
  writeFileSync(changelogPath, prependChangelogSection(curChangelog, nextVersion, date, changelogBody), 'utf8')

  const check = checkConsistency(rootDir, `v${nextVersion}`)
  if (!check.ok) {
    console.error('写入后校验失败：')
    for (const e of check.errors) console.error(`  - ${e}`)
    process.exit(1)
  }

  const tag = `v${nextVersion}`
  if (!opts.noCommit) {
    execFileSync(
      'git',
      [
        'add',
        'src-tauri/tauri.conf.json',
        'src-tauri/Cargo.toml',
        'src-tauri/Cargo.lock',
        'frontend/package.json',
        'frontend/package-lock.json',
        'CHANGELOG.md',
      ],
      { cwd: rootDir, stdio: 'inherit' },
    )
    execFileSync('git', ['commit', '-m', `chore(release): release ${tag}`], { cwd: rootDir, stdio: 'inherit' })
    if (!opts.noTag) {
      execFileSync('git', ['tag', '-a', tag, '-m', `Release MengDeck ${tag}`], { cwd: rootDir, stdio: 'inherit' })
    }
    if (opts.push) {
      execFileSync('git', ['push', 'origin', 'HEAD'], { cwd: rootDir, stdio: 'inherit' })
      if (!opts.noTag) {
        execFileSync('git', ['push', 'origin', tag], { cwd: rootDir, stdio: 'inherit' })
      }
    }
  }

  console.log(`OK: 已完成 ${tag} 版本同步${opts.noCommit ? '（未提交）' : ''}`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main()
}
