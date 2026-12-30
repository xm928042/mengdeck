import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'

import {
  buildReleaseMetaBlock,
  bumpVersion,
  checkConsistency,
  extractChangelogSection,
  groupCommitsForChangelog,
  parseSemver,
  prependChangelogSection,
  readCargoLockMengdeckVersion,
  readReleaseMetaVersion,
  replaceReleaseMetaBlock,
  updateCargoLockMengdeckVersion,
  updateCargoTomlVersion,
  updatePackageLockVersion,
} from './release.mjs'
import { buildReleaseNotes, buildUpdaterManifest } from './generate-updater-manifest.mjs'

test('parseSemver and bumpVersion handle patch, minor, major, and prerelease', () => {
  assert.deepEqual(parseSemver('v1.2.3-beta.1'), {
    raw: '1.2.3-beta.1',
    major: 1,
    minor: 2,
    patch: 3,
    prerelease: 'beta.1',
  })
  assert.equal(bumpVersion('1.0.0', 'patch'), '1.0.1')
  assert.equal(bumpVersion('1.2.3', 'minor'), '1.3.0')
  assert.equal(bumpVersion('1.2.3', 'major'), '2.0.0')
  assert.equal(bumpVersion('1.0.0', 'v2.0.0-rc.1'), '2.0.0-rc.1')
  assert.throws(() => parseSemver('invalid'))
})

test('updateCargoTomlVersion and updateCargoLockMengdeckVersion only mutate mengdeck version', () => {
  const cargoToml = `[package]\nname = "mengdeck"\nversion = "1.0.0"\n\n[dependencies]\nserde = "1"\n`
  const nextToml = updateCargoTomlVersion(cargoToml, '1.1.0')
  assert.ok(nextToml.includes('version = "1.1.0"'))
  assert.ok(nextToml.includes('serde = "1"'))

  const cargoLock = `[[package]]\nname = "simmock-core"\nversion = "0.1.0"\nsource = "git+https://github.com/xm928042/simmock-core.git?rev=abc#abc"\n\n[[package]]\nname = "mengdeck"\nversion = "1.0.0"\n`
  const nextLock = updateCargoLockMengdeckVersion(cargoLock, '1.1.0')
  assert.equal(readCargoLockMengdeckVersion(nextLock), '1.1.0')
  assert.ok(nextLock.includes('source = "git+https://github.com/xm928042/simmock-core.git?rev=abc#abc"'))
  assert.ok(nextLock.includes('version = "0.1.0"'))

  const pkgLock = updatePackageLockVersion(
    JSON.stringify({ name: 'mengdeck-frontend', version: '1.0.0', packages: { '': { version: '1.0.0' } } }),
    '1.1.0',
  )
  assert.equal(JSON.parse(pkgLock).version, '1.1.0')
  assert.equal(JSON.parse(pkgLock).packages[''].version, '1.1.0')
})

test('CHANGELOG grouping, prepending, extraction, and README block sync are idempotent', () => {
  const grouped = groupCommitsForChangelog([
    'feat(updater): add signed auto-update',
    'fix(capture): prevent replay deadlock',
    'chore(release): release v1.0.0',
    'docs(readme): sync download links [skip ci]',
  ])
  assert.ok(grouped.includes('新增功能 / Features'))
  assert.ok(grouped.includes('问题修复 / Bug Fixes'))
  assert.equal(grouped.includes('chore(release)'), false)
  assert.equal(grouped.includes('[skip ci]'), false)

  const base = '# Changelog\n\n## [1.0.0] - 2026-12-30\n\nInitial release.\n'
  const updated = prependChangelogSection(base, '1.1.0', '2026-12-31', grouped)
  assert.equal(prependChangelogSection(updated, '1.1.0', '2026-12-31', grouped), updated)
  assert.ok(extractChangelogSection(updated, '1.1.0').includes('add signed auto-update'))
  assert.equal(extractChangelogSection(updated, '1.0.0'), 'Initial release.')

  const readme = 'Header\n<!-- RELEASE_META:START -->\nold\n<!-- RELEASE_META:END -->\nFooter\n'
  const block = buildReleaseMetaBlock({ version: '1.1.0', date: '2026-12-31', locale: 'zh' })
  const synced = replaceReleaseMetaBlock(readme, block)
  assert.equal(readReleaseMetaVersion(synced), '1.1.0')
  assert.equal(replaceReleaseMetaBlock(synced, block), synced)
})

test('checkConsistency catches drift and passes when aligned', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'mengdeck-release-check-'))
  try {
    const tauriDir = path.join(dir, 'src-tauri')
    const feDir = path.join(dir, 'frontend')
    mkdirSync(tauriDir, { recursive: true })
    mkdirSync(feDir, { recursive: true })
    writeFileSync(path.join(dir, 'CHANGELOG.md'), '# Changelog\n\n## [1.0.0] - 2026-12-30\n\nInit.\n')
    writeFileSync(path.join(dir, 'README.md'), replaceReleaseMetaBlock('<!-- RELEASE_META:START --><!-- RELEASE_META:END -->', buildReleaseMetaBlock({ version: '1.0.0', date: '2026-12-30', locale: 'zh' })))
    writeFileSync(path.join(dir, 'README.en.md'), replaceReleaseMetaBlock('<!-- RELEASE_META:START --><!-- RELEASE_META:END -->', buildReleaseMetaBlock({ version: '1.0.0', date: '2026-12-30', locale: 'en' })))
    writeFileSync(path.join(tauriDir, 'tauri.conf.json'), JSON.stringify({ version: '1.0.0' }))
    writeFileSync(path.join(tauriDir, 'Cargo.toml'), '[package]\nname = "mengdeck"\nversion = "1.0.0"\n')
    writeFileSync(path.join(tauriDir, 'Cargo.lock'), '[[package]]\nname = "mengdeck"\nversion = "1.0.0"\n')
    writeFileSync(path.join(feDir, 'package.json'), JSON.stringify({ version: '1.0.0' }))
    writeFileSync(path.join(feDir, 'package-lock.json'), JSON.stringify({ version: '1.0.0' }))

    assert.equal(checkConsistency(dir, 'v1.0.0').ok, true)
    assert.equal(checkConsistency(dir, 'v1.0.1').ok, false)

    writeFileSync(path.join(feDir, 'package.json'), JSON.stringify({ version: '1.0.1' }))
    const drifted = checkConsistency(dir)
    assert.equal(drifted.ok, false)
    assert.ok(drifted.errors.some((e) => e.includes('frontend/package.json')))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('buildUpdaterManifest generates multi-platform entries and tolerates missing platforms', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'mengdeck-manifest-'))
  try {
    writeFileSync(path.join(dir, 'MengDeck-1.0.0-darwin-aarch64.app.tar.gz'), 'mac-arm')
    writeFileSync(path.join(dir, 'MengDeck-1.0.0-darwin-aarch64.app.tar.gz.sig'), 'sig-mac-arm\n')
    writeFileSync(path.join(dir, 'MengDeck_1.0.0_x64-setup.exe'), 'win-x64')
    writeFileSync(path.join(dir, 'MengDeck_1.0.0_x64-setup.exe.sig'), 'sig-win-x64\n')
    // Unsigned Linux asset should be skipped from latest.json
    writeFileSync(path.join(dir, 'MengDeck_1.0.0_amd64.AppImage'), 'linux-unsigned')

    const manifest = buildUpdaterManifest({
      version: '1.0.0',
      tag: 'v1.0.0',
      repo: 'xm928042/mengdeck',
      assetsDir: dir,
      notes: 'Release notes',
      pubDate: '2026-12-30T00:00:00Z',
    })

    assert.equal(manifest.version, '1.0.0')
    assert.deepEqual(Object.keys(manifest.platforms).sort(), ['darwin-aarch64', 'windows-x86_64'])
    assert.equal(manifest.platforms['darwin-aarch64'].signature, 'sig-mac-arm')
    assert.ok(manifest.platforms['windows-x86_64'].url.endsWith('/v1.0.0/MengDeck_1.0.0_x64-setup.exe'))

    const notes = buildReleaseNotes({
      version: '1.0.0',
      tag: 'v1.0.0',
      repo: 'xm928042/mengdeck',
      assetsDir: dir,
      changelogContent: '# Changelog\n\n## [1.0.0] - 2026-12-30\n\n### 新增功能\n- 首版上线\n',
      hasManifest: true,
    })
    assert.ok(notes.includes('首版上线'))
    assert.ok(notes.includes('latest.json'))
    assert.ok(notes.includes('SHA256SUMS.txt'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
