import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  bumpVersion,
  checkConsistency,
  findPreviousReleaseTag,
  groupCommitsForReleaseNotes,
  parseSemver,
  readCargoLockMengdeckVersion,
  updateCargoLockMengdeckVersion,
  updateCargoTomlVersion,
  updatePackageLockVersion,
} from './release.mjs'
import { buildReleaseNotes, buildUpdaterManifest } from './generate-updater-manifest.mjs'

test('parseSemver, bumpVersion, and findPreviousReleaseTag work accurately', () => {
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

  assert.equal(findPreviousReleaseTag(['v1.2.0', 'v1.1.0', 'v1.0.0'], 'v1.2.0'), 'v1.1.0')
  assert.equal(findPreviousReleaseTag(['v1.0.0'], 'v1.0.0'), null)
  assert.equal(findPreviousReleaseTag([], 'v1.0.0'), null)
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

test('groupCommitsForReleaseNotes categorizes commits and drops release/skip-ci noise', () => {
  const grouped = groupCommitsForReleaseNotes([
    'feat(updater): add signed auto-update',
    'fix(capture): prevent replay deadlock',
    'chore(release): release v1.0.0',
    'docs(readme): sync links [skip ci]',
  ])
  assert.ok(grouped.includes('### 新增功能'))
  assert.ok(grouped.includes('### 问题修复'))
  assert.equal(grouped.includes('chore(release)'), false)
  assert.equal(grouped.includes('[skip ci]'), false)
})

test('checkConsistency catches drift and passes without CHANGELOG.md', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'mengdeck-release-check-'))
  try {
    const tauriDir = path.join(dir, 'src-tauri')
    const feDir = path.join(dir, 'frontend')
    mkdirSync(tauriDir, { recursive: true })
    mkdirSync(feDir, { recursive: true })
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

test('buildUpdaterManifest maps versionless assets and builds release notes from dynamic notesBody', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'mengdeck-manifest-'))
  try {
    writeFileSync(path.join(dir, 'MengDeck-macos-arm64.dmg'), 'mac-arm-dmg')
    writeFileSync(path.join(dir, 'MengDeck-macos-arm64.app.tar.gz'), 'mac-arm')
    writeFileSync(path.join(dir, 'MengDeck-macos-arm64.app.tar.gz.sig'), 'sig-mac-arm\n')
    writeFileSync(path.join(dir, 'MengDeck-macos-x64.app.tar.gz'), 'mac-x64')
    writeFileSync(path.join(dir, 'MengDeck-macos-x64.app.tar.gz.sig'), 'sig-mac-x64\n')
    writeFileSync(path.join(dir, 'MengDeck-windows-x64-setup.exe'), 'win-x64')
    writeFileSync(path.join(dir, 'MengDeck-windows-x64-setup.exe.sig'), 'sig-win-x64\n')
    writeFileSync(path.join(dir, 'MengDeck-windows-arm64-setup.exe'), 'win-arm64')
    writeFileSync(path.join(dir, 'MengDeck-windows-arm64-setup.exe.sig'), 'sig-win-arm64\n')
    writeFileSync(path.join(dir, 'MengDeck-linux-x64.AppImage'), 'linux-appimage')
    writeFileSync(path.join(dir, 'MengDeck-linux-x64.AppImage.sig'), 'sig-linux-x64\n')
    writeFileSync(path.join(dir, 'MengDeck-linux-x64.deb'), 'linux-deb')

    const notesBody = groupCommitsForReleaseNotes(['feat(app): initial release'])
    const manifest = buildUpdaterManifest({
      version: '1.0.0',
      tag: 'v1.0.0',
      repo: 'xm928042/mengdeck',
      assetsDir: dir,
      notes: notesBody,
      pubDate: '2026-12-30T00:00:00Z',
    })

    assert.equal(manifest.version, '1.0.0')
    assert.ok(manifest.notes.includes('initial release'))
    assert.deepEqual(Object.keys(manifest.platforms).sort(), [
      'darwin-aarch64',
      'darwin-x86_64',
      'linux-x86_64',
      'windows-aarch64',
      'windows-x86_64',
    ])
    assert.equal(manifest.platforms['darwin-aarch64'].signature, 'sig-mac-arm')
    assert.ok(manifest.platforms['windows-x86_64'].url.endsWith('/v1.0.0/MengDeck-windows-x64-setup.exe'))
    assert.equal(manifest.platforms['windows-aarch64'].signature, 'sig-win-arm64')
    assert.ok(manifest.platforms['windows-aarch64'].url.endsWith('/v1.0.0/MengDeck-windows-arm64-setup.exe'))

    const notes = buildReleaseNotes({
      version: '1.0.0',
      tag: 'v1.0.0',
      repo: 'xm928042/mengdeck',
      assetsDir: dir,
      notesBody,
      prevTag: 'v0.9.0',
      hasManifest: true,
    })
    assert.ok(notes.includes('initial release'))
    assert.ok(notes.includes('compare/v0.9.0...v1.0.0'))
    assert.ok(notes.includes('MengDeck-macos-arm64.dmg'))
    assert.ok(notes.includes('MengDeck-windows-x64-setup.exe'))
    assert.ok(notes.includes('MengDeck-windows-arm64-setup.exe'))
    assert.ok(notes.includes('MengDeck-linux-x64.AppImage'))
    assert.ok(notes.includes('MengDeck-linux-x64.deb'))
    assert.equal(notes.includes('.app.tar.gz'), false)
    assert.equal(notes.includes('.sig'), false)
    assert.ok(notes.includes('<summary>English Release Notes</summary>'))
    assert.ok(notes.includes('latest.json'))
    assert.ok(notes.includes('SHA256SUMS.txt'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('NSIS installer BMP assets use strict 24-bit BI_RGB BITMAPINFOHEADER and expected sizes', () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
  const tauriDir = path.join(repoRoot, 'src-tauri')
  const conf = JSON.parse(readFileSync(path.join(tauriDir, 'tauri.conf.json'), 'utf8'))
  const nsis = conf?.bundle?.windows?.nsis
  assert.ok(nsis, 'bundle.windows.nsis must be configured')

  const checks = [
    [nsis.sidebarImage, 164, 314],
    [nsis.headerImage, 150, 57],
    [nsis.uninstallerHeaderImage, 150, 57],
  ]
  for (const [relPath, expectedW, expectedH] of checks) {
    assert.equal(typeof relPath, 'string', 'NSIS image path must be a string')
    const fullPath = path.join(tauriDir, relPath)
    const buf = readFileSync(fullPath)
    assert.equal(buf.toString('ascii', 0, 2), 'BM', `${relPath} must start with BM signature`)
    assert.equal(buf.readUInt32LE(10), 54, `${relPath} pixel data offset must be 54`)
    assert.equal(buf.readUInt32LE(14), 40, `${relPath} DIB header must be 40-byte BITMAPINFOHEADER`)
    assert.equal(buf.readInt32LE(18), expectedW, `${relPath} width mismatch`)
    assert.equal(buf.readInt32LE(22), expectedH, `${relPath} height mismatch`)
    assert.equal(buf.readUInt16LE(26), 1, `${relPath} biPlanes must be 1`)
    assert.equal(buf.readUInt16LE(28), 24, `${relPath} biBitCount must be 24-bit`)
    assert.equal(buf.readUInt32LE(30), 0, `${relPath} biCompression must be BI_RGB (0)`)
    const stride = Math.ceil((expectedW * 3) / 4) * 4
    assert.equal(buf.length, 54 + stride * expectedH, `${relPath} total file size mismatch`)
  }
})
