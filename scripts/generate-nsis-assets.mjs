#!/usr/bin/env node
/**
 * Generate crisp, brand-aligned 24-bit uncompressed Windows BMP (BITMAPINFOHEADER,
 * BI_RGB, no color-space header blocks) assets for MengDeck's NSIS installer UI.
 *
 * Uses local headless Google Chrome at 4x DPR for exact vector/typography rendering
 * and Python Pillow for Lanczos downsampling + strict 40-byte BITMAPINFOHEADER output.
 *
 * Outputs:
 *   - src-tauri/windows/nsis/sidebar.bmp            (164x314 px, 24-bit BI_RGB)
 *   - src-tauri/windows/nsis/header.bmp             (150x57  px, 24-bit BI_RGB)
 *   - src-tauri/windows/nsis/uninstaller-header.bmp (150x57  px, 24-bit BI_RGB)
 *
 * Usage:
 *   node scripts/generate-nsis-assets.mjs [--preview-dir <dir>]
 */

import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDir = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(scriptDir, '..')
const outDir = path.join(repoRoot, 'src-tauri', 'windows', 'nsis')
const appIconSvgPath = path.join(repoRoot, 'src-tauri', 'icons', 'app-icon.svg')

const CHROME_CANDIDATES = [
  process.env.CHROME_PATH,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
  'google-chrome',
  'chromium',
  'chromium-browser',
].filter(Boolean)

function resolveChrome() {
  for (const candidate of CHROME_CANDIDATES) {
    if (candidate.startsWith('/') && existsSync(candidate)) {
      return candidate
    }
  }
  throw new Error('Could not find Google Chrome/Chromium for headless rendering')
}

function parsePreviewDir(argv) {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--preview-dir') return path.resolve(argv[i + 1] ?? '')
  }
  return null
}

function extractBrandMarkInnerSvg() {
  const raw = readFileSync(appIconSvgPath, 'utf8')
  const m = /<g id="mengdeck-mark"[^>]*>([\s\S]*?)<\/g>/.exec(raw)
  if (!m) {
    throw new Error('Could not extract #mengdeck-mark group from app-icon.svg')
  }
  return m[1].trim()
}

function buildLogoSvg(markPaths, size) {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 1024 1024" aria-hidden="true">
    <defs>
      <linearGradient id="md-bg-${size}" x1="512" y1="0" x2="512" y2="1024" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#191c22"/>
        <stop offset="100%" stop-color="#0b0c0e"/>
      </linearGradient>
      <linearGradient id="md-rim-${size}" x1="512" y1="0" x2="512" y2="1024" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="#8fb3d9" stop-opacity="0.45"/>
        <stop offset="50%" stop-color="#ffffff" stop-opacity="0.14"/>
        <stop offset="100%" stop-color="#ffffff" stop-opacity="0.06"/>
      </linearGradient>
    </defs>
    <rect x="24" y="24" width="976" height="976" rx="220" fill="url(#md-bg-${size})" stroke="url(#md-rim-${size})" stroke-width="22"/>
    <g fill="#ffffff" transform="translate(3 4)">
      ${markPaths}
    </g>
  </svg>`
}

function sidebarHtml(markPaths) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    width: 164px;
    height: 314px;
    overflow: hidden;
    background: #13151a;
    font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .canvas {
    position: relative;
    width: 164px;
    height: 314px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    padding: 18px 14px 14px 14px;
    background: linear-gradient(180deg, #181c23 0%, #13151a 52%, #0f1115 100%);
    border-right: 1px solid #2e323b;
    overflow: hidden;
  }
  /* Subtle Swiss architectural grid lines */
  .grid {
    position: absolute;
    inset: 0;
    background-image:
      linear-gradient(to right, rgba(143, 179, 217, 0.045) 1px, transparent 1px),
      linear-gradient(to bottom, rgba(143, 179, 217, 0.045) 1px, transparent 1px);
    background-size: 20px 20px;
    pointer-events: none;
  }
  /* Top crisp engineering-blue accent bar */
  .accent-bar {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 3px;
    background: linear-gradient(90deg, #2f6690 0%, #8fb3d9 70%, #2f6690 100%);
  }
  /* Soft radial vignette behind brand mark */
  .glow {
    position: absolute;
    top: -18px;
    left: -18px;
    width: 180px;
    height: 180px;
    background: radial-gradient(circle, rgba(143, 179, 217, 0.13) 0%, rgba(47, 102, 144, 0.04) 42%, transparent 72%);
    pointer-events: none;
  }
  .top {
    position: relative;
    z-index: 1;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .logo-wrap {
    width: 44px;
    height: 44px;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .brand-block {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  .brand-name {
    font-size: 20px;
    font-weight: 700;
    line-height: 1.08;
    letter-spacing: -0.025em;
    color: #f8fafc;
  }
  .brand-sub {
    font-family: "JetBrains Mono", "SFMono-Regular", Consolas, monospace;
    font-size: 7.5px;
    font-weight: 600;
    letter-spacing: 0.11em;
    color: #8fb3d9;
    text-transform: uppercase;
  }
  .divider {
    height: 1px;
    background: #2b303a;
    margin: 2px 0;
  }
  .modules {
    position: relative;
    z-index: 1;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .mod-row {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 7px 8px;
    border: 1px solid #282d36;
    border-radius: 5px;
    background: rgba(29, 32, 39, 0.85);
  }
  .mod-head {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .dot {
    width: 5px;
    height: 5px;
    border-radius: 99px;
    flex-shrink: 0;
  }
  .dot-api { background: #22c55e; }
  .dot-mock { background: #8fb3d9; }
  .dot-cap { background: #d9a441; }
  .mod-title {
    font-size: 9.5px;
    font-weight: 600;
    color: #e9e7e2;
    letter-spacing: 0.01em;
  }
  .mod-meta {
    padding-left: 11px;
    font-family: "JetBrains Mono", "SFMono-Regular", Consolas, monospace;
    font-size: 7px;
    font-weight: 500;
    letter-spacing: 0.02em;
    color: #919ba8;
  }
  .footer {
    position: relative;
    z-index: 1;
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .foot-line {
    height: 1px;
    background: #262b33;
  }
  .foot-label {
    font-family: "JetBrains Mono", "SFMono-Regular", Consolas, monospace;
    font-size: 7px;
    font-weight: 600;
    letter-spacing: 0.09em;
    color: #7b8798;
    text-transform: uppercase;
  }
</style>
</head>
<body>
  <div class="canvas">
    <div class="grid"></div>
    <div class="accent-bar"></div>
    <div class="glow"></div>

    <div class="top">
      <div class="logo-wrap">${buildLogoSvg(markPaths, 44)}</div>
      <div class="brand-block">
        <div class="brand-name">MengDeck</div>
        <div class="brand-sub">API &middot; MOCK &middot; CAPTURE</div>
      </div>
      <div class="divider"></div>
    </div>

    <div class="modules">
      <div class="mod-row">
        <div class="mod-head">
          <span class="dot dot-api"></span>
          <span class="mod-title">API Client</span>
        </div>
        <div class="mod-meta">HTTP &middot; gRPC &middot; WS &middot; SSE</div>
      </div>
      <div class="mod-row">
        <div class="mod-head">
          <span class="dot dot-mock"></span>
          <span class="mod-title">Mock Server</span>
        </div>
        <div class="mod-meta">DYNAMIC &middot; FAKER &middot; HOT</div>
      </div>
      <div class="mod-row">
        <div class="mod-head">
          <span class="dot dot-cap"></span>
          <span class="mod-title">Traffic Capture</span>
        </div>
        <div class="mod-meta">HTTPS &middot; REWRITE &middot; HAR</div>
      </div>
    </div>

    <div class="footer">
      <div class="foot-line"></div>
      <div class="foot-label">LOCAL-FIRST &middot; OPEN SOURCE</div>
    </div>
  </div>
</body>
</html>`
}

function headerHtml(markPaths, subtitle, subtitleColor) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    width: 150px;
    height: 57px;
    overflow: hidden;
    background: #ffffff;
    font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .canvas {
    position: relative;
    width: 150px;
    height: 57px;
    background: #ffffff;
    display: flex;
    align-items: center;
    justify-content: flex-end;
    padding: 0 12px 0 8px;
    gap: 8px;
  }
  .top-stripe {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 2px;
    background: ${subtitle === 'UNINSTALL' ? '#94a3b8' : '#2f6690'};
  }
  .logo {
    width: 30px;
    height: 30px;
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .title {
    font-size: 13.5px;
    font-weight: 700;
    line-height: 1.05;
    letter-spacing: -0.02em;
    color: #0f172a;
  }
  .sub {
    font-family: "JetBrains Mono", "SFMono-Regular", Consolas, monospace;
    font-size: 7.5px;
    font-weight: 600;
    line-height: 1.05;
    letter-spacing: 0.12em;
    color: ${subtitleColor};
    text-transform: uppercase;
  }
</style>
</head>
<body>
  <div class="canvas">
    <div class="top-stripe"></div>
    <div class="logo">${buildLogoSvg(markPaths, 30)}</div>
    <div class="copy">
      <div class="title">MengDeck</div>
      <div class="sub">${subtitle}</div>
    </div>
  </div>
</body>
</html>`
}

function renderToPng(chromePath, htmlPath, pngPath, width, height) {
  const fileUrl = `file://${htmlPath}`
  execFileSync(
    chromePath,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      '--hide-scrollbars',
      '--force-device-scale-factor=4',
      `--window-size=${width},${height}`,
      `--screenshot=${pngPath}`,
      fileUrl,
    ],
    { stdio: 'pipe' },
  )
}

function convertPngToStrictBmp24(pngPath, bmpPath, width, height, previewPngPath) {
  const py = `
import struct, sys
from PIL import Image

png_path, bmp_path, w, h, preview_path = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
img = Image.open(png_path).convert("RGB")
if img.size != (w, h):
    img = img.resize((w, h), Image.Resampling.LANCZOS)

if preview_path:
    img.save(preview_path, "PNG")

# Write strict 40-byte BITMAPINFOHEADER (24-bit BI_RGB, bottom-up, no color-space blocks)
row_bytes = w * 3
pad_bytes = (4 - (row_bytes % 4)) % 4
stride = row_bytes + pad_bytes
pixel_data_size = stride * h
file_size = 14 + 40 + pixel_data_size

px = img.load()
buf = bytearray(pixel_data_size)
for y in range(h):
    src_y = h - 1 - y
    row_off = y * stride
    for x in range(w):
        r, g, b = px[x, src_y]
        i = row_off + x * 3
        buf[i] = b
        buf[i + 1] = g
        buf[i + 2] = r

header = struct.pack(
    "<2sIHHI",
    b"BM",
    file_size,
    0,
    0,
    54,
)
dib = struct.pack(
    "<IIIHHIIIIII",
    40,            # biSize = BITMAPINFOHEADER
    w,             # biWidth
    h,             # biHeight (positive = bottom-up)
    1,             # biPlanes
    24,            # biBitCount = 24-bit RGB
    0,             # biCompression = BI_RGB
    pixel_data_size,
    2835,          # biXPelsPerMeter (~72 DPI)
    2835,          # biYPelsPerMeter (~72 DPI)
    0,             # biClrUsed
    0,             # biClrImportant
)

with open(bmp_path, "wb") as f:
    f.write(header)
    f.write(dib)
    f.write(buf)
`
  execFileSync('python3', ['-c', py, pngPath, bmpPath, String(width), String(height), previewPngPath ?? ''], {
    stdio: 'inherit',
  })
}

function main() {
  const chromePath = resolveChrome()
  const previewDir = parsePreviewDir(process.argv.slice(2))
  const markPaths = extractBrandMarkInnerSvg()

  mkdirSync(outDir, { recursive: true })
  if (previewDir) mkdirSync(previewDir, { recursive: true })

  const workDir = mkdtempSync(path.join(tmpdir(), 'mengdeck-nsis-'))
  try {
    const specs = [
      {
        name: 'sidebar',
        width: 164,
        height: 314,
        html: sidebarHtml(markPaths),
      },
      {
        name: 'header',
        width: 150,
        height: 57,
        html: headerHtml(markPaths, 'WORKBENCH', '#2f6690'),
      },
      {
        name: 'uninstaller-header',
        width: 150,
        height: 57,
        html: headerHtml(markPaths, 'UNINSTALL', '#5f6b7a'),
      },
    ]

    for (const spec of specs) {
      const htmlPath = path.join(workDir, `${spec.name}.html`)
      const hiResPng = path.join(workDir, `${spec.name}-4x.png`)
      const bmpPath = path.join(outDir, `${spec.name}.bmp`)
      const previewPng = previewDir ? path.join(previewDir, `${spec.name}.png`) : ''
      writeFileSync(htmlPath, spec.html, 'utf8')
      renderToPng(chromePath, htmlPath, hiResPng, spec.width, spec.height)
      convertPngToStrictBmp24(hiResPng, bmpPath, spec.width, spec.height, previewPng)
      console.log(`OK: generated ${path.relative(repoRoot, bmpPath)} (${spec.width}x${spec.height}, 24-bit BI_RGB)`)
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true })
  }
}

main()
