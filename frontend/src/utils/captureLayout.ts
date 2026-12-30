export const CAPTURE_LAYOUT_SIZES_STORAGE_KEY = 'mengdeck.capture.layoutSizes'

export const DEFAULT_CAPTURE_TREE_WIDTH = 204
export const MIN_CAPTURE_TREE_WIDTH = 150
export const MAX_CAPTURE_TREE_WIDTH = 420

export const DEFAULT_CAPTURE_H_SPLIT_RATIO = 0.6
export const MIN_CAPTURE_H_SPLIT_RATIO = 0.25
export const MAX_CAPTURE_H_SPLIT_RATIO = 0.8

export const DEFAULT_CAPTURE_V_SPLIT_RATIO = 0.5
export const MIN_CAPTURE_V_SPLIT_RATIO = 0.18
export const MAX_CAPTURE_V_SPLIT_RATIO = 0.84

export const CAPTURE_RESIZABLE_COLUMNS = [
  'app',
  'host',
  'path',
  'type',
  'size',
  'time',
  'start',
] as const

export type CaptureResizableColumnKey = (typeof CAPTURE_RESIZABLE_COLUMNS)[number]
export type CaptureTableBreakpoint = 'wide' | 'mid' | 'narrow'

export const CAPTURE_COLUMN_BOUNDS: Record<
  CaptureResizableColumnKey,
  { min: number; max: number; defaultMinPx: number }
> = {
  app: { min: 64, max: 260, defaultMinPx: 96 },
  host: { min: 100, max: 520, defaultMinPx: 112 },
  path: { min: 120, max: 720, defaultMinPx: 128 },
  type: { min: 52, max: 180, defaultMinPx: 76 },
  size: { min: 64, max: 180, defaultMinPx: 76 },
  time: { min: 52, max: 160, defaultMinPx: 62 },
  start: { min: 56, max: 160, defaultMinPx: 64 },
}

export interface CaptureLayoutSizes {
  treeWidth: number | null
  horizontalSplitRatio: number | null
  verticalSplitRatio: number | null
  columns: Partial<Record<CaptureResizableColumnKey, number>>
}

const RESIZABLE_COLUMN_SET = new Set<string>(CAPTURE_RESIZABLE_COLUMNS)
const TABLE_GAP_PX = 6
const TABLE_PADDING_X_PX = 16

export function createDefaultCaptureLayoutSizes(): CaptureLayoutSizes {
  return {
    treeWidth: null,
    horizontalSplitRatio: null,
    verticalSplitRatio: null,
    columns: {},
  }
}

export function clampCaptureTreeWidth(px: number): number {
  if (!Number.isFinite(px)) return DEFAULT_CAPTURE_TREE_WIDTH
  return Math.min(MAX_CAPTURE_TREE_WIDTH, Math.max(MIN_CAPTURE_TREE_WIDTH, Math.round(px)))
}

export function clampCaptureHorizontalSplit(ratio: number): number {
  if (!Number.isFinite(ratio)) return DEFAULT_CAPTURE_H_SPLIT_RATIO
  const clamped = Math.min(MAX_CAPTURE_H_SPLIT_RATIO, Math.max(MIN_CAPTURE_H_SPLIT_RATIO, ratio))
  return Number(clamped.toFixed(4))
}

export function clampCaptureVerticalSplit(ratio: number): number {
  if (!Number.isFinite(ratio)) return DEFAULT_CAPTURE_V_SPLIT_RATIO
  const clamped = Math.min(MAX_CAPTURE_V_SPLIT_RATIO, Math.max(MIN_CAPTURE_V_SPLIT_RATIO, ratio))
  return Number(clamped.toFixed(4))
}

export function clampCaptureColumnWidth(col: CaptureResizableColumnKey, px: number): number {
  const bounds = CAPTURE_COLUMN_BOUNDS[col]
  if (!Number.isFinite(px)) return bounds.defaultMinPx
  return Math.min(bounds.max, Math.max(bounds.min, Math.round(px)))
}

export function hasAnyCustomCaptureLayoutSize(sizes: CaptureLayoutSizes): boolean {
  return (
    sizes.treeWidth !== null ||
    sizes.horizontalSplitRatio !== null ||
    sizes.verticalSplitRatio !== null ||
    Object.keys(sizes.columns).length > 0
  )
}

export function computeCustomTableMinWidth(
  columns: Partial<Record<CaptureResizableColumnKey, number>>,
  breakpoint: CaptureTableBreakpoint,
): number {
  const col = (key: CaptureResizableColumnKey, fallback: number): number => {
    const custom = columns[key]
    return typeof custom === 'number' && Number.isFinite(custom) ? custom : fallback
  }

  let tracks: number[]
  if (breakpoint === 'narrow') {
    tracks = [
      44,
      24,
      54,
      54,
      col('host', 100),
      col('path', 110),
      col('time', 62),
    ]
  } else if (breakpoint === 'mid') {
    tracks = [
      40,
      24,
      54,
      54,
      col('host', 100),
      col('path', 120),
      col('type', 76),
      col('size', 76),
      col('time', 62),
    ]
  } else {
    tracks = [
      40,
      24,
      54,
      54,
      col('app', 96),
      col('host', 112),
      col('path', 128),
      col('type', 76),
      col('size', 76),
      col('time', 62),
      col('start', 64),
    ]
  }

  const sum = tracks.reduce((acc, w) => acc + w, 0)
  return sum + (tracks.length - 1) * TABLE_GAP_PX + TABLE_PADDING_X_PX
}

export function readPersistedCaptureLayoutSizes(): CaptureLayoutSizes {
  const out = createDefaultCaptureLayoutSizes()
  try {
    if (typeof localStorage === 'undefined') return out
    const raw = localStorage.getItem(CAPTURE_LAYOUT_SIZES_STORAGE_KEY)
    if (!raw) return out
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return out
    const obj = parsed as Record<string, unknown>

    if (typeof obj.treeWidth === 'number' && Number.isFinite(obj.treeWidth)) {
      out.treeWidth = clampCaptureTreeWidth(obj.treeWidth)
    }
    if (typeof obj.horizontalSplitRatio === 'number' && Number.isFinite(obj.horizontalSplitRatio)) {
      out.horizontalSplitRatio = clampCaptureHorizontalSplit(obj.horizontalSplitRatio)
    }
    if (typeof obj.verticalSplitRatio === 'number' && Number.isFinite(obj.verticalSplitRatio)) {
      out.verticalSplitRatio = clampCaptureVerticalSplit(obj.verticalSplitRatio)
    }
    if (obj.columns && typeof obj.columns === 'object' && !Array.isArray(obj.columns)) {
      const colsObj = obj.columns as Record<string, unknown>
      for (const [key, val] of Object.entries(colsObj)) {
        if (RESIZABLE_COLUMN_SET.has(key) && typeof val === 'number' && Number.isFinite(val)) {
          const colKey = key as CaptureResizableColumnKey
          out.columns[colKey] = clampCaptureColumnWidth(colKey, val)
        }
      }
    }
    return out
  } catch {
    return out
  }
}

export function writePersistedCaptureLayoutSizes(sizes: CaptureLayoutSizes): void {
  try {
    if (typeof localStorage === 'undefined') return
    if (!hasAnyCustomCaptureLayoutSize(sizes)) {
      localStorage.removeItem(CAPTURE_LAYOUT_SIZES_STORAGE_KEY)
      return
    }
    const cleanCols: Partial<Record<CaptureResizableColumnKey, number>> = {}
    for (const key of CAPTURE_RESIZABLE_COLUMNS) {
      const val = sizes.columns[key]
      if (typeof val === 'number' && Number.isFinite(val)) {
        cleanCols[key] = clampCaptureColumnWidth(key, val)
      }
    }
    const payload: CaptureLayoutSizes = {
      treeWidth: sizes.treeWidth !== null ? clampCaptureTreeWidth(sizes.treeWidth) : null,
      horizontalSplitRatio:
        sizes.horizontalSplitRatio !== null
          ? clampCaptureHorizontalSplit(sizes.horizontalSplitRatio)
          : null,
      verticalSplitRatio:
        sizes.verticalSplitRatio !== null
          ? clampCaptureVerticalSplit(sizes.verticalSplitRatio)
          : null,
      columns: cleanCols,
    }
    localStorage.setItem(CAPTURE_LAYOUT_SIZES_STORAGE_KEY, JSON.stringify(payload))
  } catch {
    // Ignore restricted WebView / headless storage errors.
  }
}
