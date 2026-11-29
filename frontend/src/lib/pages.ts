/**
 * Page-range syntax accepted by the processing service (`parse_ranges`):
 * comma-separated tokens of `N`, `A-B`, `A-` (to end), `-B` (from start) or `last`. Blank = all pages.
 */
export interface PageRangeResult {
  valid: boolean
  error?: string
  /** 1-based page numbers when `total` is known (order preserved, repeats allowed). */
  pages?: number[]
}

const TOKEN = /^(\d*)\s*-\s*(\d*)$/

export function validatePageRange(input: string, total?: number): PageRangeResult {
  const spec = input.trim()
  if (!spec || spec.toLowerCase() === 'all') {
    return { valid: true, pages: total ? Array.from({ length: total }, (_, i) => i + 1) : undefined }
  }
  const parts = spec.split(',').map((p) => p.trim()).filter(Boolean)
  if (!parts.length) return { valid: false, error: 'Enter page numbers such as 1-3,5,8-' }
  const out: number[] = []
  for (const p of parts) {
    const m = TOKEN.exec(p)
    if (m) {
      if (!m[1] && !m[2]) return { valid: false, error: `“${p}” is not a valid range.` }
      const a = m[1] ? parseInt(m[1], 10) : 1
      const b = m[2] ? parseInt(m[2], 10) : total ?? NaN
      if (a < 1 || (m[2] && b < 1)) return { valid: false, error: 'Page numbers start at 1.' }
      if (total !== undefined) {
        if (a > total || b > total) return { valid: false, error: `This document has ${total} page${total === 1 ? '' : 's'}.` }
        const step = a <= b ? 1 : -1
        for (let i = a; step > 0 ? i <= b : i >= b; i += step) out.push(i)
      }
    } else if (/^\d+$/.test(p)) {
      const n = parseInt(p, 10)
      if (n < 1) return { valid: false, error: 'Page numbers start at 1.' }
      if (total !== undefined && n > total) return { valid: false, error: `This document has ${total} page${total === 1 ? '' : 's'}.` }
      out.push(n)
    } else if (p.toLowerCase() === 'last') {
      if (total !== undefined) out.push(total)
    } else {
      return { valid: false, error: `“${p}” is not a valid page or range. Use e.g. 1-3,5,8-` }
    }
  }
  return { valid: true, pages: total !== undefined ? out : undefined }
}
