import { describe, expect, it } from 'vitest'
import { validatePageRange } from '../lib/pages'

describe('validatePageRange', () => {
  it('accepts blank as all pages', () => {
    expect(validatePageRange('').valid).toBe(true)
    expect(validatePageRange('', 3).pages).toEqual([1, 2, 3])
  })

  it('expands ranges, open ends, single pages and "last" in order', () => {
    expect(validatePageRange('1-3,5,8-', 9)).toEqual({ valid: true, pages: [1, 2, 3, 5, 8, 9] })
    expect(validatePageRange('-2, last', 4).pages).toEqual([1, 2, 4])
    expect(validatePageRange('3-1', 3).pages).toEqual([3, 2, 1])
  })

  it('validates syntax without a known page count', () => {
    expect(validatePageRange('1-3, 7').valid).toBe(true)
    expect(validatePageRange('8-').valid).toBe(true)
  })

  it('rejects invalid tokens, zero and out-of-range pages', () => {
    expect(validatePageRange('abc').valid).toBe(false)
    expect(validatePageRange('1-2-3').valid).toBe(false)
    expect(validatePageRange('-').valid).toBe(false)
    expect(validatePageRange('0').error).toMatch(/start at 1/)
    expect(validatePageRange('2-12', 10).error).toMatch(/10 pages/)
  })
})
