import type { Tool } from './types'
import { extOf } from './format'

export function acceptsExtension(tool: Tool, ext: string): boolean {
  if (!ext) return tool.accepts.includes('*')
  const e = ext.toLowerCase()
  return tool.accepts.includes('*') || tool.accepts.includes(e) || (e === 'jpeg' && tool.accepts.includes('jpg')) || (e === 'jpg' && tool.accepts.includes('jpeg'))
}

export function acceptsFile(tool: Tool, name: string): boolean {
  return acceptsExtension(tool, extOf(name))
}

/** `accept` attribute for <input type=file>. */
export function acceptAttr(tool: Tool): string | undefined {
  if (tool.accepts.includes('*')) return undefined
  return tool.accepts.map((e) => '.' + e).join(',')
}

/** Tools suggested for a file extension: specific tools first, then wildcard ones; popular first. */
export function suggestTools(tools: Tool[], ext: string): Tool[] {
  const matching = tools.filter((t) => t.enabled !== false && acceptsExtension(t, ext))
  const score = (t: Tool) => (t.accepts.includes('*') ? 2 : 0) + (t.popular ? 0 : 1)
  return [...matching].sort((a, b) => score(a) - score(b) || a.name.localeCompare(b.name))
}

export const PLAN_ORDER = ['free', 'starter', 'professional', 'business', 'enterprise']

export function planLabel(slug: string): string {
  return slug ? slug.charAt(0).toUpperCase() + slug.slice(1) : ''
}

export function matchesQuery(tool: Tool, q: string): boolean {
  const s = q.trim().toLowerCase()
  if (!s) return true
  const hay = [tool.name, tool.description, tool.slug, tool.category, ...tool.accepts].join(' ').toLowerCase()
  return s.split(/\s+/).every((w) => hay.includes(w.replace(/^\./, '')))
}
