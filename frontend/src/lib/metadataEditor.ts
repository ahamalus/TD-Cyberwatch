import type { Json, JsonObject } from './types'

export type EditableType = 'text' | 'textarea' | 'datetime' | 'number' | 'list' | 'gps' | 'image'

export interface EditableField {
  key: string
  label: string
  type: EditableType
}

export interface ReportLike {
  summary?: Record<string, Json>
  groups?: Record<string, Record<string, Json>>
  gps?: { latitude: number; longitude: number } | null
  editable?: { writable: boolean; fields: Record<string, { label: string; type: string }>; reason?: string }
  office_properties?: Record<string, Json>
  audio_tags?: Record<string, Json>
}

export type Change = { op: 'set'; value: Json } | { op: 'remove' }
export type Changes = Record<string, Change>

/** Only fields in `result.editable.fields` are genuinely writable for the detected format. */
export function editableFields(report: ReportLike | null | undefined): EditableField[] {
  const e = report?.editable
  if (!e || !e.writable || !e.fields) return []
  return Object.entries(e.fields).map(([key, f]) => ({ key, label: f.label ?? key, type: (f.type as EditableType) ?? 'text' }))
}

// Tag names (after the "Group:" prefix) that carry each canonical field, most specific first.
const TAGS: Record<string, string[]> = {
  title: ['Title', 'ObjectName'],
  description: ['Description', 'ImageDescription', 'Caption-Abstract'],
  author: ['Artist', 'Creator', 'By-line', 'Author'],
  artist: ['Artist'],
  copyright: ['Copyright', 'Rights', 'CopyrightNotice'],
  keywords: ['Keywords', 'Subject'],
  subject: ['Subject'],
  date_taken: ['DateTimeOriginal', 'CreateDate'],
  make: ['Make'],
  model: ['Model'],
  software: ['Software', 'CreatorTool'],
  orientation: ['Orientation'],
  creator: ['Creator', 'CreatorTool'],
  producer: ['Producer'],
  created: ['CreateDate', 'CreationDate', 'CreationTime'],
  modified: ['ModifyDate', 'ModDate'],
  comment: ['Comment'],
}

function findTag(groups: Record<string, Record<string, Json>> | undefined, names: string[]): Json | undefined {
  if (!groups) return undefined
  for (const n of names) {
    for (const [g, tags] of Object.entries(groups)) {
      if (g === 'System' || g === 'File' || g === 'ExifTool') continue
      if (tags && n in tags && tags[n] !== '' && tags[n] !== null) return tags[n]
    }
  }
  return undefined
}

/** Current values for each editable field, gathered from the viewer report. */
export function currentValues(report: ReportLike | null | undefined): Record<string, Json> {
  const out: Record<string, Json> = {}
  if (!report) return out
  for (const f of editableFields(report)) {
    let v: Json | undefined
    if (report.office_properties && f.key in report.office_properties) v = report.office_properties[f.key]
    else if (report.audio_tags && f.key in report.audio_tags) v = report.audio_tags[f.key]
    else if (f.type === 'gps') v = report.gps ? { latitude: report.gps.latitude, longitude: report.gps.longitude } : undefined
    else if (f.type === 'image') v = report.audio_tags?.has_artwork ? true : undefined
    else {
      v = findTag(report.groups, TAGS[f.key] ?? [f.key.charAt(0).toUpperCase() + f.key.slice(1)])
      if (v === undefined && report.summary && f.key in report.summary) v = report.summary[f.key]
    }
    if (v !== undefined && v !== null && v !== '') out[f.key] = v
  }
  return out
}

/** EXIF/PDF/ISO date strings → value for <input type="datetime-local">. */
export function toDatetimeLocal(v: Json | undefined): string {
  if (v === undefined || v === null) return ''
  const s = String(v).trim()
  let m = /^(\d{4})[:-](\d{2})[:-](\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?/.exec(s)
  if (m) return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}${m[6] ? `:${m[6]}` : ''}`
  m = /^D:(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?/.exec(s)
  if (m) return `${m[1]}-${m[2]}-${m[3]}T${m[4] ?? '00'}:${m[5] ?? '00'}${m[6] ? `:${m[6]}` : ''}`
  m = /^(\d{4})[:-](\d{2})[:-](\d{2})$/.exec(s)
  if (m) return `${m[1]}-${m[2]}-${m[3]}T00:00`
  return ''
}

export function valuesEqual(a: Json | undefined, b: Json | undefined): boolean {
  return JSON.stringify(a ?? null) === JSON.stringify(b ?? null)
}

/** Build `params: {set, remove}` for the metadata-editor tool, restricted to writable fields. */
export function buildEditParams(changes: Changes, fields: EditableField[]): { set: JsonObject; remove: string[] } {
  const allowed = new Map(fields.map((f) => [f.key, f]))
  const set: JsonObject = {}
  const remove: string[] = []
  for (const [k, c] of Object.entries(changes)) {
    const f = allowed.get(k)
    if (!f) continue
    if (c.op === 'remove') {
      remove.push(k)
      continue
    }
    if (f.type === 'image') continue // artwork is supplied as the second input file
    let v = c.value
    if (f.type === 'number') v = Number(v)
    else if (f.type === 'list') v = Array.isArray(v) ? v : String(v ?? '').split(',').map((s) => s.trim()).filter(Boolean)
    else if (f.type === 'datetime') {
      const s = String(v ?? '')
      v = s.length === 16 ? `${s}:00` : s
    } else if (f.type === 'gps') {
      const g = (v ?? {}) as JsonObject
      v = { latitude: Number(g.latitude), longitude: Number(g.longitude) }
    }
    set[k] = v
  }
  return { set, remove }
}

export function displayValue(v: Json | undefined): string {
  if (v === undefined || v === null || v === '') return '—'
  if (Array.isArray(v)) return v.join(', ')
  if (typeof v === 'object') {
    const g = v as JsonObject
    if ('latitude' in g && 'longitude' in g) return `${g.latitude}, ${g.longitude}`
    return JSON.stringify(v)
  }
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  return String(v)
}
