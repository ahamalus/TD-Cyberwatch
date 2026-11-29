import { useId, useState, type KeyboardEvent } from 'react'
import { Plus, Trash2, X } from 'lucide-react'
import type { Json, JsonObject, ToolParam } from '../lib/types'
import { validatePageRange } from '../lib/pages'
import { humanize } from '../lib/format'
import { Checkbox, FieldWrap, Input, PasswordInput, Select, Textarea, Toggle, controlClass } from './ui'

/* ------------------------------------------------------------------ schema helpers */

export function isVisible(p: ToolParam, values: JsonObject): boolean {
  if (!p.show_if) return true
  return Object.entries(p.show_if).every(([k, expected]) => {
    const actual = values[k]
    if (Array.isArray(expected)) return expected.some((e) => String(e) === String(actual))
    return String(actual ?? '') === String(expected ?? '')
  })
}

/** json/file params have no generic control; specialised tool UIs provide them. */
export function isRenderable(p: ToolParam): boolean {
  return p.type !== 'json' && p.type !== 'file'
}

export const PERMISSION_KEYS: { key: string; label: string; default: boolean }[] = [
  { key: 'print', label: 'Printing', default: true },
  { key: 'copy', label: 'Copying text and images', default: false },
  { key: 'modify', label: 'Editing content', default: false },
  { key: 'annotate', label: 'Adding comments', default: false },
  { key: 'fill_forms', label: 'Filling forms', default: true },
  { key: 'assemble', label: 'Inserting, rotating or deleting pages', default: false },
]

export function defaultParamValues(params: ToolParam[]): JsonObject {
  const v: JsonObject = {}
  for (const p of params) {
    if (p.default !== undefined && p.default !== null) {
      v[p.key] = Array.isArray(p.default) ? [...p.default] : p.default
    } else if (p.type === 'boolean') v[p.key] = false
    else if (p.type === 'list') v[p.key] = []
    else if (p.type === 'replacements') v[p.key] = [{ find: '', replace: '' }]
    else if (p.type === 'permissions') v[p.key] = Object.fromEntries(PERMISSION_KEYS.map((k) => [k.key, k.default]))
    else if (p.type === 'select' && p.options?.length) v[p.key] = p.options[0]
    else if (p.type !== 'json') v[p.key] = ''
  }
  return v
}

function isEmpty(v: Json | undefined): boolean {
  return v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0)
}

/** Client-side validation mirroring the schema (server validation remains authoritative). */
export function validateParams(params: ToolParam[], values: JsonObject, opts: { pageCount?: number } = {}): Record<string, string> {
  const errors: Record<string, string> = {}
  for (const p of params) {
    if (!isRenderable(p) || !isVisible(p, values)) continue
    const v = values[p.key]
    const label = p.label ?? humanize(p.key)
    if (p.type === 'replacements') {
      const rows = (Array.isArray(v) ? v : []) as { find?: string }[]
      if (p.required && !rows.some((r) => r.find && String(r.find).trim())) errors[p.key] = `Add at least one text to find.`
      continue
    }
    if (p.required && isEmpty(v)) {
      errors[p.key] = `${label} is required.`
      continue
    }
    if (isEmpty(v)) continue
    if (p.type === 'number') {
      const n = Number(v)
      if (Number.isNaN(n)) errors[p.key] = `${label} must be a number.`
      else if (p.min !== undefined && n < p.min) errors[p.key] = `${label} must be at least ${p.min}.`
      else if (p.max !== undefined && n > p.max) errors[p.key] = `${label} must be at most ${p.max}.`
    }
    if (p.type === 'pages') {
      const r = validatePageRange(String(v), opts.pageCount)
      if (!r.valid) errors[p.key] = r.error ?? 'Invalid page range.'
    }
    if (p.type === 'color' && !/^#[0-9a-fA-F]{6}$/.test(String(v))) errors[p.key] = `${label} must be a hex colour like #1e3a8a.`
  }
  return errors
}

/** Convert form values into the request `params`: hidden params dropped, numbers typed, blanks omitted. */
export function buildParams(params: ToolParam[], values: JsonObject): JsonObject {
  const out: JsonObject = {}
  for (const p of params) {
    if (!isVisible(p, values)) continue
    const v = values[p.key]
    if (p.type === 'json') {
      if (!isEmpty(v)) out[p.key] = v
      continue
    }
    if (p.type === 'number') {
      if (v === '' || v === null || v === undefined) continue
      const n = Number(v)
      if (!Number.isNaN(n)) out[p.key] = n
      continue
    }
    if (p.type === 'select') {
      if (v === undefined || v === null) continue
      const opt = p.options?.find((o) => String(o) === String(v))
      if (opt !== undefined) {
        if (opt === '' && !p.required) continue
        out[p.key] = opt
      } else if (v !== '') out[p.key] = v
      continue
    }
    if (p.type === 'replacements') {
      const rows = ((Array.isArray(v) ? v : []) as JsonObject[])
        .filter((r) => r.find && String(r.find).length)
        .map((r) => {
          const row: JsonObject = { find: String(r.find), replace: String(r.replace ?? '') }
          if (r.page !== undefined && r.page !== '' && r.page !== null) row.page = Number(r.page)
          return row
        })
      if (rows.length) out[p.key] = rows
      continue
    }
    if (p.type === 'boolean') {
      out[p.key] = !!v
      continue
    }
    if (p.type === 'list' || p.type === 'permissions') {
      if (!isEmpty(v)) out[p.key] = v
      else if (p.type === 'list' && Array.isArray(v)) out[p.key] = []
      continue
    }
    if (typeof v === 'string') {
      if (v.trim() === '') continue
      out[p.key] = p.type === 'password' ? v : v.trim()
      continue
    }
    if (!isEmpty(v)) out[p.key] = v
  }
  return out
}

/* ------------------------------------------------------------------ controls */

function TagInput({ id, value, onChange, label, help, error, required }: { id: string; value: string[]; onChange: (v: string[]) => void; label: string; help?: string; error?: string; required?: boolean }) {
  const [draft, setDraft] = useState('')
  const add = () => {
    const parts = draft.split(',').map((s) => s.trim()).filter(Boolean)
    if (parts.length) onChange([...value, ...parts.filter((p) => !value.includes(p))])
    setDraft('')
  }
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault()
      add()
    } else if (e.key === 'Backspace' && !draft && value.length) {
      onChange(value.slice(0, -1))
    }
  }
  return (
    <FieldWrap id={id} label={label} help={help ?? 'Press Enter or comma to add each entry.'} error={error} required={required}>
      <div className="flex flex-wrap gap-1.5">
        {value.map((t) => (
          <span key={t} className="inline-flex max-w-full items-center gap-1 rounded-full bg-primary-soft px-2.5 py-1 text-xs font-medium text-link">
            <span className="truncate">{t}</span>
            <button type="button" onClick={() => onChange(value.filter((x) => x !== t))} className="rounded-full hover:text-danger" aria-label={`Remove ${t}`}>
              <X className="h-3 w-3" aria-hidden />
            </button>
          </span>
        ))}
      </div>
      <div className="flex gap-2">
        <input id={id} value={draft} onChange={(e) => setDraft(e.target.value)} onKeyDown={onKey} onBlur={add} className={controlClass + ' h-10'} aria-invalid={!!error || undefined} />
        <button type="button" onClick={add} className="shrink-0 rounded-xl border border-border px-3 text-sm hover:bg-surface-2">
          Add
        </button>
      </div>
    </FieldWrap>
  )
}

function CheckboxGroup({ legend, options, value, onChange, help, error }: { legend: string; options: (string | number)[]; value: string[]; onChange: (v: string[]) => void; help?: string; error?: string }) {
  return (
    <fieldset className="space-y-2">
      <legend className="text-sm font-medium">{legend}</legend>
      {help && <p className="text-xs text-muted">{help}</p>}
      <div className="grid gap-2 sm:grid-cols-2">
        {options.map((o) => {
          const s = String(o)
          return (
            <Checkbox
              key={s}
              label={humanize(s)}
              checked={value.includes(s)}
              onChange={(e) => onChange(e.target.checked ? [...value, s] : value.filter((x) => x !== s))}
            />
          )
        })}
      </div>
      {error && <p className="text-xs text-danger">{error}</p>}
    </fieldset>
  )
}

function ReplacementsInput({ id, value, onChange, error }: { id: string; value: JsonObject[]; onChange: (v: JsonObject[]) => void; error?: string }) {
  const rows = value.length ? value : [{ find: '', replace: '' }]
  const set = (i: number, patch: JsonObject) => onChange(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)))
  return (
    <fieldset className="space-y-2" aria-describedby={error ? `${id}-e` : undefined}>
      <legend className="text-sm font-medium">Find and replace</legend>
      <p className="text-xs text-muted">The original text is removed from the page and the new text is written in its place.</p>
      {rows.map((r, i) => (
        <div key={i} className="grid grid-cols-1 gap-2 rounded-xl border border-border p-3 sm:grid-cols-[1fr_1fr_6rem_auto] sm:items-end">
          <Input label={`Find (row ${i + 1})`} value={String(r.find ?? '')} onChange={(e) => set(i, { find: e.target.value })} />
          <Input label={`Replace with (row ${i + 1})`} value={String(r.replace ?? '')} onChange={(e) => set(i, { replace: e.target.value })} />
          <Input label="Page" type="number" min={1} placeholder="All" value={String(r.page ?? '')} onChange={(e) => set(i, { page: e.target.value })} />
          <button type="button" onClick={() => onChange(rows.filter((_, j) => j !== i))} disabled={rows.length === 1} className="flex h-10 items-center justify-center rounded-xl border border-border px-3 text-muted hover:text-danger disabled:opacity-40" aria-label={`Remove row ${i + 1}`}>
            <Trash2 className="h-4 w-4" aria-hidden />
          </button>
        </div>
      ))}
      <button type="button" onClick={() => onChange([...rows, { find: '', replace: '' }])} className="inline-flex items-center gap-1.5 rounded-lg px-2 py-1 text-sm font-medium text-link hover:bg-primary-soft">
        <Plus className="h-4 w-4" aria-hidden /> Add replacement
      </button>
      {error && (
        <p id={`${id}-e`} className="text-xs text-danger">
          {error}
        </p>
      )}
    </fieldset>
  )
}

export function PageRangeInput({ id, label, value, onChange, help, error, required, pageCount }: { id?: string; label: string; value: string; onChange: (v: string) => void; help?: string; error?: string; required?: boolean; pageCount?: number }) {
  const [touched, setTouched] = useState(false)
  const local = touched && value ? validatePageRange(value, pageCount) : { valid: true }
  return (
    <Input
      id={id}
      label={label}
      value={value}
      required={required}
      placeholder={required ? 'e.g. 1-3,5' : 'All pages'}
      inputMode="text"
      autoComplete="off"
      onChange={(e) => onChange(e.target.value)}
      onBlur={() => setTouched(true)}
      help={help ?? 'e.g. 1-3,5,8- (blank = all pages)'}
      error={error ?? (!local.valid ? local.error : undefined)}
    />
  )
}

/* ------------------------------------------------------------------ form */

export interface ParamFormProps {
  params: ToolParam[]
  values: JsonObject
  onChange: (values: JsonObject) => void
  errors?: Record<string, string>
  /** keys rendered elsewhere by a specialised UI */
  exclude?: string[]
  pageCount?: number
  idPrefix?: string
}

/** Renders a tool's `params` schema (show_if, secret, list, pages, permissions, replacements, color…). */
export function ParamForm({ params, values, onChange, errors = {}, exclude = [], pageCount, idPrefix }: ParamFormProps) {
  const auto = useId()
  const prefix = idPrefix ?? auto
  const set = (k: string, v: Json) => onChange({ ...values, [k]: v })
  const visible = params.filter((p) => isRenderable(p) && !exclude.includes(p.key) && isVisible(p, values))
  if (!visible.length) return null
  return (
    <div className="grid gap-4">
      {visible.map((p) => {
        const id = `${prefix}-${p.key}`
        const label = p.label ?? humanize(p.key)
        const v = values[p.key]
        const err = errors[p.key]
        switch (p.type) {
          case 'textarea':
            return <Textarea key={p.key} id={id} label={label} help={p.help} error={err} required={p.required} value={String(v ?? '')} onChange={(e) => set(p.key, e.target.value)} />
          case 'number':
            return (
              <Input
                key={p.key}
                id={id}
                type="number"
                label={label}
                help={p.help ?? (p.min !== undefined || p.max !== undefined ? [p.min !== undefined && `min ${p.min}`, p.max !== undefined && `max ${p.max}`].filter(Boolean).join(' · ') : undefined)}
                error={err}
                required={p.required}
                min={p.min}
                max={p.max}
                step={p.step ?? 'any'}
                value={v === null || v === undefined ? '' : String(v)}
                onChange={(e) => set(p.key, e.target.value)}
              />
            )
          case 'select':
            return (
              <Select
                key={p.key}
                id={id}
                label={label}
                help={p.help}
                error={err}
                required={p.required}
                value={String(v ?? '')}
                onChange={(e) => set(p.key, e.target.value)}
                options={(p.options ?? []).map((o) => ({ value: String(o), label: o === '' ? 'Default' : humanize(String(o)) }))}
              />
            )
          case 'boolean':
            return <Toggle key={p.key} id={id} label={label} description={p.help} checked={!!v} onChange={(b) => set(p.key, b)} />
          case 'color':
            return (
              <FieldWrap key={p.key} id={id} label={label} help={p.help} error={err}>
                <div className="flex items-center gap-2">
                  <input type="color" aria-label={`${label} picker`} value={/^#[0-9a-f]{6}$/i.test(String(v)) ? String(v) : '#000000'} onChange={(e) => set(p.key, e.target.value)} className="h-10 w-12 cursor-pointer rounded-lg border border-border bg-surface p-1" />
                  <input id={id} value={String(v ?? '')} onChange={(e) => set(p.key, e.target.value)} className={controlClass + ' h-10 font-mono'} aria-invalid={!!err || undefined} />
                </div>
              </FieldWrap>
            )
          case 'pages':
            return <PageRangeInput key={p.key} id={id} label={label} help={p.help} error={err} required={p.required} value={String(v ?? '')} onChange={(s) => set(p.key, s)} pageCount={pageCount} />
          case 'password':
            return <PasswordInput key={p.key} id={id} name={p.key} label={label} help={p.help ?? (p.secret ? 'Used only for this job and never stored.' : undefined)} error={err} required={p.required} autoComplete="new-password" value={String(v ?? '')} onChange={(e) => set(p.key, e.target.value)} />
          case 'list': {
            const arr = (Array.isArray(v) ? v : []).map(String)
            return p.options?.length ? (
              <CheckboxGroup key={p.key} legend={label} options={p.options} value={arr} onChange={(a) => set(p.key, a)} help={p.help} error={err} />
            ) : (
              <TagInput key={p.key} id={id} label={label} value={arr} onChange={(a) => set(p.key, a)} help={p.help} error={err} required={p.required} />
            )
          }
          case 'permissions': {
            const perms = (v && typeof v === 'object' && !Array.isArray(v) ? v : {}) as JsonObject
            return (
              <fieldset key={p.key} className="space-y-2">
                <legend className="text-sm font-medium">{label}</legend>
                <div className="grid gap-2 sm:grid-cols-2">
                  {PERMISSION_KEYS.map((pk) => (
                    <Checkbox key={pk.key} label={pk.label} checked={perms[pk.key] === undefined ? pk.default : !!perms[pk.key]} onChange={(e) => set(p.key, { ...perms, [pk.key]: e.target.checked })} />
                  ))}
                </div>
              </fieldset>
            )
          }
          case 'replacements':
            return <ReplacementsInput key={p.key} id={id} value={(Array.isArray(v) ? v : []) as JsonObject[]} onChange={(rows) => set(p.key, rows)} error={err} />
          case 'gps': {
            const g = (v && typeof v === 'object' && !Array.isArray(v) ? v : {}) as JsonObject
            return (
              <fieldset key={p.key} className="grid gap-2 sm:grid-cols-2">
                <legend className="mb-1 text-sm font-medium">{label}</legend>
                <Input label="Latitude" type="number" step="any" min={-90} max={90} value={String(g.latitude ?? '')} onChange={(e) => set(p.key, { ...g, latitude: e.target.value })} />
                <Input label="Longitude" type="number" step="any" min={-180} max={180} value={String(g.longitude ?? '')} onChange={(e) => set(p.key, { ...g, longitude: e.target.value })} />
              </fieldset>
            )
          }
          default:
            return <Input key={p.key} id={id} label={label} help={p.help} error={err} required={p.required} value={String(v ?? '')} onChange={(e) => set(p.key, e.target.value)} autoComplete="off" />
        }
      })}
    </div>
  )
}
