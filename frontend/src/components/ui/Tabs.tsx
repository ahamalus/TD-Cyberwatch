import { useId, useRef, type KeyboardEvent, type ReactNode } from 'react'
import clsx from 'clsx'

export interface TabItem {
  id: string
  label: ReactNode
  badge?: ReactNode
}

/** WAI-ARIA tabs with roving focus (arrow keys, Home/End). Render panels with <TabPanel>. */
export function Tabs({ tabs, value, onChange, className, label }: { tabs: TabItem[]; value: string; onChange: (id: string) => void; className?: string; label: string }) {
  const base = useId()
  const refs = useRef<(HTMLButtonElement | null)[]>([])
  const onKey = (e: KeyboardEvent, i: number) => {
    let n = i
    if (e.key === 'ArrowRight') n = (i + 1) % tabs.length
    else if (e.key === 'ArrowLeft') n = (i - 1 + tabs.length) % tabs.length
    else if (e.key === 'Home') n = 0
    else if (e.key === 'End') n = tabs.length - 1
    else return
    e.preventDefault()
    onChange(tabs[n].id)
    refs.current[n]?.focus()
  }
  return (
    <div role="tablist" aria-label={label} className={clsx('scroll-thin flex gap-1 overflow-x-auto border-b border-border', className)}>
      {tabs.map((t, i) => {
        const active = t.id === value
        return (
          <button
            key={t.id}
            ref={(el) => {
              refs.current[i] = el
            }}
            role="tab"
            type="button"
            id={`${base}-${t.id}`}
            aria-selected={active}
            aria-controls={`tabpanel-${t.id}`}
            tabIndex={active ? 0 : -1}
            onClick={() => onChange(t.id)}
            onKeyDown={(e) => onKey(e, i)}
            className={clsx(
              '-mb-px inline-flex items-center gap-2 whitespace-nowrap border-b-2 px-3 py-2.5 text-sm font-medium transition-colors',
              active ? 'border-primary text-fg' : 'border-transparent text-muted hover:text-fg',
            )}
          >
            {t.label}
            {t.badge}
          </button>
        )
      })}
    </div>
  )
}

export function TabPanel({ id, active, children, className }: { id: string; active: boolean; children: ReactNode; className?: string }) {
  if (!active) return null
  return (
    <div role="tabpanel" id={`tabpanel-${id}`} tabIndex={0} className={clsx('focus-visible:outline-offset-4', className)}>
      {children}
    </div>
  )
}
