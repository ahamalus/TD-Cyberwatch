import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import clsx from 'clsx'

/** Disclosure-style popover: button toggles a panel; closes on Escape or outside click. */
export function Popover({ button, children, align = 'right', label, panelClassName }: { button: (open: boolean) => ReactNode; children: (close: () => void) => ReactNode; align?: 'left' | 'right'; label: string; panelClassName?: string }) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const btn = useRef<HTMLButtonElement>(null)
  const id = useId()
  useEffect(() => {
    if (!open) return
    const onDoc = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false)
        btn.current?.focus()
      }
    }
    document.addEventListener('mousedown', onDoc)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDoc)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])
  return (
    <div ref={ref} className="relative">
      <button ref={btn} type="button" aria-expanded={open} aria-controls={id} aria-label={label} onClick={() => setOpen((o) => !o)} className="flex items-center rounded-xl">
        {button(open)}
      </button>
      {open && (
        <div id={id} className={clsx('absolute z-50 mt-2 w-72 max-w-[calc(100vw-2rem)] animate-fade-in rounded-2xl border border-border bg-surface p-2 shadow-lift', align === 'right' ? 'right-0' : 'left-0', panelClassName)}>
          {children(() => setOpen(false))}
        </div>
      )}
    </div>
  )
}
