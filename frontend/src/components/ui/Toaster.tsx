import { CheckCircle2, AlertTriangle, Info, XCircle, X } from 'lucide-react'
import clsx from 'clsx'
import { useToastStore } from '../../hooks/useToast'

const icons = { success: CheckCircle2, error: XCircle, info: Info, warning: AlertTriangle }
const tones = { success: 'text-success', error: 'text-danger', info: 'text-link', warning: 'text-warning' }

export function Toaster() {
  const { toasts, dismiss } = useToastStore()
  return (
    <div aria-live="polite" aria-relevant="additions" className="pointer-events-none fixed inset-x-0 bottom-0 z-[100] flex flex-col items-center gap-2 p-4 sm:items-end">
      {toasts.map((t) => {
        const Icon = icons[t.tone]
        return (
          <div key={t.id} role={t.tone === 'error' ? 'alert' : 'status'} className="pointer-events-auto flex w-full max-w-sm animate-fade-in items-start gap-3 rounded-xl border border-border bg-surface p-4 shadow-lift">
            <Icon className={clsx('mt-0.5 h-5 w-5 shrink-0', tones[t.tone])} aria-hidden />
            <div className="min-w-0 flex-1">
              <p className="text-sm font-medium">{t.title}</p>
              {t.description && <p className="mt-0.5 break-words text-sm text-muted">{t.description}</p>}
            </div>
            <button type="button" onClick={() => dismiss(t.id)} className="rounded p-1 text-muted hover:text-fg" aria-label="Dismiss notification">
              <X className="h-4 w-4" aria-hidden />
            </button>
          </div>
        )
      })}
    </div>
  )
}
