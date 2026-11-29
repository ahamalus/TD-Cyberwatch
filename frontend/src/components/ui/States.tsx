import type { ReactNode } from 'react'
import clsx from 'clsx'
import { AlertTriangle, Inbox, Loader2 } from 'lucide-react'
import { useLocation } from 'react-router-dom'
import { ApiError, api } from '../../lib/api'
import { Button, ButtonLink } from './Button'
import { toast } from '../../hooks/useToast'

export function EmptyState({ icon, title, description, action, className }: { icon?: ReactNode; title: ReactNode; description?: ReactNode; action?: ReactNode; className?: string }) {
  return (
    <div className={clsx('flex flex-col items-center justify-center px-6 py-12 text-center', className)}>
      <div className="mb-3 rounded-2xl bg-surface-2 p-3 text-muted">{icon ?? <Inbox className="h-6 w-6" aria-hidden />}</div>
      <p className="font-medium">{title}</p>
      {description && <p className="mt-1 max-w-sm text-sm text-muted">{description}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

export interface ErrorRecovery {
  onRetry?: () => void
  onChangeFile?: () => void
  onPasswordRequired?: () => void
}

/** Shows an API error (message + code) and the recovery action that fits the error code. */
export function ErrorState({ error, title, className, compact, ...recovery }: { error: unknown; title?: string; className?: string; compact?: boolean } & ErrorRecovery) {
  const location = useLocation()
  const e = error instanceof ApiError ? error : new ApiError(0, 'client_error', error instanceof Error ? error.message : String(error ?? 'Unknown error'))
  const actions: ReactNode[] = []
  const next = encodeURIComponent(location.pathname + location.search)
  switch (e.code) {
    case 'plan_required':
    case 'quota_exceeded':
    case 'insufficient_credits':
      actions.push(
        <ButtonLink key="up" to="/billing" size="sm">
          {e.code === 'plan_required' ? 'Upgrade plan' : 'View plans & credits'}
        </ButtonLink>,
      )
      break
    case 'unauthenticated':
      actions.push(
        <ButtonLink key="in" to={`/login?next=${next}`} size="sm">
          Sign in
        </ButtonLink>,
      )
      break
    case 'email_unverified':
      actions.push(
        <Button
          key="ver"
          size="sm"
          onClick={() =>
            api.post('/auth/email/resend').then(
              () => toast.success('Verification email sent', 'Check your inbox for the link.'),
              (err: ApiError) => toast.error('Could not send email', err.message),
            )
          }
        >
          Resend verification email
        </Button>,
      )
      break
    case 'password_required':
    case 'invalid_password':
    case 'wrong_password':
      if (recovery.onPasswordRequired)
        actions.push(
          <Button key="pw" size="sm" onClick={recovery.onPasswordRequired}>
            Enter document password
          </Button>,
        )
      break
    case 'file_too_large':
    case 'unsupported_format':
    case 'infected':
    case 'extension_mismatch':
      if (recovery.onChangeFile)
        actions.push(
          <Button key="cf" size="sm" variant="outline" onClick={recovery.onChangeFile}>
            Choose a different file
          </Button>,
        )
      if (e.code === 'file_too_large')
        actions.push(
          <ButtonLink key="up" to="/billing" size="sm" variant="subtle">
            Increase limit
          </ButtonLink>,
        )
      break
  }
  if (recovery.onRetry && !['plan_required', 'unauthenticated', 'forbidden'].includes(e.code))
    actions.push(
      <Button key="retry" size="sm" variant="outline" onClick={recovery.onRetry}>
        Try again
      </Button>,
    )
  const fieldErrors = Object.entries(e.errors ?? {})
  return (
    <div role="alert" className={clsx('rounded-xl border border-danger/30 bg-danger/5 text-sm', compact ? 'p-3' : 'p-4', className)}>
      <div className="flex items-start gap-3">
        <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-danger" aria-hidden />
        <div className="min-w-0 flex-1">
          <p className="font-medium text-fg">{title ?? e.message}</p>
          {title && <p className="mt-0.5 text-muted">{e.message}</p>}
          {fieldErrors.length > 0 && (
            <ul className="mt-1 list-disc pl-5 text-muted">
              {fieldErrors.map(([k, v]) => (
                <li key={k}>{v[0]}</li>
              ))}
            </ul>
          )}
          <p className="mt-1 font-mono text-xs text-muted">
            code: {e.code}
            {e.status ? ` · HTTP ${e.status}` : ''}
          </p>
          {actions.length > 0 && <div className="mt-3 flex flex-wrap gap-2">{actions}</div>}
        </div>
      </div>
    </div>
  )
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={clsx('animate-pulse rounded-lg bg-surface-2', className)} aria-hidden />
}

export function LoadingBlock({ label = 'Loading…', className }: { label?: string; className?: string }) {
  return (
    <div className={clsx('flex items-center justify-center gap-2 py-10 text-sm text-muted', className)} role="status">
      <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
      {label}
    </div>
  )
}

export function ProgressBar({ value, label, className, tone = 'primary' }: { value: number | null; label: string; className?: string; tone?: 'primary' | 'success' | 'danger' }) {
  const v = value === null ? null : Math.max(0, Math.min(100, Math.round(value)))
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={v ?? undefined}
      className={clsx('h-2 w-full overflow-hidden rounded-full bg-surface-2', className)}
    >
      <div
        className={clsx('h-full rounded-full transition-[width] duration-300', { primary: 'bg-primary', success: 'bg-success', danger: 'bg-danger' }[tone], v === null && 'w-1/3 animate-pulse')}
        style={v === null ? undefined : { width: `${v}%` }}
      />
    </div>
  )
}
