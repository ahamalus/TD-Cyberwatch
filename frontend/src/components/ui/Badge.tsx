import type { ReactNode } from 'react'
import clsx from 'clsx'

export type BadgeTone = 'neutral' | 'primary' | 'success' | 'warning' | 'danger' | 'navy'

const tones: Record<BadgeTone, string> = {
  neutral: 'bg-surface-2 text-muted border-border',
  primary: 'bg-primary-soft text-link border-primary/20',
  success: 'bg-success/10 text-success border-success/25',
  warning: 'bg-warning/10 text-warning border-warning/25',
  danger: 'bg-danger/10 text-danger border-danger/25',
  navy: 'bg-navy-900 text-white border-navy-900 dark:bg-navy-100 dark:text-navy-900',
}

export function Badge({ tone = 'neutral', children, className, icon }: { tone?: BadgeTone; children: ReactNode; className?: string; icon?: ReactNode }) {
  return (
    <span className={clsx('inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-xs font-medium', tones[tone], className)}>
      {icon}
      {children}
    </span>
  )
}

export function statusTone(status: string | null | undefined): BadgeTone {
  switch (status) {
    case 'completed':
    case 'clean':
    case 'active':
    case 'paid':
    case 'succeeded':
    case 'success':
    case 'signed':
    case 'resolved':
    case 'closed':
      return 'success'
    case 'failed':
    case 'infected':
    case 'error':
    case 'declined':
    case 'suspended':
    case 'banned':
    case 'past_due':
      return 'danger'
    case 'cancelled':
    case 'expired':
    case 'not_scanned':
    case 'revoked':
      return 'neutral'
    case 'pending':
    case 'queued':
    case 'validating':
    case 'open':
    case 'awaiting_reply':
    case 'trialing':
      return 'warning'
    default:
      return 'primary'
  }
}

export function StatusBadge({ status }: { status: string | null | undefined }) {
  return <Badge tone={statusTone(status)}>{(status ?? 'unknown').replace(/_/g, ' ')}</Badge>
}
