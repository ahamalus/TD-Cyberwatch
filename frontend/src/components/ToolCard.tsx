import { Link } from 'react-router-dom'
import clsx from 'clsx'
import { Lock, Sparkles } from 'lucide-react'
import type { Tool } from '../lib/types'
import { iconFor } from '../lib/icons'
import { planLabel } from '../lib/tools'
import { Badge } from './ui'

export function ToolIcon({ name, className }: { name: string; className?: string }) {
  const Icon = iconFor(name)
  return <Icon className={className} aria-hidden />
}

export function ToolCard({ tool, compact, query }: { tool: Tool; compact?: boolean; query?: string }) {
  const locked = tool.allowed === false
  return (
    <Link
      to={`/tools/${tool.slug}${query ?? ''}`}
      className={clsx(
        'group relative flex h-full flex-col rounded-2xl border border-border bg-surface text-fg no-underline shadow-soft transition hover:-translate-y-0.5 hover:border-primary/40 hover:no-underline hover:shadow-lift',
        compact ? 'p-4' : 'p-5',
        tool.enabled === false && 'opacity-60',
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="rounded-xl bg-primary-soft p-2.5 text-link">
          <ToolIcon name={tool.icon} className="h-5 w-5" />
        </div>
        <div className="flex flex-wrap justify-end gap-1">
          {tool.ai && (
            <Badge tone="primary" icon={<Sparkles className="h-3 w-3" aria-hidden />}>
              AI
            </Badge>
          )}
          {tool.plan !== 'free' && <Badge tone={locked ? 'warning' : 'neutral'}>{planLabel(tool.plan)}</Badge>}
        </div>
      </div>
      <h3 className={clsx('mt-3 font-semibold text-fg', compact ? 'text-sm' : 'text-[0.95rem]')}>{tool.name}</h3>
      {!compact && <p className="mt-1 line-clamp-2 text-sm text-muted">{tool.description}</p>}
      {locked && (
        <span className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-warning">
          <Lock className="h-3 w-3" aria-hidden /> Upgrade to {planLabel(tool.plan)}
        </span>
      )}
      {tool.enabled === false && <span className="mt-3 text-xs text-muted">Temporarily unavailable</span>}
    </Link>
  )
}
