import { Link, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Coins, FolderOpen, HardDrive, Megaphone, Zap } from 'lucide-react'
import { api } from '../../lib/api'
import type { Announcement, DashboardData, UsageSeries } from '../../lib/types'
import { formatBytes, formatNumber, formatRelative } from '../../lib/format'
import { useAuth } from '../../hooks/useAuth'
import { useTools } from '../../hooks/useTools'
import { Card, CardBody, CardHeader, EmptyState, ErrorState, PageHeader, ProgressBar, Skeleton, Stat, StatusBadge, Table } from '../../components/ui'
import { ToolCard } from '../../components/ToolCard'
import { UsageChart } from '../../components/UsageChart'

export default function Dashboard() {
  const user = useAuth((s) => s.user)
  const [params] = useSearchParams()
  const dash = useQuery({ queryKey: ['dashboard'], queryFn: () => api.get<DashboardData>('/dashboard') })
  const usage = useQuery({ queryKey: ['usage', 30], queryFn: () => api.get<UsageSeries>('/account/usage', { days: 30 }) })
  const ann = useQuery({ queryKey: ['announcements'], queryFn: () => api.get<{ data: Announcement[] }>('/announcements') })
  const { data: tools } = useTools()
  const d = dash.data
  const quick = (d?.top_tools?.length ? d.top_tools.map((t) => tools?.tools.find((x) => x.slug === t.tool)).filter(Boolean) : tools?.tools.filter((t) => t.popular)) ?? []
  const toolName = (slug: string) => tools?.tools.find((t) => t.slug === slug)?.name ?? slug

  return (
    <div className="space-y-6">
      <PageHeader title={`Welcome back${user ? `, ${user.name.split(' ')[0]}` : ''}`} description="Your usage, recent work and shortcuts." />
      {params.get('verified') === '1' && <p className="rounded-xl bg-success/10 px-4 py-3 text-sm text-fg" role="status">Your email address has been verified.</p>}
      {ann.data?.data?.map((a, i) => (
        <div key={i} role="note" className={`flex items-start gap-3 rounded-2xl border p-4 text-sm ${a.level === 'warning' || a.level === 'critical' ? 'border-warning/30 bg-warning/5' : 'border-primary/30 bg-primary-soft'}`}>
          <Megaphone className="mt-0.5 h-4 w-4 shrink-0 text-link" aria-hidden />
          <div>
            <p className="font-semibold">{a.title}</p>
            <p className="text-muted">{a.body}</p>
          </div>
        </div>
      ))}
      {dash.error ? (
        <ErrorState error={dash.error} onRetry={() => dash.refetch()} />
      ) : !d ? (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-28" />
          ))}
        </div>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <Card className="p-5">
            <div className="flex items-start justify-between">
              <div>
                <p className="text-sm text-muted">Jobs today</p>
                <p className="mt-1 text-2xl font-semibold tabular-nums">
                  {formatNumber(d.usage.jobs_today)}
                  {d.usage.daily_limit ? <span className="text-base font-normal text-muted"> / {formatNumber(d.usage.daily_limit)}</span> : null}
                </p>
              </div>
              <div className="rounded-xl bg-primary-soft p-2 text-link">
                <Zap className="h-5 w-5" aria-hidden />
              </div>
            </div>
            {d.usage.daily_limit ? <ProgressBar className="mt-3" value={(d.usage.jobs_today / d.usage.daily_limit) * 100} label="Daily job limit used" /> : <p className="mt-2 text-xs text-muted">No daily limit on your plan</p>}
          </Card>
          <Stat label="Credits balance" value={formatNumber(d.usage.credits_balance)} hint={d.usage.monthly_credits ? `${formatNumber(d.usage.monthly_credits)} included monthly` : undefined} icon={<Coins className="h-5 w-5" aria-hidden />} />
          <Stat label="Storage used" value={formatBytes(d.usage.storage_bytes)} icon={<HardDrive className="h-5 w-5" aria-hidden />} />
          <Stat label="Files" value={formatNumber(d.usage.files_count)} icon={<FolderOpen className="h-5 w-5" aria-hidden />} />
        </div>
      )}

      <div className="grid gap-6 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <Card>
          <CardHeader title="Activity (last 30 days)" />
          <CardBody>
            {usage.error ? (
              <ErrorState error={usage.error} onRetry={() => usage.refetch()} compact />
            ) : usage.data ? (
              <UsageChart
                title="Jobs and credits per day"
                data={usage.data.series}
                xKey="date"
                series={[
                  { key: 'jobs', label: 'Jobs', color: '#1d4ed8' },
                  { key: 'credits', label: 'Credits', color: '#94a3b8' },
                ]}
              />
            ) : (
              <Skeleton className="h-48" />
            )}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Recent files" actions={<Link to="/files" className="text-sm font-medium">View all</Link>} />
          {d?.recent_files?.length ? (
            <ul className="divide-y divide-border">
              {d.recent_files.slice(0, 6).map((f) => (
                <li key={f.uuid} className="flex items-center gap-3 px-5 py-3">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium">{f.name}</p>
                    <p className="text-xs text-muted">
                      {formatBytes(f.size)} · {formatRelative(f.created_at)}
                    </p>
                  </div>
                  <span className="text-xs uppercase text-muted">{f.format}</span>
                </li>
              ))}
            </ul>
          ) : (
            <EmptyState title="No files yet" description="Files you upload appear here." />
          )}
        </Card>
      </div>

      <Card>
        <CardHeader title="Recent jobs" actions={<Link to="/history" className="text-sm font-medium">Full history</Link>} />
        <Table
          caption="Recent jobs"
          rows={d?.recent_jobs ?? []}
          rowKey={(j) => j.uuid}
          empty={<EmptyState title="No jobs yet" description="Run a tool to see it here." action={<Link to="/tools">Browse tools</Link>} />}
          columns={[
            { key: 'tool', header: 'Tool', cell: (j) => <Link to={`/jobs/${j.uuid}`} className="font-medium">{j.tool_name || toolName(j.tool)}</Link> },
            { key: 'file', header: 'File', hideOnMobile: true, cell: (j) => <span className="block max-w-[16rem] truncate text-muted">{j.inputs?.map((i) => i.name).join(', ')}</span> },
            { key: 'status', header: 'Status', cell: (j) => <StatusBadge status={j.status} /> },
            { key: 'when', header: 'When', hideOnMobile: true, cell: (j) => <span className="text-muted">{formatRelative(j.created_at)}</span> },
          ]}
        />
      </Card>

      {quick.length > 0 && (
        <section aria-labelledby="quick-h">
          <h2 id="quick-h" className="mb-3 text-lg font-semibold">
            Quick tools
          </h2>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {quick.slice(0, 8).map((t) => t && <ToolCard key={t.slug} tool={t} compact />)}
          </div>
        </section>
      )}
    </div>
  )
}
