import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Activity, AlertOctagon, Database, Users } from 'lucide-react'
import { api } from '../../lib/api'
import type { Json } from '../../lib/types'
import { formatBytes, formatDuration, formatMoney, formatNumber } from '../../lib/format'
import { Card, CardBody, CardHeader, ErrorState, Input, Skeleton, Stat } from '../../components/ui'
import { UsageChart } from '../../components/UsageChart'

interface Stats {
  totals: { users: number; active_users_30d: number; jobs_today: number; jobs_month: number; storage_bytes: number; failed_jobs_7d: number; revenue_by_currency: Record<string, number> }
  series: { date: string; jobs: number; failed: number; signups: number }[]
  top_tools: { tool: string; count: number }[]
  formats: { format: string; count: number }[] | Record<string, number>
  plans: { plan: string; count: number }[]
  performance: { avg_duration_ms: number; p95_duration_ms: number }
  api: { requests_7d: number }
}

const iso = (d: Date) => d.toISOString().slice(0, 10)

function Bars({ rows, label }: { rows: { name: string; count: number }[]; label: string }) {
  const max = Math.max(1, ...rows.map((r) => r.count))
  if (!rows.length) return <p className="text-sm text-muted">No data.</p>
  return (
    <ul className="space-y-2" aria-label={label}>
      {rows.slice(0, 10).map((r) => (
        <li key={r.name} className="text-sm">
          <div className="flex justify-between gap-2">
            <span className="truncate">{r.name}</span>
            <span className="tabular-nums text-muted">{formatNumber(r.count)}</span>
          </div>
          <div className="mt-1 h-1.5 rounded-full bg-surface-2" aria-hidden>
            <div className="h-full rounded-full bg-primary" style={{ width: `${(r.count / max) * 100}%` }} />
          </div>
        </li>
      ))}
    </ul>
  )
}

export default function Overview() {
  const today = new Date()
  const [from, setFrom] = useState(iso(new Date(today.getTime() - 29 * 86400000)))
  const [to, setTo] = useState(iso(today))
  const q = useQuery({ queryKey: ['admin', 'stats', from, to], queryFn: () => api.get<Stats>('/admin/stats', { from, to }), placeholderData: (p) => p })
  const s = q.data
  const formats = s ? (Array.isArray(s.formats) ? s.formats.map((f) => ({ name: f.format, count: f.count })) : Object.entries(s.formats as Record<string, Json>).map(([k, v]) => ({ name: k, count: Number(v) }))) : []
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end gap-3">
        <Input label="From" type="date" value={from} max={to} onChange={(e) => setFrom(e.target.value)} wrapClassName="w-40" />
        <Input label="To" type="date" value={to} min={from} onChange={(e) => setTo(e.target.value)} wrapClassName="w-40" />
      </div>
      {q.error ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : !s ? (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-28" />
          ))}
        </div>
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Stat label="Users" value={formatNumber(s.totals.users)} hint={`${formatNumber(s.totals.active_users_30d)} active in 30 days`} icon={<Users className="h-5 w-5" aria-hidden />} />
            <Stat label="Jobs today" value={formatNumber(s.totals.jobs_today)} hint={`${formatNumber(s.totals.jobs_month)} this month`} icon={<Activity className="h-5 w-5" aria-hidden />} />
            <Stat label="Failed jobs (7 days)" value={formatNumber(s.totals.failed_jobs_7d)} icon={<AlertOctagon className="h-5 w-5" aria-hidden />} />
            <Stat label="Storage" value={formatBytes(s.totals.storage_bytes)} icon={<Database className="h-5 w-5" aria-hidden />} />
          </div>
          <Card>
            <CardHeader title="Jobs, failures and sign-ups" />
            <CardBody>
              <UsageChart
                title="Jobs, failed jobs and sign-ups per day"
                type="line"
                data={s.series}
                xKey="date"
                series={[
                  { key: 'jobs', label: 'Jobs', color: '#1d4ed8' },
                  { key: 'failed', label: 'Failed', color: '#dc2626' },
                  { key: 'signups', label: 'Sign-ups', color: '#16a34a' },
                ]}
              />
            </CardBody>
          </Card>
          <div className="grid gap-6 lg:grid-cols-3">
            <Card>
              <CardHeader title="Top tools" />
              <CardBody>
                <Bars label="Top tools" rows={s.top_tools.map((t) => ({ name: t.tool, count: t.count }))} />
              </CardBody>
            </Card>
            <Card>
              <CardHeader title="File formats" />
              <CardBody>
                <Bars label="File formats" rows={formats} />
              </CardBody>
            </Card>
            <Card>
              <CardHeader title="Plans" />
              <CardBody>
                <Bars label="Users by plan" rows={s.plans.map((p) => ({ name: p.plan, count: p.count }))} />
              </CardBody>
            </Card>
          </div>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Stat label="Avg job duration" value={formatDuration(s.performance.avg_duration_ms)} />
            <Stat label="p95 job duration" value={formatDuration(s.performance.p95_duration_ms)} />
            <Stat label="API requests (7 days)" value={formatNumber(s.api.requests_7d)} />
            <Card className="p-5">
              <p className="text-sm text-muted">Revenue</p>
              {Object.keys(s.totals.revenue_by_currency ?? {}).length ? (
                <ul className="mt-1 space-y-0.5">
                  {Object.entries(s.totals.revenue_by_currency).map(([c, v]) => (
                    <li key={c} className="text-lg font-semibold tabular-nums">
                      {formatMoney(Number(v), c)}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-1 text-lg font-semibold">—</p>
              )}
            </Card>
          </div>
        </>
      )}
    </div>
  )
}
