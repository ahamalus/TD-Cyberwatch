import { useState } from 'react'
import { formatDate, formatMoney } from '../../lib/format'
import { Card, EmptyState, ErrorState, Input, Pagination, StatusBadge, Table } from '../../components/ui'
import { useAdmin, rowId } from './common'

export function AuditLogs() {
  const [action, setAction] = useState('')
  const [user, setUser] = useState('')
  const [page, setPage] = useState(1)
  const list = useAdmin('/admin/audit-logs', { action, user, page })
  return (
    <Card>
      <div className="flex flex-wrap gap-3 border-b border-border p-4">
        <Input label="Action" wrapClassName="w-48" value={action} onChange={(e) => { setAction(e.target.value); setPage(1) }} placeholder="e.g. user.login" />
        <Input label="User" wrapClassName="w-56" value={user} onChange={(e) => { setUser(e.target.value); setPage(1) }} placeholder="Email or ID" />
      </div>
      {list.error ? (
        <div className="p-4">
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        </div>
      ) : (
        <Table
          dense
          caption="Audit logs"
          rows={list.data?.rows ?? []}
          rowKey={(r) => rowId(r) + String(r.created_at)}
          empty={<EmptyState title={list.isLoading ? 'Loading…' : 'No entries'} />}
          columns={[
            { key: 't', header: 'When', cell: (r) => <span className="whitespace-nowrap text-muted">{formatDate(String(r.created_at))}</span> },
            { key: 'u', header: 'User', cell: (r) => String((r.user as { email?: string })?.email ?? r.user_email ?? r.user_id ?? '—') },
            { key: 'a', header: 'Action', cell: (r) => <code className="font-mono text-xs">{String(r.action)}</code> },
            { key: 'ip', header: 'IP', hideOnMobile: true, cell: (r) => <span className="text-muted">{String(r.ip ?? r.ip_address ?? '—')}</span> },
            { key: 'd', header: 'Details', hideOnMobile: true, cell: (r) => <span className="block max-w-[20rem] truncate text-xs text-muted">{r.metadata ? JSON.stringify(r.metadata) : String(r.description ?? '')}</span> },
          ]}
        />
      )}
      <Pagination page={page} lastPage={list.data?.lastPage ?? 1} onChange={setPage} />
    </Card>
  )
}

export function Payments() {
  const [page, setPage] = useState(1)
  const list = useAdmin('/admin/payments', { page })
  return (
    <Card>
      {list.error ? (
        <div className="p-4">
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        </div>
      ) : (
        <Table
          caption="Payments"
          rows={list.data?.rows ?? []}
          rowKey={rowId}
          empty={<EmptyState title={list.isLoading ? 'Loading…' : 'No payments'} />}
          columns={[
            { key: 't', header: 'Date', cell: (r) => <span className="whitespace-nowrap text-muted">{formatDate(String(r.created_at))}</span> },
            { key: 'u', header: 'Customer', cell: (r) => String((r.user as { email?: string })?.email ?? r.email ?? '—') },
            { key: 'g', header: 'Gateway', hideOnMobile: true, cell: (r) => String(r.gateway) },
            { key: 'r', header: 'Reference', hideOnMobile: true, cell: (r) => <code className="font-mono text-xs">{String(r.reference ?? '—')}</code> },
            { key: 'a', header: 'Amount', cell: (r) => formatMoney(Number(r.amount), String(r.currency ?? 'USD')) },
            { key: 's', header: 'Status', cell: (r) => <StatusBadge status={String(r.status)} /> },
          ]}
        />
      )}
      <Pagination page={page} lastPage={list.data?.lastPage ?? 1} onChange={setPage} />
    </Card>
  )
}
