import { useState } from 'react'
import { formatDate } from '../../lib/format'
import { Card, EmptyState, ErrorState, Pagination, Table } from '../../components/ui'
import { useAdmin, rowId } from './common'

export default function Organisations() {
  const [page, setPage] = useState(1)
  const list = useAdmin('/admin/organisations', { page })
  return (
    <Card>
      {list.error ? (
        <div className="p-4">
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        </div>
      ) : (
        <Table
          caption="Organisations"
          rows={list.data?.rows ?? []}
          rowKey={rowId}
          empty={<EmptyState title={list.isLoading ? 'Loading…' : 'No organisations'} />}
          columns={[
            { key: 'n', header: 'Name', cell: (o) => <span className="font-medium">{String(o.name)}</span> },
            { key: 'o', header: 'Owner', hideOnMobile: true, cell: (o) => <span className="text-muted">{String((o.owner as { email?: string })?.email ?? o.owner_email ?? '—')}</span> },
            { key: 'm', header: 'Members', cell: (o) => String(o.members_count ?? '—') },
            { key: 'p', header: 'Plan', hideOnMobile: true, cell: (o) => String((o.plan as { name?: string })?.name ?? o.plan ?? '—') },
            { key: 'd', header: 'Created', hideOnMobile: true, cell: (o) => <span className="text-muted">{formatDate(String(o.created_at), false)}</span> },
          ]}
        />
      )}
      <Pagination page={page} lastPage={list.data?.lastPage ?? 1} onChange={setPage} />
    </Card>
  )
}
