import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { api, toApiError } from '../../lib/api'
import { PLAN_ORDER } from '../../lib/tools'
import { toast } from '../../hooks/useToast'
import { Button, Card, EmptyState, ErrorState, Input, Select, Table, Toggle } from '../../components/ui'
import { useAdmin, type Row } from './common'

function ToolRow({ t }: { t: Row }) {
  const qc = useQueryClient()
  const [minPlan, setMinPlan] = useState(String(t.min_plan ?? t.plan ?? 'free'))
  const [cost, setCost] = useState(String(t.credit_cost ?? t.credits ?? 1))
  const [busy, setBusy] = useState(false)
  const save = async (patch: Record<string, unknown>) => {
    setBusy(true)
    try {
      await api.patch(`/admin/tools/${t.slug}`, patch)
      toast.success(`${t.name} updated`)
      qc.invalidateQueries({ queryKey: ['admin', '/admin/tools'] })
      qc.invalidateQueries({ queryKey: ['tools'] })
    } catch (e) {
      toast.error('Update failed', toApiError(e).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="flex flex-wrap items-end gap-3">
      <div className="w-32">
        <Toggle label="Enabled" checked={t.enabled !== false} onChange={(v) => save({ enabled: v })} disabled={busy} />
      </div>
      <Select label="Minimum plan" wrapClassName="w-40" value={minPlan} onChange={(e) => setMinPlan(e.target.value)} options={PLAN_ORDER.map((p) => ({ value: p, label: p }))} />
      <Input label="Credit cost" type="number" min={0} wrapClassName="w-28" value={cost} onChange={(e) => setCost(e.target.value)} />
      <Button size="sm" variant="outline" loading={busy} onClick={() => save({ min_plan: minPlan, credit_cost: Number(cost) })}>
        Save
      </Button>
    </div>
  )
}

export default function Tools() {
  const list = useAdmin('/admin/tools')
  const [q, setQ] = useState('')
  const rows = (list.data?.rows ?? []).filter((t) => !q || `${t.name} ${t.slug} ${t.category}`.toLowerCase().includes(q.toLowerCase()))
  return (
    <Card>
      <div className="border-b border-border p-4">
        <Input label="Filter tools" type="search" wrapClassName="max-w-sm" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      {list.error ? (
        <div className="p-4">
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        </div>
      ) : (
        <Table
          caption="Tools"
          rows={rows}
          rowKey={(t) => String(t.slug)}
          empty={<EmptyState title={list.isLoading ? 'Loading…' : 'No tools'} />}
          columns={[
            { key: 'n', header: 'Tool', cell: (t) => <div><p className="font-medium">{String(t.name)}</p><p className="font-mono text-xs text-muted">{String(t.slug)}</p></div> },
            { key: 'c', header: 'Category', hideOnMobile: true, cell: (t) => <span className="text-muted">{String(t.category)}</span> },
            { key: 'e', header: 'Settings', cell: (t) => <ToolRow t={t} /> },
          ]}
        />
      )}
    </Card>
  )
}
