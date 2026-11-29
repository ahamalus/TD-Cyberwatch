import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { api, ApiError, toApiError } from '../../lib/api'
import type { Json } from '../../lib/types'
import { toast } from '../../hooks/useToast'
import { Button, Card, EmptyState, ErrorState, Input, Modal, Table, Textarea, Toggle } from '../../components/ui'
import { useAdmin, type Row } from './common'

export function JsonField({ label, value, onChange, help }: { label: string; value: string; onChange: (v: string) => void; help?: string }) {
  let error: string | undefined
  try {
    if (value.trim()) JSON.parse(value)
  } catch (e) {
    error = `Invalid JSON: ${(e as Error).message}`
  }
  return <Textarea label={label} rows={5} className="font-mono text-xs" value={value} onChange={(e) => onChange(e.target.value)} error={error} help={help} />
}

function EditPlan({ plan, onClose }: { plan: Row; onClose: () => void }) {
  const qc = useQueryClient()
  const [f, setF] = useState({
    name: String(plan.name ?? ''),
    description: String(plan.description ?? ''),
    price_monthly: String(plan.price_monthly ?? ''),
    price_yearly: String(plan.price_yearly ?? ''),
    active: plan.active !== false,
    prices: JSON.stringify(plan.prices ?? {}, null, 2),
    limits: JSON.stringify(plan.limits ?? {}, null, 2),
    features: JSON.stringify(plan.features ?? [], null, 2),
  })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  const save = async () => {
    let parsed: { prices: Json; limits: Json; features: Json }
    try {
      parsed = { prices: JSON.parse(f.prices || '{}'), limits: JSON.parse(f.limits || '{}'), features: JSON.parse(f.features || '[]') }
    } catch {
      return
    }
    setBusy(true)
    setError(null)
    try {
      await api.patch(`/admin/plans/${plan.slug}`, {
        name: f.name,
        description: f.description,
        price_monthly: f.price_monthly === '' ? null : Number(f.price_monthly),
        price_yearly: f.price_yearly === '' ? null : Number(f.price_yearly),
        active: f.active,
        ...parsed,
      })
      toast.success('Plan updated')
      qc.invalidateQueries({ queryKey: ['admin', '/admin/plans'] })
      qc.invalidateQueries({ queryKey: ['plans'] })
      onClose()
    } catch (e) {
      setError(toApiError(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Modal
      open
      onClose={onClose}
      size="lg"
      title={`Edit plan: ${plan.name}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button loading={busy} onClick={save}>
            Save plan
          </Button>
        </>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Input label="Name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} />
        <Toggle label="Active (shown on pricing)" checked={f.active} onChange={(v) => setF({ ...f, active: v })} />
        <Textarea label="Description" wrapClassName="sm:col-span-2" rows={2} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} />
        <Input label={`Monthly price (${String(plan.currency ?? '')})`} type="number" step="0.01" value={f.price_monthly} onChange={(e) => setF({ ...f, price_monthly: e.target.value })} />
        <Input label={`Yearly price (${String(plan.currency ?? '')})`} type="number" step="0.01" value={f.price_yearly} onChange={(e) => setF({ ...f, price_yearly: e.target.value })} />
        <div className="sm:col-span-2">
          <JsonField label="Prices by currency" value={f.prices} onChange={(v) => setF({ ...f, prices: v })} help='e.g. {"USD": {"monthly": 12, "yearly": 120}, "NGN": {"monthly": 15000, "yearly": 150000}}' />
        </div>
        <JsonField label="Limits" value={f.limits} onChange={(v) => setF({ ...f, limits: v })} />
        <JsonField label="Features" value={f.features} onChange={(v) => setF({ ...f, features: v })} />
        {error && <ErrorState error={error} compact className="sm:col-span-2" />}
      </div>
    </Modal>
  )
}

export default function Plans() {
  const list = useAdmin('/admin/plans')
  const [edit, setEdit] = useState<Row | null>(null)
  return (
    <Card>
      {list.error ? (
        <div className="p-4">
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        </div>
      ) : (
        <Table
          caption="Plans"
          rows={list.data?.rows ?? []}
          rowKey={(p) => String(p.slug)}
          empty={<EmptyState title={list.isLoading ? 'Loading…' : 'No plans'} />}
          columns={[
            { key: 'n', header: 'Plan', cell: (p) => <div><p className="font-medium">{String(p.name)}</p><p className="font-mono text-xs text-muted">{String(p.slug)}</p></div> },
            { key: 't', header: 'Tier', cell: (p) => String(p.tier ?? '—') },
            { key: 'm', header: 'Monthly', cell: (p) => `${p.price_monthly ?? '—'} ${p.currency ?? ''}` },
            { key: 'y', header: 'Yearly', hideOnMobile: true, cell: (p) => `${p.price_yearly ?? '—'} ${p.currency ?? ''}` },
            { key: 'x', header: <span className="sr-only">Edit</span>, cell: (p) => <Button size="sm" variant="ghost" onClick={() => setEdit(p)}>Edit</Button> },
          ]}
        />
      )}
      {edit && <EditPlan plan={edit} onClose={() => setEdit(null)} />}
    </Card>
  )
}
