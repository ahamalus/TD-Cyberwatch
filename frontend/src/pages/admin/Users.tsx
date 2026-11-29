import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { api, ApiError, toApiError } from '../../lib/api'
import { formatDate } from '../../lib/format'
import { usePlans } from '../../hooks/useTools'
import { toast } from '../../hooks/useToast'
import { Badge, Button, Card, EmptyState, ErrorState, Input, Modal, Pagination, Select, StatusBadge, Table, Textarea } from '../../components/ui'
import { useAdmin, type Row } from './common'

const ROLES = ['user', 'support', 'admin', 'super_admin']
const STATUSES = ['active', 'suspended']

function EditUser({ user, onClose }: { user: Row | null; onClose: () => void }) {
  const qc = useQueryClient()
  const plans = usePlans()
  const [form, setForm] = useState<{ role: string; status: string; plan: string; credits_adjustment: string; note: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  const f = form ?? (user ? { role: String(user.role ?? 'user'), status: String(user.status ?? 'active'), plan: String((user.plan as { slug?: string })?.slug ?? user.plan_slug ?? user.plan ?? ''), credits_adjustment: '', note: '' } : null)
  if (!user || !f) return null
  return (
    <Modal
      open={!!user}
      onClose={() => {
        setForm(null)
        onClose()
      }}
      title={`Edit ${user.name}`}
      description={String(user.email)}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            loading={busy}
            onClick={async () => {
              setBusy(true)
              setError(null)
              try {
                await api.patch(`/admin/users/${user.id}`, {
                  role: f.role,
                  status: f.status,
                  plan: f.plan || undefined,
                  ...(f.credits_adjustment ? { credits_adjustment: Number(f.credits_adjustment) } : {}),
                  note: f.note || undefined,
                })
                toast.success('User updated')
                qc.invalidateQueries({ queryKey: ['admin', '/admin/users'] })
                setForm(null)
                onClose()
              } catch (e) {
                setError(toApiError(e))
              } finally {
                setBusy(false)
              }
            }}
          >
            Save changes
          </Button>
        </>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Select label="Role" value={f.role} onChange={(e) => setForm({ ...f, role: e.target.value })} options={ROLES.map((r) => ({ value: r, label: r }))} />
        <Select label="Status" value={f.status} onChange={(e) => setForm({ ...f, status: e.target.value })} options={STATUSES.map((r) => ({ value: r, label: r }))} />
        <Select label="Plan" value={f.plan} onChange={(e) => setForm({ ...f, plan: e.target.value })} options={[{ value: '', label: '— unchanged —' }, ...(plans.data ?? []).map((p) => ({ value: p.slug, label: p.name }))]} />
        <Input label="Credit adjustment" type="number" help="Positive adds, negative removes." value={f.credits_adjustment} onChange={(e) => setForm({ ...f, credits_adjustment: e.target.value })} />
        <Textarea label="Note (audit log)" wrapClassName="sm:col-span-2" rows={2} value={f.note} onChange={(e) => setForm({ ...f, note: e.target.value })} />
        {error && <ErrorState error={error} compact className="sm:col-span-2" />}
      </div>
    </Modal>
  )
}

export default function Users() {
  const [q, setQ] = useState('')
  const [role, setRole] = useState('')
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  const [edit, setEdit] = useState<Row | null>(null)
  const list = useAdmin('/admin/users', { q, role, status, page })
  return (
    <Card>
      <div className="flex flex-wrap items-end gap-3 border-b border-border p-4">
        <Input label="Search" type="search" placeholder="Name or email" wrapClassName="min-w-[12rem] flex-1" value={q} onChange={(e) => { setQ(e.target.value); setPage(1) }} />
        <Select label="Role" wrapClassName="w-40" value={role} onChange={(e) => setRole(e.target.value)} options={[{ value: '', label: 'Any' }, ...ROLES.map((r) => ({ value: r, label: r }))]} />
        <Select label="Status" wrapClassName="w-40" value={status} onChange={(e) => setStatus(e.target.value)} options={[{ value: '', label: 'Any' }, ...STATUSES.map((r) => ({ value: r, label: r }))]} />
      </div>
      {list.error ? (
        <div className="p-4">
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        </div>
      ) : (
        <Table
          caption="Users"
          rows={list.data?.rows ?? []}
          rowKey={(u) => String(u.id)}
          empty={<EmptyState title={list.isLoading ? 'Loading…' : 'No users found'} />}
          columns={[
            { key: 'n', header: 'User', cell: (u) => <div><p className="font-medium">{String(u.name)}</p><p className="text-xs text-muted">{String(u.email)}</p></div> },
            { key: 'r', header: 'Role', cell: (u) => <Badge>{String(u.role)}</Badge> },
            { key: 'p', header: 'Plan', hideOnMobile: true, cell: (u) => String((u.plan as { name?: string })?.name ?? u.plan ?? '—') },
            { key: 'c', header: 'Credits', hideOnMobile: true, cell: (u) => String(u.credits_balance ?? '—') },
            { key: 's', header: 'Status', cell: (u) => <StatusBadge status={String(u.status ?? 'active')} /> },
            { key: 'd', header: 'Joined', hideOnMobile: true, cell: (u) => <span className="text-muted">{formatDate(String(u.created_at), false)}</span> },
            { key: 'x', header: <span className="sr-only">Edit</span>, cell: (u) => <Button size="sm" variant="ghost" onClick={() => setEdit(u)}>Edit</Button> },
          ]}
        />
      )}
      <Pagination page={page} lastPage={list.data?.lastPage ?? 1} onChange={setPage} />
      <EditUser key={String(edit?.id)} user={edit} onClose={() => setEdit(null)} />
    </Card>
  )
}
