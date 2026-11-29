import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { api, ApiError, toApiError } from '../../lib/api'
import { formatDate } from '../../lib/format'
import { toast } from '../../hooks/useToast'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorState, Input, Modal, Select, Table, Textarea, Toggle } from '../../components/ui'
import { useAdmin, rowId, type Row } from './common'

const toLocal = (v: unknown) => (v ? String(v).slice(0, 16) : '')

function AnnouncementForm({ item, onClose }: { item: Row | 'new'; onClose: () => void }) {
  const qc = useQueryClient()
  const isNew = item === 'new'
  const a = isNew ? ({} as Row) : item
  const [f, setF] = useState({ title: String(a.title ?? ''), body: String(a.body ?? ''), level: String(a.level ?? 'info'), active: a.active !== false, starts_at: toLocal(a.starts_at), ends_at: toLocal(a.ends_at) })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  return (
    <Modal
      open
      onClose={onClose}
      title={isNew ? 'New announcement' : 'Edit announcement'}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button
            loading={busy}
            disabled={!f.title.trim() || !f.body.trim()}
            onClick={async () => {
              setBusy(true)
              setError(null)
              const body = { ...f, starts_at: f.starts_at ? new Date(f.starts_at).toISOString() : null, ends_at: f.ends_at ? new Date(f.ends_at).toISOString() : null }
              try {
                if (isNew) await api.post('/admin/announcements', body)
                else await api.patch(`/admin/announcements/${rowId(a)}`, body)
                toast.success('Announcement saved')
                qc.invalidateQueries({ queryKey: ['admin', '/admin/announcements'] })
                qc.invalidateQueries({ queryKey: ['announcements'] })
                onClose()
              } catch (e) {
                setError(toApiError(e))
              } finally {
                setBusy(false)
              }
            }}
          >
            Save
          </Button>
        </>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Input label="Title" wrapClassName="sm:col-span-2" value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} />
        <Textarea label="Message" wrapClassName="sm:col-span-2" rows={3} value={f.body} onChange={(e) => setF({ ...f, body: e.target.value })} />
        <Select label="Level" value={f.level} onChange={(e) => setF({ ...f, level: e.target.value })} options={['info', 'success', 'warning', 'critical'].map((l) => ({ value: l, label: l }))} />
        <Toggle label="Active" checked={f.active} onChange={(v) => setF({ ...f, active: v })} />
        <Input label="Starts" type="datetime-local" value={f.starts_at} onChange={(e) => setF({ ...f, starts_at: e.target.value })} />
        <Input label="Ends" type="datetime-local" value={f.ends_at} onChange={(e) => setF({ ...f, ends_at: e.target.value })} />
        {error && <ErrorState error={error} compact className="sm:col-span-2" />}
      </div>
    </Modal>
  )
}

export default function Announcements() {
  const qc = useQueryClient()
  const list = useAdmin('/admin/announcements')
  const [edit, setEdit] = useState<Row | 'new' | null>(null)
  return (
    <Card>
      <CardHeader title="Announcements" description="Shown on users’ dashboards while active." actions={<Button size="sm" icon={<Plus className="h-4 w-4" aria-hidden />} onClick={() => setEdit('new')}>New</Button>} />
      {list.error ? (
        <div className="p-4">
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        </div>
      ) : (
        <Table
          caption="Announcements"
          rows={list.data?.rows ?? []}
          rowKey={rowId}
          empty={<EmptyState title={list.isLoading ? 'Loading…' : 'No announcements'} />}
          columns={[
            { key: 't', header: 'Title', cell: (a) => <span className="font-medium">{String(a.title)}</span> },
            { key: 'l', header: 'Level', cell: (a) => <Badge tone={a.level === 'warning' || a.level === 'critical' ? 'warning' : 'primary'}>{String(a.level)}</Badge> },
            { key: 'a', header: 'Active', cell: (a) => (a.active !== false ? <Badge tone="success">active</Badge> : <Badge>inactive</Badge>) },
            { key: 'w', header: 'Window', hideOnMobile: true, cell: (a) => <span className="text-xs text-muted">{a.starts_at ? formatDate(String(a.starts_at)) : 'now'} → {a.ends_at ? formatDate(String(a.ends_at)) : 'open'}</span> },
            {
              key: 'x',
              header: <span className="sr-only">Actions</span>,
              cell: (a) => (
                <div className="flex justify-end gap-1">
                  <Button size="sm" variant="ghost" onClick={() => setEdit(a)}>
                    Edit
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={async () => {
                      try {
                        await api.del(`/admin/announcements/${rowId(a)}`)
                        toast.success('Deleted')
                        qc.invalidateQueries({ queryKey: ['admin', '/admin/announcements'] })
                      } catch (e) {
                        toast.error('Could not delete', toApiError(e).message)
                      }
                    }}
                  >
                    Delete
                  </Button>
                </div>
              ),
            },
          ]}
        />
      )}
      {edit && <AnnouncementForm item={edit} onClose={() => setEdit(null)} />}
    </Card>
  )
}
