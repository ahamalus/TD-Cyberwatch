import { useEffect, useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Building2, Plus, Trash2, UserPlus } from 'lucide-react'
import { api, ApiError, toApiError } from '../../lib/api'
import type { Organisation as Org, Paginated } from '../../lib/types'
import { formatDate } from '../../lib/format'
import { useAuth } from '../../hooks/useAuth'
import { toast } from '../../hooks/useToast'
import { Badge, Button, Card, CardBody, CardHeader, EmptyState, ErrorState, Input, LoadingBlock, Modal, PageHeader, Select, Table } from '../../components/ui'

const ROLES = ['admin', 'member', 'viewer']

function OrgDetail({ uuid }: { uuid: string }) {
  const qc = useQueryClient()
  const me = useAuth((s) => s.user)
  const q = useQuery({ queryKey: ['organisation', uuid], queryFn: async () => (await api.get<{ data: Org }>(`/organisations/${uuid}`)).data })
  const canManage = q.data && ['owner', 'admin'].includes(q.data.role)
  const activity = useQuery({
    queryKey: ['organisation', uuid, 'activity'],
    queryFn: () => api.get<Paginated<{ id?: number; action: string; actor?: string; user?: { name: string }; created_at: string; description?: string }>>(`/organisations/${uuid}/activity`),
    enabled: !!canManage,
  })
  const [email, setEmail] = useState('')
  const [role, setRole] = useState('member')
  const [busy, setBusy] = useState(false)
  const [inviteError, setInviteError] = useState<ApiError | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['organisation', uuid] })
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />
  if (!q.data) return <LoadingBlock />
  const org = q.data
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader title={`Members of ${org.name}`} description={`Your role: ${org.role}`} />
        <Table
          caption="Organisation members"
          rows={org.members ?? []}
          rowKey={(m) => m.user_id}
          empty={<EmptyState title="No members" />}
          columns={[
            { key: 'name', header: 'Name', cell: (m) => <div><p className="font-medium">{m.name}</p><p className="text-xs text-muted">{m.email}</p></div> },
            {
              key: 'role',
              header: 'Role',
              cell: (m) =>
                canManage && m.role !== 'owner' && m.user_id !== me?.id ? (
                  <Select
                    label={`Role for ${m.name}`}
                    labelHidden
                    value={m.role}
                    wrapClassName="w-36"
                    onChange={async (e) => {
                      try {
                        await api.patch(`/organisations/${uuid}/members/${m.user_id}`, { role: e.target.value })
                        toast.success('Role updated')
                        refresh()
                      } catch (err) {
                        toast.error('Could not change role', toApiError(err).message)
                      }
                    }}
                    options={ROLES.map((r) => ({ value: r, label: r.charAt(0).toUpperCase() + r.slice(1) }))}
                  />
                ) : (
                  <Badge>{m.role}</Badge>
                ),
            },
            {
              key: 'x',
              header: <span className="sr-only">Actions</span>,
              cell: (m) =>
                canManage && m.role !== 'owner' && m.user_id !== me?.id ? (
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`Remove ${m.name}`}
                    icon={<Trash2 className="h-4 w-4" aria-hidden />}
                    onClick={async () => {
                      try {
                        await api.del(`/organisations/${uuid}/members/${m.user_id}`)
                        toast.success('Member removed')
                        refresh()
                      } catch (err) {
                        toast.error('Could not remove member', toApiError(err).message)
                      }
                    }}
                  >
                    Remove
                  </Button>
                ) : null,
            },
          ]}
        />
      </Card>
      {canManage && (
        <Card>
          <CardHeader title="Invite people" description="Invitees receive an email with a link to join." />
          <CardBody>
            <form
              className="flex flex-wrap items-end gap-3"
              onSubmit={async (e) => {
                e.preventDefault()
                setBusy(true)
                setInviteError(null)
                try {
                  await api.post(`/organisations/${uuid}/invitations`, { email, role })
                  toast.success('Invitation sent', email)
                  setEmail('')
                  refresh()
                } catch (err) {
                  setInviteError(toApiError(err))
                } finally {
                  setBusy(false)
                }
              }}
            >
              <Input label="Email" type="email" required wrapClassName="min-w-[14rem] flex-1" value={email} onChange={(e) => setEmail(e.target.value)} error={inviteError?.field('email')} />
              <Select label="Role" wrapClassName="w-36" value={role} onChange={(e) => setRole(e.target.value)} options={ROLES.map((r) => ({ value: r, label: r.charAt(0).toUpperCase() + r.slice(1) }))} />
              <Button type="submit" loading={busy} icon={<UserPlus className="h-4 w-4" aria-hidden />}>
                Send invite
              </Button>
            </form>
            {inviteError && !inviteError.field('email') && <ErrorState error={inviteError} compact className="mt-3" />}
            {(org.invitations?.length ?? 0) > 0 && (
              <div className="mt-5">
                <h3 className="mb-2 text-sm font-semibold">Pending invitations</h3>
                <ul className="divide-y divide-border rounded-xl border border-border">
                  {org.invitations!.map((i) => (
                    <li key={i.uuid ?? i.email} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-sm">
                      <span>{i.email}</span>
                      <span className="text-xs text-muted">
                        {i.role}
                        {i.expires_at ? ` · expires ${formatDate(i.expires_at, false)}` : ''}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </CardBody>
        </Card>
      )}
      {canManage && (
        <Card>
          <CardHeader title="Activity" description="Audit log for this organisation." />
          {activity.error ? (
            <div className="p-4">
              <ErrorState error={activity.error} compact />
            </div>
          ) : (
            <Table
              caption="Organisation activity"
              rows={activity.data?.data ?? []}
              rowKey={(a) => `${a.id ?? ''}${a.created_at}${a.action}`}
              empty={<EmptyState title={activity.isLoading ? 'Loading…' : 'No activity yet'} />}
              columns={[
                { key: 'a', header: 'Action', cell: (a) => <span className="font-medium">{a.action}</span> },
                { key: 'u', header: 'By', cell: (a) => <span className="text-muted">{a.user?.name ?? a.actor ?? '—'}</span> },
                { key: 'd', header: 'Details', hideOnMobile: true, cell: (a) => <span className="text-muted">{a.description ?? ''}</span> },
                { key: 't', header: 'When', cell: (a) => <span className="whitespace-nowrap text-muted">{formatDate(a.created_at)}</span> },
              ]}
            />
          )}
        </Card>
      )}
    </div>
  )
}

export default function Organisation() {
  const qc = useQueryClient()
  const user = useAuth((s) => s.user)
  const fetchMe = useAuth((s) => s.fetchMe)
  const list = useQuery({ queryKey: ['organisations'], queryFn: () => api.get<Paginated<Org>>('/organisations') })
  const [selected, setSelected] = useState<string | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  const [createError, setCreateError] = useState<ApiError | null>(null)
  const orgs = useMemo(() => list.data?.data ?? [], [list.data])
  useEffect(() => {
    if (!selected && orgs.length) setSelected(user?.current_organisation?.uuid ?? orgs[0].uuid)
  }, [orgs, selected, user])
  const switchTo = async (uuid: string | null) => {
    try {
      await api.post(`/organisations/${uuid ?? 'personal'}/switch`)
      await fetchMe()
      await qc.invalidateQueries()
      toast.success(uuid ? 'Workspace switched' : 'Switched to personal workspace')
    } catch (e) {
      toast.error('Could not switch', toApiError(e).message)
    }
  }
  return (
    <div className="space-y-6">
      <PageHeader
        title="Organisation"
        description="Share a workspace, files and plan with your team."
        actions={
          <Button icon={<Plus className="h-4 w-4" aria-hidden />} onClick={() => setCreateOpen(true)}>
            New organisation
          </Button>
        }
      />
      <Card>
        <CardHeader title="Your workspaces" description={`Current: ${user?.current_organisation?.name ?? 'Personal workspace'}`} />
        {list.error ? (
          <div className="p-4">
            <ErrorState error={list.error} onRetry={() => list.refetch()} />
          </div>
        ) : (
          <ul className="divide-y divide-border">
            <li className="flex flex-wrap items-center gap-3 px-5 py-3">
              <span className="flex-1 text-sm font-medium">Personal workspace</span>
              {user?.current_organisation ? (
                <Button size="sm" variant="outline" onClick={() => switchTo(null)}>
                  Switch
                </Button>
              ) : (
                <Badge tone="success">Current</Badge>
              )}
            </li>
            {orgs.map((o) => (
              <li key={o.uuid} className="flex flex-wrap items-center gap-3 px-5 py-3">
                <Building2 className="h-4 w-4 text-muted" aria-hidden />
                <button type="button" className="flex-1 text-left text-sm font-medium hover:underline" onClick={() => setSelected(o.uuid)} aria-pressed={selected === o.uuid}>
                  {o.name}
                </button>
                <Badge>{o.role}</Badge>
                {user?.current_organisation?.uuid === o.uuid ? (
                  <Badge tone="success">Current</Badge>
                ) : (
                  <Button size="sm" variant="outline" onClick={() => switchTo(o.uuid)}>
                    Switch
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
      {selected && <OrgDetail key={selected} uuid={selected} />}
      {!list.isLoading && !orgs.length && <EmptyState icon={<Building2 className="h-6 w-6" aria-hidden />} title="No organisations yet" description="Organisations are available on the Business plan and above." />}
      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create organisation"
        footer={
          <>
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              loading={busy}
              disabled={!name.trim()}
              onClick={async () => {
                setBusy(true)
                setCreateError(null)
                try {
                  const res = await api.post<{ data: Org }>('/organisations', { name: name.trim() })
                  toast.success('Organisation created')
                  setCreateOpen(false)
                  setName('')
                  await qc.invalidateQueries({ queryKey: ['organisations'] })
                  await fetchMe()
                  setSelected(res.data.uuid)
                } catch (e) {
                  setCreateError(toApiError(e))
                } finally {
                  setBusy(false)
                }
              }}
            >
              Create
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <Input label="Organisation name" value={name} onChange={(e) => setName(e.target.value)} error={createError?.field('name')} />
          {createError && !createError.field('name') && <ErrorState error={createError} compact />}
        </div>
      </Modal>
    </div>
  )
}
