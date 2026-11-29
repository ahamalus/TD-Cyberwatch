import { useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound, Plus, Send, Trash2, Webhook as WebhookIcon } from 'lucide-react'
import clsx from 'clsx'
import { api, request, toApiError } from '../../lib/api'
import type { ApiKey, Paginated, Webhook } from '../../lib/types'
import { formatDate, formatRelative } from '../../lib/format'
import { toast } from '../../hooks/useToast'
import { Badge, Button, Card, CardHeader, Checkbox, EmptyState, ErrorState, Input, LoadingBlock, Modal, PageHeader, Select, Table, Tabs, TabPanel } from '../../components/ui'
import { CopyButton } from '../../components/CopyButton'

const EVENTS = ['job.completed', 'job.failed', 'batch.completed', 'signature.completed']

function SecretOnce({ secret, title, onClose }: { secret: string | null; title: string; onClose: () => void }) {
  return (
    <Modal open={!!secret} onClose={onClose} title={title} description="Copy it now — for your security it will not be shown again." footer={<Button onClick={onClose}>I’ve stored it safely</Button>}>
      <div className="space-y-3">
        <code className="block break-all rounded-xl bg-navy-950 p-4 font-mono text-sm text-navy-50">{secret}</code>
        <CopyButton value={secret ?? ''} label="Copy secret" />
      </div>
    </Modal>
  )
}

function ApiKeys() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['api-keys'], queryFn: () => api.get<Paginated<ApiKey>>('/api-keys') })
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [env, setEnv] = useState('live')
  const [busy, setBusy] = useState(false)
  const [secret, setSecret] = useState<string | null>(null)
  const [revoke, setRevoke] = useState<ApiKey | null>(null)
  return (
    <Card>
      <CardHeader
        title="API keys"
        description="Authenticate requests to the public API with a bearer key. Test keys run in the sandbox: no credits charged, 1-hour output retention, 2 MB limit."
        actions={
          <Button size="sm" icon={<Plus className="h-4 w-4" aria-hidden />} onClick={() => setOpen(true)}>
            Create key
          </Button>
        }
      />
      {q.error ? (
        <div className="p-4">
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        </div>
      ) : (
        <Table
          caption="API keys"
          rows={q.data?.data ?? []}
          rowKey={(k) => k.uuid}
          empty={<EmptyState icon={<KeyRound className="h-6 w-6" aria-hidden />} title={q.isLoading ? 'Loading…' : 'No API keys yet'} />}
          columns={[
            { key: 'name', header: 'Name', cell: (k) => <span className="font-medium">{k.name}</span> },
            { key: 'prefix', header: 'Key', hideOnMobile: true, cell: (k) => <code className="font-mono text-xs text-muted">{k.prefix ? `${k.prefix}…` : '••••'}</code> },
            { key: 'env', header: 'Mode', cell: (k) => <Badge tone={k.environment === 'test' ? 'warning' : 'success'}>{k.environment ?? 'live'}</Badge> },
            { key: 'used', header: 'Last used', hideOnMobile: true, cell: (k) => <span className="text-muted">{k.last_used_at ? formatRelative(k.last_used_at) : 'Never'}</span> },
            { key: 'created', header: 'Created', hideOnMobile: true, cell: (k) => <span className="text-muted">{formatDate(k.created_at, false)}</span> },
            { key: 'x', header: <span className="sr-only">Actions</span>, cell: (k) => <Button size="sm" variant="ghost" onClick={() => setRevoke(k)} aria-label={`Revoke ${k.name}`} icon={<Trash2 className="h-4 w-4" aria-hidden />}>Revoke</Button> },
          ]}
        />
      )}
      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Create API key"
        footer={
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button
              loading={busy}
              disabled={!name.trim()}
              onClick={async () => {
                setBusy(true)
                try {
                  const res = await api.post<{ data: ApiKey; secret: string }>('/api-keys', { name: name.trim(), environment: env })
                  setOpen(false)
                  setName('')
                  setSecret(res.secret)
                  qc.invalidateQueries({ queryKey: ['api-keys'] })
                } catch (e) {
                  toast.error('Could not create key', toApiError(e).message)
                } finally {
                  setBusy(false)
                }
              }}
            >
              Create key
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Input label="Name" value={name} onChange={(e) => setName(e.target.value)} help="e.g. “Production server” or “CI pipeline”." />
          <Select label="Mode" value={env} onChange={(e) => setEnv(e.target.value)} options={[{ value: 'live', label: 'Live (tdms_live_…)' }, { value: 'test', label: 'Test / sandbox (tdms_test_…)' }]} />
        </div>
      </Modal>
      <SecretOnce secret={secret} title="Your new API key" onClose={() => setSecret(null)} />
      <Modal
        open={!!revoke}
        onClose={() => setRevoke(null)}
        size="sm"
        title="Revoke API key?"
        description={revoke?.name}
        footer={
          <>
            <Button variant="ghost" onClick={() => setRevoke(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              onClick={async () => {
                try {
                  await api.del(`/api-keys/${revoke!.uuid}`)
                  toast.success('Key revoked')
                  qc.invalidateQueries({ queryKey: ['api-keys'] })
                } catch (e) {
                  toast.error('Could not revoke', toApiError(e).message)
                } finally {
                  setRevoke(null)
                }
              }}
            >
              Revoke
            </Button>
          </>
        }
      >
        <p className="text-sm text-muted">Requests using this key will be rejected immediately.</p>
      </Modal>
    </Card>
  )
}

function Webhooks() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['webhooks'], queryFn: () => api.get<Paginated<Webhook>>('/webhooks') })
  const [open, setOpen] = useState(false)
  const [url, setUrl] = useState('')
  const [events, setEvents] = useState<string[]>(['job.completed', 'job.failed'])
  const [busy, setBusy] = useState<string | null>(null)
  const [secret, setSecret] = useState<string | null>(null)
  return (
    <Card>
      <CardHeader
        title="Webhooks"
        description="Receive signed POST requests when jobs, batches and signature requests finish."
        actions={
          <Button size="sm" icon={<Plus className="h-4 w-4" aria-hidden />} onClick={() => setOpen(true)}>
            Add endpoint
          </Button>
        }
      />
      {q.error ? (
        <div className="p-4">
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        </div>
      ) : (
        <Table
          caption="Webhook endpoints"
          rows={q.data?.data ?? []}
          rowKey={(w) => w.uuid}
          empty={<EmptyState icon={<WebhookIcon className="h-6 w-6" aria-hidden />} title={q.isLoading ? 'Loading…' : 'No endpoints yet'} />}
          columns={[
            { key: 'url', header: 'URL', cell: (w) => <span className="block max-w-[18rem] truncate font-mono text-xs">{w.url}</span> },
            { key: 'events', header: 'Events', hideOnMobile: true, cell: (w) => <div className="flex flex-wrap gap-1">{w.events.map((e) => <Badge key={e}>{e}</Badge>)}</div> },
            { key: 'last', header: 'Last delivery', hideOnMobile: true, cell: (w) => <span className="text-muted">{w.last_delivery_at ? `${formatRelative(w.last_delivery_at)}${w.last_status ? ` · ${w.last_status}` : ''}` : '—'}</span> },
            {
              key: 'x',
              header: <span className="sr-only">Actions</span>,
              cell: (w) => (
                <div className="flex justify-end gap-1">
                  <Button
                    size="sm"
                    variant="ghost"
                    loading={busy === `t${w.uuid}`}
                    icon={<Send className="h-4 w-4" aria-hidden />}
                    onClick={async () => {
                      setBusy(`t${w.uuid}`)
                      try {
                        const res = await api.post<{ status?: number; ok?: boolean; message?: string }>(`/webhooks/${w.uuid}/test`)
                        toast.success('Test delivery sent', res?.status ? `Endpoint responded with HTTP ${res.status}` : res?.message)
                        qc.invalidateQueries({ queryKey: ['webhooks'] })
                      } catch (e) {
                        toast.error('Test failed', toApiError(e).message)
                      } finally {
                        setBusy(null)
                      }
                    }}
                  >
                    Test
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`Delete ${w.url}`}
                    icon={<Trash2 className="h-4 w-4" aria-hidden />}
                    onClick={async () => {
                      try {
                        await api.del(`/webhooks/${w.uuid}`)
                        toast.success('Endpoint deleted')
                        qc.invalidateQueries({ queryKey: ['webhooks'] })
                      } catch (e) {
                        toast.error('Could not delete', toApiError(e).message)
                      }
                    }}
                  />
                </div>
              ),
            },
          ]}
        />
      )}
      <div className="border-t border-border px-5 py-4 text-xs text-muted">
        Verify each delivery: header <code className="font-mono">X-MetaStudio-Signature: t=&lt;unix&gt;,v1=&lt;hex&gt;</code> where v1 = HMAC-SHA256(secret, “t.body”). Reject deliveries older than 5 minutes.
      </div>
      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Add webhook endpoint"
        footer={
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button
              loading={busy === 'create'}
              disabled={!/^https:\/\//.test(url) || !events.length}
              onClick={async () => {
                setBusy('create')
                try {
                  const res = await api.post<{ data: Webhook; secret: string }>('/webhooks', { url, events })
                  setOpen(false)
                  setUrl('')
                  setSecret(res.secret)
                  qc.invalidateQueries({ queryKey: ['webhooks'] })
                } catch (e) {
                  toast.error('Could not add endpoint', toApiError(e).message)
                } finally {
                  setBusy(null)
                }
              }}
            >
              Add endpoint
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <Input label="Endpoint URL" type="url" placeholder="https://example.com/webhooks/metastudio" value={url} onChange={(e) => setUrl(e.target.value)} help="Must use HTTPS." />
          <fieldset className="space-y-2">
            <legend className="text-sm font-medium">Events</legend>
            {EVENTS.map((ev) => (
              <Checkbox key={ev} label={ev} checked={events.includes(ev)} onChange={(e) => setEvents(e.target.checked ? [...events, ev] : events.filter((x) => x !== ev))} />
            ))}
          </fieldset>
        </div>
      </Modal>
      <SecretOnce secret={secret} title="Webhook signing secret" onClose={() => setSecret(null)} />
    </Card>
  )
}

/* ---------------------------------------------------------------- OpenAPI viewer (no external scripts) */

type OA = {
  info?: { title?: string; version?: string; description?: string }
  servers?: { url: string }[]
  paths?: Record<string, Record<string, Op>>
  components?: { schemas?: Record<string, unknown> }
}
type Op = {
  summary?: string
  description?: string
  tags?: string[]
  parameters?: { name: string; in: string; required?: boolean; description?: string; schema?: { type?: string } }[]
  requestBody?: { content?: Record<string, { schema?: unknown; example?: unknown }> }
  responses?: Record<string, { description?: string }>
}
const METHODS = ['get', 'post', 'put', 'patch', 'delete']
const METHOD_TONE: Record<string, string> = { get: 'bg-success/10 text-success', post: 'bg-primary-soft text-link', put: 'bg-warning/10 text-warning', patch: 'bg-warning/10 text-warning', delete: 'bg-danger/10 text-danger' }

function resolve(spec: OA, s: unknown, depth = 0): unknown {
  if (!s || typeof s !== 'object' || depth > 4) return s
  const ref = (s as { $ref?: string }).$ref
  if (ref?.startsWith('#/components/schemas/')) return resolve(spec, spec.components?.schemas?.[ref.split('/').pop()!], depth + 1)
  if (Array.isArray(s)) return s.map((x) => resolve(spec, x, depth + 1))
  return Object.fromEntries(Object.entries(s).map(([k, v]) => [k, resolve(spec, v, depth + 1)]))
}

function exampleFrom(schema: unknown): unknown {
  const s = schema as { type?: string; properties?: Record<string, unknown>; example?: unknown; items?: unknown; enum?: unknown[] } | undefined
  if (!s) return null
  if (s.example !== undefined) return s.example
  if (s.enum?.length) return s.enum[0]
  if (s.type === 'object' || s.properties) return Object.fromEntries(Object.entries(s.properties ?? {}).map(([k, v]) => [k, exampleFrom(v)]))
  if (s.type === 'array') return [exampleFrom(s.items)]
  if (s.type === 'integer' || s.type === 'number') return 0
  if (s.type === 'boolean') return false
  return 'string'
}

function curlFor(spec: OA, base: string, path: string, method: string, op: Op): string {
  const lines = [`curl -X ${method.toUpperCase()} "${base}${path}"`, `  -H "Authorization: Bearer $TDMS_KEY"`]
  const content = op.requestBody?.content ?? {}
  if (content['multipart/form-data']) lines.push('  -F file=@document.pdf')
  else if (content['application/json']) {
    const c = content['application/json']
    const ex = c.example ?? exampleFrom(resolve(spec, c.schema))
    lines.push('  -H "Content-Type: application/json"', `  -d '${JSON.stringify(ex)}'`)
  }
  return lines.join(' \\\n')
}

function ApiDocs() {
  const q = useQuery({ queryKey: ['openapi'], queryFn: () => request<OA>('GET', '/api/public/v1/openapi.json', { base: '' }), staleTime: Infinity })
  const [filter, setFilter] = useState('')
  const spec = q.data
  const base = spec?.servers?.[0]?.url ?? `${window.location.origin}/api/public/v1`
  const groups = useMemo(() => {
    const g = new Map<string, { path: string; method: string; op: Op }[]>()
    for (const [path, ops] of Object.entries(spec?.paths ?? {}))
      for (const m of METHODS) {
        const op = ops[m]
        if (!op) continue
        if (filter && !`${path} ${op.summary ?? ''} ${m}`.toLowerCase().includes(filter.toLowerCase())) continue
        const tag = op.tags?.[0] ?? 'General'
        if (!g.has(tag)) g.set(tag, [])
        g.get(tag)!.push({ path, method: m, op })
      }
    return [...g.entries()]
  }, [spec, filter])
  if (q.error) return <ErrorState error={q.error} title="Could not load the API specification" onRetry={() => q.refetch()} />
  if (!spec) return <LoadingBlock />
  return (
    <div className="space-y-6">
      <Card className="p-5">
        <h2 className="text-lg font-semibold">
          {spec.info?.title ?? 'Public API'} <span className="text-sm font-normal text-muted">v{spec.info?.version}</span>
        </h2>
        {spec.info?.description && <p className="mt-1 whitespace-pre-line text-sm text-muted">{spec.info.description}</p>}
        <p className="mt-3 text-sm">
          Base URL: <code className="font-mono text-xs">{base}</code>
        </p>
        <Input label="Filter endpoints" wrapClassName="mt-4 max-w-sm" value={filter} onChange={(e) => setFilter(e.target.value)} type="search" />
      </Card>
      {groups.map(([tag, ops]) => (
        <section key={tag} aria-labelledby={`tag-${tag}`}>
          <h3 id={`tag-${tag}`} className="mb-3 text-base font-semibold">
            {tag}
          </h3>
          <div className="space-y-3">
            {ops.map(({ path, method, op }) => (
              <details key={method + path} className="card group">
                <summary className="flex cursor-pointer list-none flex-wrap items-center gap-3 px-5 py-3">
                  <span className={clsx('w-16 rounded-md px-2 py-0.5 text-center font-mono text-xs font-semibold uppercase', METHOD_TONE[method])}>{method}</span>
                  <code className="break-all font-mono text-sm">{path}</code>
                  {op.summary && <span className="text-sm text-muted">{op.summary}</span>}
                </summary>
                <div className="space-y-4 border-t border-border px-5 py-4 text-sm">
                  {op.description && <p className="whitespace-pre-line text-muted">{op.description}</p>}
                  {op.parameters?.length ? (
                    <div>
                      <h4 className="mb-1 font-semibold">Parameters</h4>
                      <Table
                        dense
                        rows={op.parameters}
                        rowKey={(p) => p.in + p.name}
                        columns={[
                          { key: 'n', header: 'Name', cell: (p) => <code className="font-mono text-xs">{p.name}</code> },
                          { key: 'in', header: 'In', cell: (p) => p.in },
                          { key: 't', header: 'Type', cell: (p) => p.schema?.type ?? '—' },
                          { key: 'r', header: 'Required', cell: (p) => (p.required ? 'Yes' : 'No') },
                          { key: 'd', header: 'Description', cell: (p) => <span className="text-muted">{p.description}</span> },
                        ]}
                      />
                    </div>
                  ) : null}
                  {op.requestBody?.content && (
                    <div>
                      <h4 className="mb-1 font-semibold">Request body</h4>
                      {Object.entries(op.requestBody.content).map(([ct, c]) => (
                        <div key={ct}>
                          <p className="text-xs text-muted">{ct}</p>
                          <pre className="scroll-thin mt-1 max-h-64 overflow-auto rounded-xl bg-surface-2 p-3 font-mono text-xs">{JSON.stringify(c.example ?? resolve(spec, c.schema), null, 2)}</pre>
                        </div>
                      ))}
                    </div>
                  )}
                  {op.responses && (
                    <div>
                      <h4 className="mb-1 font-semibold">Responses</h4>
                      <ul className="space-y-0.5">
                        {Object.entries(op.responses).map(([code, r]) => (
                          <li key={code}>
                            <code className="font-mono text-xs">{code}</code> <span className="text-muted">{r.description}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <h4 className="font-semibold">Example</h4>
                      <CopyButton value={curlFor(spec, base, path, method, op)} label="Copy curl" />
                    </div>
                    <pre className="scroll-thin overflow-x-auto rounded-xl bg-navy-950 p-3 font-mono text-xs text-navy-50">{curlFor(spec, base, path, method, op)}</pre>
                  </div>
                </div>
              </details>
            ))}
          </div>
        </section>
      ))}
    </div>
  )
}

export default function Developers() {
  const [tab, setTab] = useState('keys')
  return (
    <div>
      <PageHeader title="Developers" description="API keys, webhooks and the public API reference." />
      <Tabs label="Developer sections" value={tab} onChange={setTab} tabs={[{ id: 'keys', label: 'API keys' }, { id: 'webhooks', label: 'Webhooks' }, { id: 'docs', label: 'API reference' }]} className="mb-6" />
      <TabPanel id="keys" active={tab === 'keys'}>
        <ApiKeys />
      </TabPanel>
      <TabPanel id="webhooks" active={tab === 'webhooks'}>
        <Webhooks />
      </TabPanel>
      <TabPanel id="docs" active={tab === 'docs'}>
        <ApiDocs />
      </TabPanel>
    </div>
  )
}
