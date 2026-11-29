import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Plus } from 'lucide-react'
import { api, ApiError, toApiError } from '../../lib/api'
import { toast } from '../../hooks/useToast'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorState, Input, Modal, PasswordInput, Table, Toggle } from '../../components/ui'
import { useAdmin, rowId, type Row } from './common'

function ProviderForm({ provider, onClose }: { provider: Row | 'new'; onClose: () => void }) {
  const qc = useQueryClient()
  const isNew = provider === 'new'
  const p = isNew ? ({} as Row) : provider
  const [f, setF] = useState({ name: String(p.name ?? ''), driver: String(p.driver ?? p.provider ?? ''), model: String(p.model ?? ''), base_url: String(p.base_url ?? ''), enabled: p.enabled !== false, is_default: !!p.is_default })
  const [apiKey, setApiKey] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  const save = async () => {
    setBusy(true)
    setError(null)
    const body = { ...f, base_url: f.base_url || null, ...(apiKey ? { api_key: apiKey } : {}) }
    try {
      if (isNew) await api.post('/admin/ai-providers', body)
      else await api.patch(`/admin/ai-providers/${rowId(p)}`, body)
      toast.success(isNew ? 'Provider added' : 'Provider updated')
      qc.invalidateQueries({ queryKey: ['admin', '/admin/ai-providers'] })
      onClose()
    } catch (e) {
      setError(toApiError(e))
    } finally {
      setBusy(false)
      setApiKey('')
    }
  }
  return (
    <Modal
      open
      onClose={onClose}
      title={isNew ? 'Add AI provider' : `Edit ${p.name}`}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button loading={busy} onClick={save} disabled={!f.name || !f.driver || !f.model || (isNew && !apiKey && f.driver !== 'ollama')}>
            Save
          </Button>
        </>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <Input label="Display name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} error={error?.field('name')} />
        <Input label="Driver" list="ai-drivers" value={f.driver} onChange={(e) => setF({ ...f, driver: e.target.value })} help="e.g. anthropic, openai, azure_openai, ollama" error={error?.field('driver')} />
        <datalist id="ai-drivers">
          {['anthropic', 'openai', 'azure_openai', 'gemini', 'mistral', 'ollama'].map((d) => (
            <option key={d} value={d} />
          ))}
        </datalist>
        <Input label="Model" value={f.model} onChange={(e) => setF({ ...f, model: e.target.value })} error={error?.field('model')} />
        <Input label="Base URL (optional)" type="url" value={f.base_url} onChange={(e) => setF({ ...f, base_url: e.target.value })} error={error?.field('base_url')} />
        <PasswordInput
          label="API key"
          wrapClassName="sm:col-span-2"
          autoComplete="new-password"
          value={apiKey}
          onChange={(e) => setApiKey(e.target.value)}
          help={isNew ? 'Stored encrypted on the server. It is never displayed again.' : p.has_api_key ? 'A key is stored. Leave blank to keep it; enter a new key to replace it.' : 'No key stored.'}
          error={error?.field('api_key')}
        />
        <Toggle label="Enabled" checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} />
        <Toggle label="Default provider" checked={f.is_default} onChange={(v) => setF({ ...f, is_default: v })} />
        {error && Object.keys(error.errors).length === 0 && <ErrorState error={error} compact className="sm:col-span-2" />}
      </div>
    </Modal>
  )
}

export default function AiProviders() {
  const qc = useQueryClient()
  const list = useAdmin('/admin/ai-providers')
  const [edit, setEdit] = useState<Row | 'new' | null>(null)
  return (
    <Card>
      <CardHeader
        title="AI providers"
        description="Document text is sent only to the enabled default provider, and only when a user runs an AI tool. API keys are write-only."
        actions={
          <Button size="sm" icon={<Plus className="h-4 w-4" aria-hidden />} onClick={() => setEdit('new')}>
            Add provider
          </Button>
        }
      />
      {list.error ? (
        <div className="p-4">
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        </div>
      ) : (
        <Table
          caption="AI providers"
          rows={list.data?.rows ?? []}
          rowKey={rowId}
          empty={<EmptyState title={list.isLoading ? 'Loading…' : 'No providers configured'} description="AI tools are unavailable until a provider is added." />}
          columns={[
            { key: 'n', header: 'Name', cell: (p) => <span className="font-medium">{String(p.name)}</span> },
            { key: 'd', header: 'Driver', cell: (p) => String(p.driver ?? p.provider ?? '—') },
            { key: 'm', header: 'Model', hideOnMobile: true, cell: (p) => <code className="font-mono text-xs">{String(p.model ?? '—')}</code> },
            { key: 'k', header: 'Key', hideOnMobile: true, cell: (p) => (p.has_api_key ? <Badge tone="success">stored</Badge> : <Badge>none</Badge>) },
            { key: 's', header: 'Status', cell: (p) => <div className="flex gap-1">{p.enabled !== false ? <Badge tone="success">enabled</Badge> : <Badge>disabled</Badge>}{p.is_default ? <Badge tone="primary">default</Badge> : null}</div> },
            {
              key: 'x',
              header: <span className="sr-only">Actions</span>,
              cell: (p) => (
                <div className="flex justify-end gap-1">
                  <Button size="sm" variant="ghost" onClick={() => setEdit(p)}>
                    Edit
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={async () => {
                      try {
                        await api.del(`/admin/ai-providers/${rowId(p)}`)
                        toast.success('Provider removed')
                        qc.invalidateQueries({ queryKey: ['admin', '/admin/ai-providers'] })
                      } catch (e) {
                        toast.error('Could not remove', toApiError(e).message)
                      }
                    }}
                  >
                    Remove
                  </Button>
                </div>
              ),
            },
          ]}
        />
      )}
      {edit && <ProviderForm provider={edit} onClose={() => setEdit(null)} />}
    </Card>
  )
}
