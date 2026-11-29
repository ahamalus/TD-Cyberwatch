import { useEffect, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, ApiError, toApiError } from '../../lib/api'
import type { Json, JsonObject } from '../../lib/types'
import { humanize } from '../../lib/format'
import { toast } from '../../hooks/useToast'
import { Button, Card, CardBody, CardHeader, ErrorState, Input, LoadingBlock, Toggle } from '../../components/ui'
import { JsonField } from './Plans'

/** Renders whatever settings the backend exposes, typed by their current values. */
export default function SettingsAdmin() {
  const q = useQuery({ queryKey: ['admin', 'settings'], queryFn: async () => { const r = await api.get<{ data?: JsonObject } & JsonObject>('/admin/settings'); return (r.data && typeof r.data === 'object' ? r.data : r) as JsonObject } })
  const [values, setValues] = useState<Record<string, Json | string>>({})
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  useEffect(() => {
    if (q.data) setValues(Object.fromEntries(Object.entries(q.data).map(([k, v]) => [k, v !== null && typeof v === 'object' ? JSON.stringify(v, null, 2) : v])))
  }, [q.data])
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />
  if (!q.data) return <LoadingBlock />
  const save = async () => {
    const out: JsonObject = {}
    for (const [k, orig] of Object.entries(q.data!)) {
      const v = values[k]
      if (orig !== null && typeof orig === 'object') {
        try {
          out[k] = JSON.parse(String(v))
        } catch {
          toast.error(`${humanize(k)} is not valid JSON`)
          return
        }
      } else if (typeof orig === 'number') out[k] = Number(v)
      else out[k] = v as Json
    }
    setBusy(true)
    setError(null)
    try {
      await api.put('/admin/settings', out)
      toast.success('Settings saved')
      q.refetch()
    } catch (e) {
      setError(toApiError(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Card>
      <CardHeader title="Platform settings" />
      <CardBody className="space-y-4">
        <div className="grid gap-4 md:grid-cols-2">
          {Object.entries(q.data).map(([k, orig]) => {
            const v = values[k]
            if (typeof orig === 'boolean') return <Toggle key={k} label={humanize(k)} checked={!!v} onChange={(b) => setValues({ ...values, [k]: b })} />
            if (orig !== null && typeof orig === 'object')
              return (
                <div key={k} className="md:col-span-2">
                  <JsonField label={humanize(k)} value={String(v ?? '')} onChange={(s) => setValues({ ...values, [k]: s })} />
                </div>
              )
            return <Input key={k} label={humanize(k)} type={typeof orig === 'number' ? 'number' : 'text'} value={String(v ?? '')} onChange={(e) => setValues({ ...values, [k]: e.target.value })} error={error?.field(k)} />
          })}
        </div>
        {error && <ErrorState error={error} compact />}
        <Button loading={busy} onClick={save}>
          Save settings
        </Button>
      </CardBody>
    </Card>
  )
}
