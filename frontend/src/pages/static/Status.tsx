import { useQuery } from '@tanstack/react-query'
import { CheckCircle2, AlertTriangle } from 'lucide-react'
import { api } from '../../lib/api'
import type { Json } from '../../lib/types'
import { humanize } from '../../lib/format'
import { ErrorState, LoadingBlock } from '../../components/ui'
import { ProsePage } from './Prose'

interface StatusResponse {
  processing: { status: string; engines?: Record<string, Json> | string[] }
  ai_enabled: boolean
}

export default function Status() {
  const q = useQuery({ queryKey: ['status'], queryFn: () => api.get<StatusResponse>('/status'), refetchInterval: 60_000 })
  const ok = (s: unknown) => s === true || s === 'ok' || s === 'available' || s === 'up' || s === 'operational'
  return (
    <ProsePage eyebrow="Status" title="Platform status" intro="Live status of the processing service, reported by the platform.">
      {q.error ? (
        <ErrorState error={q.error} title="Status could not be retrieved" onRetry={() => q.refetch()} />
      ) : !q.data ? (
        <LoadingBlock />
      ) : (
        <div className="space-y-4">
          <div className="card flex items-center gap-3 p-5">
            {ok(q.data.processing.status) ? <CheckCircle2 className="h-6 w-6 text-success" aria-hidden /> : <AlertTriangle className="h-6 w-6 text-warning" aria-hidden />}
            <div>
              <p className="font-semibold">Processing service</p>
              <p className="text-sm text-muted">{humanize(String(q.data.processing.status))}</p>
            </div>
          </div>
          <div className="card flex items-center gap-3 p-5">
            {q.data.ai_enabled ? <CheckCircle2 className="h-6 w-6 text-success" aria-hidden /> : <AlertTriangle className="h-6 w-6 text-muted" aria-hidden />}
            <div>
              <p className="font-semibold">AI features</p>
              <p className="text-sm text-muted">{q.data.ai_enabled ? 'Available' : 'Not configured'}</p>
            </div>
          </div>
          {q.data.processing.engines && (
            <div className="card p-5">
              <p className="font-semibold">Engines</p>
              <ul className="mt-3 grid gap-2 sm:grid-cols-2">
                {(Array.isArray(q.data.processing.engines) ? q.data.processing.engines.map((e) => [String(e), true] as const) : Object.entries(q.data.processing.engines)).map(([k, v]) => (
                  <li key={k} className="flex items-center gap-2 text-sm">
                    {ok(v) ? <CheckCircle2 className="h-4 w-4 text-success" aria-hidden /> : <AlertTriangle className="h-4 w-4 text-warning" aria-hidden />}
                    <span>{k}</span>
                    {typeof v === 'string' && !ok(v) && <span className="text-muted">({v})</span>}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </ProsePage>
  )
}
