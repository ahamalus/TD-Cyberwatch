import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '../../lib/api'
import type { Batch, JsonObject, Paginated } from '../../lib/types'
import { formatDate } from '../../lib/format'
import { useTools } from '../../hooks/useTools'
import { useToolRun } from '../../hooks/useToolRun'
import { Button, Card, CardHeader, EmptyState, ErrorState, PageHeader, ProgressBar, Select, StatusBadge, Table } from '../../components/ui'
import { ParamForm, buildParams, defaultParamValues, validateParams } from '../../components/ParamForm'
import { ToolFiles } from '../../components/ToolFiles'
import { BatchView } from '../../components/BatchView'
import { useBatchPolling } from '../../hooks/useJobPolling'

function BatchRunner({ slug }: { slug: string }) {
  const { data } = useTools()
  const tool = data?.tools.find((t) => t.slug === slug)
  const run = useToolRun(tool)
  const [values, setValues] = useState<JsonObject>(() => (tool ? defaultParamValues(tool.params) : {}))
  const [errors, setErrors] = useState<Record<string, string>>({})
  if (!tool) return null
  const count = run.upload.items.length
  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_22rem]">
        <Card className="p-5">
          <h2 className="mb-3 text-base font-semibold">Files ({count})</h2>
          <ToolFiles tool={tool} upload={run.upload} maxOverride={500} disabled={run.busy} />
        </Card>
        <Card className="p-5">
          <h2 className="mb-4 text-base font-semibold">Options</h2>
          <ParamForm params={tool.params} values={values} onChange={setValues} errors={errors} idPrefix={`batch-${tool.slug}`} />
          {tool.params.every((p) => p.type === 'json') && <p className="text-sm text-muted">No options for this tool.</p>}
          <Button
            size="lg"
            className="mt-6 w-full"
            disabled={!count || run.busy || tool.allowed === false}
            loading={run.phase === 'uploading' || run.phase === 'submitting'}
            onClick={() => {
              const errs = validateParams(tool.params, values)
              setErrors(errs)
              if (Object.keys(errs).length) return
              run.run(buildParams(tool.params, values), { batch: true })
            }}
          >
            {run.phase === 'uploading' ? 'Uploading…' : `Create batch (${count} job${count === 1 ? '' : 's'})`}
          </Button>
          <p className="mt-2 text-center text-xs text-muted">{tool.credits} credit(s) per file · batch size limited by your plan</p>
        </Card>
      </div>
      {run.error && <ErrorState error={run.error} title="Could not create the batch" />}
      {run.batch && <BatchView batch={run.batch} />}
    </div>
  )
}

function PastBatch({ uuid }: { uuid: string }) {
  const { data, error } = useBatchPolling(uuid)
  if (error) return <ErrorState error={error} />
  return data ? <BatchView batch={data} /> : null
}

export default function BatchStudio() {
  const { data, error, refetch } = useTools()
  const [slug, setSlug] = useState('')
  const [openBatch, setOpenBatch] = useState<string | null>(null)
  const batches = useQuery({ queryKey: ['batches'], queryFn: () => api.get<Paginated<Batch>>('/batches') })
  // Specialised editors need per-file interaction, so Batch Studio offers the tools that run from options alone.
  const eligible = useMemo(() => (data?.tools ?? []).filter((t) => t.enabled !== false && (t.ui ?? 'generic') === 'generic' && t.min_files <= 1), [data])
  return (
    <div className="space-y-6">
      <PageHeader title="Batch Studio" description="Run one tool across many files. Each file becomes its own job; track them live and download everything as a ZIP with a CSV report." />
      {error ? <ErrorState error={error} onRetry={() => refetch()} /> : null}
      <Card className="p-5">
        <Select
          label="Tool"
          wrapClassName="max-w-md"
          value={slug}
          onChange={(e) => setSlug(e.target.value)}
          options={[{ value: '', label: 'Choose a tool…' }, ...eligible.map((t) => ({ value: t.slug, label: `${t.name}${t.allowed === false ? ' (upgrade required)' : ''}` }))]}
        />
      </Card>
      {slug && <BatchRunner key={slug} slug={slug} />}
      <Card>
        <CardHeader title="Recent batches" />
        {batches.error ? (
          <div className="p-4">
            <ErrorState error={batches.error} onRetry={() => batches.refetch()} />
          </div>
        ) : (
          <Table
            caption="Recent batches"
            rows={batches.data?.data ?? []}
            rowKey={(b) => b.uuid}
            empty={<EmptyState title="No batches yet" />}
            columns={[
              { key: 'tool', header: 'Tool', cell: (b) => <span className="font-medium">{b.tool_name ?? b.tool}</span> },
              { key: 'status', header: 'Status', cell: (b) => <StatusBadge status={b.status} /> },
              { key: 'progress', header: 'Progress', hideOnMobile: true, cell: (b) => <div className="flex items-center gap-2"><ProgressBar value={b.progress} label="Batch progress" className="w-24" /><span className="text-xs text-muted">{b.completed_jobs}/{b.total_jobs}</span></div> },
              { key: 'created', header: 'Created', hideOnMobile: true, cell: (b) => <span className="text-muted">{formatDate(b.created_at)}</span> },
              { key: 'open', header: <span className="sr-only">Open</span>, cell: (b) => <Button size="sm" variant="ghost" onClick={() => setOpenBatch(openBatch === b.uuid ? null : b.uuid)} aria-expanded={openBatch === b.uuid}>{openBatch === b.uuid ? 'Hide' : 'Details'}</Button> },
            ]}
          />
        )}
      </Card>
      {openBatch && <PastBatch uuid={openBatch} />}
    </div>
  )
}
