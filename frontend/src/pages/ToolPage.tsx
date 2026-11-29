import { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { AlertTriangle, ChevronRight, Lock, ShieldAlert, Sparkles } from 'lucide-react'
import { useTools } from '../hooks/useTools'
import { useAuth } from '../hooks/useAuth'
import { usePendingFiles } from '../hooks/usePendingFiles'
import { useToolRun } from '../hooks/useToolRun'
import { api, ApiError } from '../lib/api'
import type { FileResource, JsonObject, Tool } from '../lib/types'
import { planLabel } from '../lib/tools'
import { Badge, ButtonLink, Card, Checkbox, ErrorState, LoadingBlock, Skeleton } from '../components/ui'
import { ToolCard, ToolIcon } from '../components/ToolCard'
import { ParamForm, buildParams, defaultParamValues, validateParams } from '../components/ParamForm'
import { ToolFiles, acceptedLabel } from '../components/ToolFiles'
import { PageContainer } from '../components/PageContainer'
import { JobOutcome, RunButton, type ToolUiProps } from '../components/tool-ui/shared'
import { toast } from '../hooks/useToast'

const MetadataViewer = lazy(() => import('../components/tool-ui/MetadataViewer'))
const MetadataEditor = lazy(() => import('../components/tool-ui/MetadataEditor'))
const PdfOrganizer = lazy(() => import('../components/tool-ui/PdfOrganizer'))
const PdfEditor = lazy(() => import('../components/tool-ui/PdfEditor'))
const PdfRedact = lazy(() => import('../components/tool-ui/PdfRedact'))
const PdfSign = lazy(() => import('../components/tool-ui/PdfSign'))
const PdfForm = lazy(() => import('../components/tool-ui/PdfForm'))
const AiChat = lazy(() => import('../components/tool-ui/AiChat'))
const ImageCrop = lazy(() => import('../components/tool-ui/ImageCrop'))

/** Generic runner: files + ParamForm (+ batch option) → job/batch → status → result. */
function GenericTool({ tool, run, guest, recovery }: ToolUiProps) {
  const [values, setValues] = useState<JsonObject>(() => defaultParamValues(tool.params))
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [separate, setSeparate] = useState(false)
  const inputRef = useRef<HTMLInputElement>(null)
  const count = run.upload.items.length
  const batchCapable = tool.max_files === 1
  const batch = batchCapable && separate && count > 1
  const maxFiles = batchCapable && separate ? 500 : tool.max_files
  const tooFew = count < Math.max(1, tool.min_files)
  useEffect(() => {
    if (batchCapable && count > 1 && !separate) setSeparate(true)
  }, [batchCapable, count, separate])

  const submit = () => {
    const errs = validateParams(tool.params, values)
    setErrors(errs)
    if (Object.keys(errs).length) {
      document.getElementById(`tool-${tool.slug}-${Object.keys(errs)[0]}`)?.focus()
      return
    }
    run.run(buildParams(tool.params, values), { batch })
  }

  return (
    <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_22rem]">
      <div className="min-w-0 space-y-6">
        <Card className="p-5">
          <h2 className="mb-3 text-base font-semibold">1. Choose {tool.max_files > 1 || separate ? 'files' : 'a file'}</h2>
          <ToolFiles tool={tool} upload={run.upload} maxOverride={maxFiles} disabled={run.busy} inputRef={inputRef} />
          {batchCapable && (
            <div className="mt-4 rounded-xl bg-surface-2 p-3">
              <Checkbox label="Process each file separately (batch)" description="Upload several files and run this tool once per file. Results can be downloaded together as a ZIP." checked={separate} onChange={(e) => setSeparate(e.target.checked)} disabled={run.busy || count > 1} />
            </div>
          )}
        </Card>
        <JobOutcome run={run} recovery={{ ...recovery, onChangeFile: () => { run.reset(); run.upload.clear() } }} hideResult={false} />
      </div>
      <aside className="space-y-4 lg:sticky lg:top-24 lg:self-start" aria-label="Options">
        <Card className="p-5">
          <h2 className="mb-4 text-base font-semibold">2. Options</h2>
          {tool.params.some((p) => p.type !== 'json') ? (
            <ParamForm params={tool.params} values={values} onChange={setValues} errors={errors} idPrefix={`tool-${tool.slug}`} />
          ) : (
            <p className="text-sm text-muted">No options needed for this tool.</p>
          )}
          <RunButton tool={tool} run={run} guest={guest} className="mt-6" disabled={tooFew} onRun={submit} label={batch ? `Run on ${count} files` : undefined} />
          {tooFew && count > 0 && <p className="mt-2 text-center text-xs text-warning">Add at least {tool.min_files} files.</p>}
        </Card>
      </aside>
    </div>
  )
}

function Notices({ tool }: { tool: Tool }) {
  return (
    <div className="space-y-3">
      {tool.authorisation_notice && (
        <div role="note" className="flex items-start gap-3 rounded-2xl border border-warning/30 bg-warning/5 p-4 text-sm">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-warning" aria-hidden />
          <p>
            <strong className="font-semibold">Only remove passwords from documents you own or are authorised to process.</strong> You must know the current password — MetaStudio never attempts to crack or bypass document security.
          </p>
        </div>
      )}
      {tool.ai && (
        <div role="note" className="flex items-start gap-3 rounded-2xl border border-primary/30 bg-primary-soft p-4 text-sm">
          <Sparkles className="mt-0.5 h-5 w-5 shrink-0 text-link" aria-hidden />
          <p>
            <strong className="font-semibold">AI processing:</strong> when you run this tool, the document’s text is sent to the AI provider configured for this platform to generate the result. Nothing is sent until you press Run. AI output can be wrong — check it against the cited pages.
          </p>
        </div>
      )}
      {tool.allowed === false && (
        <div role="note" className="flex flex-wrap items-center gap-3 rounded-2xl border border-border bg-surface p-4 text-sm">
          <Lock className="h-5 w-5 shrink-0 text-warning" aria-hidden />
          <p className="flex-1">
            {tool.name} is available on the <strong className="font-semibold">{planLabel(tool.plan)}</strong> plan and above.
          </p>
          <ButtonLink to="/billing" size="sm">
            Upgrade
          </ButtonLink>
        </div>
      )}
      {tool.enabled === false && (
        <div role="note" className="flex items-start gap-3 rounded-2xl border border-border bg-surface-2 p-4 text-sm">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-warning" aria-hidden />
          <p>This tool is temporarily unavailable. Please try again later.</p>
        </div>
      )}
    </div>
  )
}

function ToolBody({ tool }: { tool: Tool }) {
  const status = useAuth((s) => s.status)
  const guest = status !== 'authenticated'
  const run = useToolRun(tool)
  const [params] = useSearchParams()
  const takePending = usePendingFiles((s) => s.take)
  const pendingFiles = usePendingFiles((s) => s.files)
  const [loadError, setLoadError] = useState<unknown>(null)
  const loaded = useRef(false)
  const { add, addRemote } = run.upload

  // Pre-select files: ?file=<uuid>[,<uuid>] (from Files, History, “Edit metadata”) and files dropped before sign-in.
  useEffect(() => {
    if (loaded.current) return
    loaded.current = true
    const ids = (params.get('file') ?? '').split(',').filter(Boolean)
    if (ids.length && !guest) {
      Promise.all(ids.map((id) => api.get<{ data: FileResource }>(`/files/${id}`)))
        .then((list) => list.forEach((r) => addRemote(r.data)))
        .catch((e) => setLoadError(e))
    }
    if (pendingFiles.length) {
      const files = guest ? pendingFiles : takePending()
      add((tool.ui ?? 'generic') === 'generic' && tool.max_files === 1 ? files : files.slice(0, tool.max_files))
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const recovery = useMemo(
    () => ({
      onPasswordRequired: () => {
        const el = document.getElementById(`tool-${tool.slug}-password`) ?? document.querySelector<HTMLInputElement>('input[name="password"]')
        if (el) {
          el.scrollIntoView({ block: 'center' })
          el.focus()
        } else toast.info('Enter the document password', 'Add the password in the options and run again.')
      },
      onRetry: () => run.reset(),
    }),
    [tool.slug, run],
  )

  const props: ToolUiProps = { tool, run, guest, recovery }
  const ui = tool.ui ?? 'generic'
  return (
    <>
      {loadError ? <ErrorState error={loadError} title="Could not load the selected file" className="mb-4" /> : null}
      <Suspense fallback={<LoadingBlock />}>
        {ui === 'metadata-viewer' ? (
          <MetadataViewer {...props} />
        ) : ui === 'metadata-editor' ? (
          <MetadataEditor {...props} />
        ) : ui === 'pdf-organizer' ? (
          <PdfOrganizer {...props} />
        ) : ui === 'pdf-editor' ? (
          <PdfEditor {...props} />
        ) : ui === 'pdf-redact' ? (
          <PdfRedact {...props} />
        ) : ui === 'pdf-sign' ? (
          <PdfSign {...props} />
        ) : ui === 'pdf-form' ? (
          <PdfForm {...props} />
        ) : ui === 'ai-chat' ? (
          <AiChat {...props} />
        ) : ui === 'image-crop' ? (
          <ImageCrop {...props} />
        ) : (
          <GenericTool {...props} />
        )}
      </Suspense>
    </>
  )
}

export default function ToolPage() {
  const { slug } = useParams()
  const { data, isLoading, error, refetch } = useTools()
  const tool = data?.tools.find((t) => t.slug === slug)
  const category = tool ? data?.categories[tool.category] : undefined
  const related = (tool?.related ?? []).map((s) => data?.tools.find((t) => t.slug === s)).filter((t): t is Tool => !!t)
  const sameCat = tool && !related.length ? (data?.tools ?? []).filter((t) => t.category === tool.category && t.slug !== tool.slug).slice(0, 4) : []

  useEffect(() => {
    document.title = tool ? `${tool.name} · TrustData MetaStudio` : 'TrustData MetaStudio'
    return () => {
      document.title = 'TrustData MetaStudio'
    }
  }, [tool])

  if (error)
    return (
      <PageContainer>
        <ErrorState error={error} onRetry={() => refetch()} />
      </PageContainer>
    )
  if (isLoading)
    return (
      <PageContainer>
        <Skeleton className="mb-4 h-10 w-64" />
        <Skeleton className="h-72" />
      </PageContainer>
    )
  if (!tool)
    return (
      <PageContainer>
        <ErrorState error={new ApiError(404, 'not_found', 'This tool does not exist or is no longer available.')} title="Tool not found" />
        <ButtonLink to="/tools" className="mt-4" variant="outline">
          Browse all tools
        </ButtonLink>
      </PageContainer>
    )

  return (
    <PageContainer>
      <nav aria-label="Breadcrumb" className="mb-4 text-sm text-muted">
        <ol className="flex flex-wrap items-center gap-1">
          <li>
            <Link to="/tools" className="text-muted hover:text-fg">
              Tools
            </Link>
          </li>
          <ChevronRight className="h-3.5 w-3.5" aria-hidden />
          {category && (
            <>
              <li>
                <Link to={`/tools?category=${tool.category}`} className="text-muted hover:text-fg">
                  {category.name}
                </Link>
              </li>
              <ChevronRight className="h-3.5 w-3.5" aria-hidden />
            </>
          )}
          <li aria-current="page" className="text-fg">
            {tool.name}
          </li>
        </ol>
      </nav>
      <header className="mb-6 flex flex-wrap items-start gap-4">
        <div className="rounded-2xl bg-primary-soft p-3 text-link">
          <ToolIcon name={tool.icon} className="h-7 w-7" />
        </div>
        <div className="min-w-0 flex-1">
          <h1 className="text-2xl font-semibold sm:text-3xl">{tool.name}</h1>
          <p className="mt-1 max-w-3xl text-muted">{tool.description}</p>
          <div className="mt-3 flex flex-wrap gap-1.5">
            <Badge tone={tool.allowed === false ? 'warning' : 'neutral'}>{planLabel(tool.plan)} plan</Badge>
            <Badge>
              {tool.credits} credit{tool.credits === 1 ? '' : 's'}
            </Badge>
            {tool.ai && <Badge tone="primary">AI</Badge>}
            <Badge>{tool.max_files > 1 ? `${tool.min_files}–${tool.max_files} files` : '1 file'}</Badge>
          </div>
          <p className="mt-2 text-xs text-muted">
            <span className="font-medium">Supported formats:</span> {acceptedLabel(tool)}
          </p>
        </div>
      </header>
      <div className="mb-6">
        <Notices tool={tool} />
      </div>
      <ToolBody key={tool.slug} tool={tool} />
      {(related.length > 0 || sameCat.length > 0) && (
        <section className="mt-12" aria-labelledby="related-h">
          <h2 id="related-h" className="mb-4 text-lg font-semibold">
            Related tools
          </h2>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {(related.length ? related : sameCat).map((t) => (
              <ToolCard key={t.slug} tool={t} compact />
            ))}
          </div>
        </section>
      )}
    </PageContainer>
  )
}
