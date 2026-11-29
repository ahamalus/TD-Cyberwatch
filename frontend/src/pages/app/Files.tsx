import { useMemo, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { ExternalLink, Search, Trash2 } from 'lucide-react'
import { api, toApiError } from '../../lib/api'
import type { FileResource, Paginated } from '../../lib/types'
import { formatBytes, formatDate } from '../../lib/format'
import { suggestTools } from '../../lib/tools'
import { useTools } from '../../hooks/useTools'
import { toast } from '../../hooks/useToast'
import { Badge, Button, Card, EmptyState, ErrorState, Modal, PageHeader, Pagination, Select, Skeleton, StatusBadge, Table } from '../../components/ui'
import { DownloadButton } from '../../components/ResultPanel'
import { ToolIcon } from '../../components/ToolCard'

function OpenInTool({ file, onClose }: { file: FileResource | null; onClose: () => void }) {
  const { data } = useTools()
  const navigate = useNavigate()
  const list = useMemo(() => (file && data ? suggestTools(data.tools, file.format || file.name.split('.').pop() || '').slice(0, 18) : []), [file, data])
  return (
    <Modal open={!!file} onClose={onClose} title="Open in a tool" description={file?.name} size="lg">
      <ul className="grid gap-2 sm:grid-cols-2">
        {list.map((t) => (
          <li key={t.slug}>
            <button type="button" onClick={() => navigate(`/tools/${t.slug}?file=${file!.uuid}`)} className="flex w-full items-center gap-3 rounded-xl border border-border p-3 text-left text-sm hover:border-primary/40 hover:bg-surface-2">
              <ToolIcon name={t.icon} className="h-4 w-4 text-link" />
              <span className="flex-1 font-medium">{t.name}</span>
              {t.allowed === false && <Badge tone="warning">Upgrade</Badge>}
            </button>
          </li>
        ))}
      </ul>
    </Modal>
  )
}

export default function Files() {
  const qc = useQueryClient()
  const [kind, setKind] = useState('')
  const [q, setQ] = useState('')
  const [format, setFormat] = useState('')
  const [page, setPage] = useState(1)
  const [open, setOpen] = useState<FileResource | null>(null)
  const [del, setDel] = useState<FileResource | null>(null)
  const [busy, setBusy] = useState(false)
  const query = useQuery({
    queryKey: ['files', kind, q, format, page],
    queryFn: () => api.get<Paginated<FileResource>>('/files', { kind, q, format, page }),
    placeholderData: (p) => p,
  })
  const rows = query.data?.data ?? []
  return (
    <div>
      <PageHeader title="Files" description="Your uploads and results. Files are deleted automatically when their retention period ends." />
      <Card>
        <div className="flex flex-wrap items-end gap-3 border-b border-border p-4">
          <div className="relative min-w-[12rem] flex-1">
            <Search className="pointer-events-none absolute left-3 top-[2.15rem] h-4 w-4 text-muted" aria-hidden />
            <label htmlFor="file-q" className="text-sm font-medium">
              Search
            </label>
            <input id="file-q" type="search" value={q} onChange={(e) => { setQ(e.target.value); setPage(1) }} placeholder="File name" className="mt-1.5 h-10 w-full rounded-xl border border-border bg-surface pl-9 pr-3 text-sm" />
          </div>
          <Select label="Type" value={kind} onChange={(e) => { setKind(e.target.value); setPage(1) }} options={[{ value: '', label: 'All files' }, { value: 'upload', label: 'Uploads' }, { value: 'result', label: 'Results' }]} wrapClassName="w-40" />
          <Select label="Format" value={format} onChange={(e) => { setFormat(e.target.value); setPage(1) }} options={[{ value: '', label: 'Any' }, ...['pdf', 'jpeg', 'png', 'docx', 'xlsx', 'pptx', 'mp3', 'mp4', 'zip', 'txt'].map((f) => ({ value: f, label: f.toUpperCase() }))]} wrapClassName="w-32" />
        </div>
        {query.error ? (
          <div className="p-4">
            <ErrorState error={query.error} onRetry={() => query.refetch()} />
          </div>
        ) : query.isLoading ? (
          <div className="space-y-2 p-4">
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-12" />
            ))}
          </div>
        ) : (
          <Table
            caption="Files"
            rows={rows}
            rowKey={(f) => f.uuid}
            empty={<EmptyState title="No files found" description={q || kind || format ? 'Try different filters.' : 'Upload a file in any tool to get started.'} />}
            columns={[
              {
                key: 'name',
                header: 'Name',
                cell: (f) => (
                  <div className="min-w-0 max-w-[18rem]">
                    <p className="truncate font-medium" title={f.name}>
                      {f.name}
                    </p>
                    <p className="text-xs text-muted">
                      {formatBytes(f.size)} · {f.format?.toUpperCase()}
                      {f.extension_mismatch && <span className="text-danger"> · extension mismatch</span>}
                    </p>
                  </div>
                ),
              },
              { key: 'kind', header: 'Kind', hideOnMobile: true, cell: (f) => <Badge>{f.kind}</Badge> },
              { key: 'scan', header: 'Scan', hideOnMobile: true, cell: (f) => <StatusBadge status={f.scan_status} /> },
              { key: 'created', header: 'Created', hideOnMobile: true, cell: (f) => <span className="whitespace-nowrap text-muted">{formatDate(f.created_at)}</span> },
              { key: 'expires', header: 'Expires', hideOnMobile: true, cell: (f) => <span className="whitespace-nowrap text-muted">{f.expires_at ? formatDate(f.expires_at, false) : '—'}</span> },
              {
                key: 'actions',
                header: <span className="sr-only">Actions</span>,
                cell: (f) => (
                  <div className="flex justify-end gap-1">
                    <DownloadButton file={f} />
                    <Button size="sm" variant="ghost" onClick={() => setOpen(f)} icon={<ExternalLink className="h-4 w-4" aria-hidden />} aria-label={`Open ${f.name} in a tool`}>
                      <span className="hidden sm:inline">Open</span>
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setDel(f)} aria-label={`Delete ${f.name}`} icon={<Trash2 className="h-4 w-4" aria-hidden />} />
                  </div>
                ),
              },
            ]}
          />
        )}
        <Pagination page={page} lastPage={query.data?.meta?.last_page ?? 1} onChange={setPage} />
      </Card>
      <OpenInTool file={open} onClose={() => setOpen(null)} />
      <Modal
        open={!!del}
        onClose={() => setDel(null)}
        title="Delete file?"
        description={del?.name}
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setDel(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              loading={busy}
              onClick={async () => {
                if (!del) return
                setBusy(true)
                try {
                  await api.del(`/files/${del.uuid}`)
                  toast.success('File deleted')
                  qc.invalidateQueries({ queryKey: ['files'] })
                  setDel(null)
                } catch (e) {
                  toast.error('Could not delete', toApiError(e).message)
                } finally {
                  setBusy(false)
                }
              }}
            >
              Delete permanently
            </Button>
          </>
        }
      >
        <p className="text-sm text-muted">The file is removed from storage. This cannot be undone.</p>
      </Modal>
    </div>
  )
}
