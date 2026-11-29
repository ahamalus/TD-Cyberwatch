import { useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import {
  ArrowRight,
  BadgeCheck,
  Clock4,
  FileCheck2,
  KeyRound,
  Lock,
  MapPin,
  ScanSearch,
  ServerCog,
  ShieldCheck,
  Sparkles,
  Workflow,
} from 'lucide-react'
import { useTools, usePlans } from '../hooks/useTools'
import { usePendingFiles } from '../hooks/usePendingFiles'
import { useAuth } from '../hooks/useAuth'
import { ButtonLink, Dropzone, ErrorState, Skeleton } from '../components/ui'
import { ToolCard, ToolIcon } from '../components/ToolCard'
import { PlanCard, SegmentedControl, planCurrencies, type Interval } from '../components/Pricing'

const FEATURES = [
  { icon: ScanSearch, title: 'Metadata intelligence', body: 'Read EXIF, IPTC, XMP, ID3, PDF and Office properties side by side, see GPS on a map, edit writable fields and verify every change on the output file.' },
  { icon: FileCheck2, title: 'Complete PDF toolkit', body: 'Merge, split, organise, annotate, fill and create forms, redact with verification, protect, sign and convert — in one consistent workspace.' },
  { icon: Sparkles, title: 'Grounded document AI', body: 'Summaries, questions, extraction and contract review that cite the pages they rely on, with facts and interpretation kept apart.' },
  { icon: Workflow, title: 'Batch & automation', body: 'Run any tool across many files, track each job live, retry failures and download everything as one ZIP — or automate it through the API and webhooks.' },
  { icon: BadgeCheck, title: 'Forensics & integrity', body: 'Hashes, signature-versus-extension checks, embedded object and macro detection, duplicate finding and digital evidence reports.' },
  { icon: KeyRound, title: 'Signatures & workflows', body: 'Electronic and certificate-backed digital signatures, multi-signer requests with ordering, consent and an audit trail.' },
]

const SECURITY = [
  { icon: Lock, title: 'Encrypted in transit', body: 'All traffic between your browser and the platform uses TLS.' },
  { icon: ServerCog, title: 'Private storage', body: 'Files are stored privately per account or organisation and are never publicly listed.' },
  { icon: Clock4, title: 'Expiring links & retention', body: 'Downloads use signed links that expire after minutes; files are deleted automatically when your retention period ends.' },
  { icon: ShieldCheck, title: 'Malware scanning', body: 'Uploads are scanned for malware when scanning is enabled on the platform; the scan status is shown on every file.' },
  { icon: MapPin, title: 'Clear processing location', body: 'Processing happens on the platform’s own processing service; the Security page explains what runs where.' },
  { icon: Sparkles, title: 'AI only when you ask', body: 'Document text is sent to the configured AI provider only when you run an AI tool. Everything else is processed without AI.' },
]

function Pricing() {
  const { data: plans, isLoading, error, refetch } = usePlans()
  const [interval, setInterval] = useState<Interval>('monthly')
  const currencies = useMemo(() => planCurrencies(plans ?? []), [plans])
  const [currency, setCurrency] = useState<string | null>(null)
  const cur = currency ?? currencies[0] ?? 'USD'
  return (
    <section id="pricing" className="scroll-mt-20 border-t border-border bg-surface/60 py-20" aria-labelledby="pricing-h">
      <div className="container">
        <div className="mx-auto max-w-2xl text-center">
          <p className="eyebrow">Pricing</p>
          <h2 id="pricing-h" className="mt-2 text-3xl font-semibold sm:text-4xl">
            Plans that grow with your work
          </h2>
          <p className="mt-3 text-muted">Start free. Upgrade when you need larger files, more jobs, batch processing, AI or team workspaces.</p>
        </div>
        <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
          <SegmentedControl label="Billing interval" value={interval} onChange={setInterval} options={[{ value: 'monthly', label: 'Monthly' }, { value: 'yearly', label: 'Yearly' }]} />
          {currencies.length > 1 && <SegmentedControl label="Currency" value={cur} onChange={setCurrency} options={currencies.map((c) => ({ value: c, label: c }))} />}
        </div>
        <div className="mt-10">
          {error ? (
            <ErrorState error={error} onRetry={() => refetch()} />
          ) : isLoading ? (
            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
              {[0, 1, 2, 3].map((i) => (
                <Skeleton key={i} className="h-80" />
              ))}
            </div>
          ) : (
            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
              {[...(plans ?? [])]
                .sort((a, b) => a.tier - b.tier)
                .map((p, i, arr) => (
                  <PlanCard
                    key={p.slug}
                    plan={p}
                    currency={cur}
                    interval={interval}
                    highlight={arr.length > 2 && i === Math.floor(arr.length / 2)}
                    action={
                      <ButtonLink to={`/register?next=${encodeURIComponent('/billing?plan=' + p.slug)}`} variant={i === Math.floor(arr.length / 2) ? 'primary' : 'outline'} className="w-full">
                        {p.slug === 'enterprise' ? 'Contact us' : p.tier === 0 || p.slug === 'free' ? 'Start free' : `Choose ${p.name}`}
                      </ButtonLink>
                    }
                  />
                ))}
            </div>
          )}
        </div>
      </div>
    </section>
  )
}

export default function Landing() {
  const { data, isLoading, error, refetch } = useTools()
  const setPending = usePendingFiles((s) => s.set)
  const status = useAuth((s) => s.status)
  const navigate = useNavigate()
  const popular = (data?.tools ?? []).filter((t) => t.popular && t.enabled !== false).slice(0, 12)
  const categories = Object.entries(data?.categories ?? {})
  const countFor = (cat: string) => data?.tools.filter((t) => t.category === cat).length ?? 0

  const onFiles = (files: File[]) => {
    setPending(files)
    navigate(`/tools?for=${encodeURIComponent(files[0].name)}`)
  }

  return (
    <>
      {/* Hero */}
      <section className="hero-glow relative overflow-hidden border-b border-border">
        <div className="container grid items-center gap-12 py-16 sm:py-20 lg:grid-cols-[1.1fr_1fr] lg:py-24">
          <div>
            <p className="eyebrow">TrustData MetaStudio</p>
            <h1 className="mt-3 text-4xl font-semibold leading-[1.1] sm:text-5xl lg:text-[3.4rem]">
              One Platform. Every File Operation.
              <span className="block text-link">Complete Document Intelligence.</span>
            </h1>
            <p className="mt-5 max-w-xl text-lg text-muted">
              View, edit and remove metadata, work with PDFs, convert and optimise files, analyse media and apply grounded AI — with verification built into every step.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <ButtonLink to={status === 'authenticated' ? '/dashboard' : '/register'} size="lg" icon={<ArrowRight className="h-4 w-4" aria-hidden />}>
                {status === 'authenticated' ? 'Open dashboard' : 'Get started free'}
              </ButtonLink>
              <ButtonLink to="/tools" size="lg" variant="outline">
                Explore all tools
              </ButtonLink>
            </div>
          </div>
          <div className="card p-3 sm:p-4">
            <Dropzone onFiles={onFiles} multiple title="Drop a file to see what you can do" hint="Images, PDFs, Office documents, audio and video. We’ll suggest the right tools." />
            <p className="mt-3 px-1 text-xs text-muted">
              {status === 'authenticated' ? 'Your file stays in this browser until you choose a tool and run it.' : 'Your file stays in this browser until you sign in and run a tool — nothing is uploaded before then.'}
            </p>
          </div>
        </div>
      </section>

      {/* Popular tools */}
      <section className="py-20" aria-labelledby="popular-h">
        <div className="container">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <p className="eyebrow">Popular tools</p>
              <h2 id="popular-h" className="mt-2 text-3xl font-semibold">
                Start with what people use most
              </h2>
            </div>
            <Link to="/tools" className="inline-flex items-center gap-1 text-sm font-medium">
              View all tools <ArrowRight className="h-4 w-4" aria-hidden />
            </Link>
          </div>
          <div className="mt-8">
            {error ? (
              <ErrorState error={error} onRetry={() => refetch()} />
            ) : isLoading ? (
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                {Array.from({ length: 8 }).map((_, i) => (
                  <Skeleton key={i} className="h-36" />
                ))}
              </div>
            ) : (
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                {popular.map((t) => (
                  <ToolCard key={t.slug} tool={t} />
                ))}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Categories */}
      {categories.length > 0 && (
        <section className="border-t border-border bg-surface/60 py-20" aria-labelledby="cat-h">
          <div className="container">
            <p className="eyebrow">Studios</p>
            <h2 id="cat-h" className="mt-2 text-3xl font-semibold">
              Every file operation, organised
            </h2>
            <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {categories.map(([slug, c]) => (
                <Link key={slug} to={`/tools?category=${slug}`} className="group flex gap-4 rounded-2xl border border-border bg-surface p-5 text-fg no-underline shadow-soft transition hover:border-primary/40 hover:no-underline">
                  <div className="h-fit rounded-xl bg-navy-900 p-2.5 text-white dark:bg-primary-soft dark:text-link">
                    <ToolIcon name={c.icon} className="h-5 w-5" />
                  </div>
                  <div className="min-w-0">
                    <h3 className="font-semibold">
                      {c.name} <span className="text-sm font-normal text-muted">· {countFor(slug)} tools</span>
                    </h3>
                    <p className="mt-1 text-sm text-muted">{c.description}</p>
                  </div>
                </Link>
              ))}
            </div>
          </div>
        </section>
      )}

      {/* Features */}
      <section id="features" className="scroll-mt-20 py-20" aria-labelledby="features-h">
        <div className="container">
          <div className="max-w-2xl">
            <p className="eyebrow">Platform</p>
            <h2 id="features-h" className="mt-2 text-3xl font-semibold">
              Built for work where accuracy matters
            </h2>
            <p className="mt-3 text-muted">Every operation reports exactly what it did. Metadata edits are re-read from the output, redactions are verified unrecoverable, and AI answers cite their pages.</p>
          </div>
          <div className="mt-10 grid gap-x-8 gap-y-10 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map((f) => (
              <div key={f.title}>
                <div className="w-fit rounded-xl bg-primary-soft p-2.5 text-link">
                  <f.icon className="h-5 w-5" aria-hidden />
                </div>
                <h3 className="mt-4 font-semibold">{f.title}</h3>
                <p className="mt-1.5 text-sm text-muted">{f.body}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Security */}
      <section className="bg-navy-900 py-20 text-white dark:bg-surface" aria-labelledby="sec-h">
        <div className="container">
          <div className="max-w-2xl">
            <p className="text-xs font-semibold uppercase tracking-[0.12em] text-brand-300">Security & privacy</p>
            <h2 id="sec-h" className="mt-2 text-3xl font-semibold text-white dark:text-fg">
              Your files stay yours
            </h2>
            <p className="mt-3 text-navy-100 dark:text-muted">Clear, verifiable handling of every file — from upload to automatic deletion.</p>
          </div>
          <div className="mt-10 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {SECURITY.map((s) => (
              <div key={s.title} className="rounded-2xl border border-white/10 bg-white/5 p-5 dark:border-border dark:bg-surface-2">
                <s.icon className="h-5 w-5 text-brand-300 dark:text-link" aria-hidden />
                <h3 className="mt-3 font-semibold text-white dark:text-fg">{s.title}</h3>
                <p className="mt-1 text-sm text-navy-100 dark:text-muted">{s.body}</p>
              </div>
            ))}
          </div>
          <Link to="/security" className="mt-8 inline-flex items-center gap-1 text-sm font-medium text-brand-200 dark:text-link">
            Read how we handle data <ArrowRight className="h-4 w-4" aria-hidden />
          </Link>
        </div>
      </section>

      <Pricing />

      {/* CTA */}
      <section className="py-20">
        <div className="container">
          <div className="rounded-3xl border border-border bg-gradient-to-br from-primary-soft to-surface p-8 text-center sm:p-12">
            <h2 className="text-3xl font-semibold">Ready to work with your files?</h2>
            <p className="mx-auto mt-3 max-w-xl text-muted">Create a free account and run your first tool in under a minute.</p>
            <div className="mt-6 flex flex-wrap justify-center gap-3">
              <ButtonLink to="/register" size="lg">
                Create free account
              </ButtonLink>
              <ButtonLink to="/tools" size="lg" variant="outline">
                Browse tools
              </ButtonLink>
            </div>
          </div>
        </div>
      </section>
    </>
  )
}
