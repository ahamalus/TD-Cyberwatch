import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Coins, ExternalLink } from 'lucide-react'
import { api, toApiError } from '../../lib/api'
import type { BillingData, Plan } from '../../lib/types'
import { formatDate, formatMoney, humanize } from '../../lib/format'
import { usePlans } from '../../hooks/useTools'
import { useAuth } from '../../hooks/useAuth'
import { toast } from '../../hooks/useToast'
import { Badge, Button, Card, CardBody, CardHeader, EmptyState, ErrorState, LoadingBlock, Modal, PageHeader, Select, Skeleton, StatusBadge, Table } from '../../components/ui'
import { PlanCard, SegmentedControl, planCurrencies, type Interval } from '../../components/Pricing'

const PACKS = ['100', '500', '2000']

interface Quote {
  type: 'new' | 'upgrade' | 'downgrade'
  plan: string
  interval: string
  currency: string
  price_minor: number
  proration_credit_minor: number
  tax_minor: number
  tax_rate?: number
  total_minor: number
  effective_at: string
}

function defaultGateway(gateways: string[], currency: string) {
  if (currency === 'NGN' && gateways.includes('paystack')) return 'paystack'
  if (currency !== 'NGN' && gateways.includes('stripe')) return 'stripe'
  return gateways[0] ?? ''
}

export default function Billing() {
  const qc = useQueryClient()
  const [params] = useSearchParams()
  const fetchMe = useAuth((s) => s.fetchMe)
  const billing = useQuery({ queryKey: ['billing'], queryFn: () => api.get<BillingData>('/billing') })
  const plans = usePlans()
  const [interval, setInterval] = useState<Interval>('monthly')
  const currencies = useMemo(() => planCurrencies(plans.data ?? []), [plans.data])
  const [currencyState, setCurrency] = useState<string | null>(null)
  const currency = currencyState ?? (billing.data?.subscription?.currency || currencies[0] || 'USD')
  const gateways = billing.data?.gateways ?? []
  const [gatewayState, setGateway] = useState<string | null>(null)
  const gateway = gatewayState ?? defaultGateway(gateways, currency)
  const [busy, setBusy] = useState<string | null>(null)
  const [confirmCancel, setConfirmCancel] = useState(false)
  const wanted = params.get('plan')
  const b = billing.data
  const currentSlug = (b?.plan as Plan | null)?.slug

  const [pending, setPending] = useState<{ plan: Plan; quote: Quote } | null>(null)
  // Step 1: price the change (proration credit, tax, or a scheduled downgrade) and ask for confirmation.
  const checkout = async (plan: Plan) => {
    setBusy(plan.slug)
    try {
      const { data } = await api.get<{ data: Quote }>('/billing/quote', { plan: plan.slug, interval, currency })
      setPending({ plan, quote: data })
    } catch (e) {
      toast.error('Could not price this plan', toApiError(e).message)
    } finally {
      setBusy(null)
    }
  }
  // Step 2: confirmed — start checkout, activate, or schedule the downgrade.
  const confirmCheckout = async () => {
    if (!pending) return
    const { plan } = pending
    setBusy('confirm')
    try {
      const res = await api.post<{ redirect_url?: string; activated?: boolean; scheduled?: boolean; effective_at?: string }>('/billing/checkout', { plan: plan.slug, interval, gateway, currency })
      if (res.redirect_url) window.location.assign(res.redirect_url)
      else if (res.scheduled) {
        toast.success(`Change to ${plan.name} scheduled`, `Takes effect on ${formatDate(res.effective_at ?? null, false)}`)
        setPending(null)
        await qc.invalidateQueries({ queryKey: ['billing'] })
      } else if (res.activated) {
        setPending(null)
        toast.success(`${plan.name} plan activated`)
        await Promise.all([fetchMe(), qc.invalidateQueries({ queryKey: ['billing'] }), qc.invalidateQueries({ queryKey: ['tools'] })])
      }
    } catch (e) {
      toast.error('Checkout could not start', toApiError(e).message)
    } finally {
      setBusy(null)
    }
  }
  const buyCredits = async (pack: string) => {
    setBusy(`pack${pack}`)
    try {
      const res = await api.post<{ redirect_url?: string }>('/billing/credits', { pack, gateway, currency })
      if (res.redirect_url) window.location.assign(res.redirect_url)
    } catch (e) {
      toast.error('Could not start purchase', toApiError(e).message)
    } finally {
      setBusy(null)
    }
  }
  const subAction = async (action: 'cancel' | 'resume') => {
    setBusy(action)
    try {
      await api.post(`/billing/${action}`)
      toast.success(action === 'cancel' ? 'Subscription will end at the period end' : 'Subscription resumed')
      setConfirmCancel(false)
      qc.invalidateQueries({ queryKey: ['billing'] })
      fetchMe()
    } catch (e) {
      toast.error('Action failed', toApiError(e).message)
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Billing" description="Your plan, credits, invoices and payments." />
      {billing.error ? (
        <ErrorState error={billing.error} onRetry={() => billing.refetch()} />
      ) : !b ? (
        <Skeleton className="h-32" />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          <Card>
            <CardHeader title="Current plan" />
            <CardBody className="space-y-2 text-sm">
              <p className="text-2xl font-semibold">{b.plan?.name ?? 'Free'}</p>
              {b.subscription ? (
                <>
                  <p className="flex flex-wrap items-center gap-2">
                    <StatusBadge status={b.subscription.status} />
                    {b.subscription.interval && <Badge>{b.subscription.interval}</Badge>}
                    {b.subscription.gateway && <Badge>{b.subscription.gateway}</Badge>}
                  </p>
                  {b.subscription.scheduled_plan && (
                    <p className="rounded-lg bg-primary-soft px-3 py-2 text-sm">
                      Scheduled change to <strong>{humanize(b.subscription.scheduled_plan)}</strong> on {formatDate(b.subscription.current_period_end ?? null, false)}.
                    </p>
                  )}
                  {b.subscription.current_period_end && (
                    <p className="text-muted">
                      {b.subscription.cancel_at_period_end ? 'Ends' : 'Renews'} on {formatDate(b.subscription.current_period_end, false)}
                    </p>
                  )}
                  <div className="pt-2">
                    {b.subscription.cancel_at_period_end ? (
                      <Button size="sm" loading={busy === 'resume'} onClick={() => subAction('resume')}>
                        Resume subscription
                      </Button>
                    ) : (
                      ['active', 'trialing'].includes(b.subscription.status) && (
                        <Button size="sm" variant="outline" onClick={() => setConfirmCancel(true)}>
                          Cancel subscription
                        </Button>
                      )
                    )}
                  </div>
                </>
              ) : (
                <p className="text-muted">No paid subscription.</p>
              )}
            </CardBody>
          </Card>
          <Card>
            <CardHeader title="Credits" description="Credits pay for jobs; each tool shows its cost." />
            <CardBody>
              <p className="flex items-center gap-2 text-2xl font-semibold tabular-nums">
                <Coins className="h-5 w-5 text-link" aria-hidden /> {b.credits_balance}
              </p>
              <p className="mt-3 text-sm font-medium">Buy a credit pack</p>
              <div className="mt-2 flex flex-wrap gap-2">
                {PACKS.map((p) => (
                  <Button key={p} size="sm" variant="outline" loading={busy === `pack${p}`} disabled={!gateway} onClick={() => buyCredits(p)}>
                    {p} credits
                  </Button>
                ))}
              </div>
              <p className="mt-2 text-xs text-muted">The price in {currency} is shown by the payment provider before you pay.</p>
            </CardBody>
          </Card>
        </div>
      )}

      <Card>
        <CardHeader
          title="Plans"
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <SegmentedControl label="Billing interval" value={interval} onChange={setInterval} options={[{ value: 'monthly', label: 'Monthly' }, { value: 'yearly', label: 'Yearly' }]} />
              {currencies.length > 1 && <SegmentedControl label="Currency" value={currency} onChange={(c) => { setCurrency(c); setGateway(null) }} options={currencies.map((c) => ({ value: c, label: c }))} />}
              {gateways.length > 1 && <Select label="Payment provider" labelHidden value={gateway} onChange={(e) => setGateway(e.target.value)} options={gateways.map((g) => ({ value: g, label: humanize(g) }))} wrapClassName="w-36" />}
            </div>
          }
        />
        <CardBody>
          {plans.error ? (
            <ErrorState error={plans.error} onRetry={() => plans.refetch()} />
          ) : !plans.data ? (
            <LoadingBlock />
          ) : (
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
              {[...plans.data]
                .sort((a, z) => a.tier - z.tier)
                .map((p) => (
                  <PlanCard
                    key={p.slug}
                    plan={p}
                    currency={currency}
                    interval={interval}
                    current={p.slug === currentSlug}
                    highlight={p.slug === wanted}
                    action={
                      p.slug === currentSlug ? (
                        <Button className="w-full" variant="outline" disabled>
                          Current plan
                        </Button>
                      ) : p.slug === 'enterprise' ? (
                        <Button className="w-full" variant="outline" onClick={() => window.location.assign('/support?topic=enterprise')}>
                          Contact sales
                        </Button>
                      ) : (
                        <Button className="w-full" loading={busy === p.slug} disabled={!gateway && (p.price_monthly ?? 0) > 0 && !((b?.plan as Plan | null) && p.tier < ((b?.plan as Plan).tier ?? 0))} onClick={() => checkout(p)}>
                          {(p.tier ?? 0) > ((b?.plan as Plan | null)?.tier ?? 0) ? 'Upgrade' : 'Switch'} to {p.name}
                        </Button>
                      )
                    }
                  />
                ))}
            </div>
          )}
          {!gateways.length && b && <p className="mt-4 text-sm text-muted">Online payments are not configured on this platform yet.</p>}
        </CardBody>
      </Card>

      <div className="grid gap-6 xl:grid-cols-2">
        <Card>
          <CardHeader title="Invoices" />
          <Table
            caption="Invoices"
            rows={b?.invoices ?? []}
            rowKey={(i) => i.uuid}
            empty={<EmptyState title="No invoices yet" />}
            columns={[
              { key: 'n', header: 'Invoice', cell: (i) => <span className="font-medium">{i.number ?? i.uuid.slice(0, 8)}</span> },
              { key: 'd', header: 'Date', hideOnMobile: true, cell: (i) => <span className="text-muted">{formatDate(i.issued_at ?? i.created_at, false)}</span> },
              { key: 'a', header: 'Amount', cell: (i) => formatMoney(i.amount, i.currency) },
              { key: 's', header: 'Status', cell: (i) => <StatusBadge status={i.status} /> },
              {
                key: 'pdf',
                header: <span className="sr-only">PDF</span>,
                cell: (i) => (
                  <a href={`/api/v1/billing/invoices/${i.uuid}`} target="_blank" rel="noopener" className="inline-flex items-center gap-1 text-sm font-medium">
                    PDF <ExternalLink className="h-3.5 w-3.5" aria-hidden />
                    <span className="sr-only">(opens in a new tab)</span>
                  </a>
                ),
              },
            ]}
          />
        </Card>
        <Card>
          <CardHeader title="Payments" />
          <Table
            caption="Payments"
            rows={b?.payments ?? []}
            rowKey={(p) => p.uuid}
            empty={<EmptyState title="No payments yet" />}
            columns={[
              { key: 'd', header: 'Date', cell: (p) => <span className="whitespace-nowrap text-muted">{formatDate(p.created_at, false)}</span> },
              { key: 'desc', header: 'Description', hideOnMobile: true, cell: (p) => <span className="text-muted">{p.description ?? p.reference ?? '—'}</span> },
              { key: 'g', header: 'Provider', hideOnMobile: true, cell: (p) => humanize(p.gateway) },
              { key: 'a', header: 'Amount', cell: (p) => formatMoney(p.amount, p.currency) },
              { key: 's', header: 'Status', cell: (p) => <StatusBadge status={p.status} /> },
            ]}
          />
        </Card>
      </div>

      <Modal
        open={!!pending}
        onClose={() => setPending(null)}
        title={pending ? `${pending.quote.type === 'downgrade' ? 'Schedule change to' : 'Confirm'} ${pending.plan.name}` : ''}
        description={pending?.quote.type === 'downgrade' ? 'Downgrades take effect at the end of your current paid period. You keep your current plan until then; no refund is issued.' : undefined}
        footer={
          <>
            <Button variant="ghost" onClick={() => setPending(null)}>Back</Button>
            <Button loading={busy === 'confirm'} onClick={confirmCheckout}>
              {pending?.quote.type === 'downgrade' ? 'Schedule change' : pending && pending.quote.total_minor > 0 ? 'Continue to payment' : 'Activate'}
            </Button>
          </>
        }
      >
        {pending && pending.quote.type !== 'downgrade' && (
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between"><dt>{pending.plan.name} ({pending.quote.interval})</dt><dd>{formatMoney(pending.quote.price_minor / 100, pending.quote.currency)}</dd></div>
            {pending.quote.proration_credit_minor > 0 && (
              <div className="flex justify-between text-success"><dt>Credit for unused time on current plan</dt><dd>−{formatMoney(pending.quote.proration_credit_minor / 100, pending.quote.currency)}</dd></div>
            )}
            {pending.quote.tax_minor > 0 && (
              <div className="flex justify-between"><dt>Tax ({pending.quote.tax_rate}%)</dt><dd>{formatMoney(pending.quote.tax_minor / 100, pending.quote.currency)}</dd></div>
            )}
            <div className="flex justify-between border-t border-border pt-2 font-semibold"><dt>Due today</dt><dd>{formatMoney(pending.quote.total_minor / 100, pending.quote.currency)}</dd></div>
            {pending.quote.proration_credit_minor > 0 && <p className="text-xs text-muted">Your new billing period starts today.</p>}
          </dl>
        )}
        {pending?.quote.type === 'downgrade' && (
          <p className="text-sm">Effective on <strong>{formatDate(pending.quote.effective_at, false)}</strong>.</p>
        )}
      </Modal>
      <Modal
        open={confirmCancel}
        onClose={() => setConfirmCancel(false)}
        title="Cancel subscription?"
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmCancel(false)}>
              Keep subscription
            </Button>
            <Button variant="danger" loading={busy === 'cancel'} onClick={() => subAction('cancel')}>
              Cancel at period end
            </Button>
          </>
        }
      >
        <p className="text-sm text-muted">You keep your current plan until the end of the billing period, then move to the free plan. You can resume any time before then.</p>
      </Modal>
    </div>
  )
}
