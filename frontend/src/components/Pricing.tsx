import { Check } from 'lucide-react'
import clsx from 'clsx'
import type { Json, Plan } from '../lib/types'
import { formatMoney, humanize } from '../lib/format'

export type Interval = 'monthly' | 'yearly'

export function planPrice(plan: Plan, currency: string, interval: Interval): number | null {
  const p = plan.prices?.[currency]?.[interval]
  if (p !== undefined && p !== null) return Number(p)
  if (plan.currency === currency) {
    const v = interval === 'monthly' ? plan.price_monthly : plan.price_yearly
    return v === null || v === undefined ? null : Number(v)
  }
  return null
}

export function planCurrencies(plans: Plan[]): string[] {
  const s = new Set<string>()
  for (const p of plans) {
    if (p.prices) Object.keys(p.prices).forEach((c) => s.add(c))
    if (p.currency) s.add(p.currency)
  }
  const order = ['USD', 'NGN']
  return [...s].sort((a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99))
}

function featureList(features: Json): string[] {
  if (Array.isArray(features)) return features.map((f) => (typeof f === 'string' ? f : JSON.stringify(f)))
  if (features && typeof features === 'object')
    return Object.entries(features)
      .filter(([, v]) => v !== false && v !== null)
      .map(([k, v]) => (v === true ? humanize(k) : `${humanize(k)}: ${String(v)}`))
  return []
}

function limitList(limits: Record<string, Json>): string[] {
  return Object.entries(limits ?? {})
    .filter(([, v]) => v !== null && v !== false)
    .map(([k, v]) => (v === true ? humanize(k) : `${humanize(k)}: ${v === -1 ? 'Unlimited' : String(v)}`))
}

export function SegmentedControl<T extends string>({ value, onChange, options, label }: { value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; label: string }) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-xl border border-border bg-surface p-1">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          onClick={() => onChange(o.value)}
          className={clsx('rounded-lg px-3 py-1.5 text-sm font-medium transition-colors', value === o.value ? 'bg-primary text-primary-fg shadow-sm' : 'text-muted hover:text-fg')}
        >
          {o.label}
        </button>
      ))}
    </div>
  )
}

export function PlanCard({ plan, currency, interval, current, highlight, action }: { plan: Plan; currency: string; interval: Interval; current?: boolean; highlight?: boolean; action?: React.ReactNode }) {
  const price = planPrice(plan, currency, interval)
  const items = [...limitList(plan.limits), ...featureList(plan.features)]
  return (
    <div className={clsx('relative flex h-full flex-col rounded-2xl border bg-surface p-6 shadow-soft', highlight ? 'border-primary ring-1 ring-primary/40' : 'border-border')}>
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-lg font-semibold">{plan.name}</h3>
        {current && <span className="rounded-full bg-success/10 px-2 py-0.5 text-xs font-medium text-success">Current plan</span>}
      </div>
      {plan.description && <p className="mt-1 text-sm text-muted">{plan.description}</p>}
      <p className="mt-5">
        {price === null ? (
          <span className="text-sm text-muted">{plan.slug === 'enterprise' ? 'Custom pricing' : `Not available in ${currency}`}</span>
        ) : price === 0 ? (
          <span className="text-3xl font-semibold">Free</span>
        ) : (
          <>
            <span className="text-3xl font-semibold tabular-nums">{formatMoney(price, currency)}</span>
            <span className="text-sm text-muted"> / {interval === 'monthly' ? 'month' : 'year'}</span>
          </>
        )}
      </p>
      {items.length > 0 && (
        <ul className="mt-5 flex-1 space-y-2 text-sm">
          {items.map((f) => (
            <li key={f} className="flex items-start gap-2">
              <Check className="mt-0.5 h-4 w-4 shrink-0 text-success" aria-hidden />
              <span>{f}</span>
            </li>
          ))}
        </ul>
      )}
      {action && <div className="mt-6">{action}</div>}
    </div>
  )
}
