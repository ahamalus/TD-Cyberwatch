import { useId } from 'react'

export interface Series {
  key: string
  label: string
  color: string
}

/** Lightweight accessible SVG bar/line chart with a screen-reader data table. */
export function UsageChart({ data, xKey, series, height = 200, type = 'bar', title }: { data: Record<string, number | string>[]; xKey: string; series: Series[]; height?: number; type?: 'bar' | 'line'; title: string }) {
  const id = useId()
  const W = 640
  const H = height
  const pad = { l: 36, r: 8, t: 10, b: 24 }
  const iw = W - pad.l - pad.r
  const ih = H - pad.t - pad.b
  const max = Math.max(1, ...data.flatMap((d) => series.map((s) => Number(d[s.key]) || 0)))
  const niceMax = Math.ceil(max / Math.pow(10, Math.floor(Math.log10(max)))) * Math.pow(10, Math.floor(Math.log10(max)))
  const y = (v: number) => pad.t + ih - (v / niceMax) * ih
  const n = Math.max(1, data.length)
  const band = iw / n
  const ticks = [0, niceMax / 2, niceMax]
  const labelEvery = Math.ceil(n / 8)
  if (!data.length) return <p className="py-8 text-center text-sm text-muted">No data for this period yet.</p>
  return (
    <figure aria-labelledby={`${id}-c`}>
      <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full" role="img" aria-labelledby={`${id}-c`} preserveAspectRatio="none">
        {ticks.map((t) => (
          <g key={t}>
            <line x1={pad.l} x2={W - pad.r} y1={y(t)} y2={y(t)} className="stroke-border" strokeDasharray={t ? '3 4' : undefined} />
            <text x={pad.l - 6} y={y(t) + 4} textAnchor="end" className="fill-muted text-[10px]">
              {Math.round(t)}
            </text>
          </g>
        ))}
        {type === 'bar'
          ? data.map((d, i) =>
              series.map((s, si) => {
                const v = Number(d[s.key]) || 0
                const bw = Math.max(2, (band * 0.7) / series.length)
                const x = pad.l + i * band + band * 0.15 + si * bw
                return <rect key={`${i}-${s.key}`} x={x} y={y(v)} width={bw - 1} height={Math.max(0, pad.t + ih - y(v))} rx={2} fill={s.color} />
              }),
            )
          : series.map((s) => (
              <polyline
                key={s.key}
                fill="none"
                stroke={s.color}
                strokeWidth={2}
                strokeLinejoin="round"
                points={data.map((d, i) => `${pad.l + i * band + band / 2},${y(Number(d[s.key]) || 0)}`).join(' ')}
              />
            ))}
        {data.map((d, i) =>
          i % labelEvery === 0 ? (
            <text key={i} x={pad.l + i * band + band / 2} y={H - 6} textAnchor="middle" className="fill-muted text-[10px]">
              {String(d[xKey]).slice(5)}
            </text>
          ) : null,
        )}
      </svg>
      <figcaption id={`${id}-c`} className="mt-2 flex flex-wrap items-center gap-4 text-xs text-muted">
        <span className="sr-only">{title}. </span>
        {series.map((s) => (
          <span key={s.key} className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm" style={{ background: s.color }} aria-hidden />
            {s.label}
          </span>
        ))}
      </figcaption>
      <table className="sr-only">
        <caption>{title}</caption>
        <thead>
          <tr>
            <th scope="col">{xKey}</th>
            {series.map((s) => (
              <th key={s.key} scope="col">
                {s.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {data.map((d, i) => (
            <tr key={i}>
              <th scope="row">{String(d[xKey])}</th>
              {series.map((s) => (
                <td key={s.key}>{String(d[s.key] ?? 0)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </figure>
  )
}
