import { Link } from 'react-router-dom'
import clsx from 'clsx'

export function LogoMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" className={clsx('h-8 w-8 shrink-0', className)} aria-hidden>
      <defs>
        <linearGradient id="tdms-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#1d4ed8" />
          <stop offset="1" stopColor="#0b1b3f" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="14" fill="url(#tdms-g)" />
      <path d="M20 14h17l9 9v27H20z" fill="none" stroke="#fff" strokeWidth="3.5" strokeLinejoin="round" />
      <path d="M37 14v9h9" fill="none" stroke="#fff" strokeWidth="3.5" strokeLinejoin="round" />
      <path d="M26 33h14M26 40h9" stroke="#93b6fd" strokeWidth="3.5" strokeLinecap="round" />
    </svg>
  )
}

export function Logo({ to = '/', compact }: { to?: string; compact?: boolean }) {
  return (
    <Link to={to} className="flex items-center gap-2.5 text-fg no-underline hover:no-underline" aria-label="TrustData MetaStudio home">
      <LogoMark />
      {!compact && (
        <span className="flex flex-col leading-none">
          <span className="text-[0.95rem] font-semibold tracking-tight text-fg">MetaStudio</span>
          <span className="mt-0.5 text-[0.65rem] font-medium uppercase tracking-[0.14em] text-muted">by TrustData</span>
        </span>
      )}
    </Link>
  )
}
