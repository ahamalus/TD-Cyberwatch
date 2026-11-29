import { useState } from 'react'
import { Link, NavLink, Outlet } from 'react-router-dom'
import { Menu, X } from 'lucide-react'
import clsx from 'clsx'
import { Logo } from './Logo'
import { ThemeToggle } from './ThemeToggle'
import { ButtonLink } from './ui'
import { useAuth } from '../hooks/useAuth'

const NAV = [
  { to: '/tools', label: 'Tools' },
  { to: '/#features', label: 'Platform' },
  { to: '/security', label: 'Security' },
  { to: '/#pricing', label: 'Pricing' },
]

export function SkipLink() {
  return (
    <a href="#main" className="sr-only-focusable fixed left-4 top-4 z-[200] rounded-lg bg-primary px-4 py-2 text-sm font-medium text-primary-fg">
      Skip to main content
    </a>
  )
}

export function PublicHeader() {
  const [open, setOpen] = useState(false)
  const status = useAuth((s) => s.status)
  return (
    <header className="sticky top-0 z-40 border-b border-border/70 bg-bg/85 backdrop-blur supports-[backdrop-filter]:bg-bg/70">
      <div className="container flex h-16 items-center justify-between gap-4">
        <Logo />
        <nav aria-label="Main" className="hidden items-center gap-1 md:flex">
          {NAV.map((n) =>
            n.to.includes('#') ? (
              <a key={n.to} href={n.to} className="rounded-lg px-3 py-2 text-sm font-medium text-muted no-underline hover:bg-surface-2 hover:text-fg">
                {n.label}
              </a>
            ) : (
              <NavLink key={n.to} to={n.to} className={({ isActive }) => clsx('rounded-lg px-3 py-2 text-sm font-medium no-underline hover:bg-surface-2 hover:text-fg', isActive ? 'text-fg' : 'text-muted')}>
                {n.label}
              </NavLink>
            ),
          )}
        </nav>
        <div className="flex items-center gap-1.5">
          <ThemeToggle />
          {status === 'authenticated' ? (
            <ButtonLink to="/dashboard" size="sm" className="hidden sm:inline-flex">
              Open dashboard
            </ButtonLink>
          ) : (
            <>
              <Link to="/login" className="hidden rounded-lg px-3 py-2 text-sm font-medium text-fg no-underline hover:bg-surface-2 sm:inline-block">
                Sign in
              </Link>
              <ButtonLink to="/register" size="sm" className="hidden sm:inline-flex">
                Get started
              </ButtonLink>
            </>
          )}
          <button type="button" className="rounded-xl p-2 text-fg hover:bg-surface-2 md:hidden" aria-expanded={open} aria-controls="mobile-nav" aria-label={open ? 'Close menu' : 'Open menu'} onClick={() => setOpen((o) => !o)}>
            {open ? <X className="h-5 w-5" aria-hidden /> : <Menu className="h-5 w-5" aria-hidden />}
          </button>
        </div>
      </div>
      {open && (
        <nav id="mobile-nav" aria-label="Mobile" className="border-t border-border bg-surface md:hidden">
          <div className="container flex flex-col gap-1 py-3">
            {NAV.map((n) => (
              <a key={n.to} href={n.to} onClick={() => setOpen(false)} className="rounded-lg px-3 py-2 text-sm font-medium text-fg no-underline hover:bg-surface-2">
                {n.label}
              </a>
            ))}
            {status === 'authenticated' ? (
              <ButtonLink to="/dashboard" onClick={() => setOpen(false)}>
                Open dashboard
              </ButtonLink>
            ) : (
              <div className="mt-2 grid grid-cols-2 gap-2">
                <ButtonLink to="/login" variant="outline" onClick={() => setOpen(false)}>
                  Sign in
                </ButtonLink>
                <ButtonLink to="/register" onClick={() => setOpen(false)}>
                  Get started
                </ButtonLink>
              </div>
            )}
          </div>
        </nav>
      )}
    </header>
  )
}

export function PublicFooter() {
  const cols = [
    { title: 'Product', links: [{ to: '/tools', label: 'All tools' }, { to: '/#pricing', label: 'Pricing' }, { to: '/developers', label: 'Developers' }, { to: '/status', label: 'Status' }] },
    { title: 'Trust', links: [{ to: '/security', label: 'Security' }, { to: '/privacy', label: 'Privacy' }, { to: '/terms', label: 'Terms' }] },
    { title: 'Account', links: [{ to: '/login', label: 'Sign in' }, { to: '/register', label: 'Create account' }, { to: '/support', label: 'Support' }] },
  ]
  return (
    <footer className="border-t border-border bg-surface">
      <div className="container grid gap-10 py-12 md:grid-cols-[1.4fr_repeat(3,1fr)]">
        <div className="max-w-xs">
          <Logo />
          <p className="mt-4 text-sm text-muted">One Platform. Every File Operation. Complete Document Intelligence.</p>
        </div>
        {cols.map((c) => (
          <div key={c.title}>
            <h2 className="text-sm font-semibold">{c.title}</h2>
            <ul className="mt-3 space-y-2">
              {c.links.map((l) => (
                <li key={l.label}>
                  {l.to.includes('#') ? (
                    <a href={l.to} className="text-sm text-muted no-underline hover:text-fg">
                      {l.label}
                    </a>
                  ) : (
                    <Link to={l.to} className="text-sm text-muted no-underline hover:text-fg">
                      {l.label}
                    </Link>
                  )}
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>
      <div className="border-t border-border">
        <div className="container flex flex-wrap items-center justify-between gap-2 py-5 text-xs text-muted">
          <p>© {new Date().getFullYear()} TrustData. All rights reserved.</p>
          <p>TrustData MetaStudio</p>
        </div>
      </div>
    </footer>
  )
}

export function PublicLayout() {
  return (
    <div className="flex min-h-screen flex-col">
      <SkipLink />
      <PublicHeader />
      <main id="main" className="flex-1" tabIndex={-1}>
        <Outlet />
      </main>
      <PublicFooter />
    </div>
  )
}
