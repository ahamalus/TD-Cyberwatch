import { useEffect, useMemo, useState } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import clsx from 'clsx'
import {
  Bell,
  Building2,
  ChevronsLeft,
  ChevronsRight,
  Code2,
  CreditCard,
  FolderOpen,
  History,
  Layers,
  LayoutDashboard,
  LifeBuoy,
  LogOut,
  Menu,
  PenTool,
  Search,
  Settings,
  ShieldCheck,
  User as UserIcon,
  Wrench,
  X,
  ChevronDown,
} from 'lucide-react'
import { Logo } from './Logo'
import { ThemeToggle } from './ThemeToggle'
import { Popover } from './Popover'
import { SkipLink } from './PublicLayout'
import { useAuth } from '../hooks/useAuth'
import { useTools } from '../hooks/useTools'
import { api, toApiError } from '../lib/api'
import type { AppNotification, Paginated } from '../lib/types'
import { matchesQuery } from '../lib/tools'
import { formatRelative } from '../lib/format'
import { toast } from '../hooks/useToast'
import { ToolIcon } from './ToolCard'
import { Badge } from './ui'

const NAV = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/tools', label: 'Tools', icon: Wrench },
  { to: '/files', label: 'Files', icon: FolderOpen },
  { to: '/history', label: 'History', icon: History },
  { to: '/batch', label: 'Batch Studio', icon: Layers },
  { to: '/signatures', label: 'Signatures', icon: PenTool },
  { to: '/developers', label: 'Developers', icon: Code2 },
  { to: '/organisation', label: 'Organisation', icon: Building2 },
  { to: '/billing', label: 'Billing', icon: CreditCard },
  { to: '/settings', label: 'Settings', icon: Settings },
  { to: '/support', label: 'Support', icon: LifeBuoy },
]

function readCollapsed() {
  try {
    return localStorage.getItem('tdms-sidebar') === 'collapsed'
  } catch {
    return false
  }
}

function SidebarNav({ collapsed, onNavigate }: { collapsed: boolean; onNavigate?: () => void }) {
  const isAdmin = useAuth((s) => !!s.user && (s.user.is_admin || s.user.role === 'support'))
  const items = isAdmin ? [...NAV, { to: '/admin', label: 'Admin', icon: ShieldCheck }] : NAV
  return (
    <nav aria-label="Application" className="flex-1 overflow-y-auto px-3 py-4">
      <ul className="space-y-0.5">
        {items.map((n) => (
          <li key={n.to}>
            <NavLink
              to={n.to}
              onClick={onNavigate}
              title={collapsed ? n.label : undefined}
              className={({ isActive }) =>
                clsx(
                  'group flex items-center gap-3 rounded-xl px-3 py-2 text-sm font-medium no-underline transition-colors hover:no-underline',
                  isActive ? 'bg-primary-soft text-link' : 'text-muted hover:bg-surface-2 hover:text-fg',
                  collapsed && 'justify-center px-2',
                )
              }
            >
              <n.icon className="h-[1.15rem] w-[1.15rem] shrink-0" aria-hidden />
              <span className={clsx(collapsed && 'sr-only')}>{n.label}</span>
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  )
}

function ToolSearch() {
  const { data } = useTools()
  const navigate = useNavigate()
  const [q, setQ] = useState('')
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)
  const results = useMemo(() => (q.trim() && data ? data.tools.filter((t) => matchesQuery(t, q)).slice(0, 8) : []), [q, data])
  const go = (slug?: string) => {
    setOpen(false)
    setQ('')
    navigate(slug ? `/tools/${slug}` : `/tools?q=${encodeURIComponent(q)}`)
  }
  return (
    <div className="relative w-full max-w-md">
      <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
      <input
        type="search"
        role="combobox"
        aria-expanded={open && results.length > 0}
        aria-controls="tool-search-list"
        aria-autocomplete="list"
        aria-activedescendant={open && results[active] ? `ts-${results[active].slug}` : undefined}
        aria-label="Search tools"
        placeholder="Search tools…"
        value={q}
        onChange={(e) => {
          setQ(e.target.value)
          setOpen(true)
          setActive(0)
        }}
        onBlur={() => window.setTimeout(() => setOpen(false), 150)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') {
            e.preventDefault()
            setActive((a) => Math.min(a + 1, results.length - 1))
          } else if (e.key === 'ArrowUp') {
            e.preventDefault()
            setActive((a) => Math.max(a - 1, 0))
          } else if (e.key === 'Enter') {
            e.preventDefault()
            go(results[active]?.slug)
          } else if (e.key === 'Escape') setOpen(false)
        }}
        className="h-10 w-full rounded-xl border border-border bg-surface-2/60 pl-9 pr-3 text-sm focus:bg-surface focus:outline-none focus:ring-2 focus:ring-ring/60"
      />
      {open && results.length > 0 && (
        <ul id="tool-search-list" role="listbox" className="absolute z-50 mt-2 w-full overflow-hidden rounded-2xl border border-border bg-surface p-1 shadow-lift">
          {results.map((t, i) => (
            <li
              key={t.slug}
              id={`ts-${t.slug}`}
              role="option"
              aria-selected={i === active}
              onMouseDown={(e) => {
                e.preventDefault()
                go(t.slug)
              }}
              className={clsx('flex cursor-pointer items-center gap-3 rounded-xl px-3 py-2 text-sm', i === active ? 'bg-primary-soft' : 'hover:bg-surface-2')}
            >
              <ToolIcon name={t.icon} className="h-4 w-4 text-link" />
              <span className="flex-1 truncate">{t.name}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function WorkspaceSwitcher() {
  const user = useAuth((s) => s.user)
  const fetchMe = useAuth((s) => s.fetchMe)
  const qc = useQueryClient()
  const [busy, setBusy] = useState(false)
  if (!user) return null
  const current = user.current_organisation?.uuid ?? 'personal'
  const switchTo = async (uuid: string) => {
    if (uuid === current) return
    setBusy(true)
    try {
      await api.post(`/organisations/${uuid}/switch`)
      await fetchMe()
      await qc.invalidateQueries()
      toast.success('Workspace switched')
    } catch (e) {
      toast.error('Could not switch workspace', toApiError(e).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="hidden lg:block">
      <label htmlFor="ws-switch" className="sr-only">
        Workspace
      </label>
      <select id="ws-switch" value={current} disabled={busy} onChange={(e) => switchTo(e.target.value)} className="h-10 max-w-[12rem] truncate rounded-xl border border-border bg-surface px-3 text-sm focus:outline-none focus:ring-2 focus:ring-ring/60">
        <option value="personal">Personal workspace</option>
        {user.organisations.map((o) => (
          <option key={o.uuid} value={o.uuid}>
            {o.name}
          </option>
        ))}
      </select>
    </div>
  )
}

function Notifications() {
  const qc = useQueryClient()
  const { data, error } = useQuery({
    queryKey: ['notifications'],
    queryFn: () => api.get<Paginated<AppNotification>>('/notifications'),
    refetchInterval: 60_000,
  })
  const items = data?.data ?? []
  const unread = items.filter((n) => !n.read_at).length
  return (
    <Popover
      label={`Notifications${unread ? `, ${unread} unread` : ''}`}
      button={() => (
        <span className="relative rounded-xl p-2 text-muted hover:bg-surface-2 hover:text-fg">
          <Bell className="h-5 w-5" aria-hidden />
          {unread > 0 && <span className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-danger" aria-hidden />}
        </span>
      )}
      panelClassName="w-80"
    >
      {() => (
        <div>
          <div className="flex items-center justify-between px-2 py-1.5">
            <p className="text-sm font-semibold">Notifications</p>
            {unread > 0 && (
              <button
                type="button"
                className="text-xs font-medium text-link hover:underline"
                onClick={async () => {
                  try {
                    await api.post('/notifications/read')
                    qc.invalidateQueries({ queryKey: ['notifications'] })
                  } catch (e) {
                    toast.error('Could not mark as read', toApiError(e).message)
                  }
                }}
              >
                Mark all read
              </button>
            )}
          </div>
          {error ? (
            <p className="px-2 py-4 text-sm text-danger">{toApiError(error).message}</p>
          ) : items.length === 0 ? (
            <p className="px-2 py-6 text-center text-sm text-muted">You’re all caught up.</p>
          ) : (
            <ul className="max-h-80 space-y-1 overflow-y-auto">
              {items.slice(0, 20).map((n) => {
                const title = n.title ?? n.data?.title ?? n.data?.message ?? 'Notification'
                const body = n.body ?? n.data?.body ?? (n.data?.title ? n.data?.message : undefined)
                return (
                  <li key={n.id} className={clsx('rounded-xl px-2 py-2', !n.read_at && 'bg-primary-soft/60')}>
                    <p className="text-sm font-medium">{String(title)}</p>
                    {body && <p className="text-xs text-muted">{String(body)}</p>}
                    <p className="mt-0.5 text-[11px] text-muted">{formatRelative(n.created_at)}</p>
                  </li>
                )
              })}
            </ul>
          )}
        </div>
      )}
    </Popover>
  )
}

function UserMenu() {
  const user = useAuth((s) => s.user)
  const logout = useAuth((s) => s.logout)
  const navigate = useNavigate()
  if (!user) return null
  const initials = user.name
    .split(/\s+/)
    .map((p) => p[0])
    .slice(0, 2)
    .join('')
    .toUpperCase()
  return (
    <Popover
      label="Account menu"
      button={() => (
        <span className="flex items-center gap-2 rounded-xl p-1 pr-2 hover:bg-surface-2">
          <span className="flex h-8 w-8 items-center justify-center rounded-full bg-navy-900 text-xs font-semibold text-white dark:bg-navy-200 dark:text-navy-900" aria-hidden>
            {initials}
          </span>
          <ChevronDown className="hidden h-4 w-4 text-muted sm:block" aria-hidden />
        </span>
      )}
    >
      {(close) => (
        <div>
          <div className="border-b border-border px-3 pb-3 pt-2">
            <p className="truncate text-sm font-semibold">{user.name}</p>
            <p className="truncate text-xs text-muted">{user.email}</p>
            <div className="mt-2 flex flex-wrap gap-1">
              {user.plan && <Badge tone="primary">{user.plan.name}</Badge>}
              <Badge>{user.credits_balance} credits</Badge>
            </div>
          </div>
          <ul className="py-1 text-sm">
            {[
              { to: '/settings', label: 'Account settings', icon: UserIcon },
              { to: '/billing', label: 'Billing', icon: CreditCard },
              { to: '/support', label: 'Support', icon: LifeBuoy },
            ].map((l) => (
              <li key={l.to}>
                <Link to={l.to} onClick={close} className="flex items-center gap-2 rounded-lg px-3 py-2 text-fg no-underline hover:bg-surface-2">
                  <l.icon className="h-4 w-4 text-muted" aria-hidden /> {l.label}
                </Link>
              </li>
            ))}
            <li>
              <button
                type="button"
                onClick={async () => {
                  close()
                  try {
                    await logout()
                  } finally {
                    navigate('/login')
                  }
                }}
                className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-fg hover:bg-surface-2"
              >
                <LogOut className="h-4 w-4 text-muted" aria-hidden /> Sign out
              </button>
            </li>
          </ul>
        </div>
      )}
    </Popover>
  )
}

export function AppShell() {
  const [collapsed, setCollapsed] = useState(readCollapsed)
  const [mobileOpen, setMobileOpen] = useState(false)
  const location = useLocation()
  const user = useAuth((s) => s.user)
  useEffect(() => setMobileOpen(false), [location.pathname])
  useEffect(() => {
    try {
      localStorage.setItem('tdms-sidebar', collapsed ? 'collapsed' : 'open')
    } catch {
      /* ignore */
    }
  }, [collapsed])
  return (
    <div className="flex min-h-screen">
      <SkipLink />
      {/* Desktop sidebar */}
      <aside className={clsx('sticky top-0 hidden h-screen shrink-0 flex-col border-r border-border bg-surface transition-[width] duration-200 lg:flex', collapsed ? 'w-[4.5rem]' : 'w-64')}>
        <div className={clsx('flex h-16 items-center border-b border-border px-4', collapsed && 'justify-center px-2')}>
          <Logo to="/dashboard" compact={collapsed} />
        </div>
        <SidebarNav collapsed={collapsed} />
        <div className="border-t border-border p-3">
          <button type="button" onClick={() => setCollapsed((c) => !c)} className={clsx('flex w-full items-center gap-2 rounded-xl px-3 py-2 text-sm text-muted hover:bg-surface-2 hover:text-fg', collapsed && 'justify-center px-2')} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}>
            {collapsed ? <ChevronsRight className="h-4 w-4" aria-hidden /> : <ChevronsLeft className="h-4 w-4" aria-hidden />}
            {!collapsed && 'Collapse'}
          </button>
        </div>
      </aside>
      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
          <div className="absolute inset-0 bg-navy-950/50" onClick={() => setMobileOpen(false)} aria-hidden />
          <aside className="absolute inset-y-0 left-0 flex w-72 max-w-[85vw] flex-col bg-surface shadow-lift">
            <div className="flex h-16 items-center justify-between border-b border-border px-4">
              <Logo to="/dashboard" />
              <button type="button" className="rounded-xl p-2 hover:bg-surface-2" onClick={() => setMobileOpen(false)} aria-label="Close navigation">
                <X className="h-5 w-5" aria-hidden />
              </button>
            </div>
            <SidebarNav collapsed={false} onNavigate={() => setMobileOpen(false)} />
          </aside>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center gap-2 border-b border-border bg-bg/85 px-3 backdrop-blur sm:gap-3 sm:px-6">
          <button type="button" className="rounded-xl p-2 hover:bg-surface-2 lg:hidden" onClick={() => setMobileOpen(true)} aria-label="Open navigation" aria-expanded={mobileOpen}>
            <Menu className="h-5 w-5" aria-hidden />
          </button>
          <div className="min-w-0 flex-1">
            <ToolSearch />
          </div>
          <WorkspaceSwitcher />
          <ThemeToggle />
          <Notifications />
          <UserMenu />
        </header>
        {user && !user.email_verified && (
          <div className="border-b border-warning/30 bg-warning/10 px-4 py-2 text-center text-sm text-fg" role="status">
            Please verify your email address to unlock all features.{' '}
            <Link to="/verify-email" className="font-medium">
              Verification options
            </Link>
          </div>
        )}
        <main id="main" tabIndex={-1} className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 sm:py-8">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
