import { lazy, Suspense } from 'react'
import { NavLink, Navigate, Route, Routes } from 'react-router-dom'
import clsx from 'clsx'
import { useAuth } from '../../hooks/useAuth'
import { LoadingBlock, PageHeader } from '../../components/ui'

const Overview = lazy(() => import('./Overview'))
const Users = lazy(() => import('./Users'))
const Organisations = lazy(() => import('./Organisations'))
const Jobs = lazy(() => import('./Jobs'))
const Tools = lazy(() => import('./Tools'))
const Plans = lazy(() => import('./Plans'))
const AiProviders = lazy(() => import('./AiProviders'))
const SettingsAdmin = lazy(() => import('./SettingsAdmin'))
const AuditLogs = lazy(() => import('./AuditLogs').then((m) => ({ default: m.AuditLogs })))
const Payments = lazy(() => import('./AuditLogs').then((m) => ({ default: m.Payments })))
const Announcements = lazy(() => import('./Announcements'))
const Tickets = lazy(() => import('./Tickets'))

const SECTIONS = [
  { path: 'overview', label: 'Overview', el: <Overview /> },
  { path: 'users', label: 'Users', el: <Users /> },
  { path: 'organisations', label: 'Organisations', el: <Organisations /> },
  { path: 'jobs', label: 'Jobs & queue', el: <Jobs /> },
  { path: 'tools', label: 'Tools', el: <Tools /> },
  { path: 'plans', label: 'Plans', el: <Plans /> },
  { path: 'ai-providers', label: 'AI providers', el: <AiProviders /> },
  { path: 'settings', label: 'Settings', el: <SettingsAdmin /> },
  { path: 'audit-logs', label: 'Audit logs', el: <AuditLogs /> },
  { path: 'payments', label: 'Payments', el: <Payments /> },
  { path: 'announcements', label: 'Announcements', el: <Announcements /> },
  { path: 'tickets', label: 'Support tickets', el: <Tickets /> },
]

export default function Admin() {
  const user = useAuth((s) => s.user)
  // Support staff may only work on tickets.
  const sections = user?.is_admin ? SECTIONS : SECTIONS.filter((s) => s.path === 'tickets')
  return (
    <div>
      <PageHeader eyebrow="Administration" title="Admin console" />
      <nav aria-label="Admin sections" className="scroll-thin -mx-1 mb-6 flex gap-1 overflow-x-auto border-b border-border px-1">
        {sections.map((s) => (
          <NavLink key={s.path} to={`/admin/${s.path}`} className={({ isActive }) => clsx('-mb-px whitespace-nowrap border-b-2 px-3 py-2.5 text-sm font-medium no-underline', isActive ? 'border-primary text-fg' : 'border-transparent text-muted hover:text-fg')}>
            {s.label}
          </NavLink>
        ))}
      </nav>
      <Suspense fallback={<LoadingBlock />}>
        <Routes>
          {sections.map((s) => (
            <Route key={s.path} path={s.path} element={s.el} />
          ))}
          <Route path="*" element={<Navigate to={`/admin/${sections[0].path}`} replace />} />
        </Routes>
      </Suspense>
    </div>
  )
}
