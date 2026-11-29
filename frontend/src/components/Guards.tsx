import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { useAuth } from '../hooks/useAuth'
import { LoadingBlock } from './ui'
import { AppShell } from './AppShell'
import { PublicLayout } from './PublicLayout'

function Booting() {
  return (
    <div className="flex min-h-screen items-center justify-center">
      <LoadingBlock label="Loading MetaStudio…" />
    </div>
  )
}

/** Redirects guests to /login?next=<current path>. */
export function RequireAuth() {
  const status = useAuth((s) => s.status)
  const location = useLocation()
  if (status === 'idle' || status === 'loading') return <Booting />
  if (status === 'guest') return <Navigate to={`/login?next=${encodeURIComponent(location.pathname + location.search)}`} replace />
  return <AppShell />
}

export function RequireAdmin() {
  const user = useAuth((s) => s.user)
  if (!user?.is_admin && user?.role !== 'support') return <Navigate to="/dashboard" replace />
  return <Outlet />
}

/** Tool pages are public: signed-in users see them inside the app shell, guests in the marketing layout. */
export function AdaptiveLayout() {
  const status = useAuth((s) => s.status)
  if (status === 'idle' || status === 'loading') return <Booting />
  return status === 'authenticated' ? <AppShell /> : <PublicLayout />
}

/** Auth pages: bounce signed-in users to their destination. */
export function GuestOnly() {
  const status = useAuth((s) => s.status)
  const location = useLocation()
  if (status === 'idle' || status === 'loading') return <Booting />
  if (status === 'authenticated') {
    const next = new URLSearchParams(location.search).get('next')
    return <Navigate to={safeNext(next)} replace />
  }
  return <Outlet />
}

/** Only allow same-site relative redirects. */
export function safeNext(next: string | null | undefined, fallback = '/dashboard'): string {
  if (!next || !next.startsWith('/') || next.startsWith('//')) return fallback
  return next
}
