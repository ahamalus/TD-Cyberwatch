import { Link, Outlet } from 'react-router-dom'
import { Logo } from '../../components/Logo'
import { ThemeToggle } from '../../components/ThemeToggle'
import { SkipLink } from '../../components/PublicLayout'

export function AuthLayout() {
  return (
    <div className="hero-glow flex min-h-screen flex-col">
      <SkipLink />
      <header className="container flex h-16 items-center justify-between">
        <Logo />
        <ThemeToggle />
      </header>
      <main id="main" tabIndex={-1} className="flex flex-1 items-start justify-center px-4 py-8 sm:items-center">
        <div className="w-full max-w-md">
          <Outlet />
        </div>
      </main>
      <footer className="container flex flex-wrap justify-center gap-4 py-6 text-xs text-muted">
        <Link to="/privacy" className="text-muted">
          Privacy
        </Link>
        <Link to="/terms" className="text-muted">
          Terms
        </Link>
        <Link to="/security" className="text-muted">
          Security
        </Link>
      </footer>
    </div>
  )
}

export function AuthCard({ title, description, children, footer }: { title: string; description?: React.ReactNode; children: React.ReactNode; footer?: React.ReactNode }) {
  return (
    <div className="card p-6 sm:p-8">
      <h1 className="text-2xl font-semibold">{title}</h1>
      {description && <p className="mt-1.5 text-sm text-muted">{description}</p>}
      <div className="mt-6">{children}</div>
      {footer && <div className="mt-6 border-t border-border pt-5 text-center text-sm text-muted">{footer}</div>}
    </div>
  )
}
