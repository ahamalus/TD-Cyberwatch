import { useRef, useState, type FormEvent } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { ShieldCheck } from 'lucide-react'
import { useAuth } from '../../hooks/useAuth'
import { ApiError, toApiError } from '../../lib/api'
import { Button, Checkbox, ErrorState, Input, PasswordInput } from '../../components/ui'
import { safeNext } from '../../components/Guards'
import { usePendingFiles } from '../../hooks/usePendingFiles'
import { AuthCard } from './AuthLayout'

export default function Login() {
  const [params] = useSearchParams()
  const next = params.get('next')
  const login = useAuth((s) => s.login)
  const navigate = useNavigate()
  const pending = usePendingFiles((s) => s.files)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [remember, setRemember] = useState(true)
  const [code, setCode] = useState('')
  const [needs2fa, setNeeds2fa] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  const codeRef = useRef<HTMLInputElement>(null)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login({ email, password, remember, ...(needs2fa ? { code: code.trim() } : {}) })
      navigate(safeNext(next), { replace: true })
    } catch (err) {
      const ae = toApiError(err)
      if (ae.status === 423 || ae.code === 'two_factor_required') {
        if (needs2fa && code) setError(ae)
        setNeeds2fa(true)
        window.setTimeout(() => codeRef.current?.focus(), 0)
      } else setError(ae)
    } finally {
      setBusy(false)
    }
  }

  return (
    <AuthCard
      title={needs2fa ? 'Two-factor verification' : 'Welcome back'}
      description={needs2fa ? 'Enter the 6-digit code from your authenticator app, or one of your recovery codes.' : 'Sign in to your MetaStudio workspace.'}
      footer={
        <>
          New to MetaStudio?{' '}
          <Link to={`/register${next ? `?next=${encodeURIComponent(next)}` : ''}`} className="font-medium">
            Create an account
          </Link>
        </>
      }
    >
      {pending.length > 0 && (
        <p className="mb-4 rounded-xl bg-primary-soft px-3 py-2 text-sm text-fg">
          Your file <strong className="font-medium">{pending[0].name}</strong> is ready — sign in to process it.
        </p>
      )}
      <form onSubmit={submit} className="space-y-4" noValidate>
        {!needs2fa ? (
          <>
            <Input label="Email" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} error={error?.field('email')} />
            <PasswordInput label="Password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} error={error?.field('password')} />
            <div className="flex items-center justify-between gap-3">
              <Checkbox label="Keep me signed in" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
              <Link to="/forgot-password" className="text-sm font-medium">
                Forgot password?
              </Link>
            </div>
          </>
        ) : (
          <div className="space-y-3">
            <div className="flex items-center gap-2 rounded-xl bg-surface-2 px-3 py-2 text-sm text-muted">
              <ShieldCheck className="h-4 w-4 text-link" aria-hidden /> Signing in as {email}
            </div>
            <Input ref={codeRef} label="Authentication code" inputMode="text" autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} error={error?.field('code')} />
          </div>
        )}
        {error && !error.field('email') && !error.field('password') && !error.field('code') && <ErrorState error={error} compact />}
        <Button type="submit" className="w-full" size="lg" loading={busy}>
          {needs2fa ? 'Verify and sign in' : 'Sign in'}
        </Button>
        {needs2fa && (
          <button
            type="button"
            className="w-full text-center text-sm text-muted hover:text-fg"
            onClick={() => {
              setNeeds2fa(false)
              setCode('')
              setError(null)
            }}
          >
            Use a different account
          </button>
        )}
      </form>
    </AuthCard>
  )
}
