import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { useAuth } from '../../hooks/useAuth'
import { ApiError, toApiError } from '../../lib/api'
import { Button, ErrorState, Input, PasswordInput } from '../../components/ui'
import { safeNext } from '../../components/Guards'
import { usePendingFiles } from '../../hooks/usePendingFiles'
import { AuthCard } from './AuthLayout'

export default function Register() {
  const [params] = useSearchParams()
  const next = params.get('next')
  const register = useAuth((s) => s.register)
  const navigate = useNavigate()
  const pending = usePendingFiles((s) => s.files)
  const [form, setForm] = useState({ name: '', email: '', password: '', password_confirmation: '' })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  const [local, setLocal] = useState<string | null>(null)
  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) => setForm({ ...form, [k]: e.target.value })

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setLocal(null)
    if (form.password !== form.password_confirmation) {
      setLocal('Passwords do not match.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      await register(form)
      navigate(safeNext(next), { replace: true })
    } catch (err) {
      setError(toApiError(err))
    } finally {
      setBusy(false)
    }
  }
  const hasFieldErrors = error && Object.keys(error.errors).length > 0
  return (
    <AuthCard
      title="Create your account"
      description="Start with the free plan. No card required."
      footer={
        <>
          Already have an account?{' '}
          <Link to={`/login${next ? `?next=${encodeURIComponent(next)}` : ''}`} className="font-medium">
            Sign in
          </Link>
        </>
      }
    >
      {pending.length > 0 && (
        <p className="mb-4 rounded-xl bg-primary-soft px-3 py-2 text-sm text-fg">
          We’ll keep <strong className="font-medium">{pending[0].name}</strong> ready while you sign up.
        </p>
      )}
      <form onSubmit={submit} className="space-y-4" noValidate>
        <Input label="Full name" autoComplete="name" required value={form.name} onChange={set('name')} error={error?.field('name')} />
        <Input label="Work email" type="email" autoComplete="email" required value={form.email} onChange={set('email')} error={error?.field('email')} />
        <PasswordInput label="Password" autoComplete="new-password" required minLength={8} value={form.password} onChange={set('password')} error={error?.field('password')} help="At least 8 characters." />
        <PasswordInput label="Confirm password" autoComplete="new-password" required value={form.password_confirmation} onChange={set('password_confirmation')} error={local ?? error?.field('password_confirmation')} />
        {error && !hasFieldErrors && <ErrorState error={error} compact />}
        <Button type="submit" className="w-full" size="lg" loading={busy}>
          Create account
        </Button>
        <p className="text-center text-xs text-muted">
          By creating an account you agree to the <Link to="/terms">Terms</Link> and <Link to="/privacy">Privacy Policy</Link>.
        </p>
      </form>
    </AuthCard>
  )
}
