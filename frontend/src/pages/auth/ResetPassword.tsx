import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api, ApiError, toApiError } from '../../lib/api'
import { toast } from '../../hooks/useToast'
import { Button, ErrorState, Input, PasswordInput } from '../../components/ui'
import { AuthCard } from './AuthLayout'

export default function ResetPassword() {
  const [params] = useSearchParams()
  const token = params.get('token') ?? ''
  const navigate = useNavigate()
  const [email, setEmail] = useState(params.get('email') ?? '')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  if (!token)
    return (
      <AuthCard title="Invalid reset link" description="This link is missing its token. Request a new one." footer={<Link to="/forgot-password">Request a new link</Link>}>
        <span />
      </AuthCard>
    )
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.post('/auth/reset-password', { token, email, password, password_confirmation: confirm })
      toast.success('Password updated', 'You can now sign in with your new password.')
      navigate('/login', { replace: true })
    } catch (err) {
      setError(toApiError(err))
    } finally {
      setBusy(false)
    }
  }
  return (
    <AuthCard title="Choose a new password" footer={<Link to="/login">Back to sign in</Link>}>
      <form onSubmit={submit} className="space-y-4" noValidate>
        <Input label="Email" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} error={error?.field('email')} />
        <PasswordInput label="New password" autoComplete="new-password" required value={password} onChange={(e) => setPassword(e.target.value)} error={error?.field('password')} />
        <PasswordInput label="Confirm new password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        {error && !error.field('email') && !error.field('password') && <ErrorState error={error} compact />}
        <Button type="submit" className="w-full" size="lg" loading={busy}>
          Update password
        </Button>
      </form>
    </AuthCard>
  )
}
