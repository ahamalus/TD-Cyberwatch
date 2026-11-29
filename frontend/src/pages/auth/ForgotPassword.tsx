import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { MailCheck } from 'lucide-react'
import { api, ApiError, toApiError } from '../../lib/api'
import { Button, ErrorState, Input } from '../../components/ui'
import { AuthCard } from './AuthLayout'

export default function ForgotPassword() {
  const [email, setEmail] = useState('')
  const [busy, setBusy] = useState(false)
  const [sent, setSent] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await api.post('/auth/forgot-password', { email })
      setSent(true)
    } catch (err) {
      setError(toApiError(err))
    } finally {
      setBusy(false)
    }
  }
  return (
    <AuthCard title="Reset your password" description="We’ll email you a secure link to choose a new password." footer={<Link to="/login">Back to sign in</Link>}>
      {sent ? (
        <div role="status" className="flex items-start gap-3 rounded-xl bg-success/10 p-4 text-sm">
          <MailCheck className="h-5 w-5 shrink-0 text-success" aria-hidden />
          <p>If an account exists for {email}, a reset link is on its way. The link expires after a short time.</p>
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-4" noValidate>
          <Input label="Email" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} error={error?.field('email')} />
          {error && !error.field('email') && <ErrorState error={error} compact />}
          <Button type="submit" className="w-full" size="lg" loading={busy}>
            Send reset link
          </Button>
        </form>
      )}
    </AuthCard>
  )
}
