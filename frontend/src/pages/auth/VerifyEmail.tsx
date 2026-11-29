import { useState } from 'react'
import { Link } from 'react-router-dom'
import { MailCheck } from 'lucide-react'
import { useAuth } from '../../hooks/useAuth'
import { api, toApiError } from '../../lib/api'
import { toast } from '../../hooks/useToast'
import { Button, ButtonLink } from '../../components/ui'
import { AuthCard } from './AuthLayout'

export default function VerifyEmail() {
  const user = useAuth((s) => s.user)
  const status = useAuth((s) => s.status)
  const fetchMe = useAuth((s) => s.fetchMe)
  const [busy, setBusy] = useState(false)
  if (user?.email_verified)
    return (
      <AuthCard title="Email verified" description="Your email address is confirmed.">
        <ButtonLink to="/dashboard" className="w-full">
          Go to dashboard
        </ButtonLink>
      </AuthCard>
    )
  return (
    <AuthCard
      title="Verify your email"
      description={user ? `We sent a verification link to ${user.email}. Open it to activate your account.` : 'Open the verification link we emailed you.'}
      footer={status === 'authenticated' ? <Link to="/dashboard">Continue to dashboard</Link> : <Link to="/login?next=/verify-email">Sign in to resend the email</Link>}
    >
      <div className="flex flex-col items-center gap-4 text-center">
        <div className="rounded-2xl bg-primary-soft p-3 text-link">
          <MailCheck className="h-7 w-7" aria-hidden />
        </div>
        {status === 'authenticated' && (
          <div className="flex flex-wrap justify-center gap-2">
            <Button
              loading={busy}
              onClick={async () => {
                setBusy(true)
                try {
                  await api.post('/auth/email/resend')
                  toast.success('Verification email sent')
                } catch (e) {
                  toast.error('Could not send email', toApiError(e).message)
                } finally {
                  setBusy(false)
                }
              }}
            >
              Resend email
            </Button>
            <Button variant="outline" onClick={() => fetchMe()}>
              I’ve verified — refresh
            </Button>
          </div>
        )}
      </div>
    </AuthCard>
  )
}
