import { useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import { Building2 } from 'lucide-react'
import { api, ApiError, toApiError } from '../../lib/api'
import { useAuth } from '../../hooks/useAuth'
import { Button, Card, ErrorState } from '../../components/ui'

export default function AcceptInvitation() {
  const { token } = useParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const fetchMe = useAuth((s) => s.fetchMe)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  return (
    <Card className="mx-auto max-w-md p-8 text-center">
      <Building2 className="mx-auto h-10 w-10 text-link" aria-hidden />
      <h1 className="mt-4 text-xl font-semibold">Join organisation</h1>
      <p className="mt-2 text-sm text-muted">You’ve been invited to join a MetaStudio organisation workspace.</p>
      {error && <ErrorState error={error} className="mt-4 text-left" />}
      <Button
        className="mt-6 w-full"
        loading={busy}
        onClick={async () => {
          setBusy(true)
          setError(null)
          try {
            await api.post(`/invitations/${token}/accept`)
            await fetchMe()
            await qc.invalidateQueries()
            navigate('/organisation')
          } catch (e) {
            setError(toApiError(e))
          } finally {
            setBusy(false)
          }
        }}
      >
        Accept invitation
      </Button>
    </Card>
  )
}
