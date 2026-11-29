import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import QRCode from 'qrcode'
import { Download, ShieldCheck, ShieldOff } from 'lucide-react'
import { api, ApiError, toApiError, triggerDownload } from '../../lib/api'
import { useAuth } from '../../hooks/useAuth'
import { toast } from '../../hooks/useToast'
import { Badge, Button, Card, CardBody, CardHeader, ErrorState, Input, PageHeader, PasswordInput, Select, Tabs, TabPanel } from '../../components/ui'
import { CopyButton } from '../../components/CopyButton'
import { Link } from 'react-router-dom'

function Profile() {
  const user = useAuth((s) => s.user)!
  const setUser = useAuth((s) => s.setUser)
  const fetchMe = useAuth((s) => s.fetchMe)
  const [form, setForm] = useState({ name: user.name, email: user.email, locale: user.locale ?? 'en', timezone: user.timezone ?? Intl.DateTimeFormat().resolvedOptions().timeZone })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  const zones = useMemo(() => {
    try {
      return Intl.supportedValuesOf('timeZone')
    } catch {
      return [form.timezone]
    }
  }, [form.timezone])
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const res = await api.put<{ user?: typeof user; data?: typeof user }>('/account/profile', form)
      const u = res?.user ?? res?.data
      if (u) setUser(u)
      else await fetchMe()
      toast.success('Profile saved', form.email !== user.email ? 'Check your inbox to verify the new email address.' : undefined)
    } catch (err) {
      setError(toApiError(err))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Card>
      <CardHeader title="Profile" />
      <CardBody>
        <form onSubmit={submit} className="grid max-w-2xl gap-4 sm:grid-cols-2">
          <Input label="Full name" required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} error={error?.field('name')} />
          <Input label="Email" type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} error={error?.field('email')} />
          <Select label="Language" value={form.locale} onChange={(e) => setForm({ ...form, locale: e.target.value })} options={[{ value: 'en', label: 'English' }, { value: 'fr', label: 'Français' }]} />
          <Select label="Time zone" value={form.timezone} onChange={(e) => setForm({ ...form, timezone: e.target.value })} options={zones.map((z) => ({ value: z, label: z }))} />
          {error && !error.field('name') && !error.field('email') && <ErrorState error={error} compact className="sm:col-span-2" />}
          <div className="sm:col-span-2">
            <Button type="submit" loading={busy}>
              Save profile
            </Button>
          </div>
        </form>
      </CardBody>
    </Card>
  )
}

function Password() {
  const [form, setForm] = useState({ current_password: '', password: '', password_confirmation: '' })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  return (
    <Card>
      <CardHeader title="Password" />
      <CardBody>
        <form
          className="grid max-w-md gap-4"
          onSubmit={async (e) => {
            e.preventDefault()
            setBusy(true)
            setError(null)
            try {
              await api.put('/account/password', form)
              toast.success('Password changed')
              setForm({ current_password: '', password: '', password_confirmation: '' })
            } catch (err) {
              setError(toApiError(err))
            } finally {
              setBusy(false)
            }
          }}
        >
          <PasswordInput label="Current password" autoComplete="current-password" required value={form.current_password} onChange={(e) => setForm({ ...form, current_password: e.target.value })} error={error?.field('current_password')} />
          <PasswordInput label="New password" autoComplete="new-password" required value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} error={error?.field('password')} />
          <PasswordInput label="Confirm new password" autoComplete="new-password" required value={form.password_confirmation} onChange={(e) => setForm({ ...form, password_confirmation: e.target.value })} />
          {error && !error.field('password') && !error.field('current_password') && <ErrorState error={error} compact />}
          <div>
            <Button type="submit" loading={busy}>
              Change password
            </Button>
          </div>
        </form>
      </CardBody>
    </Card>
  )
}

function TwoFactor() {
  const user = useAuth((s) => s.user)!
  const fetchMe = useAuth((s) => s.fetchMe)
  const [setup, setSetup] = useState<{ secret: string; otpauth_url: string } | null>(null)
  const [qr, setQr] = useState<string | null>(null)
  const [code, setCode] = useState('')
  const [codes, setCodes] = useState<string[] | null>(null)
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  useEffect(() => {
    if (!setup) return
    QRCode.toDataURL(setup.otpauth_url, { margin: 1, width: 220, color: { dark: '#0b1b3f', light: '#ffffff' } }).then(setQr, () => setQr(null))
  }, [setup])
  const call = async (fn: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    try {
      await fn()
    } catch (e) {
      setError(toApiError(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Card>
      <CardHeader title="Two-factor authentication" description="Protect your account with a code from an authenticator app." actions={user.two_factor_enabled ? <Badge tone="success">Enabled</Badge> : <Badge>Off</Badge>} />
      <CardBody className="space-y-4">
        {codes ? (
          <div className="space-y-3" role="status">
            <p className="text-sm font-medium">Save your recovery codes</p>
            <p className="text-sm text-muted">Each code can be used once if you lose access to your authenticator. They won’t be shown again.</p>
            <ul className="grid max-w-md grid-cols-2 gap-2 rounded-xl bg-surface-2 p-4 font-mono text-sm">
              {codes.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
            <div className="flex flex-wrap gap-2">
              <CopyButton value={codes.join('\n')} label="Copy codes" />
              <Button
                size="sm"
                variant="outline"
                icon={<Download className="h-4 w-4" aria-hidden />}
                onClick={() => {
                  const url = URL.createObjectURL(new Blob([codes.join('\n') + '\n'], { type: 'text/plain' }))
                  const a = document.createElement('a')
                  a.href = url
                  a.download = 'metastudio-recovery-codes.txt'
                  a.click()
                  URL.revokeObjectURL(url)
                }}
              >
                Download
              </Button>
              <Button size="sm" onClick={() => setCodes(null)}>
                Done
              </Button>
            </div>
          </div>
        ) : user.two_factor_enabled ? (
          <form
            className="flex max-w-md flex-wrap items-end gap-3"
            onSubmit={(e) => {
              e.preventDefault()
              call(async () => {
                await api.del('/account/two-factor', { password })
                setPassword('')
                await fetchMe()
                toast.success('Two-factor authentication disabled')
              })
            }}
          >
            <PasswordInput label="Confirm with your password" wrapClassName="flex-1" required value={password} onChange={(e) => setPassword(e.target.value)} error={error?.field('password')} />
            <Button type="submit" variant="outline" loading={busy} icon={<ShieldOff className="h-4 w-4" aria-hidden />}>
              Disable 2FA
            </Button>
          </form>
        ) : setup ? (
          <div className="grid gap-6 md:grid-cols-[auto_1fr]">
            <div>{qr ? <img src={qr} alt="QR code for your authenticator app" width={220} height={220} className="rounded-xl border border-border" /> : <div className="h-[220px] w-[220px] rounded-xl bg-surface-2" />}</div>
            <div className="space-y-3">
              <p className="text-sm">Scan the QR code with your authenticator app, or enter this key manually:</p>
              <div className="flex flex-wrap items-center gap-2">
                <code className="break-all rounded-lg bg-surface-2 px-2 py-1 font-mono text-sm">{setup.secret}</code>
                <CopyButton value={setup.secret} label="Copy key" />
              </div>
              <form
                className="flex max-w-sm flex-wrap items-end gap-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  call(async () => {
                    const res = await api.post<{ recovery_codes: string[] }>('/account/two-factor/confirm', { code: code.trim() })
                    setCodes(res.recovery_codes)
                    setSetup(null)
                    setCode('')
                    await fetchMe()
                    toast.success('Two-factor authentication enabled')
                  })
                }}
              >
                <Input label="6-digit code" inputMode="numeric" autoComplete="one-time-code" wrapClassName="flex-1" required value={code} onChange={(e) => setCode(e.target.value)} error={error?.field('code')} />
                <Button type="submit" loading={busy}>
                  Confirm
                </Button>
              </form>
            </div>
          </div>
        ) : (
          <Button
            icon={<ShieldCheck className="h-4 w-4" aria-hidden />}
            loading={busy}
            onClick={() =>
              call(async () => {
                setSetup(await api.post<{ secret: string; otpauth_url: string }>('/account/two-factor'))
              })
            }
          >
            Set up two-factor authentication
          </Button>
        )}
        {error && !error.field('code') && !error.field('password') && <ErrorState error={error} compact />}
      </CardBody>
    </Card>
  )
}

function DataPrivacy() {
  const logout = useAuth((s) => s.logout)
  const navigate = useNavigate()
  const [exportBusy, setExportBusy] = useState(false)
  const [exportUrl, setExportUrl] = useState<string | null>(null)
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiError | null>(null)
  return (
    <div className="space-y-6">
      <Card>
        <CardHeader title="Export your data" description="A ZIP with your account data as JSON and your stored files." />
        <CardBody className="space-y-3">
          <Button
            variant="outline"
            loading={exportBusy}
            icon={<Download className="h-4 w-4" aria-hidden />}
            onClick={async () => {
              setExportBusy(true)
              try {
                const res = await api.post<{ url?: string; message?: string }>('/account/export')
                if (res?.url) {
                  setExportUrl(res.url)
                  triggerDownload(res.url)
                } else toast.info('Export requested', res?.message ?? 'We’ll email you when it is ready.')
              } catch (e) {
                toast.error('Export failed', toApiError(e).message)
              } finally {
                setExportBusy(false)
              }
            }}
          >
            Export my data
          </Button>
          {exportUrl && (
            <p className="text-sm">
              If the download didn’t start, <a href={exportUrl}>use this link</a> (it expires shortly).
            </p>
          )}
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="How your data is handled" />
        <CardBody className="space-y-2 text-sm text-muted">
          <p>Files are stored privately and deleted automatically when their retention period ends. Download links are signed and expire after a few minutes.</p>
          <p>Document text is sent to the configured AI provider only when you run an AI tool. Passwords you enter for protected documents are used for that job only and never stored.</p>
          <p>
            Read the <Link to="/privacy">Privacy Policy</Link> and <Link to="/security">Security overview</Link>.
          </p>
        </CardBody>
      </Card>
      <Card className="border-danger/40">
        <CardHeader title="Delete account" description="Your account, files and history will be scheduled for permanent deletion." />
        <CardBody>
          <form
            className="grid max-w-md gap-4"
            onSubmit={async (e) => {
              e.preventDefault()
              setBusy(true)
              setError(null)
              try {
                await api.del('/account', { password, confirm })
                toast.success('Account scheduled for deletion')
                await logout().catch(() => undefined)
                navigate('/')
              } catch (err) {
                setError(toApiError(err))
              } finally {
                setBusy(false)
              }
            }}
          >
            <PasswordInput label="Your password" required value={password} onChange={(e) => setPassword(e.target.value)} error={error?.field('password')} />
            <Input label={<>Type <strong>DELETE</strong> to confirm</>} required value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="off" />
            {error && !error.field('password') && <ErrorState error={error} compact />}
            <div>
              <Button type="submit" variant="danger" loading={busy} disabled={confirm !== 'DELETE' || !password}>
                Delete my account
              </Button>
            </div>
          </form>
        </CardBody>
      </Card>
    </div>
  )
}

export default function Settings() {
  const [tab, setTab] = useState('profile')
  return (
    <div>
      <PageHeader title="Settings" description="Profile, security and privacy." />
      <Tabs label="Settings sections" value={tab} onChange={setTab} className="mb-6" tabs={[{ id: 'profile', label: 'Profile' }, { id: 'security', label: 'Security' }, { id: 'privacy', label: 'Privacy & data' }]} />
      <TabPanel id="profile" active={tab === 'profile'}>
        <Profile />
      </TabPanel>
      <TabPanel id="security" active={tab === 'security'} className="space-y-6">
        <Password />
        <TwoFactor />
      </TabPanel>
      <TabPanel id="privacy" active={tab === 'privacy'}>
        <DataPrivacy />
      </TabPanel>
    </div>
  )
}
