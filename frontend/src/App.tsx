import { lazy, Suspense, useEffect } from 'react'
import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { QueryClientProvider } from '@tanstack/react-query'
import { queryClient } from './lib/queryClient'
import { useAuth } from './hooks/useAuth'
import { Toaster, LoadingBlock } from './components/ui'
import { PublicLayout } from './components/PublicLayout'
import { AdaptiveLayout, GuestOnly, RequireAdmin, RequireAuth } from './components/Guards'
import { AuthLayout } from './pages/auth/AuthLayout'

const Landing = lazy(() => import('./pages/Landing'))
const ToolsDirectory = lazy(() => import('./pages/ToolsDirectory'))
const ToolPage = lazy(() => import('./pages/ToolPage'))
const Login = lazy(() => import('./pages/auth/Login'))
const Register = lazy(() => import('./pages/auth/Register'))
const ForgotPassword = lazy(() => import('./pages/auth/ForgotPassword'))
const ResetPassword = lazy(() => import('./pages/auth/ResetPassword'))
const VerifyEmail = lazy(() => import('./pages/auth/VerifyEmail'))
const Dashboard = lazy(() => import('./pages/app/Dashboard'))
const Files = lazy(() => import('./pages/app/Files'))
const History = lazy(() => import('./pages/app/History'))
const JobDetail = lazy(() => import('./pages/app/JobDetail'))
const BatchStudio = lazy(() => import('./pages/app/BatchStudio'))
const Signatures = lazy(() => import('./pages/app/Signatures'))
const SignatureDetail = lazy(() => import('./pages/app/SignatureDetail'))
const PublicSign = lazy(() => import('./pages/PublicSign'))
const Developers = lazy(() => import('./pages/app/Developers'))
const Organisation = lazy(() => import('./pages/app/Organisation'))
const AcceptInvitation = lazy(() => import('./pages/app/AcceptInvitation'))
const Billing = lazy(() => import('./pages/app/Billing'))
const Settings = lazy(() => import('./pages/app/Settings'))
const Support = lazy(() => import('./pages/app/Support'))
const SupportTicket = lazy(() => import('./pages/app/SupportTicket'))
const Admin = lazy(() => import('./pages/admin/Admin'))
const Privacy = lazy(() => import('./pages/static/Privacy'))
const Terms = lazy(() => import('./pages/static/Terms'))
const Security = lazy(() => import('./pages/static/Security'))
const Status = lazy(() => import('./pages/static/Status'))
const NotFound = lazy(() => import('./pages/static/NotFound'))

function Boot() {
  const fetchMe = useAuth((s) => s.fetchMe)
  useEffect(() => {
    fetchMe()
  }, [fetchMe])
  return null
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Boot />
        <Suspense fallback={<LoadingBlock className="min-h-[50vh]" />}>
          <Routes>
            <Route element={<PublicLayout />}>
              <Route index element={<Landing />} />
              <Route path="privacy" element={<Privacy />} />
              <Route path="terms" element={<Terms />} />
              <Route path="security" element={<Security />} />
              <Route path="status" element={<Status />} />
            </Route>
            <Route element={<AuthLayout />}>
              <Route element={<GuestOnly />}>
                <Route path="login" element={<Login />} />
                <Route path="register" element={<Register />} />
                <Route path="forgot-password" element={<ForgotPassword />} />
                <Route path="reset-password" element={<ResetPassword />} />
              </Route>
              <Route path="verify-email" element={<VerifyEmail />} />
            </Route>
            <Route path="sign/:token" element={<PublicSign />} />
            <Route element={<AdaptiveLayout />}>
              <Route path="tools" element={<ToolsDirectory />} />
              <Route path="tools/:slug" element={<ToolPage />} />
            </Route>
            <Route element={<RequireAuth />}>
              <Route path="dashboard" element={<Dashboard />} />
              <Route path="files" element={<Files />} />
              <Route path="history" element={<History />} />
              <Route path="jobs/:uuid" element={<JobDetail />} />
              <Route path="batch" element={<BatchStudio />} />
              <Route path="signatures" element={<Signatures />} />
              <Route path="signatures/:uuid" element={<SignatureDetail />} />
              <Route path="developers" element={<Developers />} />
              <Route path="organisation" element={<Organisation />} />
              <Route path="invitations/:token" element={<AcceptInvitation />} />
              <Route path="billing" element={<Billing />} />
              <Route path="settings" element={<Settings />} />
              <Route path="support" element={<Support />} />
              <Route path="support/:uuid" element={<SupportTicket />} />
              <Route element={<RequireAdmin />}>
                <Route path="admin/*" element={<Admin />} />
              </Route>
            </Route>
            <Route element={<PublicLayout />}>
              <Route path="*" element={<NotFound />} />
            </Route>
          </Routes>
        </Suspense>
        <Toaster />
      </BrowserRouter>
    </QueryClientProvider>
  )
}
