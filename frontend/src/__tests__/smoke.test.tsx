import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, cleanup } from '@testing-library/react'
import App from '../App'
import { queryClient } from '../lib/queryClient'
import { useAuth } from '../hooks/useAuth'

const tools = {
  categories: { 'pdf-optimise': { name: 'Optimise', icon: 'gauge', description: 'Compress PDFs.' } },
  tools: [
    {
      slug: 'compress-pdf', name: 'Compress PDF', category: 'pdf-optimise', icon: 'shrink', description: 'Reduce file size.', accepts: ['pdf'],
      min_files: 1, max_files: 1, plan: 'free', credits: 1, ui: 'generic', popular: true, ai: false, related: [], authorisation_notice: false,
      params: [{ key: 'level', label: 'Compression', type: 'select', options: ['low', 'medium', 'high'], default: 'medium' }], enabled: true, allowed: true,
    },
  ],
}
const plans = { data: [{ slug: 'free', name: 'Free', description: 'Get started', tier: 0, price_monthly: 0, price_yearly: 0, currency: 'USD', prices: { USD: { monthly: 0, yearly: 0 } }, limits: { daily_jobs: 10 }, features: ['Core tools'] }] }

function mockApi() {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      const u = String(url)
      if (u.startsWith('/api/v1/auth/me')) return new Response(JSON.stringify({ message: 'Unauthenticated.', code: 'unauthenticated' }), { status: 401 })
      if (u.startsWith('/api/v1/tools')) return new Response(JSON.stringify(tools), { status: 200 })
      if (u.startsWith('/api/v1/plans')) return new Response(JSON.stringify(plans), { status: 200 })
      return new Response('{}', { status: 404 })
    }),
  )
}

describe('app smoke', () => {
  beforeEach(() => {
    mockApi()
    queryClient.clear()
    useAuth.setState({ user: null, status: 'idle' })
  })
  afterEach(() => {
    cleanup()
    vi.unstubAllGlobals()
  })

  it('renders the landing page for guests with tools and pricing from the API', async () => {
    window.history.pushState({}, '', '/')
    render(<App />)
    expect(await screen.findByRole('heading', { level: 1, name: /One Platform/ })).toBeInTheDocument()
    expect(await screen.findAllByText('Compress PDF')).not.toHaveLength(0)
    expect(await screen.findByText('Start free')).toBeInTheDocument()
  })

  it('renders a tool page for guests with a sign-up call to action instead of Run', async () => {
    window.history.pushState({}, '', '/tools/compress-pdf')
    render(<App />)
    expect(await screen.findByRole('heading', { level: 1, name: 'Compress PDF' })).toBeInTheDocument()
    expect(screen.getByLabelText('Compression')).toHaveValue('medium')
    expect(screen.getByRole('button', { name: /create a free account to run/i })).toBeInTheDocument()
  })

  it('redirects guests away from protected routes to login with next', async () => {
    window.history.pushState({}, '', '/dashboard')
    render(<App />)
    expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeInTheDocument()
    expect(window.location.pathname).toBe('/login')
    expect(window.location.search).toBe('?next=%2Fdashboard')
  })
})
