import { useQuery } from '@tanstack/react-query'
import { api } from '../lib/api'
import type { Plan, Tool, ToolsResponse } from '../lib/types'
import { useAuth } from './useAuth'

/** GET /api/v1/tools — the registry. `allowed` depends on the session's plan, so key by user. */
export function useTools() {
  const userId = useAuth((s) => s.user?.id ?? 0)
  return useQuery({
    queryKey: ['tools', userId],
    queryFn: async () => {
      const res = await api.get<ToolsResponse>('/tools')
      const tools: Tool[] = res.tools.map((t) => ({
        ...t,
        min_files: t.min_files ?? 1,
        max_files: t.max_files ?? 1,
        ui: t.ui ?? 'generic',
        related: t.related ?? [],
        params: t.params ?? [],
        enabled: t.enabled ?? true,
        allowed: t.allowed ?? true,
      }))
      return { categories: res.categories, tools }
    },
    staleTime: 5 * 60_000,
  })
}

export function usePlans() {
  return useQuery({
    queryKey: ['plans'],
    queryFn: async () => (await api.get<{ data: Plan[] }>('/plans')).data,
    staleTime: 10 * 60_000,
  })
}
