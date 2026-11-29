import { useQuery } from '@tanstack/react-query'
import { api } from '../lib/api'
import { TERMINAL_STATUSES, type Batch, type Job } from '../lib/types'

export function isTerminal(status: string | undefined): boolean {
  return !!status && (TERMINAL_STATUSES as string[]).includes(status)
}

/** Poll GET /jobs/{uuid} about once per second until a terminal status. */
export function useJobPolling(uuid: string | null | undefined) {
  return useQuery({
    queryKey: ['job', uuid],
    enabled: !!uuid,
    queryFn: async ({ signal }) => (await api.get<{ data: Job }>(`/jobs/${uuid}`, undefined, signal)).data,
    refetchInterval: (q) => (isTerminal(q.state.data?.status) ? false : 1000),
    refetchIntervalInBackground: true,
    staleTime: 0,
  })
}

export function useBatchPolling(uuid: string | null | undefined) {
  return useQuery({
    queryKey: ['batch', uuid],
    enabled: !!uuid,
    queryFn: async ({ signal }) => (await api.get<{ data: Batch }>(`/batches/${uuid}`, undefined, signal)).data,
    refetchInterval: (q) => {
      const b = q.state.data
      if (!b) return 1500
      const done = b.jobs?.length ? b.jobs.every((j) => isTerminal(j.status)) : isTerminal(b.status)
      return done ? false : 1500
    },
    refetchIntervalInBackground: true,
    staleTime: 0,
  })
}
