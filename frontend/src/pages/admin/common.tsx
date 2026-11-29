import { useQuery } from '@tanstack/react-query'
import { api } from '../../lib/api'
import type { Json } from '../../lib/types'

export type Row = Record<string, Json> & { id?: number | string; uuid?: string }

export function asList<T>(res: unknown): T[] {
  if (Array.isArray(res)) return res as T[]
  const d = (res as { data?: unknown })?.data
  return Array.isArray(d) ? (d as T[]) : []
}

export function lastPage(res: unknown): number {
  return (res as { meta?: { last_page?: number } })?.meta?.last_page ?? 1
}

export function useAdmin<T = Row>(path: string, query?: Record<string, string | number | undefined>) {
  return useQuery({
    queryKey: ['admin', path, query],
    queryFn: () => api.get<unknown>(path, query),
    select: (res) => ({ rows: asList<T>(res), lastPage: lastPage(res), raw: res }),
    placeholderData: (p) => p,
  })
}

export function rowId(r: Row): string {
  return String(r.uuid ?? r.id ?? r.slug)
}
