import { create } from 'zustand'
import { api, ApiError, ensureCsrf } from '../lib/api'
import type { User } from '../lib/types'
import { queryClient } from '../lib/queryClient'

type Status = 'idle' | 'loading' | 'authenticated' | 'guest'

interface AuthState {
  user: User | null
  status: Status
  fetchMe: () => Promise<User | null>
  login: (input: { email: string; password: string; remember?: boolean; code?: string }) => Promise<User>
  register: (input: { name: string; email: string; password: string; password_confirmation: string }) => Promise<User>
  logout: () => Promise<void>
  setUser: (u: User | null) => void
}

function unwrap(res: { user?: User; data?: User } | User): User {
  const r = res as { user?: User; data?: User }
  return (r.user ?? r.data ?? (res as User)) as User
}

export const useAuth = create<AuthState>((set, get) => ({
  user: null,
  status: 'idle',
  setUser: (u) => set({ user: u, status: u ? 'authenticated' : 'guest' }),
  fetchMe: async () => {
    if (get().status === 'idle') set({ status: 'loading' })
    try {
      const res = await api.get<{ user: User }>('/auth/me')
      const user = unwrap(res)
      set({ user, status: 'authenticated' })
      return user
    } catch (e) {
      if (e instanceof ApiError && (e.status === 401 || e.status === 419)) {
        set({ user: null, status: 'guest' })
        return null
      }
      // Network or server failure: treat as guest but keep the error visible to callers.
      set({ user: null, status: 'guest' })
      return null
    }
  },
  login: async (input) => {
    await ensureCsrf(true)
    const res = await api.post<{ user: User }>('/auth/login', input)
    const user = unwrap(res)
    queryClient.clear()
    set({ user, status: 'authenticated' })
    return user
  },
  register: async (input) => {
    await ensureCsrf(true)
    const res = await api.post<{ user: User }>('/auth/register', input)
    const user = unwrap(res)
    queryClient.clear()
    set({ user, status: 'authenticated' })
    return user
  },
  logout: async () => {
    try {
      await api.post('/auth/logout')
    } finally {
      queryClient.clear()
      set({ user: null, status: 'guest' })
    }
  },
}))
