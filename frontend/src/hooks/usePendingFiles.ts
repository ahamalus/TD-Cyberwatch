import { create } from 'zustand'

/**
 * Files chosen before sign-in (e.g. dropped on the landing page). Held in memory so they survive
 * client-side navigation through sign-up/sign-in; they are never uploaded until the user is authenticated.
 */
export const usePendingFiles = create<{ files: File[]; set: (f: File[]) => void; take: () => File[] }>((set, get) => ({
  files: [],
  set: (files) => set({ files }),
  take: () => {
    const f = get().files
    set({ files: [] })
    return f
  },
}))
