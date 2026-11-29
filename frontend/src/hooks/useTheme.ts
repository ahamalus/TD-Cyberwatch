import { create } from 'zustand'

type Theme = 'light' | 'dark'

function initial(): Theme {
  if (typeof document === 'undefined') return 'light'
  return document.documentElement.classList.contains('dark') ? 'dark' : 'light'
}

export const useTheme = create<{ theme: Theme; toggle: () => void; set: (t: Theme) => void }>((set, get) => ({
  theme: initial(),
  set: (t) => {
    document.documentElement.classList.toggle('dark', t === 'dark')
    try {
      localStorage.setItem('tdms-theme', t)
    } catch {
      /* storage unavailable */
    }
    set({ theme: t })
  },
  toggle: () => get().set(get().theme === 'dark' ? 'light' : 'dark'),
}))
