import type { ReactNode } from 'react'
import { useAuth } from '../hooks/useAuth'

/** Public pages need their own container; inside the app shell the main area already provides one. */
export function PageContainer({ children }: { children: ReactNode }) {
  const inApp = useAuth((s) => s.status === 'authenticated')
  return <div className={inApp ? '' : 'container py-8 sm:py-10'}>{children}</div>
}
