import { type ReactNode, createContext, useCallback, useContext, useEffect, useState } from 'react'
import { api, getToken, setToken } from './lib/api'

export type Role = 'admin' | 'operator' | 'viewer'
export type User = {
  id: number
  username: string
  full_name?: string | null
  email?: string | null
  role: Role
  must_change_password: boolean
}

const RANK: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 }

type AuthState = {
  user: User | null
  loading: boolean
  login: (username: string, password: string) => Promise<void>
  logout: () => void
  reload: () => Promise<void>
  /** UI gating only: the server enforces RBAC on every request. */
  can: (role: Role) => boolean
}

const Ctx = createContext<AuthState>(null as unknown as AuthState)
export const useAuth = () => useContext(Ctx)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(!!getToken())

  const reload = useCallback(async () => {
    if (!getToken()) {
      setUser(null)
      setLoading(false)
      return
    }
    try {
      setUser(await api<User>('/api/v1/auth/me'))
    } catch {
      setUser(null)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    reload()
    const expired = () => setUser(null)
    window.addEventListener('auth:expired', expired)
    return () => window.removeEventListener('auth:expired', expired)
  }, [reload])

  const login = useCallback(async (username: string, password: string) => {
    const r = await api<{ access_token: string; user: User }>('/api/v1/auth/login', { body: { username, password } })
    setToken(r.access_token)
    setUser(r.user)
  }, [])

  const logout = useCallback(() => {
    setToken(null)
    setUser(null)
  }, [])

  const can = useCallback((role: Role) => !!user && RANK[user.role] >= RANK[role], [user])

  return <Ctx.Provider value={{ user, loading, login, logout, reload, can }}>{children}</Ctx.Provider>
}
