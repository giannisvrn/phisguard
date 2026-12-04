import { createContext, useCallback, useContext, useMemo } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError, api } from '@/lib/api'
import type { Role, Session, User } from '@/types/api'

interface AuthContextValue {
  user: User | null
  loading: boolean
  signIn: (email: string, password: string) => Promise<void>
  signOut: () => Promise<void>
  refresh: () => void
  /** Server-side authorization is the real gate; this drives what the UI offers. */
  can: (capability: Capability) => boolean
}

export type Capability =
  | 'upload'
  | 'triage'
  | 'manage_incidents'
  | 'generate_reports'
  | 'administer'

const ROLE_RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 }

const CAPABILITY_MIN_ROLE: Record<Capability, Role> = {
  upload: 'analyst',
  triage: 'analyst',
  manage_incidents: 'analyst',
  generate_reports: 'analyst',
  administer: 'admin',
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient()

  const { data, isLoading } = useQuery({
    queryKey: ['session'],
    queryFn: async () => {
      try {
        return await api.get<User>('/auth/me')
      } catch (error) {
        // A 401 here is the normal "not signed in" state, not a failure.
        if (error instanceof ApiError && error.isAuthError) return null
        throw error
      }
    },
    retry: false,
    staleTime: 60_000,
  })

  const loginMutation = useMutation({
    mutationFn: (credentials: { email: string; password: string }) =>
      api.post<Session>('/auth/login', credentials),
    onSuccess: (session) => {
      queryClient.setQueryData(['session'], session.user)
    },
  })

  const logoutMutation = useMutation({
    mutationFn: () => api.post<{ message: string }>('/auth/logout'),
    onSettled: () => {
      queryClient.setQueryData(['session'], null)
      queryClient.clear()
    },
  })

  const signIn = useCallback(
    async (email: string, password: string) => {
      await loginMutation.mutateAsync({ email, password })
    },
    [loginMutation],
  )

  const signOut = useCallback(async () => {
    await logoutMutation.mutateAsync()
  }, [logoutMutation])

  const user = data ?? null

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      loading: isLoading,
      signIn,
      signOut,
      refresh: () => queryClient.invalidateQueries({ queryKey: ['session'] }),
      can: (capability) =>
        !!user && ROLE_RANK[user.role] >= ROLE_RANK[CAPABILITY_MIN_ROLE[capability]],
    }),
    [user, isLoading, signIn, signOut, queryClient],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext)
  if (!context) throw new Error('useAuth must be used within an AuthProvider')
  return context
}
