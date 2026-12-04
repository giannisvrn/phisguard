import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import type {
  Analysis,
  AnalyticsResponse,
  ApiKeyRecord,
  AuditLogEntry,
  DashboardStats,
  DetectionRule,
  EmailContent,
  EmailDetail,
  EmailListItem,
  HealthStatus,
  IncidentDetail,
  IncidentListItem,
  Indicator,
  IndicatorDetail,
  IntegrationsStatus,
  Page,
  ReportRecord,
  SearchHit,
  SetupStatus,
  UploadAccepted,
  User,
} from '@/types/api'

type Params = Record<string, string | number | boolean | undefined | null | (string | number)[]>

export const keys = {
  emails: (params: Params) => ['emails', params] as const,
  email: (id: string) => ['email', id] as const,
  emailContent: (id: string) => ['email-content', id] as const,
  analysis: (id: string) => ['analysis', id] as const,
  incidents: (params: Params) => ['incidents', params] as const,
  incident: (id: string) => ['incident', id] as const,
  indicators: (params: Params) => ['indicators', params] as const,
  indicator: (id: string) => ['indicator', id] as const,
  dashboard: (params: Params) => ['dashboard', params] as const,
  analytics: (params: Params) => ['analytics', params] as const,
  rules: ['detection-rules'] as const,
  audit: (params: Params) => ['audit', params] as const,
  users: ['users'] as const,
  apiKeys: ['api-keys'] as const,
  integrations: ['integrations'] as const,
  reports: (params: Params) => ['reports', params] as const,
  health: ['health'] as const,
  setup: ['setup-status'] as const,
}

/**
 * Whether this deployment still needs its first administrator. Never cached across a
 * mutation — completing setup must immediately stop offering setup.
 */
export const useSetupStatus = () =>
  useQuery({
    queryKey: keys.setup,
    queryFn: () => api.get<SetupStatus>('/auth/setup-status'),
    staleTime: 0,
    retry: false,
  })

export const usePurgeDemoData = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => api.delete<{ message: string }>('/demo-data'),
    onSuccess: () => queryClient.invalidateQueries(),
  })
}

// ------------------------------------------------------------------ emails
export const useEmails = (params: Params) =>
  useQuery({
    queryKey: keys.emails(params),
    queryFn: () => api.get<Page<EmailListItem>>('/emails', params),
    placeholderData: (previous) => previous,
  })

export const useEmail = (id: string | undefined) =>
  useQuery({
    queryKey: keys.email(id ?? ''),
    queryFn: () => api.get<EmailDetail>(`/emails/${id}`),
    enabled: !!id,
  })

export const useEmailContent = (id: string | undefined, enabled = true) =>
  useQuery({
    queryKey: keys.emailContent(id ?? ''),
    queryFn: () => api.get<EmailContent>(`/emails/${id}/content`),
    enabled: !!id && enabled,
    staleTime: 5 * 60_000,
  })

/**
 * Polls an in-flight analysis. Polling stops the moment the run reaches a terminal state,
 * so a completed analysis costs nothing.
 */
export const useAnalysisProgress = (emailId: string | undefined, active: boolean) =>
  useQuery({
    queryKey: keys.analysis(emailId ?? ''),
    queryFn: () => api.get<Analysis>(`/emails/${emailId}/analysis`),
    enabled: !!emailId && active,
    refetchInterval: (query) => {
      const status = query.state.data?.status
      return status === 'completed' || status === 'failed' ? false : 900
    },
    refetchIntervalInBackground: false,
  })

export const useUploadEmails = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (files: File[]) => {
      const formData = new FormData()
      files.forEach((file) => formData.append('files', file))
      return api.upload<UploadAccepted[]>('/emails/upload', formData)
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['emails'] })
      queryClient.invalidateQueries({ queryKey: ['dashboard'] })
    },
  })
}

export const usePasteEmail = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: { content: string; filename?: string }) =>
      api.post<UploadAccepted>('/emails/paste', payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['emails'] })
      queryClient.invalidateQueries({ queryKey: ['dashboard'] })
    },
  })
}

export const useTriageEmail = (emailId: string) => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      api.patch<EmailDetail>(`/emails/${emailId}/triage`, payload),
    onSuccess: (detail) => {
      queryClient.setQueryData(keys.email(emailId), detail)
      queryClient.invalidateQueries({ queryKey: ['emails'] })
      queryClient.invalidateQueries({ queryKey: ['dashboard'] })
      queryClient.invalidateQueries({ queryKey: ['analytics'] })
    },
  })
}

export const useBulkTriage = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      api.post<{ updated: number; skipped: number; message: string }>('/emails/bulk-triage', payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['emails'] })
      queryClient.invalidateQueries({ queryKey: ['dashboard'] })
    },
  })
}

export const useReanalyze = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (emailId: string) => api.post<UploadAccepted>(`/emails/${emailId}/analyze`),
    onSuccess: (_data, emailId) => {
      queryClient.invalidateQueries({ queryKey: keys.email(emailId) })
      queryClient.invalidateQueries({ queryKey: keys.analysis(emailId) })
    },
  })
}

export const useDeleteEmail = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (emailId: string) => api.delete<{ message: string }>(`/emails/${emailId}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['emails'] })
      queryClient.invalidateQueries({ queryKey: ['dashboard'] })
    },
  })
}

// ------------------------------------------------------------------ incidents
export const useIncidents = (params: Params) =>
  useQuery({
    queryKey: keys.incidents(params),
    queryFn: () => api.get<Page<IncidentListItem>>('/incidents', params),
    placeholderData: (previous) => previous,
  })

export const useIncident = (id: string | undefined) =>
  useQuery({
    queryKey: keys.incident(id ?? ''),
    queryFn: () => api.get<IncidentDetail>(`/incidents/${id}`),
    enabled: !!id,
  })

export const useCreateIncident = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      api.post<IncidentDetail>('/incidents', payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['incidents'] })
      queryClient.invalidateQueries({ queryKey: ['email'] })
    },
  })
}

export const useUpdateIncident = (id: string) => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      api.patch<IncidentDetail>(`/incidents/${id}`, payload),
    onSuccess: (detail) => {
      queryClient.setQueryData(keys.incident(id), detail)
      queryClient.invalidateQueries({ queryKey: ['incidents'] })
    },
  })
}

export const useAddIncidentNote = (id: string) => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (body: string) => api.post<IncidentDetail>(`/incidents/${id}/notes`, { body }),
    onSuccess: (detail) => queryClient.setQueryData(keys.incident(id), detail),
  })
}

export const useUnlinkIncidentEmail = (id: string) => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (emailId: string) =>
      api.delete<{ message: string }>(`/incidents/${id}/emails/${emailId}`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: keys.incident(id) }),
  })
}

// ------------------------------------------------------------------ intel
export const useIndicators = (params: Params) =>
  useQuery({
    queryKey: keys.indicators(params),
    queryFn: () => api.get<Page<Indicator>>('/threat-intelligence', params),
    placeholderData: (previous) => previous,
  })

export const useIndicator = (id: string | undefined) =>
  useQuery({
    queryKey: keys.indicator(id ?? ''),
    queryFn: () => api.get<IndicatorDetail>(`/threat-intelligence/${id}`),
    enabled: !!id,
  })

export const useIndicatorSummary = () =>
  useQuery({
    queryKey: ['indicator-summary'],
    queryFn: () => api.get<Record<string, Record<string, number>>>('/threat-intelligence/summary'),
  })

// ------------------------------------------------------------------ analytics
export const useDashboard = (params: Params) =>
  useQuery({
    queryKey: keys.dashboard(params),
    queryFn: () => api.get<DashboardStats>('/dashboard/stats', params),
    placeholderData: (previous) => previous,
  })

export const useAnalytics = (params: Params) =>
  useQuery({
    queryKey: keys.analytics(params),
    queryFn: () => api.get<AnalyticsResponse>('/analytics', params),
    placeholderData: (previous) => previous,
  })

export const useSearch = (query: string) =>
  useQuery({
    queryKey: ['search', query],
    queryFn: () => api.get<{ query: string; hits: SearchHit[] }>('/search', { q: query }),
    enabled: query.trim().length >= 2,
    staleTime: 30_000,
  })

// ------------------------------------------------------------------ admin
export const useDetectionRules = () =>
  useQuery({ queryKey: keys.rules, queryFn: () => api.get<DetectionRule[]>('/detection-rules') })

export const useUpdateRule = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ id, ...payload }: { id: string } & Record<string, unknown>) =>
      api.patch<DetectionRule>(`/detection-rules/${id}`, payload),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: keys.rules }),
  })
}

export const useResetRule = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => api.post<DetectionRule>(`/detection-rules/${id}/reset`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: keys.rules }),
  })
}

export const useAuditLog = (params: Params) =>
  useQuery({
    queryKey: keys.audit(params),
    queryFn: () => api.get<Page<AuditLogEntry>>('/audit-log', params),
    placeholderData: (previous) => previous,
  })

export const useUsers = () =>
  useQuery({ queryKey: keys.users, queryFn: () => api.get<User[]>('/users') })

export const useApiKeys = () =>
  useQuery({ queryKey: keys.apiKeys, queryFn: () => api.get<ApiKeyRecord[]>('/api-keys') })

export const useIntegrations = () =>
  useQuery({
    queryKey: keys.integrations,
    queryFn: () => api.get<IntegrationsStatus>('/integrations'),
    staleTime: 5 * 60_000,
  })

export const useReports = (params: Params) =>
  useQuery({
    queryKey: keys.reports(params),
    queryFn: () => api.get<Page<ReportRecord>>('/reports', params),
    placeholderData: (previous) => previous,
  })

export const useGenerateReport = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ emailId, format }: { emailId: string; format: 'pdf' | 'json' }) =>
      api.post<ReportRecord>(`/reports/emails/${emailId}`, undefined, { format }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['reports'] }),
  })
}

export const useHealth = () =>
  useQuery({
    queryKey: keys.health,
    queryFn: () => api.get<HealthStatus>('/health'),
    staleTime: 60_000,
  })
