import { Suspense, lazy } from 'react'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AppShell } from '@/components/layout/AppShell'
import { AuthProvider, useAuth, type Capability } from '@/hooks/useAuth'
import { ThemeProvider } from '@/hooks/useTheme'
import { ToastProvider } from '@/components/ui/Toast'
import { LoginPage } from '@/pages/LoginPage'
import { SetupPage } from '@/pages/SetupPage'
import { DashboardPage } from '@/pages/DashboardPage'
import { ApiError } from '@/lib/api'
import { useSetupStatus } from '@/hooks/queries'
import { PageSkeleton } from '@/components/common/PageSkeleton'
import { NotFoundPage } from '@/pages/NotFoundPage'

// Route-level code splitting keeps the initial bundle to the shell plus the dashboard.
const InboxPage = lazy(() => import('@/pages/InboxPage').then((m) => ({ default: m.InboxPage })))
const EmailDetailPage = lazy(() =>
  import('@/pages/EmailDetailPage').then((m) => ({ default: m.EmailDetailPage })),
)
const AnalyzePage = lazy(() => import('@/pages/AnalyzePage').then((m) => ({ default: m.AnalyzePage })))
const IncidentsPage = lazy(() =>
  import('@/pages/IncidentsPage').then((m) => ({ default: m.IncidentsPage })),
)
const IncidentDetailPage = lazy(() =>
  import('@/pages/IncidentDetailPage').then((m) => ({ default: m.IncidentDetailPage })),
)
const ThreatIntelPage = lazy(() =>
  import('@/pages/ThreatIntelPage').then((m) => ({ default: m.ThreatIntelPage })),
)
const ReportsPage = lazy(() => import('@/pages/ReportsPage').then((m) => ({ default: m.ReportsPage })))
const AnalyticsPage = lazy(() =>
  import('@/pages/AnalyticsPage').then((m) => ({ default: m.AnalyticsPage })),
)
const SettingsLayout = lazy(() =>
  import('@/pages/settings/SettingsLayout').then((m) => ({ default: m.SettingsLayout })),
)
const ProfileSettings = lazy(() =>
  import('@/pages/settings/ProfileSettings').then((m) => ({ default: m.ProfileSettings })),
)
const DetectionRulesSettings = lazy(() =>
  import('@/pages/settings/DetectionRulesSettings').then((m) => ({ default: m.DetectionRulesSettings })),
)
const TeamSettings = lazy(() =>
  import('@/pages/settings/TeamSettings').then((m) => ({ default: m.TeamSettings })),
)
const IntegrationsSettings = lazy(() =>
  import('@/pages/settings/IntegrationsSettings').then((m) => ({ default: m.IntegrationsSettings })),
)
const ApiSettings = lazy(() =>
  import('@/pages/settings/ApiSettings').then((m) => ({ default: m.ApiSettings })),
)
const AuditLogSettings = lazy(() =>
  import('@/pages/settings/AuditLogSettings').then((m) => ({ default: m.AuditLogSettings })),
)
const AcceptInvitePage = lazy(() =>
  import('@/pages/AcceptInvitePage').then((m) => ({ default: m.AcceptInvitePage })),
)

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 20_000,
      refetchOnWindowFocus: false,
      retry: (failureCount, error) => {
        // Never retry an auth or authorization failure: the answer will not change.
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return false
        return failureCount < 2
      },
    },
  },
})

function RequireAuth({ children, capability }: { children: React.ReactNode; capability?: Capability }) {
  const { user, loading, can } = useAuth()
  const { data: setup } = useSetupStatus()
  const location = useLocation()

  if (loading) return <PageSkeleton />
  // A deployment with no accounts at all goes to setup rather than a sign-in form
  // nobody can satisfy.
  if (!user && setup?.needs_setup) return <Navigate to="/setup" replace />
  if (!user) return <Navigate to="/login" state={{ from: location.pathname }} replace />
  if (capability && !can(capability)) {
    // The backend enforces this too; the redirect just avoids a dead-end screen.
    return <Navigate to="/dashboard" replace />
  }
  return <>{children}</>
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/setup" element={<SetupPage />} />
      <Route path="/login" element={<LoginPage />} />
      <Route
        path="/accept-invite"
        element={
          <Suspense fallback={<PageSkeleton />}>
            <AcceptInvitePage />
          </Suspense>
        }
      />
      <Route
        element={
          <RequireAuth>
            <AppShell />
          </RequireAuth>
        }
      >
        <Route path="/" element={<Navigate to="/dashboard" replace />} />
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route
          path="/inbox"
          element={
            <Suspense fallback={<PageSkeleton />}>
              <InboxPage />
            </Suspense>
          }
        />
        <Route path="/emails" element={<Navigate to="/inbox" replace />} />
        <Route
          path="/emails/:id"
          element={
            <Suspense fallback={<PageSkeleton />}>
              <EmailDetailPage />
            </Suspense>
          }
        />
        <Route
          path="/analyze"
          element={
            <RequireAuth capability="upload">
              <Suspense fallback={<PageSkeleton />}>
                <AnalyzePage />
              </Suspense>
            </RequireAuth>
          }
        />
        <Route
          path="/incidents"
          element={
            <Suspense fallback={<PageSkeleton />}>
              <IncidentsPage />
            </Suspense>
          }
        />
        <Route
          path="/incidents/:id"
          element={
            <Suspense fallback={<PageSkeleton />}>
              <IncidentDetailPage />
            </Suspense>
          }
        />
        <Route
          path="/threat-intelligence"
          element={
            <Suspense fallback={<PageSkeleton />}>
              <ThreatIntelPage />
            </Suspense>
          }
        />
        <Route
          path="/reports"
          element={
            <Suspense fallback={<PageSkeleton />}>
              <ReportsPage />
            </Suspense>
          }
        />
        <Route
          path="/analytics"
          element={
            <Suspense fallback={<PageSkeleton />}>
              <AnalyticsPage />
            </Suspense>
          }
        />
        <Route
          path="/settings"
          element={
            <Suspense fallback={<PageSkeleton />}>
              <SettingsLayout />
            </Suspense>
          }
        >
          <Route index element={<Navigate to="/settings/profile" replace />} />
          <Route path="profile" element={<ProfileSettings />} />
          <Route path="api" element={<ApiSettings />} />
          <Route path="detection-rules" element={<DetectionRulesSettings />} />
          <Route path="integrations" element={<IntegrationsSettings />} />
          <Route
            path="team"
            element={
              <RequireAuth capability="administer">
                <TeamSettings />
              </RequireAuth>
            }
          />
          <Route
            path="audit-log"
            element={
              <RequireAuth capability="administer">
                <AuditLogSettings />
              </RequireAuth>
            }
          />
        </Route>
      </Route>
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  )
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <BrowserRouter>
          <AuthProvider>
            <ToastProvider>
              <AppRoutes />
            </ToastProvider>
          </AuthProvider>
        </BrowserRouter>
      </ThemeProvider>
    </QueryClientProvider>
  )
}
