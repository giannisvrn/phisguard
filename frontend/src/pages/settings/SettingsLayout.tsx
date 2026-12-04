import { NavLink, Outlet } from 'react-router-dom'
import { PageContainer, PageHeader } from '@/components/layout/AppShell'
import { useAuth } from '@/hooks/useAuth'
import { cn } from '@/lib/utils'

const LINKS = [
  { to: '/settings/profile', label: 'Profile & preferences' },
  { to: '/settings/api', label: 'API keys' },
  { to: '/settings/detection-rules', label: 'Detection rules' },
  { to: '/settings/integrations', label: 'Integrations' },
  { to: '/settings/team', label: 'Team', adminOnly: true },
  { to: '/settings/audit-log', label: 'Audit log', adminOnly: true },
]

export function SettingsLayout() {
  const { can } = useAuth()
  const links = LINKS.filter((link) => !link.adminOnly || can('administer'))

  return (
    <PageContainer>
      <PageHeader
        title="Settings"
        description="Your profile, programmatic access, detection tuning and deployment configuration."
      />
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[13rem_minmax(0,1fr)]">
        <nav aria-label="Settings sections">
          <ul className="flex gap-1 overflow-x-auto lg:flex-col lg:overflow-visible">
            {links.map((link) => (
              <li key={link.to}>
                <NavLink
                  to={link.to}
                  className={({ isActive }) =>
                    cn(
                      'block whitespace-nowrap rounded px-3 py-2 text-sm font-medium transition-colors',
                      isActive
                        ? 'bg-surface-2 text-fg'
                        : 'text-fg-muted hover:bg-surface-2/60 hover:text-fg',
                    )
                  }
                >
                  {link.label}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
        <div className="min-w-0">
          <Outlet />
        </div>
      </div>
    </PageContainer>
  )
}
