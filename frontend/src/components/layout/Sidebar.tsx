import { NavLink } from 'react-router-dom'
import {
  Activity,
  BarChart3,
  ChevronLeft,
  FileText,
  Inbox,
  LayoutDashboard,
  ScrollText,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
  Target,
  Upload,
  Users,
  type LucideIcon,
} from 'lucide-react'
import { useAuth } from '@/hooks/useAuth'
import { cn } from '@/lib/utils'

interface NavItem {
  to: string
  label: string
  icon: LucideIcon
  end?: boolean
  badge?: number
  adminOnly?: boolean
}

interface NavGroup {
  label?: string
  items: NavItem[]
}

export function buildNavigation(counts: { queue?: number; incidents?: number }): NavGroup[] {
  return [
    {
      items: [{ to: '/dashboard', label: 'Overview', icon: LayoutDashboard, end: true }],
    },
    {
      label: 'Email analysis',
      items: [
        { to: '/inbox', label: 'Inbox', icon: Inbox, badge: counts.queue },
        { to: '/analyze', label: 'Analyze email', icon: Upload },
      ],
    },
    {
      label: 'Investigation',
      items: [
        { to: '/threat-intelligence', label: 'Indicators', icon: Target },
        { to: '/incidents', label: 'Incidents', icon: ShieldAlert, badge: counts.incidents },
        { to: '/reports', label: 'Reports', icon: FileText },
        { to: '/analytics', label: 'Analytics', icon: BarChart3 },
      ],
    },
    {
      label: 'Administration',
      items: [
        { to: '/settings/detection-rules', label: 'Detection rules', icon: SlidersHorizontal },
        { to: '/settings/team', label: 'Team', icon: Users },
        { to: '/settings/integrations', label: 'Integrations', icon: Activity },
        { to: '/settings/audit-log', label: 'Audit log', icon: ScrollText, adminOnly: true },
      ],
    },
    {
      items: [{ to: '/settings/profile', label: 'Settings', icon: Settings }],
    },
  ]
}

interface SidebarProps {
  collapsed: boolean
  onToggle: () => void
  counts: { queue?: number; incidents?: number }
  onNavigate?: () => void
}

export function Sidebar({ collapsed, onToggle, counts, onNavigate }: SidebarProps) {
  const { can } = useAuth()
  const groups = buildNavigation(counts)

  return (
    <nav
      aria-label="Primary"
      className={cn(
        'flex h-full flex-col border-r border-border bg-surface transition-[width] duration-200',
        collapsed ? 'w-16' : 'w-[248px]',
      )}
    >
      <div className={cn('flex h-14 shrink-0 items-center border-b border-border', collapsed ? 'justify-center px-2' : 'gap-2.5 px-4')}>
        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded bg-primary/15 text-primary">
          <svg viewBox="0 0 24 24" className="h-4 w-4" aria-hidden fill="none">
            <path
              d="M12 3l7 2.7v5.5c0 4.2-2.8 7.4-7 8.8-4.2-1.4-7-4.6-7-8.8V5.7L12 3Z"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinejoin="round"
            />
            <path d="M8.6 12.2l2.4 2.4 4.6-5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </span>
        {!collapsed && (
          <span className="truncate text-md font-semibold tracking-tight text-fg">PhishGuard</span>
        )}
      </div>

      <div className="flex-1 overflow-y-auto scrollbar-thin py-3">
        {groups.map((group, groupIndex) => {
          const visible = group.items.filter((item) => !item.adminOnly || can('administer'))
          if (visible.length === 0) return null
          return (
            <div key={groupIndex} className={cn(groupIndex > 0 && 'mt-5')}>
              {group.label && !collapsed && (
                <p className="px-4 pb-1.5 text-2xs font-semibold uppercase tracking-wider text-fg-subtle">
                  {group.label}
                </p>
              )}
              {group.label && collapsed && <div className="mx-3 mb-2 border-t border-border" />}
              <ul className="space-y-0.5 px-2">
                {visible.map((item) => (
                  <li key={item.to}>
                    <NavLink
                      to={item.to}
                      end={item.end}
                      onClick={onNavigate}
                      title={collapsed ? item.label : undefined}
                      className={({ isActive }) =>
                        cn(
                          'group relative flex h-9 items-center rounded text-sm font-medium transition-colors',
                          collapsed ? 'justify-center px-0' : 'gap-2.5 px-2.5',
                          isActive
                            ? 'bg-primary/12 text-primary'
                            : 'text-fg-muted hover:bg-surface-2 hover:text-fg',
                        )
                      }
                    >
                      {({ isActive }) => (
                        <>
                          {/* Active state is an indicator bar plus colour, not colour alone. */}
                          {isActive && (
                            <span
                              aria-hidden
                              className="absolute left-0 top-1.5 h-6 w-0.5 rounded-r bg-primary"
                            />
                          )}
                          <item.icon aria-hidden className="h-4 w-4 shrink-0" strokeWidth={1.9} />
                          {!collapsed && <span className="truncate">{item.label}</span>}
                          {!collapsed && !!item.badge && item.badge > 0 && (
                            <span className="tabular ml-auto rounded bg-surface-3 px-1.5 py-0.5 text-2xs font-semibold text-fg-muted">
                              {item.badge > 99 ? '99+' : item.badge}
                            </span>
                          )}
                        </>
                      )}
                    </NavLink>
                  </li>
                ))}
              </ul>
            </div>
          )
        })}
      </div>

      <button
        type="button"
        onClick={onToggle}
        aria-label={collapsed ? 'Expand navigation' : 'Collapse navigation'}
        className={cn(
          'hidden h-10 shrink-0 cursor-pointer items-center border-t border-border text-fg-subtle transition-colors hover:text-fg xl:flex',
          collapsed ? 'justify-center' : 'gap-2 px-4',
        )}
      >
        <ChevronLeft aria-hidden className={cn('h-4 w-4 transition-transform', collapsed && 'rotate-180')} />
        {!collapsed && <span className="text-xs">Collapse</span>}
      </button>
    </nav>
  )
}
