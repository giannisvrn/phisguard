import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  ChevronDown,
  LogOut,
  Menu,
  Moon,
  Search,
  Settings,
  Sun,
  User as UserIcon,
} from 'lucide-react'
import { useAuth } from '@/hooks/useAuth'
import { useSearch } from '@/hooks/queries'
import { SeverityBadge } from '@/components/ui/SeverityBadge'
import { Button } from '@/components/ui/Button'
import { initials } from '@/lib/format'
import { useTheme } from '@/hooks/useTheme'

const TYPE_LABEL: Record<string, string> = {
  email: 'Message',
  incident: 'Incident',
  indicator: 'Indicator',
}

function GlobalSearch() {
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState(false)
  const containerRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const navigate = useNavigate()
  const { data, isFetching } = useSearch(query)

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      // Cmd/Ctrl-K is the expected shortcut for a product-wide search.
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        inputRef.current?.focus()
        setOpen(true)
      }
      if (event.key === 'Escape') setOpen(false)
    }
    const onClick = (event: MouseEvent) => {
      if (!containerRef.current?.contains(event.target as Node)) setOpen(false)
    }
    document.addEventListener('keydown', onKeyDown)
    document.addEventListener('mousedown', onClick)
    return () => {
      document.removeEventListener('keydown', onKeyDown)
      document.removeEventListener('mousedown', onClick)
    }
  }, [])

  const hits = data?.hits ?? []
  const showPanel = open && query.trim().length >= 2

  return (
    <div ref={containerRef} className="relative w-full max-w-md">
      <label htmlFor="global-search" className="sr-only">
        Search messages, incidents and indicators
      </label>
      <Search
        aria-hidden
        className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-fg-subtle"
      />
      <input
        id="global-search"
        ref={inputRef}
        type="search"
        role="combobox"
        aria-expanded={showPanel}
        aria-controls="global-search-results"
        autoComplete="off"
        placeholder="Search sender, subject, domain, URL, hash…"
        value={query}
        onChange={(event) => {
          setQuery(event.target.value)
          setOpen(true)
        }}
        onFocus={() => setOpen(true)}
        className="h-8 w-full rounded border border-border bg-surface-2 pl-8 pr-12 text-sm text-fg placeholder:text-fg-subtle transition-colors hover:border-border-strong focus:border-primary"
      />
      <kbd className="pointer-events-none absolute right-2 top-1/2 hidden -translate-y-1/2 rounded border border-border px-1 py-0.5 font-mono text-2xs text-fg-subtle sm:block">
        ⌘K
      </kbd>

      {showPanel && (
        <div
          id="global-search-results"
          role="listbox"
          className="absolute left-0 right-0 top-10 z-50 max-h-[26rem] animate-slide-up overflow-y-auto rounded-lg border border-border bg-surface shadow-overlay"
        >
          {isFetching && hits.length === 0 && (
            <p className="px-3.5 py-4 text-sm text-fg-muted">Searching…</p>
          )}
          {!isFetching && hits.length === 0 && (
            <p className="px-3.5 py-4 text-sm text-fg-muted">
              Nothing matched “{query}”. Try a sender address, a domain, or an incident reference.
            </p>
          )}
          {hits.map((hit) => (
            <button
              key={`${hit.type}-${hit.id}`}
              type="button"
              role="option"
              aria-selected={false}
              onClick={() => {
                navigate(hit.href)
                setOpen(false)
                setQuery('')
              }}
              className="flex w-full cursor-pointer items-center gap-3 border-b border-border px-3.5 py-2.5 text-left transition-colors last:border-0 hover:bg-surface-2"
            >
              <span className="w-16 shrink-0 text-2xs font-semibold uppercase tracking-wide text-fg-subtle">
                {TYPE_LABEL[hit.type] ?? hit.type}
              </span>
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm text-fg">{hit.title}</span>
                {hit.subtitle && (
                  <span className="block truncate font-mono text-2xs text-fg-subtle">{hit.subtitle}</span>
                )}
              </span>
              {hit.severity && <SeverityBadge severity={hit.severity} size="sm" />}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

function UserMenu() {
  const { user, signOut } = useAuth()
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const navigate = useNavigate()

  useEffect(() => {
    const onClick = (event: MouseEvent) => {
      if (!ref.current?.contains(event.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', onClick)
    return () => document.removeEventListener('mousedown', onClick)
  }, [])

  if (!user) return null

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-haspopup="menu"
        aria-expanded={open}
        className="flex h-8 cursor-pointer items-center gap-2 rounded pl-1 pr-2 transition-colors hover:bg-surface-2"
      >
        <span className="flex h-6 w-6 items-center justify-center rounded bg-primary/15 text-2xs font-semibold text-primary">
          {initials(user.full_name)}
        </span>
        <span className="hidden text-sm text-fg sm:block">{user.full_name}</span>
        <ChevronDown aria-hidden className="h-3 w-3 text-fg-subtle" />
      </button>

      {open && (
        <div
          role="menu"
          className="absolute right-0 top-10 z-50 w-60 animate-slide-up rounded-lg border border-border bg-surface p-1 shadow-overlay"
        >
          <div className="border-b border-border px-3 py-2.5">
            <p className="truncate text-sm font-medium text-fg">{user.full_name}</p>
            <p className="truncate font-mono text-2xs text-fg-subtle">{user.email}</p>
            <p className="mt-1.5 inline-flex rounded border border-border bg-surface-2 px-1.5 py-0.5 text-2xs uppercase tracking-wide text-fg-muted">
              {user.role}
            </p>
          </div>
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              navigate('/settings/profile')
              setOpen(false)
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded px-3 py-2 text-sm text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg"
          >
            <UserIcon aria-hidden className="h-3.5 w-3.5" />
            Profile & preferences
          </button>
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              navigate('/settings/api')
              setOpen(false)
            }}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded px-3 py-2 text-sm text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg"
          >
            <Settings aria-hidden className="h-3.5 w-3.5" />
            API keys
          </button>
          <div className="my-1 border-t border-border" />
          <button
            type="button"
            role="menuitem"
            onClick={() => void signOut()}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded px-3 py-2 text-sm text-critical transition-colors hover:bg-critical/10"
          >
            <LogOut aria-hidden className="h-3.5 w-3.5" />
            Sign out
          </button>
        </div>
      )}
    </div>
  )
}

export function TopBar({ onOpenNav }: { onOpenNav: () => void }) {
  const { theme, toggleTheme } = useTheme()

  return (
    <header className="sticky top-0 z-40 flex h-14 shrink-0 items-center gap-3 border-b border-border bg-bg/95 px-4 backdrop-blur supports-[backdrop-filter]:bg-bg/80">
      <Button
        variant="ghost"
        size="icon"
        className="lg:hidden"
        onClick={onOpenNav}
        aria-label="Open navigation"
      >
        <Menu aria-hidden className="h-4 w-4" />
      </Button>

      <GlobalSearch />

      <div className="ml-auto flex items-center gap-1.5">
        <Button
          variant="ghost"
          size="icon"
          onClick={toggleTheme}
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
        >
          {theme === 'dark' ? (
            <Sun aria-hidden className="h-4 w-4" />
          ) : (
            <Moon aria-hidden className="h-4 w-4" />
          )}
        </Button>
        <UserMenu />
      </div>
    </header>
  )
}
