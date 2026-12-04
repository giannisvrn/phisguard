import { cn } from '@/lib/utils'

interface PanelProps extends React.HTMLAttributes<HTMLElement> {
  as?: 'section' | 'div' | 'article'
}

export function Panel({ className, as: Tag = 'section', ...props }: PanelProps) {
  return <Tag className={cn('panel', className)} {...props} />
}

interface PanelHeaderProps {
  title: React.ReactNode
  description?: React.ReactNode
  actions?: React.ReactNode
  /** Renders the heading at the right document level for the surrounding page. */
  as?: 'h2' | 'h3' | 'h4'
  className?: string
}

export function PanelHeader({
  title,
  description,
  actions,
  as: Heading = 'h2',
  className,
}: PanelHeaderProps) {
  return (
    <div className={cn('panel-header', className)}>
      <div className="min-w-0">
        <Heading className="panel-title">{title}</Heading>
        {description && <p className="mt-1 text-xs text-fg-subtle">{description}</p>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  )
}

export function PanelBody({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('p-5', className)} {...props} />
}
