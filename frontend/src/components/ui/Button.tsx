import { forwardRef } from 'react'
import { Loader2 } from 'lucide-react'
import { cn } from '@/lib/utils'

type Variant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'outline' | 'accent'
type Size = 'sm' | 'md' | 'lg' | 'icon'

const VARIANTS: Record<Variant, string> = {
  // Inverted rather than coloured: saturated colour in this product means severity,
  // so the main call to action earns attention through contrast instead of hue.
  primary:
    'bg-fg text-bg font-semibold hover:bg-fg/90 active:bg-fg/80 disabled:hover:bg-fg',
  secondary:
    'bg-surface-2 text-fg border border-border-strong hover:bg-surface-3 hover:border-fg-subtle disabled:hover:bg-surface-2',
  outline:
    'bg-transparent text-fg border border-border-strong hover:bg-surface-2 hover:border-fg-subtle',
  accent:
    'bg-primary/12 text-primary border border-primary/40 font-medium hover:bg-primary/20 hover:border-primary/60',
  ghost: 'bg-transparent text-fg-muted hover:bg-surface-2 hover:text-fg',
  danger:
    'bg-critical/12 text-critical border border-critical/40 hover:bg-critical/20 hover:border-critical/60',
}

const SIZES: Record<Size, string> = {
  sm: 'h-8 px-2.5 text-xs gap-1.5',
  md: 'h-9 px-3.5 text-base gap-2',
  lg: 'h-11 px-5 text-md gap-2',
  icon: 'h-9 w-9 justify-center',
}

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant
  size?: Size
  loading?: boolean
  /** Required for icon-only buttons so the control is announced to screen readers. */
  'aria-label'?: string
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { className, variant = 'secondary', size = 'md', loading, disabled, children, ...props },
  ref,
) {
  return (
    <button
      ref={ref}
      // Loading buttons stay disabled but keep their label, so the layout never jumps.
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cn(
        'inline-flex items-center rounded font-medium transition-colors duration-150',
        'cursor-pointer select-none whitespace-nowrap',
        'disabled:opacity-50 disabled:cursor-not-allowed',
        VARIANTS[variant],
        SIZES[size],
        className,
      )}
      {...props}
    >
      {loading && <Loader2 aria-hidden className="h-3.5 w-3.5 animate-spin shrink-0" />}
      {children}
    </button>
  )
})
