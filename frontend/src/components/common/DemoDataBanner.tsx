import { useState } from 'react'
import { FlaskConical, X } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { ConfirmDialog } from '@/components/ui/Dialog'
import { useToast } from '@/components/ui/Toast'
import { usePurgeDemoData } from '@/hooks/queries'
import { useAuth } from '@/hooks/useAuth'

/**
 * Shown while seeded demonstration data is present, so it is never mistaken for real
 * analyst work and is always one click from being removed.
 */
export function DemoDataBanner({ onCleared }: { onCleared?: () => void }) {
  const { can } = useAuth()
  const toast = useToast()
  const purge = usePurgeDemoData()
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [dismissed, setDismissed] = useState(false)

  if (dismissed) return null

  return (
    <>
      <div className="mb-5 flex flex-wrap items-center gap-x-4 gap-y-2 rounded border border-primary/30 bg-primary/[0.06] px-4 py-3">
        <FlaskConical aria-hidden className="h-4 w-4 shrink-0 text-primary" />
        <p className="min-w-0 flex-1 text-sm leading-relaxed text-fg-muted">
          <span className="font-medium text-fg">This workspace contains demonstration data. </span>
          It was produced by running the real detection engine over synthetic sample
          messages — the findings are genuine, the messages are not. Remove it whenever you
          are ready to use this as a real workspace.
        </p>
        {can('administer') ? (
          <Button variant="secondary" size="sm" onClick={() => setConfirmOpen(true)}>
            Remove demo data
          </Button>
        ) : (
          <span className="text-2xs text-fg-subtle">An administrator can remove it.</span>
        )}
        <button
          type="button"
          onClick={() => setDismissed(true)}
          aria-label="Hide this notice for now"
          className="cursor-pointer rounded p-1 text-fg-subtle transition-colors hover:text-fg"
        >
          <X aria-hidden className="h-3.5 w-3.5" />
        </button>
      </div>

      <ConfirmDialog
        open={confirmOpen}
        onClose={() => setConfirmOpen(false)}
        title="Remove all demonstration data?"
        message="Every seeded message, indicator, incident and demo account will be permanently deleted, along with their stored files. Anything you uploaded yourself is untouched. This cannot be undone."
        confirmLabel="Remove demo data"
        destructive
        loading={purge.isPending}
        onConfirm={() =>
          purge.mutate(undefined, {
            onSuccess: (result) => {
              setConfirmOpen(false)
              toast.success('Demonstration data removed', result.message)
              onCleared?.()
            },
            onError: (error) => toast.error('Could not remove demo data', (error as Error).message),
          })
        }
      />
    </>
  )
}
