import type { Attachment } from '@/types/api'
import { ReputationBadge, SeverityBadge } from '@/components/ui/SeverityBadge'
import { EmptyState } from '@/components/ui/States'
import { MonoValue } from '@/components/ui/Misc'
import { formatBytes } from '@/lib/format'
import { Paperclip } from 'lucide-react'

const FLAG_LABEL: Record<string, string> = {
  executable: 'Executable file',
  script: 'Script file',
  double_extension: 'Double extension',
  macro_capable: 'Macro-capable document',
  archive: 'Archive',
  encrypted_archive: 'Password-protected archive',
  html: 'HTML attachment',
  container: 'Disk image or shortcut',
  mime_mismatch: 'Content does not match extension',
  hidden_executable: 'Executable disguised as another type',
  rtl_override: 'Bidirectional override in filename',
}

export function AttachmentTable({ attachments }: { attachments: Attachment[] }) {
  if (attachments.length === 0) {
    return (
      <EmptyState
        icon={Paperclip}
        title="No attachments"
        description="This message carries no attached files."
      />
    )
  }

  return (
    <ul className="divide-y divide-border">
      {attachments.map((attachment) => (
        <li key={attachment.id} className="px-4 py-3.5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <p className="break-all font-mono text-sm text-fg">{attachment.sanitized_filename}</p>
              <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-2xs text-fg-subtle">
                <span>{formatBytes(attachment.size_bytes)}</span>
                {attachment.declared_mime && <span>declared {attachment.declared_mime}</span>}
                {attachment.detected_mime && attachment.detected_mime !== attachment.declared_mime && (
                  <span className="text-high">actually {attachment.detected_mime}</span>
                )}
                {attachment.is_inline && <span>inline</span>}
              </p>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <ReputationBadge reputation={attachment.reputation} />
              <SeverityBadge severity={attachment.severity} size="sm" />
            </div>
          </div>

          {attachment.flags.length > 0 && (
            <ul className="mt-2 flex flex-wrap gap-1.5">
              {attachment.flags.map((flag) => (
                <li
                  key={flag}
                  className="rounded border border-high/35 bg-high/12 px-1.5 py-0.5 text-2xs font-medium text-high"
                >
                  {FLAG_LABEL[flag] ?? flag}
                </li>
              ))}
            </ul>
          )}

          <dl className="mt-2.5 space-y-1">
            <div className="flex flex-wrap items-baseline gap-x-2">
              <dt className="text-2xs font-medium uppercase tracking-wide text-fg-subtle">SHA-256</dt>
              <dd className="min-w-0">
                <MonoValue value={attachment.sha256} breakAll />
              </dd>
            </div>
            {attachment.md5 && (
              <div className="flex flex-wrap items-baseline gap-x-2">
                <dt className="text-2xs font-medium uppercase tracking-wide text-fg-subtle">MD5</dt>
                <dd className="min-w-0">
                  <MonoValue value={attachment.md5} breakAll />
                </dd>
              </div>
            )}
          </dl>

          <p className="mt-2 text-2xs text-fg-subtle">
            Attachments are hashed for reputation lookups and never opened, extracted or executed.
          </p>
        </li>
      ))}
    </ul>
  )
}
