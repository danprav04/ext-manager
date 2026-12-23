import { CopyTextButton } from './CopyTextButton';

export interface PolicyNoticeData {
  kind: 'success' | 'info' | 'error';
  title: string;
  detail: string;
  showPolicyReloadHint?: boolean;
}

interface PolicyNoticeProps {
  notice: PolicyNoticeData;
  onDismiss: () => void;
}

export function PolicyNotice({ notice, onDismiss }: PolicyNoticeProps) {
  const toneClasses =
    notice.kind === 'error'
      ? 'border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-text)]'
      : notice.kind === 'success'
        ? 'border-[var(--success-border)] bg-[var(--success-bg)] text-[var(--success-text)]'
        : 'border-[var(--info-border)] bg-[var(--info-bg)] text-[var(--info-text)]';

  return (
    <div
      role={notice.kind === 'error' ? 'alert' : 'status'}
      className={`mx-3 mt-2.5 rounded-lg border px-3 py-2 text-xs ${toneClasses}`}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <p className="font-semibold">{notice.title}</p>
          <p className="mt-0.5 leading-snug">{notice.detail}</p>
          {notice.showPolicyReloadHint && (
            <div className="mt-2 flex flex-wrap items-center gap-1.5 leading-snug">
              <span>If it doesn&apos;t appear, open</span>
              <code className="rounded border border-current/25 bg-[var(--surface-card)] px-1 py-0.5 font-mono text-[11px] text-[var(--text-primary)]">
                chrome://policy
              </code>
              <CopyTextButton text="chrome://policy" label="Copy chrome://policy URL" />
              <span>and click Reload policies.</span>
            </div>
          )}
        </div>
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss notification"
          className="inline-flex min-h-6 min-w-6 shrink-0 items-center justify-center rounded hover:bg-black/10"
        >
          <svg
            aria-hidden="true"
            viewBox="0 0 16 16"
            className="h-3.5 w-3.5"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.8"
          >
            <path d="M4 4l8 8M12 4l-8 8" strokeLinecap="round" />
          </svg>
        </button>
      </div>
    </div>
  );
}
