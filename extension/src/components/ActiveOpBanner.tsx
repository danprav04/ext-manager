import { formatProgressStage, type ActiveOperationState } from '../lib/native';
import { CopyTextButton } from './CopyTextButton';

interface ActiveOpBannerProps {
  op: ActiveOperationState;
  onDismiss: () => void;
}

export function ActiveOpBanner({ op, onDismiss }: ActiveOpBannerProps) {
  const isRunning = op.status === 'running';
  const toneClasses =
    op.status === 'failed'
      ? 'border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-text)]'
      : op.status === 'succeeded'
        ? 'border-[var(--success-border)] bg-[var(--success-bg)] text-[var(--success-text)]'
        : 'border-[var(--info-border)] bg-[var(--info-bg)] text-[var(--info-text)]';

  const hasPercent = typeof op.percent === 'number' && Number.isFinite(op.percent);
  const clampedPercent = hasPercent ? Math.max(0, Math.min(100, Math.round(op.percent!))) : undefined;

  return (
    <section
      aria-label="Active Companion operation"
      role={op.status === 'failed' ? 'alert' : 'status'}
      className={`mx-3 mt-2.5 rounded-lg border px-3 py-2 text-xs ${toneClasses}`}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            {isRunning && (
              <svg
                aria-hidden="true"
                viewBox="0 0 24 24"
                className="h-3.5 w-3.5 shrink-0 animate-spin"
                fill="none"
              >
                <circle cx="12" cy="12" r="9" stroke="currentColor" strokeOpacity="0.3" strokeWidth="3" />
                <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
              </svg>
            )}
            <p className="truncate font-semibold">
              {op.itemName} · {formatProgressStage(op.stage)}
            </p>
          </div>
          <p className="mt-0.5 text-[11px] leading-snug">{op.message}</p>

          {isRunning && (
            <div className="mt-2 flex items-center gap-2">
              <progress
                className="h-2 flex-1"
                max={100}
                value={clampedPercent}
                aria-label={`${op.itemName} progress`}
              />
              {clampedPercent !== undefined && (
                <span className="shrink-0 font-mono text-[10px]">{clampedPercent}%</span>
              )}
            </div>
          )}

          {op.status === 'succeeded' && op.requiresPolicyReload && (
            <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] leading-snug">
              <span>If Chrome hasn&apos;t applied it yet, open</span>
              <code className="rounded border border-current/25 bg-[var(--surface-card)] px-1 py-0.5 font-mono text-[10px] text-[var(--text-primary)]">
                chrome://policy
              </code>
              <CopyTextButton text="chrome://policy" label="Copy chrome://policy URL" />
              <span>and click Reload policies.</span>
            </div>
          )}
        </div>

        {!isRunning && (
          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss operation status"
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
        )}
      </div>
    </section>
  );
}
