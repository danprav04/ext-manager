import type { CompanionRelease, NativePingResponse } from '@extmanager/shared';
import { formatOsLabel } from '../lib/native';

export type CompanionStatus =
  | { state: 'checking' }
  | { state: 'connected'; ping: NativePingResponse }
  | { state: 'missing'; message: string };

interface CompanionBannerProps {
  status: CompanionStatus;
  demoMode: boolean;
  updateRelease: CompanionRelease | null;
  adminWebUrl: string;
  releasesUrl: string;
  anyOpRunning: boolean;
  onRecheck: () => void;
  onDownloadCompanion: () => void;
  onOpenWebPortal: () => void;
  onPromptCompanionUpdate: (release: CompanionRelease) => void;
}

export function CompanionBanner({
  status,
  demoMode,
  updateRelease,
  adminWebUrl,
  releasesUrl,
  anyOpRunning,
  onRecheck,
  onDownloadCompanion,
  onOpenWebPortal,
  onPromptCompanionUpdate,
}: CompanionBannerProps) {
  if (demoMode && status.state === 'connected') {
    return (
      <div className="flex items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--surface-subtle)] px-3 py-1.5 text-[11px] text-[var(--text-secondary)]">
        <span>
          Simulated Companion v{status.ping.version} · {formatOsLabel(status.ping.os)} /{' '}
          {status.ping.platform ?? status.ping.arch}
        </span>
      </div>
    );
  }

  if (status.state === 'checking') {
    return (
      <div className="flex items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--surface-subtle)] px-3 py-1.5 text-[11px] text-[var(--text-secondary)]">
        <span className="inline-flex items-center gap-1.5">
          <svg
            aria-hidden="true"
            viewBox="0 0 24 24"
            className="h-3.5 w-3.5 animate-spin"
            fill="none"
          >
            <circle cx="12" cy="12" r="9" stroke="currentColor" strokeOpacity="0.3" strokeWidth="3" />
            <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
          </svg>
          <span>Checking Companion app…</span>
        </span>
      </div>
    );
  }

  if (status.state === 'connected') {
    return (
      <>
        <div className="flex items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--surface-subtle)] px-3 py-1.5 text-[11px]">
          <span className="inline-flex min-w-0 items-center gap-1.5 font-medium text-[var(--success-text)]">
            <svg
              aria-hidden="true"
              viewBox="0 0 16 16"
              className="h-3.5 w-3.5 shrink-0"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <path d="M3.5 8.5 6.5 11.5 12.5 4.5" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <span className="truncate">
              Companion v{status.ping.version} · {formatOsLabel(status.ping.os)}
              {status.ping.platform ? ` (${status.ping.platform})` : ''}
            </span>
          </span>
          <button
            type="button"
            onClick={onRecheck}
            className="inline-flex min-h-6 shrink-0 items-center rounded px-1.5 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] hover:bg-[var(--surface-card)] hover:text-[var(--text-primary)]"
          >
            Re-check
          </button>
        </div>

        {updateRelease && (
          <section
            aria-label="Companion update available"
            className="border-b border-[var(--info-border)] bg-[var(--info-bg)] px-3 py-2 text-[11px] text-[var(--info-text)]"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="font-semibold">
                  Update Companion (v{status.ping.version} → v{updateRelease.version})
                </p>
                <p className="truncate opacity-90">
                  Signed update ready for {updateRelease.platform}.
                </p>
              </div>
              <button
                type="button"
                disabled={anyOpRunning}
                onClick={() => onPromptCompanionUpdate(updateRelease)}
                className="inline-flex min-h-7 shrink-0 items-center rounded-md bg-[var(--brand)] px-2.5 py-1 text-[11px] font-medium text-[var(--brand-contrast)] hover:bg-[var(--brand-hover)] disabled:cursor-not-allowed disabled:opacity-50"
              >
                Update…
              </button>
            </div>
          </section>
        )}
      </>
    );
  }

  return (
    <section
      aria-label="Companion app status"
      className="border-b border-[var(--warning-border)] bg-[var(--warning-bg)] px-3 py-2 text-[11px] text-[var(--warning-text)]"
    >
      <div className="flex items-start gap-2">
        <svg
          aria-hidden="true"
          viewBox="0 0 16 16"
          className="mt-0.5 h-4 w-4 shrink-0"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.6"
        >
          <path d="M8 2 1.5 13.5h13L8 2Z" strokeLinejoin="round" />
          <path d="M8 6.2v3.3M8 11.5h.01" strokeLinecap="round" />
        </svg>
        <div className="min-w-0 flex-1">
          <p className="font-semibold">Companion app not detected</p>
          <p className="mt-0.5 leading-snug">
            You can still install and manage Chrome extensions directly, browse the catalog, and
            verify checksums. Install the Companion app for desktop utility apps, or use the Web
            Portal.
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            {adminWebUrl && (
              <button
                type="button"
                onClick={onOpenWebPortal}
                className="inline-flex min-h-6 items-center rounded-md bg-[var(--warning-text)] px-2 py-0.5 text-[11px] font-medium text-[var(--warning-bg)] hover:opacity-90"
              >
                Open Web Portal
              </button>
            )}
            {releasesUrl && (
              <button
                type="button"
                onClick={onDownloadCompanion}
                className="inline-flex min-h-6 items-center rounded-md border border-[var(--warning-border)] bg-[var(--surface-card)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)]"
              >
                Download Companion
              </button>
            )}
            <button
              type="button"
              onClick={onRecheck}
              className="inline-flex min-h-6 items-center rounded-md border border-[var(--warning-border)] bg-[var(--surface-card)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)]"
            >
              Re-check
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
