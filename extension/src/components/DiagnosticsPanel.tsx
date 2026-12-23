import type { CompanionStatus } from './CompanionBanner';
import { CopyTextButton } from './CopyTextButton';
import { formatOsLabel } from '../lib/native';

interface DiagnosticsPanelProps {
  status: CompanionStatus;
  demoMode: boolean;
  logs: string[];
  logsLoading: boolean;
  logsError: string | null;
  onRefresh: () => void;
  onLoadLogs: () => void;
  onClose: () => void;
}

export function DiagnosticsPanel({
  status,
  demoMode,
  logs,
  logsLoading,
  logsError,
  onRefresh,
  onLoadLogs,
  onClose,
}: DiagnosticsPanelProps) {
  const ping = status.state === 'connected' ? status.ping : null;
  const joinedLogs = logs.join('\n');

  return (
    <section
      aria-label="Companion diagnostics"
      className="border-b border-[var(--border-default)] bg-[var(--surface-card)] px-3 py-3 text-xs"
    >
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-xs font-semibold text-[var(--text-primary)]">
          Companion Diagnostics
        </h2>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={onRefresh}
            disabled={demoMode}
            className="inline-flex min-h-6 items-center rounded border border-[var(--border-default)] bg-[var(--surface-card)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)] disabled:opacity-50"
          >
            Refresh Diagnostics
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close diagnostics panel"
            className="inline-flex min-h-6 min-w-6 items-center justify-center rounded text-[var(--text-secondary)] hover:bg-[var(--surface-subtle)] hover:text-[var(--text-primary)]"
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

      {!ping ? (
        <p className="mt-2 rounded-md border border-[var(--warning-border)] bg-[var(--warning-bg)] px-2.5 py-2 text-[11px] text-[var(--warning-text)]">
          Companion app is not connected. Diagnostics require the local native messaging host.
        </p>
      ) : (
        <div className="mt-2.5 space-y-2.5">
          <dl className="grid grid-cols-[120px_1fr] gap-x-2 gap-y-1 text-[11px]">
            <dt className="font-medium text-[var(--text-secondary)]">Status</dt>
            <dd className="font-medium text-[var(--success-text)]">
              {demoMode ? 'Simulated (Demo Mode)' : 'Connected'} · v{ping.version}
            </dd>

            <dt className="font-medium text-[var(--text-secondary)]">OS / Arch</dt>
            <dd className="font-mono text-[var(--text-primary)]">
              {formatOsLabel(ping.os)} / {ping.arch} ({ping.platform ?? 'unsupported'})
            </dd>

            <dt className="font-medium text-[var(--text-secondary)]">Managed Dir</dt>
            <dd className="break-all font-mono text-[10px] text-[var(--text-primary)]">
              {ping.managedDir || '—'}
            </dd>

            <dt className="font-medium text-[var(--text-secondary)]">Chrome Variant</dt>
            <dd className="font-mono text-[var(--text-primary)]">{ping.chromeVariant}</dd>

            <dt className="font-medium text-[var(--text-secondary)]">Policy Writable</dt>
            <dd className="font-medium text-[var(--text-primary)]">
              {ping.policyWritable ? 'Yes' : 'No'}
            </dd>

            <dt className="font-medium text-[var(--text-secondary)]">Consent UI</dt>
            <dd className="font-mono text-[var(--text-primary)]">{ping.consentUi}</dd>

            {ping.os === 'linux' && (
              <>
                <dt className="font-medium text-[var(--text-secondary)]">Polkit Agent</dt>
                <dd className="text-[var(--text-primary)]">
                  {ping.polkitAgent === null
                    ? 'Unknown'
                    : ping.polkitAgent
                      ? 'Detected'
                      : 'Not detected (required for pkexec)'}
                </dd>
              </>
            )}

            <dt className="font-medium text-[var(--text-secondary)]">Pinned Key IDs</dt>
            <dd className="break-all font-mono text-[10px] text-[var(--text-primary)]">
              {ping.keyIds.length > 0 ? ping.keyIds.join(', ') : 'None configured'}
            </dd>
          </dl>

          {ping.os === 'windows' && (
            <div className="rounded-md border border-[var(--warning-border)] bg-[var(--warning-bg)] px-2.5 py-2 text-[11px] leading-snug text-[var(--warning-text)]">
              <strong>Windows policy note:</strong> Off-store (<code>update.xml</code>)
              force-installs only apply on AD domain-joined, Azure AD/MDM-enrolled, or Chrome
              Enterprise Core (CBCM) machines. Unlisted Chrome Web Store extensions work on all
              Windows devices.
            </div>
          )}

          {(ping.chromeVariant === 'flatpak' || ping.chromeVariant === 'snap') && (
            <div className="rounded-md border border-[var(--warning-border)] bg-[var(--warning-bg)] px-2.5 py-2 text-[11px] leading-snug text-[var(--warning-text)]">
              <strong>Sandboxed Chrome detected ({ping.chromeVariant}):</strong> Flatpak/Snap builds
              ignore system policies in <code>/etc/opt/chrome/policies/managed</code>.
            </div>
          )}

          {ping.consentUi === 'none' && (
            <div className="rounded-md border border-[var(--danger-border)] bg-[var(--danger-bg)] px-2.5 py-2 text-[11px] leading-snug text-[var(--danger-text)]">
              No native consent dialog backend found. Install <code>zenity</code>,{' '}
              <code>kdialog</code>, or <code>python3-tk</code>, or use the Web Portal manually.
            </div>
          )}

          <div className="border-t border-[var(--border-subtle)] pt-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-semibold text-[var(--text-primary)]">
                Recent Companion Logs
              </span>
              <div className="flex items-center gap-1.5">
                {joinedLogs && <CopyTextButton text={joinedLogs} label="Copy companion logs" />}
                <button
                  type="button"
                  onClick={onLoadLogs}
                  disabled={logsLoading || demoMode}
                  className="inline-flex min-h-6 items-center rounded border border-[var(--border-default)] bg-[var(--surface-card)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)] disabled:opacity-50"
                >
                  {logsLoading ? 'Loading…' : 'Load Logs'}
                </button>
              </div>
            </div>

            {logsError && (
              <p className="mt-1.5 text-[11px] text-[var(--danger-text)]">{logsError}</p>
            )}

            {logs.length > 0 ? (
              <pre className="scroller mt-1.5 max-h-36 overflow-auto rounded border border-[var(--border-subtle)] bg-[var(--surface-canvas)] p-2 font-mono text-[10px] leading-relaxed text-[var(--text-primary)]">
                {joinedLogs}
              </pre>
            ) : !logsError ? (
              <p className="mt-1 text-[11px] text-[var(--text-secondary)]">
                {demoMode
                  ? 'Companion logs are unavailable in Demo Mode.'
                  : 'Click "Load Logs" to inspect the last 50 sanitized lines.'}
              </p>
            ) : null}
          </div>
        </div>
      )}
    </section>
  );
}
