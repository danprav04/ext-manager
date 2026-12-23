import type { RevokedItem } from '../lib/catalog';

interface RevokedSectionProps {
  items: readonly RevokedItem[];
  companionConnected: boolean;
  anyOpRunning: boolean;
  onUninstallRevoked: (item: RevokedItem) => void;
}

export function RevokedSection({
  items,
  companionConnected,
  anyOpRunning,
  onUninstallRevoked,
}: RevokedSectionProps) {
  if (items.length === 0) return null;

  return (
    <section
      aria-label="Revoked items requiring removal"
      className="mx-3 mt-2.5 rounded-lg border border-[var(--warning-border)] bg-[var(--warning-bg)] p-2.5 text-xs text-[var(--warning-text)]"
    >
      <div className="flex items-start gap-2">
        <svg
          aria-hidden="true"
          viewBox="0 0 16 16"
          className="mt-0.5 h-4 w-4 shrink-0"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.7"
        >
          <path d="M8 2 1.5 13.5h13L8 2Z" strokeLinejoin="round" />
          <path d="M8 6.2v3.3M8 11.5h.01" strokeLinecap="round" />
        </svg>
        <div className="min-w-0 flex-1">
          <h2 className="text-xs font-semibold">Revoked — Uninstall Recommended</h2>
          <p className="mt-0.5 text-[11px] leading-snug">
            These managed items are no longer active in your team catalog. Remove them locally using
            the Companion app.
          </p>

          <ul role="list" className="mt-2 space-y-1.5">
            {items.map((item) => (
              <li
                key={`${item.type}:${item.id}`}
                className="flex items-center justify-between gap-2 rounded-md border border-[var(--warning-border)]/60 bg-[var(--surface-card)] px-2.5 py-2 text-[var(--text-primary)]"
              >
                <div className="min-w-0">
                  <p className="truncate text-xs font-semibold">{item.name}</p>
                  <p className="truncate text-[10px] text-[var(--text-secondary)]">
                    {item.type === 'chrome_extension' ? 'Chrome Extension' : 'Utility App'}
                    {item.installedVersion ? ` · v${item.installedVersion}` : ''}
                    {item.platform ? ` · ${item.platform}` : ''}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={!companionConnected || anyOpRunning}
                  onClick={() => onUninstallRevoked(item)}
                  aria-label={`Uninstall revoked item ${item.name}`}
                  className="inline-flex min-h-7 shrink-0 items-center rounded-md border border-[var(--danger-border)] bg-[var(--danger-bg)] px-2 py-1 text-[11px] font-medium text-[var(--danger-text)] hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  Uninstall…
                </button>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
}
