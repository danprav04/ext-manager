import { useState } from 'react';
import { isAllowedUpdateUrl, isValidExtensionId } from '@extmanager/shared';
import { formatBytes, type MergedCatalogItem } from '../lib/catalog';
import { safeExternalUrl, safeHttpsUrl } from '../lib/security';
import { CopyTextButton } from './CopyTextButton';

interface CatalogItemProps {
  item: MergedCatalogItem;
  companionConnected: boolean;
  companionPlatform: string | null;
  demoMode: boolean;
  anyOpRunning: boolean;
  actionPending: 'launch' | 'open_folder' | null;
  extensionTogglePendingId?: string | null;
  onRequestAction: (op: 'install' | 'update' | 'uninstall', item: MergedCatalogItem) => void;
  onInstantInstallExtension: (item: MergedCatalogItem) => void;
  onToggleExtensionEnabled: (item: MergedCatalogItem, enabled: boolean) => void;
  onUninstallExtension: (item: MergedCatalogItem) => void;
  onLaunch: (item: MergedCatalogItem) => void;
  onOpenFolder: (item: MergedCatalogItem) => void;
  onOpenHomepage: (url: string) => void;
}

export function CatalogItem({
  item,
  companionConnected,
  companionPlatform,
  demoMode,
  anyOpRunning,
  actionPending,
  extensionTogglePendingId,
  onRequestAction,
  onInstantInstallExtension,
  onToggleExtensionEnabled,
  onUninstallExtension,
  onLaunch,
  onOpenFolder,
  onOpenHomepage,
}: CatalogItemProps) {
  const [iconFailed, setIconFailed] = useState(false);
  const iconUrl = iconFailed ? null : safeHttpsUrl(item.icon_url);
  const homepageUrl = safeExternalUrl(item.homepage_url);

  const isExtension = item.type === 'chrome_extension';
  const artifact = item.platformArtifact ?? item.previewArtifact;
  const hasPlatformArtifact = item.platformArtifact !== null;
  const hasValidExtensionTarget =
    isExtension && isValidExtensionId(item.id) && isAllowedUpdateUrl(item.update_xml_url);

  const canInstallApp = !isExtension && hasPlatformArtifact && companionConnected;

  const statusTone =
    item.status === 'installed'
      ? 'border-[var(--success-border)] bg-[var(--success-bg)] text-[var(--success-text)]'
      : item.status === 'update_available'
        ? 'border-[var(--info-border)] bg-[var(--info-bg)] text-[var(--info-text)]'
        : item.status === 'disabled'
          ? 'border-[var(--warning-border)] bg-[var(--warning-bg)] text-[var(--warning-text)]'
          : 'border-[var(--border-subtle)] bg-[var(--surface-subtle)] text-[var(--text-secondary)]';

  const canUninstallViaPolicy = isExtension && (item.isPolicyInstalled || item.isInPolicy);
  const isExtensionInstalled =
    isExtension &&
    (item.status === 'installed' || item.status === 'disabled' || item.status === 'update_available');
  const isExtensionTogglePending = extensionTogglePendingId === item.id;

  return (
    <li className="rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-card)] p-3">
      <div className="flex items-start gap-2.5">
        {iconUrl ? (
          <img
            src={iconUrl}
            alt=""
            referrerPolicy="no-referrer"
            onError={() => setIconFailed(true)}
            className="h-9 w-9 shrink-0 rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-subtle)] object-cover"
            width={36}
            height={36}
          />
        ) : (
          <div
            aria-hidden="true"
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[var(--border-subtle)] bg-[var(--info-bg)] text-sm font-semibold text-[var(--info-text)]"
          >
            {(item.name.trim()[0] ?? 'T').toUpperCase()}
          </div>
        )}

        <div className="min-w-0 flex-1">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <h2 className="truncate text-[13px] font-semibold text-[var(--text-primary)]">
                {item.name}
              </h2>
              <p className="text-[11px] text-[var(--text-secondary)]">
                {isExtension ? 'Chrome Extension' : 'Utility App'}
                {item.targetVersion ? ` · v${item.targetVersion}` : ''}
              </p>
            </div>

            <div className="shrink-0">
              {isExtension ? (
                item.status === 'not_installed' ? (
                  <button
                    type="button"
                    onClick={() => onInstantInstallExtension(item)}
                    disabled={!hasValidExtensionTarget}
                    aria-label={`Install ${item.name} in Chrome`}
                    className="inline-flex min-h-7 items-center rounded-md bg-[var(--brand)] px-2.5 py-1 text-[11px] font-medium text-[var(--brand-contrast)] hover:bg-[var(--brand-hover)] disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    Install in Chrome
                  </button>
                ) : item.status === 'update_available' ? (
                  <button
                    type="button"
                    onClick={() => onInstantInstallExtension(item)}
                    disabled={!hasValidExtensionTarget}
                    aria-label={`Update ${item.name} in Chrome`}
                    className="inline-flex min-h-7 items-center rounded-md bg-[var(--brand)] px-2.5 py-1 text-[11px] font-medium text-[var(--brand-contrast)] hover:bg-[var(--brand-hover)] disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    Update in Chrome
                  </button>
                ) : null
              ) : item.status === 'not_installed' ? (
                <button
                  type="button"
                  onClick={() => onRequestAction('install', item)}
                  disabled={anyOpRunning || (!demoMode && !canInstallApp)}
                  aria-label={`Install ${item.name} with Companion`}
                  className="inline-flex min-h-7 items-center rounded-md bg-[var(--brand)] px-2.5 py-1 text-[11px] font-medium text-[var(--brand-contrast)] hover:bg-[var(--brand-hover)] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  Install with Companion…
                </button>
              ) : item.status === 'update_available' ? (
                <button
                  type="button"
                  onClick={() => onRequestAction('update', item)}
                  disabled={anyOpRunning || (!demoMode && !canInstallApp)}
                  aria-label={`Update ${item.name} with Companion`}
                  className="inline-flex min-h-7 items-center rounded-md bg-[var(--brand)] px-2.5 py-1 text-[11px] font-medium text-[var(--brand-contrast)] hover:bg-[var(--brand-hover)] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  Update with Companion…
                </button>
              ) : null}
            </div>
          </div>

          {item.description && (
            <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-[var(--text-secondary)]">
              {item.description}
            </p>
          )}

          <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[10px]">
            <span
              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-medium ${statusTone}`}
            >
              {item.status === 'installed' && (
                <svg
                  aria-hidden="true"
                  viewBox="0 0 12 12"
                  className="h-2.5 w-2.5 shrink-0"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                >
                  <path d="M2.5 6.5 5 9l4.5-6" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              )}
              <span>{item.statusLabel}</span>
            </span>

            {isExtension && item.isPolicyInstalled && (
              <span className="inline-flex items-center rounded-full border border-[var(--info-border)] bg-[var(--info-bg)] px-2 py-0.5 font-medium text-[var(--info-text)]">
                Policy-installed
              </span>
            )}

            {isExtension && item.status === 'not_installed' && item.isInPolicy && (
              <span className="inline-flex items-center rounded-full border border-[var(--warning-border)] bg-[var(--warning-bg)] px-2 py-0.5 font-medium text-[var(--warning-text)]">
                Pending Policy Reload
              </span>
            )}

            {!isExtension && artifact && (
              <span className="inline-flex items-center rounded-full border border-[var(--border-subtle)] bg-[var(--surface-subtle)] px-2 py-0.5 font-mono text-[var(--text-secondary)]">
                {artifact.platform} · {artifact.strategy}
              </span>
            )}

            {!isExtension && item.has_tool_secrets && (
              <span className="inline-flex items-center rounded-full border border-[var(--info-border)] bg-[var(--info-bg)] px-2 py-0.5 font-medium text-[var(--info-text)]">
                Team config token
              </span>
            )}
          </div>

          {!isExtension && companionConnected && companionPlatform && !hasPlatformArtifact && (
            <p className="mt-1.5 text-[11px] text-[var(--text-secondary)]">
              No artifact configured for <code className="font-mono">{companionPlatform}</code>.
            </p>
          )}

          {isExtension && item.status === 'not_installed' && !hasValidExtensionTarget && (
            <p className="mt-1.5 text-[11px] text-[var(--danger-text)]">
              Invalid extension ID or unapproved update URL.
            </p>
          )}

          {/* Secondary actions for installed utility apps & Chrome extensions */}
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            {!isExtension && item.installedApp && (
              <>
                <button
                  type="button"
                  disabled={actionPending !== null || (!demoMode && !companionConnected)}
                  onClick={() => onLaunch(item)}
                  aria-label={`Launch ${item.name}`}
                  className="inline-flex min-h-7 items-center rounded-md border border-[var(--border-default)] bg-[var(--surface-card)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {actionPending === 'launch' ? 'Launching…' : 'Launch'}
                </button>
                <button
                  type="button"
                  disabled={actionPending !== null || (!demoMode && !companionConnected)}
                  onClick={() => onOpenFolder(item)}
                  aria-label={`Open folder for ${item.name}`}
                  className="inline-flex min-h-7 items-center rounded-md border border-[var(--border-default)] bg-[var(--surface-card)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {actionPending === 'open_folder' ? 'Opening…' : 'Open Folder'}
                </button>
                <button
                  type="button"
                  disabled={anyOpRunning || (!demoMode && !companionConnected)}
                  onClick={() => onRequestAction('uninstall', item)}
                  aria-label={`Uninstall ${item.name}`}
                  className="inline-flex min-h-7 items-center rounded-md border border-[var(--danger-border)] bg-[var(--surface-card)] px-2.5 py-1 text-[11px] font-medium text-[var(--danger-text)] hover:bg-[var(--danger-bg)] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  Uninstall…
                </button>
              </>
            )}

            {isExtensionInstalled && item.mayDisable && (
              <button
                type="button"
                aria-pressed={item.enabled}
                disabled={isExtensionTogglePending}
                onClick={() => onToggleExtensionEnabled(item, !item.enabled)}
                aria-label={`${item.enabled ? 'Disable' : 'Enable'} ${item.name}`}
                className="inline-flex min-h-7 items-center rounded-md border border-[var(--border-default)] bg-[var(--surface-card)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)] disabled:cursor-not-allowed disabled:opacity-50"
              >
                {isExtensionTogglePending
                  ? item.enabled
                    ? 'Disabling…'
                    : 'Enabling…'
                  : item.enabled
                    ? 'Disable'
                    : 'Enable'}
              </button>
            )}

            {isExtensionInstalled && !item.isPolicyInstalled && (
              <button
                type="button"
                onClick={() => onUninstallExtension(item)}
                aria-label={`Uninstall ${item.name}`}
                className="inline-flex min-h-7 items-center rounded-md border border-[var(--danger-border)] bg-[var(--surface-card)] px-2.5 py-1 text-[11px] font-medium text-[var(--danger-text)] hover:bg-[var(--danger-bg)] disabled:cursor-not-allowed disabled:opacity-50"
              >
                Uninstall
              </button>
            )}

            {isExtension && canUninstallViaPolicy && (
              <button
                type="button"
                disabled={anyOpRunning || (!demoMode && (!companionConnected || !companionPlatform))}
                onClick={() => onRequestAction('uninstall', item)}
                aria-label={`Uninstall ${item.name}`}
                className="inline-flex min-h-7 items-center rounded-md border border-[var(--danger-border)] bg-[var(--surface-card)] px-2.5 py-1 text-[11px] font-medium text-[var(--danger-text)] hover:bg-[var(--danger-bg)] disabled:cursor-not-allowed disabled:opacity-50"
              >
                Uninstall…
              </button>
            )}
          </div>

          {/* Standalone metadata & checksums (useful even without Companion) */}
          <details className="mt-2 rounded border border-[var(--border-subtle)] bg-[var(--surface-canvas)] px-2 py-1.5 text-[11px]">
            <summary className="cursor-pointer font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
              Details &amp; verification
            </summary>
            <div className="mt-2 space-y-1.5 text-[10px] text-[var(--text-secondary)]">
              <div>
                <span className="font-semibold text-[var(--text-primary)]">ID: </span>
                <code className="break-all font-mono">{item.id}</code>
              </div>

              {isExtension && item.update_xml_url && (
                <div>
                  <span className="font-semibold text-[var(--text-primary)]">Update URL: </span>
                  <code className="break-all font-mono">{item.update_xml_url}</code>
                </div>
              )}

              {!isExtension && artifact && (
                <>
                  <div>
                    <span className="font-semibold text-[var(--text-primary)]">Platform: </span>
                    <code className="font-mono">{artifact.platform}</code> ({artifact.strategy})
                    {artifact.size_bytes !== null ? ` · ${formatBytes(artifact.size_bytes)}` : ''}
                  </div>
                  {artifact.pm_package_id ? (
                    <div>
                      <span className="font-semibold text-[var(--text-primary)]">Package: </span>
                      <code className="font-mono">
                        {artifact.pm_kind}: {artifact.pm_package_id}
                        {artifact.pm_version ? ` @ ${artifact.pm_version}` : ''}
                      </code>
                    </div>
                  ) : artifact.url ? (
                    <div>
                      <span className="font-semibold text-[var(--text-primary)]">Source: </span>
                      <code className="break-all font-mono">{artifact.url}</code>
                    </div>
                  ) : null}

                  {artifact.sha256 && (
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-[var(--text-primary)]">SHA-256:</span>
                        <CopyTextButton text={artifact.sha256} label={`Copy SHA-256 for ${item.name}`} />
                      </div>
                      <code className="mt-0.5 block break-all font-mono leading-relaxed">
                        {artifact.sha256}
                      </code>
                    </div>
                  )}
                </>
              )}

              {isExtension &&
                companionConnected &&
                companionPlatform &&
                !companionPlatform.startsWith('win-') &&
                item.status === 'not_installed' &&
                !item.isInPolicy && (
                  <div className="pt-1">
                    <button
                      type="button"
                      disabled={anyOpRunning || (!demoMode && !hasValidExtensionTarget)}
                      onClick={() => onRequestAction('install', item)}
                      aria-label={`Policy install ${item.name} with Companion`}
                      className="inline-flex min-h-6 items-center rounded border border-[var(--border-default)] bg-[var(--surface-card)] px-2 py-0.5 text-[10px] font-medium text-[var(--text-secondary)] hover:bg-[var(--surface-subtle)] hover:text-[var(--text-primary)] disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      Policy Install (Companion)
                    </button>
                  </div>
                )}

              {homepageUrl && (
                <div>
                  <button
                    type="button"
                    onClick={() => onOpenHomepage(homepageUrl)}
                    className="font-medium text-[var(--brand)] underline underline-offset-2 hover:opacity-85"
                  >
                    Open release / homepage
                  </button>
                </div>
              )}
            </div>
          </details>
        </div>
      </div>
    </li>
  );
}
