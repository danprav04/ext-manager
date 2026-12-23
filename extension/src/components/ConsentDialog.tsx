import { useEffect, useId, useRef } from 'react';
import type { CompanionRelease, Platform } from '@extmanager/shared';
import { formatBytes, type MergedCatalogItem, type RevokedItem } from '../lib/catalog';
import { CopyTextButton } from './CopyTextButton';

export type ConsentRequest =
  | {
      kind: 'item';
      op: 'install' | 'update' | 'uninstall';
      item: MergedCatalogItem;
      platform: Platform | null;
      isDemo: boolean;
    }
  | {
      kind: 'revoked';
      revoked: RevokedItem;
      isDemo: boolean;
    }
  | {
      kind: 'companion_update';
      currentVersion: string;
      release: CompanionRelease;
      isDemo: boolean;
    };

interface ConsentDialogProps {
  request: ConsentRequest | null;
  submitting: boolean;
  onCancel: () => void;
  onConfirm: (request: ConsentRequest) => void;
}

function formatActionLabel(request: ConsentRequest): string {
  if (request.kind === 'companion_update') return 'Update Companion';
  if (request.kind === 'revoked') return 'Uninstall Revoked Item';
  switch (request.op) {
    case 'install':
      return 'Install with Companion';
    case 'update':
      return 'Update with Companion';
    case 'uninstall':
      return 'Uninstall with Companion';
  }
}

function formatTypeLabel(request: ConsentRequest): string {
  if (request.kind === 'companion_update') return 'Desktop Companion App';
  const type = request.kind === 'revoked' ? request.revoked.type : request.item.type;
  return type === 'chrome_extension' ? 'Chrome Extension' : 'Desktop Utility App';
}

export function ConsentDialog({ request, submitting, onCancel, onConfirm }: ConsentDialogProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (request) {
      if (!dialog.open) {
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.close();
    }
  }, [request]);

  const handleClose = () => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    dialog.returnValue = '';
    if (request) {
      onCancel();
    }
  };

  if (!request) {
    return (
      <dialog
        ref={dialogRef}
        className="app-dialog"
        aria-labelledby={titleId}
        onClose={handleClose}
      >
        <h1 id={titleId} className="visually-hidden">
          Confirm action
        </h1>
      </dialog>
    );
  }

  const actionLabel = formatActionLabel(request);
  const typeLabel = formatTypeLabel(request);
  const isDemo = request.isDemo;
  const isDestructive =
    request.kind === 'revoked' || (request.kind === 'item' && request.op === 'uninstall');

  const name =
    request.kind === 'companion_update'
      ? 'Tool & Extension Companion'
      : request.kind === 'revoked'
        ? request.revoked.name
        : request.item.name;

  const platformLabel =
    request.kind === 'companion_update'
      ? request.release.platform
      : request.kind === 'revoked'
        ? request.revoked.platform ?? 'Chrome managed policy'
        : request.item.type === 'chrome_extension'
          ? request.platform ?? 'Chrome managed policy'
          : request.item.platformArtifact?.platform ?? request.platform ?? 'Unknown';

  const versionDisplay = (() => {
    if (request.kind === 'companion_update') {
      return `v${request.currentVersion} → v${request.release.version}`;
    }
    if (request.kind === 'revoked') {
      return request.revoked.installedVersion ? `v${request.revoked.installedVersion}` : 'Unknown';
    }
    if (request.op === 'update' && request.item.installedVersion) {
      return `v${request.item.installedVersion} → v${request.item.targetVersion}`;
    }
    if (request.op === 'uninstall' && request.item.installedVersion) {
      return `v${request.item.installedVersion}`;
    }
    return request.item.targetVersion ? `v${request.item.targetVersion}` : 'Latest';
  })();

  const strategyLabel = (() => {
    if (request.kind === 'companion_update') return 'Signed self-update';
    if (request.kind === 'revoked') {
      return request.revoked.type === 'chrome_extension'
        ? 'Remove Chrome policy entry'
        : request.revoked.strategy ?? 'Remove local managed app';
    }
    if (request.item.type === 'chrome_extension') {
      return 'Chrome ExtensionInstallForcelist policy';
    }
    return request.item.platformArtifact?.strategy ?? 'Unknown';
  })();

  const sourceValue = (() => {
    if (request.kind === 'companion_update') return request.release.url;
    if (request.kind === 'revoked') return request.revoked.installPath ?? request.revoked.id;
    if (request.item.type === 'chrome_extension') return request.item.update_xml_url ?? '—';
    const art = request.item.platformArtifact;
    if (!art) return '—';
    if (art.strategy === 'package_manager') {
      return `${art.pm_kind ?? 'pm'}: ${art.pm_package_id ?? '—'}${art.pm_version ? ` @ ${art.pm_version}` : ''}`;
    }
    return art.url ?? '—';
  })();

  const sha256 =
    request.kind === 'companion_update'
      ? request.release.sha256
      : request.kind === 'item' && request.item.type === 'utility_app'
        ? request.item.platformArtifact?.sha256 ?? null
        : null;

  const sizeBytes =
    request.kind === 'companion_update'
      ? request.release.size_bytes
      : request.kind === 'item' && request.item.type === 'utility_app'
        ? request.item.platformArtifact?.size_bytes ?? null
        : null;

  return (
    <dialog
      ref={dialogRef}
      className="app-dialog"
      aria-labelledby={titleId}
      onClose={handleClose}
    >
      <div className="flex max-h-[calc(100vh-32px)] flex-col">
        <div className="border-b border-[var(--border-subtle)] px-4 py-3">
          <p className="text-[10px] font-semibold uppercase tracking-wide text-[var(--text-secondary)]">
            Team Tool &amp; Extension Catalog · Hand-off Review
          </p>
          <h1 id={titleId} className="mt-0.5 text-sm font-semibold text-[var(--text-primary)]">
            {actionLabel}
          </h1>
        </div>

        <div className="scroller space-y-3 overflow-y-auto px-4 py-3 text-xs">
          <dl className="grid grid-cols-[96px_1fr] gap-x-2 gap-y-1.5 text-[11px]">
            <dt className="font-medium text-[var(--text-secondary)]">Item</dt>
            <dd className="break-words font-semibold text-[var(--text-primary)]">{name}</dd>

            <dt className="font-medium text-[var(--text-secondary)]">Type</dt>
            <dd className="text-[var(--text-primary)]">{typeLabel}</dd>

            <dt className="font-medium text-[var(--text-secondary)]">Version</dt>
            <dd className="font-mono text-[var(--text-primary)]">{versionDisplay}</dd>

            <dt className="font-medium text-[var(--text-secondary)]">Target OS</dt>
            <dd className="font-mono text-[var(--text-primary)]">{platformLabel}</dd>

            <dt className="font-medium text-[var(--text-secondary)]">Strategy</dt>
            <dd className="text-[var(--text-primary)]">{strategyLabel}</dd>

            {sizeBytes !== null && (
              <>
                <dt className="font-medium text-[var(--text-secondary)]">Size</dt>
                <dd className="text-[var(--text-primary)]">{formatBytes(sizeBytes)}</dd>
              </>
            )}

            <dt className="font-medium text-[var(--text-secondary)]">Source</dt>
            <dd className="break-all font-mono text-[10px] leading-snug text-[var(--text-primary)]">
              {sourceValue}
            </dd>
          </dl>

          {sha256 && (
            <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-subtle)] p-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-semibold text-[var(--text-primary)]">
                  SHA-256 Fingerprint
                </span>
                <CopyTextButton text={sha256} label="Copy SHA-256 checksum" />
              </div>
              <p className="mt-1 break-all font-mono text-[10px] leading-relaxed text-[var(--text-secondary)]">
                {sha256}
              </p>
            </div>
          )}

          {isDemo ? (
            <div className="rounded-lg border border-[var(--info-border)] bg-[var(--info-bg)] p-2.5 text-[11px] leading-snug text-[var(--info-text)]">
              <strong>Demo Mode:</strong> Live actions are disabled while exploring sample data. Sign
              in with your team Google account and install the Companion app to hand off a verified
              request.
            </div>
          ) : (
            <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-subtle)] p-2.5 text-[11px] leading-snug text-[var(--text-secondary)]">
              {request.kind === 'revoked' ? (
                <span>
                  This asks the Companion app to remove only the locally managed item above. The
                  Companion app will show a native OS confirmation dialog before making any change.
                </span>
              ) : (
                <span>
                  This hands off a server-signed request to the Companion app, which will show a
                  native OS confirmation dialog and verify the SHA-256 checksum before making any
                  change.
                </span>
              )}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-[var(--border-subtle)] px-4 py-3">
          <button
            type="button"
            autoFocus
            onClick={() => dialogRef.current?.close()}
            className="inline-flex min-h-8 items-center rounded-md border border-[var(--border-default)] bg-[var(--surface-card)] px-3 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)]"
          >
            {isDemo ? 'Close' : 'Cancel'}
          </button>

          {!isDemo && (
            <button
              type="button"
              disabled={submitting}
              onClick={() => onConfirm(request)}
              className={`inline-flex min-h-8 items-center rounded-md px-3 py-1.5 text-xs font-medium hover:opacity-90 disabled:cursor-wait disabled:opacity-60 ${
                isDestructive
                  ? 'border border-[var(--danger-border)] bg-[var(--danger-bg)] text-[var(--danger-text)]'
                  : 'bg-[var(--brand)] text-[var(--brand-contrast)]'
              }`}
            >
              {submitting ? 'Starting…' : actionLabel}
            </button>
          )}
        </div>
      </div>
    </dialog>
  );
}
