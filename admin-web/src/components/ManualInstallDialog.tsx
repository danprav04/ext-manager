import { useEffect, useState } from 'react';
import {
  isPlatformWindows,
  type ExtensionManualPackage,
  type Platform,
  type UserCatalogItem,
} from '@extmanager/shared';
import { api, formatApiError } from '../api';
import { buildVerifyCommand, formatBytes, safeHttpsUrl } from '../utils';
import { ModalDialog } from './Dialog';
import {
  AlertTriangleIcon,
  CheckIcon,
  CopyIcon,
  DownloadIcon,
  ExternalLinkIcon,
  TerminalIcon,
} from './Icons';
import { useToast } from './Toast';

export function CopyButton({
  value,
  label,
  compact = false,
}: {
  value: string;
  label: string;
  compact?: boolean;
}) {
  const toast = useToast();
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error('Unable to copy to clipboard.');
    }
  };

  return (
    <button
      type="button"
      className={`btn btn-ghost btn-sm shrink-0 ${compact ? 'px-1.5 min-block-size-[26px]' : 'px-2'}`}
      onClick={() => void handleCopy()}
      aria-label={label}
      title={label}
    >
      {copied ? (
        <>
          <CheckIcon className="w-3.5 h-3.5 text-[var(--success)]" />
          {!compact && <span className="text-xs text-[var(--success)]">Copied</span>}
        </>
      ) : (
        <>
          <CopyIcon className="w-3.5 h-3.5" />
          {!compact && <span className="text-xs">Copy</span>}
        </>
      )}
    </button>
  );
}

function UnpackSteps() {
  return (
    <section aria-labelledby="manual-steps-heading" className="flex flex-col gap-2">
      <h3 id="manual-steps-heading" className="m-0 text-sm font-semibold text-[var(--text-primary)]">
        How to install (4 quick steps)
      </h3>
      <ol className="m-0 ps-5 flex flex-col gap-2 text-xs text-[var(--text-secondary)] leading-relaxed">
        <li>
          Download and <strong>extract (unzip)</strong> the ZIP file to a permanent folder on your computer.{' '}
          <span className="text-[var(--text-muted)]">Keep that folder — Chrome loads the extension from it.</span>
        </li>
        <li>
          <span className="inline-flex flex-wrap items-center gap-1.5 align-middle">
            <span>
              Open <code className="font-mono text-[var(--text-primary)]">chrome://extensions</code> in a new Chrome tab
            </span>
            <CopyButton value="chrome://extensions" label="Copy chrome://extensions URL" compact />
          </span>
        </li>
        <li>
          Turn on <strong>Developer mode</strong> using the toggle in the top-right corner.
        </li>
        <li>
          Click <strong>Load unpacked</strong> (top-left) and select the extracted folder{' '}
          <span className="text-[var(--text-muted)]">(the one containing <code className="font-mono">manifest.json</code>).</span>
        </li>
      </ol>
      <p className="m-0 pt-2 border-t border-[var(--border)] text-[11px] text-[var(--text-muted)] leading-relaxed">
        Manually loaded extensions don&apos;t auto-update — come back here to download a newer ZIP when an update is released, replace the folder contents, and click <strong>Reload</strong> in <code className="font-mono">chrome://extensions</code>.
      </p>
    </section>
  );
}

export interface ManualInstallDialogProps {
  item: UserCatalogItem | null;
  platform: Platform;
  cachedPackage?: ExtensionManualPackage | null;
  onResolved?: (itemId: string, pkg: ExtensionManualPackage) => void;
  onClose: () => void;
}

export function ManualInstallDialog({
  item,
  platform,
  cachedPackage,
  onResolved,
  onClose,
}: ManualInstallDialogProps) {
  const [pkg, setPkg] = useState<ExtensionManualPackage | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [retryCount, setRetryCount] = useState(0);

  useEffect(() => {
    if (!item) {
      setPkg(null);
      setLoading(false);
      setError(null);
      return;
    }

    if (cachedPackage && retryCount === 0) {
      setPkg(cachedPackage);
      setLoading(false);
      setError(null);
      return;
    }

    const controller = new AbortController();
    setLoading(true);
    setError(null);
    setPkg(null);

    void api
      .getExtensionManualPackage(item.id, controller.signal)
      .then((res) => {
        setPkg(res);
        onResolved?.(item.id, res);
      })
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        setError(formatApiError(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });

    return () => controller.abort();
  }, [item, cachedPackage, onResolved, retryCount]);

  useEffect(() => {
    setRetryCount(0);
  }, [item?.id]);

  const safeDownloadUrl = safeHttpsUrl(pkg?.download_url);
  const safeReleaseUrl = safeHttpsUrl(pkg?.release_url ?? item?.homepage_url);
  const safeCwsUrl = safeHttpsUrl(pkg?.cws_url);
  const safeUpdateUrl = safeHttpsUrl(item?.update_xml_url);
  const verifyCmd = pkg?.filename ? buildVerifyCommand(platform, pkg.filename) : null;

  return (
    <ModalDialog
      open={item !== null}
      onClose={onClose}
      title={item ? `Manual Install — ${item.name}` : 'Manual Install'}
      subtitle="Install directly in Chrome without joining an organization."
    >
      <div className="dialog-body">
        {loading && (
          <div className="surface-subtle p-6 flex flex-col items-center justify-center gap-2.5 text-[var(--text-muted)]">
            <span className="spinner" aria-hidden="true" />
            <p className="m-0 text-xs">Finding latest extension ZIP…</p>
          </div>
        )}

        {!loading && error && (
          <div className="flex flex-col gap-3">
            <div className="alert alert-danger text-xs" role="alert">
              <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
              <div className="flex-1">{error}</div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setRetryCount((n) => n + 1)}
              >
                Retry
              </button>
            </div>
            {(safeReleaseUrl || safeUpdateUrl) && (
              <div className="flex flex-wrap gap-2">
                {safeReleaseUrl && (
                  <a
                    href={safeReleaseUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="btn btn-secondary btn-sm"
                  >
                    <span>Open release page</span>
                    <ExternalLinkIcon className="w-3.5 h-3.5" />
                  </a>
                )}
                {safeUpdateUrl && (
                  <a
                    href={safeUpdateUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="btn btn-ghost btn-sm"
                  >
                    <span>Open update.xml</span>
                    <ExternalLinkIcon className="w-3.5 h-3.5" />
                  </a>
                )}
              </div>
            )}
            <UnpackSteps />
          </div>
        )}

        {!loading && !error && pkg && pkg.source === 'cws' && (
          <div className="surface-subtle p-4 flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="badge badge-success">No organization needed</span>
              {pkg.version && <code className="badge font-mono">v{pkg.version}</code>}
            </div>
            <p className="m-0 text-xs text-[var(--text-secondary)] leading-relaxed">
              This extension is published on the Chrome Web Store. You can install it directly with automatic updates — no Developer mode or organization enrollment required.
            </p>
            {safeCwsUrl && (
              <a
                href={safeCwsUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="btn btn-primary self-start"
                autoFocus
              >
                <span>Open Chrome Web Store</span>
                <ExternalLinkIcon className="w-4 h-4" />
              </a>
            )}
          </div>
        )}

        {!loading && !error && pkg && pkg.source === 'zip' && safeDownloadUrl && (
          <>
            <section className="surface-subtle p-4 flex flex-col gap-3" aria-label="Download extension package">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-col gap-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="badge badge-success">No organization needed</span>
                    {pkg.version && <code className="badge font-mono">v{pkg.version}</code>}
                    {pkg.size_bytes !== null && (
                      <span className="text-xs text-[var(--text-muted)]">
                        {formatBytes(pkg.size_bytes)}
                      </span>
                    )}
                  </div>
                  {pkg.filename && (
                    <code className="font-mono text-xs text-[var(--text-secondary)] truncate" title={pkg.filename}>
                      {pkg.filename}
                    </code>
                  )}
                </div>
                <a
                  href={safeDownloadUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-primary shrink-0"
                  autoFocus
                >
                  <DownloadIcon className="w-4 h-4" />
                  <span>Download ZIP</span>
                </a>
              </div>

              {pkg.sha256 && (
                <details className="border-t border-[var(--border)] pt-2 text-xs">
                  <summary className="cursor-pointer font-medium text-[var(--brand)] select-none inline-flex items-center gap-1">
                    <TerminalIcon className="w-3.5 h-3.5" />
                    <span>Optional: verify SHA-256 checksum</span>
                  </summary>
                  <div className="mt-2 flex flex-col gap-2">
                    <div className="code-copy-box">
                      <span className="text-[var(--text-muted)] font-semibold shrink-0">SHA-256:</span>
                      <code className="font-mono">{pkg.sha256}</code>
                      <CopyButton
                        value={pkg.sha256}
                        label={`Copy SHA-256 for ${item?.name ?? 'extension'}`}
                        compact
                      />
                    </div>
                    {verifyCmd && (
                      <div>
                        <div className="text-[var(--text-muted)] mb-1">
                          Verify ({isPlatformWindows(platform) ? 'PowerShell' : 'Linux shell'}):
                        </div>
                        <div className="code-copy-box">
                          <code className="font-mono">{verifyCmd}</code>
                          <CopyButton
                            value={verifyCmd}
                            label={`Copy verify command for ${item?.name ?? 'extension'}`}
                            compact
                          />
                        </div>
                      </div>
                    )}
                  </div>
                </details>
              )}
            </section>

            <UnpackSteps />
          </>
        )}

        {!loading && !error && pkg && (pkg.source === 'release' || pkg.source === 'update_xml' || (pkg.source === 'zip' && !safeDownloadUrl)) && (
          <>
            <div className="alert alert-warning text-xs">
              <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
              <span>
                Could not find a direct <code className="font-mono">.zip</code> download automatically. Open the release page below to download the extension <code className="font-mono">.zip</code>, then follow the steps to load it unpacked.
              </span>
            </div>
            <div className="flex flex-wrap gap-2">
              {safeReleaseUrl && (
                <a
                  href={safeReleaseUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-primary btn-sm"
                  autoFocus
                >
                  <span>Open release page</span>
                  <ExternalLinkIcon className="w-3.5 h-3.5" />
                </a>
              )}
              {safeUpdateUrl && (
                <a
                  href={safeUpdateUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-secondary btn-sm"
                >
                  <span>Open update.xml</span>
                  <ExternalLinkIcon className="w-3.5 h-3.5" />
                </a>
              )}
            </div>
            <UnpackSteps />
          </>
        )}
      </div>

      <div className="dialog-footer justify-between">
        <div className="flex items-center">
          {safeReleaseUrl && pkg?.source === 'zip' && (
            <a
              href={safeReleaseUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs font-medium text-[var(--brand)] hover:underline"
            >
              <span>View release</span>
              <ExternalLinkIcon className="w-3 h-3" />
            </a>
          )}
        </div>
        <button type="button" className="btn btn-secondary" onClick={onClose}>
          Close
        </button>
      </div>
    </ModalDialog>
  );
}
