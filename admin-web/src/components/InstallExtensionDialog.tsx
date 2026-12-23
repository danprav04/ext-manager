import { useEffect, useId, useMemo, useState } from 'react';
import {
  PLATFORMS,
  isPlatformWindows,
  type CompanionRelease,
  type Platform,
} from '@extmanager/shared';
import { api } from '../api';
import {
  MANAGER_EXTENSION_LAUNCH_URI,
  PLATFORM_LABELS,
  buildCompanionInstallCommand,
  buildCompanionSelfInstallCommand,
  detectClientPlatform,
  formatBytes,
  getManagerExtensionConfig,
  safeHttpsUrl,
} from '../utils';
import { ModalDialog } from './Dialog';
import {
  AlertTriangleIcon,
  CheckIcon,
  CopyIcon,
  DownloadIcon,
  ExternalLinkIcon,
  LaptopIcon,
  PuzzleIcon,
  TerminalIcon,
} from './Icons';
import { useToast } from './Toast';

function CopyButton({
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

export interface InstallExtensionDialogProps {
  open: boolean;
  onClose: () => void;
  isAuthenticated: boolean;
  managerExtensionId?: string | null;
  initialPlatform?: Platform;
}

export function InstallExtensionDialog({
  open,
  onClose,
  isAuthenticated,
  managerExtensionId,
  initialPlatform,
}: InstallExtensionDialogProps) {
  const platformSelectId = useId();
  const [platform, setPlatform] = useState<Platform>(() => initialPlatform ?? detectClientPlatform());
  const [companion, setCompanion] = useState<CompanionRelease | null>(null);
  const [companionLoading, setCompanionLoading] = useState(false);

  const config = useMemo(
    () => getManagerExtensionConfig(managerExtensionId),
    [managerExtensionId],
  );

  useEffect(() => {
    if (open && initialPlatform) {
      setPlatform(initialPlatform);
    }
  }, [open, initialPlatform]);

  useEffect(() => {
    if (!open || !isAuthenticated) {
      setCompanion(null);
      setCompanionLoading(false);
      return;
    }

    const controller = new AbortController();
    setCompanionLoading(true);
    void api
      .getLatestCompanionRelease(platform, controller.signal)
      .then((res) => {
        setCompanion(res.release);
      })
      .catch((err: unknown) => {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        setCompanion(null);
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setCompanionLoading(false);
        }
      });

    return () => controller.abort();
  }, [open, isAuthenticated, platform]);

  const selfInstallCmd = buildCompanionSelfInstallCommand(platform);
  const origin = typeof window !== 'undefined' ? window.location.origin : '';
  const companionInstallCmd = useMemo(
    () =>
      buildCompanionInstallCommand(platform, {
        extensionId: config.extensionId,
        updateXmlUrl: config.updateXmlUrl,
        signingPubkey: config.signingPubkey,
        apiBaseUrl: origin,
        companionVersion: companion?.version ?? null,
      }),
    [platform, config, origin, companion?.version],
  );

  const safeCompanionUrl = safeHttpsUrl(companion?.url);

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title="Install Manager Extension"
      subtitle="Install the standalone ExtManager Chrome extension via the Companion App, CLI, or manual unpacked load."
      wide
    >
      <div className="dialog-body">
        {/* Platform selector */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm text-[var(--text-secondary)]">
            <LaptopIcon className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
            <label htmlFor={platformSelectId} className="font-medium">
              Target platform
            </label>
          </div>
          <select
            id={platformSelectId}
            className="select text-sm sm:w-56 min-block-size-[36px] py-1"
            value={platform}
            onChange={(e) => setPlatform(e.target.value as Platform)}
          >
            {PLATFORMS.map((p) => (
              <option key={p} value={p}>
                {PLATFORM_LABELS[p]}
              </option>
            ))}
          </select>
        </div>

        {/* Option 1 — Standalone 1-Click Install via Companion */}
        <section className="surface-subtle p-4 flex flex-col gap-3" aria-labelledby="install-opt-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="badge badge-brand">Option 1</span>
            <h2 id="install-opt-1" className="m-0 text-sm font-semibold text-[var(--text-primary)]">
              Standalone 1-Click Install via Companion
            </h2>
          </div>
          <p className="m-0 text-xs text-[var(--text-secondary)] leading-relaxed">
            Opens the local Companion App, shows a native OS confirmation dialog for pinned ID{' '}
            <code className="font-mono">{config.extensionId}</code>, and registers the extension via Chrome&apos;s{' '}
            <code className="font-mono">ExtensionInstallForcelist</code> policy (requires Companion{' '}
            <code className="font-mono">v2.1.0+</code> configured with{' '}
            <code className="font-mono">--manager-update-url</code> and a signed{' '}
            <code className="font-mono">.crx</code> / <code className="font-mono">update.xml</code> release).
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <a
              href={MANAGER_EXTENSION_LAUNCH_URI}
              className="btn btn-primary"
              autoFocus
            >
              <PuzzleIcon className="w-4 h-4 shrink-0" />
              <span>Launch Companion to Install</span>
              <ExternalLinkIcon className="w-3.5 h-3.5 shrink-0" />
            </a>
          </div>
          <div className="code-copy-box">
            <span className="text-[var(--text-muted)] font-semibold shrink-0">Extension ID:</span>
            <code className="font-mono">{config.extensionId}</code>
            <CopyButton value={config.extensionId} label="Copy pinned Manager Extension ID" compact />
          </div>
        </section>

        {/* Option 2 — Run Companion CLI Directly */}
        <section className="surface-subtle p-4 flex flex-col gap-2.5" aria-labelledby="install-opt-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="badge badge-info">Option 2</span>
            <h2 id="install-opt-2" className="m-0 text-sm font-semibold text-[var(--text-primary)]">
              Run Companion CLI Directly (Fallback)
            </h2>
          </div>
          <p className="m-0 text-xs text-[var(--text-muted)]">
            If your browser blocks the <code className="font-mono">extmanager://</code> launch prompt, run the Companion host directly in{' '}
            {isPlatformWindows(platform) ? 'PowerShell' : 'a terminal'}:
          </p>
          <div className="code-copy-box">
            <code className="font-mono">{selfInstallCmd}</code>
            <CopyButton value={selfInstallCmd} label="Copy Companion self-install command" compact />
          </div>
        </section>

        {/* Option 3 — Don't have the Companion App yet? */}
        <section className="surface-subtle p-4 flex flex-col gap-2.5" aria-labelledby="install-opt-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="badge">Option 3</span>
            <h2 id="install-opt-3" className="m-0 text-sm font-semibold text-[var(--text-primary)]">
              Don&apos;t have the Companion App yet?
            </h2>
          </div>

          {isAuthenticated && companionLoading ? (
            <p className="m-0 text-xs text-[var(--text-muted)]">
              Checking latest Companion release for {PLATFORM_LABELS[platform]}…
            </p>
          ) : isAuthenticated && companion && safeCompanionUrl ? (
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5 text-xs">
                  <code className="badge font-mono">v{companion.version}</code>
                  <span className="text-[var(--text-muted)]">{PLATFORM_LABELS[platform]}</span>
                  {companion.size_bytes !== null && (
                    <span className="text-[var(--text-muted)]">({formatBytes(companion.size_bytes)})</span>
                  )}
                </div>
                <a
                  href={safeCompanionUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-primary btn-sm"
                >
                  <DownloadIcon className="w-3.5 h-3.5" />
                  <span>Download v{companion.version}</span>
                </a>
              </div>
              <div className="code-copy-box">
                <span className="text-[var(--text-muted)] font-semibold shrink-0">SHA-256:</span>
                <code className="font-mono">{companion.sha256}</code>
                <CopyButton value={companion.sha256} label="Copy Companion SHA-256 checksum" compact />
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="m-0 text-xs text-[var(--text-muted)]">
                Download the latest Companion App package for {PLATFORM_LABELS[platform]} from GitHub Releases.
              </p>
              <a
                href={config.companionReleasesUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="btn btn-secondary btn-sm"
              >
                <DownloadIcon className="w-3.5 h-3.5" />
                <span>Companion Releases</span>
                <ExternalLinkIcon className="w-3 h-3" />
              </a>
            </div>
          )}

          <details className="border-t border-[var(--border)] pt-2 text-xs">
            <summary className="cursor-pointer font-medium text-[var(--brand)] select-none inline-flex items-center gap-1">
              <TerminalIcon className="w-3.5 h-3.5" />
              <span>Companion setup command ({isPlatformWindows(platform) ? 'PowerShell' : 'Linux bash'})</span>
            </summary>
            <div className="mt-2 flex flex-col gap-2">
              {companionInstallCmd ? (
                <>
                  <p className="m-0 text-[var(--text-muted)]">
                    Extract the downloaded Companion archive and run this command from inside its folder:
                  </p>
                  <div className="code-copy-box">
                    <code className="font-mono">{companionInstallCmd}</code>
                    <CopyButton
                      value={companionInstallCmd}
                      label="Copy Companion setup command"
                      compact
                    />
                  </div>
                </>
              ) : (
                <p className="m-0 text-[var(--text-muted)]">
                  Open this portal over an <code className="font-mono">https://</code> origin to generate the pre-filled setup command with{' '}
                  <code className="font-mono">--api-base-url</code>.
                </p>
              )}
            </div>
          </details>
        </section>

        {/* Option 4 — Manual Unpacked Install */}
        <section className="surface-subtle p-4 flex flex-col gap-2.5" aria-labelledby="install-opt-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="badge badge-success">Option 4</span>
              <h2 id="install-opt-4" className="m-0 text-sm font-semibold text-[var(--text-primary)]">
                Manual Unpacked Install (Works Immediately)
              </h2>
            </div>
            <a
              href={config.zipUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="btn btn-secondary btn-sm"
            >
              <DownloadIcon className="w-3.5 h-3.5" />
              <span>extmanager-extension-{config.version}.zip</span>
            </a>
          </div>
          <p className="m-0 text-xs text-[var(--text-muted)]">
            Works immediately without enterprise policy or the Chrome Web Store. Download and extract the zip, then:
          </p>
          <ol className="m-0 ps-5 flex flex-col gap-1 text-xs text-[var(--text-secondary)]">
            <li>
              Open <code className="font-mono">chrome://extensions</code> in Chrome.
            </li>
            <li>
              Enable <strong>Developer mode</strong> (top-right toggle).
            </li>
            <li>
              Click <strong>Load unpacked</strong> and select the extracted extension folder.
            </li>
          </ol>
          <div className="flex justify-end">
            <a
              href={config.releasesUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs font-medium text-[var(--brand)] hover:underline"
            >
              <span>View extension release</span>
              <ExternalLinkIcon className="w-3 h-3" />
            </a>
          </div>
        </section>

        {/* Windows Enterprise Policy Note */}
        <div className="alert alert-warning text-xs">
          <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
          <span>
            <strong>Windows Enterprise Policy Note:</strong> On unmanaged Windows Chrome (not AD-joined, Azure AD-MDM, or CBCM-enrolled), off-store{' '}
            <code className="font-mono">update.xml</code>{' '}
            <code className="font-mono">ExtensionInstallForcelist</code> entries are ignored. Use{' '}
            <strong>Manual Unpacked</strong> (Option 4) until the extension is published as Unlisted on the Chrome Web Store.
          </span>
        </div>
      </div>

      <div className="dialog-footer">
        <button type="button" className="btn btn-secondary" onClick={onClose}>
          Close
        </button>
      </div>
    </ModalDialog>
  );
}
