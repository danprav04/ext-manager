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
  getCompanionInstallerLinks,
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
  const installerLinks = useMemo(
    () =>
      getCompanionInstallerLinks(
        platform,
        companion?.version ?? '2.3.2',
        companion?.url ?? null,
        config.companionReleasesUrl,
      ),
    [platform, companion?.version, companion?.url, config.companionReleasesUrl],
  );
  const primaryInstaller = installerLinks[0] ?? null;
  const secondaryInstaller = installerLinks[1] ?? null;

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

        {/* Option 1 — 1-Click Install in Chrome (same-origin CRX via Chrome Cloud Policy) */}
        <section className="surface-subtle p-4 flex flex-col gap-3" aria-labelledby="install-opt-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="badge badge-brand">Option 1</span>
            <h2 id="install-opt-1" className="m-0 text-sm font-semibold text-[var(--text-primary)]">
              1-Click Install in Chrome
            </h2>
          </div>
          <p className="m-0 text-xs text-[var(--text-secondary)] leading-relaxed">
            {isPlatformWindows(platform) ? (
              <>
                First run the Windows installer below and open <code className="font-mono">chrome://restart</code> once
                so Chrome enrolls in Cloud Policy. If the Manager extension does not appear automatically within ~15
                seconds, click below to install pinned ID <code className="font-mono">{config.extensionId}</code> in
                one click (just like the other catalog extensions).
              </>
            ) : (
              <>
                Click <strong>Install in Chrome</strong> for instant installation, or launch the local Companion App to
                register pinned ID <code className="font-mono">{config.extensionId}</code> via Linux Chrome policy.
              </>
            )}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <a
              href={`/api/extensions/crx/${encodeURIComponent(config.extensionId)}.crx`}
              className="btn btn-primary"
              autoFocus
            >
              <PuzzleIcon className="w-4 h-4 shrink-0" />
              <span>Install in Chrome</span>
            </a>
            {!isPlatformWindows(platform) && (
              <a
                href={MANAGER_EXTENSION_LAUNCH_URI}
                className="btn btn-secondary"
              >
                <ExternalLinkIcon className="w-3.5 h-3.5 shrink-0" />
                <span>Launch Companion to Install</span>
              </a>
            )}
          </div>
          <div className="code-copy-box">
            <span className="text-[var(--text-muted)] font-semibold shrink-0">Extension ID:</span>
            <code className="font-mono">{config.extensionId}</code>
            <CopyButton value={config.extensionId} label="Copy pinned Manager Extension ID" compact />
          </div>
        </section>

        {/* Option 2 — Don't have the Companion App yet? (One-File Installer) */}
        <section className="surface-subtle p-4 flex flex-col gap-2.5" aria-labelledby="install-opt-2">
          <div className="flex flex-wrap items-center gap-2">
            <span className="badge badge-info">Step 1 if new</span>
            <h2 id="install-opt-2" className="m-0 text-sm font-semibold text-[var(--text-primary)]">
              Install the Companion App (One File, No Terminal)
            </h2>
          </div>

          {isAuthenticated && companionLoading ? (
            <p className="m-0 text-xs text-[var(--text-muted)]">
              Checking latest Companion release for {PLATFORM_LABELS[platform]}…
            </p>
          ) : primaryInstaller ? (
            <div className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-col gap-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5 text-xs">
                    <code className="badge font-mono">v{companion?.version ?? '2.3.2'}</code>
                    <span className="text-[var(--text-muted)]">{PLATFORM_LABELS[platform]}</span>
                  </div>
                  <p className="m-0 text-xs text-[var(--text-muted)]">{primaryInstaller.note}</p>
                </div>
                <a
                  href={primaryInstaller.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-primary btn-sm shrink-0"
                >
                  <DownloadIcon className="w-3.5 h-3.5" />
                  <span>{primaryInstaller.label}</span>
                </a>
              </div>
              {secondaryInstaller && (
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="text-[var(--text-muted)]">{secondaryInstaller.note}</span>
                  <a
                    href={secondaryInstaller.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-[var(--brand)] font-medium hover:underline"
                  >
                    <DownloadIcon className="w-3.5 h-3.5" />
                    <span>{secondaryInstaller.label}</span>
                  </a>
                </div>
              )}
              {isPlatformWindows(platform) && (
                <p className="m-0 text-[11px] text-[var(--text-muted)]">
                  The Windows installer enrolls Chrome into <strong>ExtManager</strong> (free Chrome Enterprise Core — Chrome will show <em>&ldquo;Managed by your organization&rdquo;</em>) so extensions install without Developer Mode. Open <code className="font-mono">chrome://restart</code> once after installing so background Chrome processes restart cleanly. If SmartScreen warns for the unsigned installer, click <strong>More info</strong> &rarr; <strong>Run anyway</strong>.
                </p>
              )}
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="m-0 text-xs text-[var(--text-muted)]">
                Download the latest Companion App installer for {PLATFORM_LABELS[platform]} from GitHub Releases.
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
              <span>Advanced: CLI fallback, archive &amp; SHA-256 ({isPlatformWindows(platform) ? 'PowerShell' : 'Linux bash'})</span>
            </summary>
            <div className="mt-2 flex flex-col gap-2">
              {companion && safeCompanionUrl && (
                <>
                  <a
                    href={safeCompanionUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-[var(--brand)] font-medium hover:underline self-start"
                  >
                    <DownloadIcon className="w-3.5 h-3.5" />
                    <span>Self-update / CLI archive ({formatBytes(companion.size_bytes)})</span>
                  </a>
                  <div className="code-copy-box">
                    <span className="text-[var(--text-muted)] font-semibold shrink-0">SHA-256:</span>
                    <code className="font-mono">{companion.sha256}</code>
                    <CopyButton value={companion.sha256} label="Copy Companion SHA-256 checksum" compact />
                  </div>
                </>
              )}
              <div className="text-[var(--text-muted)]">
                Run the Companion host directly if your browser blocks <code className="font-mono">extmanager://</code>:
              </div>
              <div className="code-copy-box">
                <code className="font-mono">{selfInstallCmd}</code>
                <CopyButton value={selfInstallCmd} label="Copy Companion self-install command" compact />
              </div>
              {companionInstallCmd && (
                <>
                  <div className="text-[var(--text-muted)]">
                    Manual script setup (from extracted archive folder):
                  </div>
                  <div className="code-copy-box">
                    <code className="font-mono">{companionInstallCmd}</code>
                    <CopyButton
                      value={companionInstallCmd}
                      label="Copy Companion setup command"
                      compact
                    />
                  </div>
                </>
              )}
            </div>
          </details>
        </section>

        {/* Option 2 — Manual Unpacked Install */}
        <section className="surface-subtle p-4 flex flex-col gap-2.5" aria-labelledby="install-opt-manual">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="badge badge-success">Option 2</span>
              <h2 id="install-opt-manual" className="m-0 text-sm font-semibold text-[var(--text-primary)]">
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
            Works immediately without enterprise policy or the Chrome Web Store. Download and extract the zip to a permanent folder, then:
          </p>
          <ol className="m-0 ps-5 flex flex-col gap-1.5 text-xs text-[var(--text-secondary)]">
            <li>
              <span className="inline-flex flex-wrap items-center gap-1.5 align-middle">
                <span>
                  Open <code className="font-mono">chrome://extensions</code> in Chrome
                </span>
                <CopyButton value="chrome://extensions" label="Copy chrome://extensions URL" compact />
              </span>
            </li>
            <li>
              Enable <strong>Developer mode</strong> (top-right toggle).
            </li>
            <li>
              Click <strong>Load unpacked</strong> and select the extracted extension folder (the one containing <code className="font-mono">manifest.json</code>).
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
            <strong>Windows Notice:</strong> Off-store <code className="font-mono">update.xml</code> extensions require managed Chrome on Windows. The single-file Windows installer enrolls Chrome into <strong>ExtManager</strong> (free Chrome Enterprise Core), which displays <em>&ldquo;Managed by your organization&rdquo;</em> in Chrome&apos;s menu. Open <code className="font-mono">chrome://restart</code> once after installing. If you prefer an unmanaged browser, use <strong>Manual Unpacked</strong> (Option 2).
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
