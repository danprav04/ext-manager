import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  PLATFORMS,
  isPlatformWindows,
  type CatalogItemType,
  type CompanionRelease,
  type ExtensionManualPackage,
  type Platform,
  type UserCatalogItem,
} from '@extmanager/shared';
import { api, formatApiError } from '../api';
import { ExtensionIcon } from '../components/ExtensionIcon';
import {
  AlertTriangleIcon,
  DownloadIcon,
  ExternalLinkIcon,
  LaptopIcon,
  PackageIcon,
  PuzzleIcon,
  RefreshIcon,
  SearchIcon,
  SmartphoneIcon,
  StoreIcon,
  TerminalIcon,
} from '../components/Icons';
import { CopyButton, ManualInstallDialog } from '../components/ManualInstallDialog';
import {
  ITEM_TYPE_BADGE_CLASSES,
  PLATFORM_LABELS,
  STRATEGY_LABELS,
  apkFilenameFromUrl,
  buildPackageManagerCommand,
  buildVerifyCommand,
  detectClientPlatform,
  formatBytes,
  getCompanionInstallerLinks,
  isCwsUpdateUrl,
  safeHttpsUrl,
  shortenMiddle,
} from '../utils';

function companionFilenameFromUrl(url: string, platform: Platform): string {
  try {
    const pathname = new URL(url).pathname;
    const base = pathname.split('/').filter(Boolean).pop();
    if (base) return base;
  } catch {
    // ignore
  }
  return isPlatformWindows(platform) ? `extmanager-companion-${platform}.zip` : `extmanager-companion-${platform}.tar.gz`;
}

export interface CatalogTabProps {
  onOpenInstallExtension?: () => void;
}

export function CatalogTab({ onOpenInstallExtension }: CatalogTabProps = {}) {
  const [items, setItems] = useState<UserCatalogItem[]>([]);
  const [itemsLoading, setItemsLoading] = useState(true);
  const [itemsError, setItemsError] = useState<string | null>(null);

  const [platform, setPlatform] = useState<Platform>(() => detectClientPlatform());
  const [companion, setCompanion] = useState<CompanionRelease | null>(null);
  const [companionLoading, setCompanionLoading] = useState(true);

  const [typeFilter, setTypeFilter] = useState<'all' | CatalogItemType>('all');
  const [query, setQuery] = useState('');
  const [manualTarget, setManualTarget] = useState<UserCatalogItem | null>(null);
  const [manualPackages, setManualPackages] = useState<Record<string, ExtensionManualPackage>>({});

  const handleManualPackageResolved = useCallback((itemId: string, pkg: ExtensionManualPackage) => {
    setManualPackages((prev) => ({ ...prev, [itemId]: pkg }));
  }, []);

  const loadItems = useCallback(async (signal?: AbortSignal) => {
    setItemsLoading(true);
    setItemsError(null);
    try {
      const data = await api.listUserItems(signal);
      setItems(data);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setItemsError(formatApiError(err));
    } finally {
      setItemsLoading(false);
    }
  }, []);

  const loadCompanion = useCallback(async (targetPlatform: Platform, signal?: AbortSignal) => {
    setCompanionLoading(true);
    try {
      const res = await api.getLatestCompanionRelease(targetPlatform, signal);
      setCompanion(res.release);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setCompanion(null);
    } finally {
      setCompanionLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadItems(controller.signal);
    return () => controller.abort();
  }, [loadItems]);

  useEffect(() => {
    const controller = new AbortController();
    void loadCompanion(platform, controller.signal);
    return () => controller.abort();
  }, [platform, loadCompanion]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (typeFilter !== 'all' && item.type !== typeFilter) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q)
      );
    });
  }, [items, typeFilter, query]);

  const safeCompanionUrl = safeHttpsUrl(companion?.url);
  const installerLinks = useMemo(
    () => (companion ? getCompanionInstallerLinks(platform, companion.version, companion.url) : []),
    [platform, companion],
  );
  const primaryInstaller = installerLinks[0] ?? null;
  const secondaryInstaller = installerLinks[1] ?? null;
  const companionVerifyCmd = companion
    ? buildVerifyCommand(platform, companionFilenameFromUrl(companion.url, platform))
    : '';

  return (
    <section aria-labelledby="catalog-heading" className="flex flex-col gap-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 id="catalog-heading" className="m-0 text-xl font-semibold tracking-tight text-[var(--text-primary)]">
            Team Catalog
          </h2>
          <p className="mt-1 mb-0 text-sm text-[var(--text-muted)]">
            Approved Chrome extensions, desktop utility tools, and Android apps available to your account. Verify SHA-256 checksums or install via the Companion App.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <div className="flex items-center gap-2">
            <LaptopIcon className="w-4 h-4 text-[var(--text-muted)]" />
            <label htmlFor="catalog-platform-select" className="visually-hidden">
              Target platform
            </label>
            <select
              id="catalog-platform-select"
              className="select text-sm min-block-size-[36px] py-1"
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
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => {
              setManualPackages({});
              void loadItems();
              void loadCompanion(platform);
            }}
            disabled={itemsLoading}
          >
            <RefreshIcon className="w-4 h-4" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Companion App Download Bar */}
      <aside aria-label="Companion App download" className="panel p-4 flex flex-col gap-3 bg-[var(--bg-subtle)]">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0">
            <span className="w-9 h-9 rounded-lg bg-[var(--brand-soft)] text-[var(--brand)] border border-[var(--brand-border)] flex items-center justify-center shrink-0">
              <LaptopIcon className="w-4 h-4" />
            </span>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="m-0 text-sm font-semibold text-[var(--text-primary)]">
                  ExtManager Companion App
                </h3>
                <span className="badge badge-info">{PLATFORM_LABELS[platform]}</span>
                {companion && (
                  <code className="badge font-mono">v{companion.version}</code>
                )}
              </div>
              <p className="m-0 mt-0.5 text-xs text-[var(--text-muted)]">
                {companionLoading
                  ? 'Checking latest companion release…'
                  : companion
                    ? primaryInstaller
                      ? primaryInstaller.note
                      : `Verified local helper for one-click installs (${formatBytes(companion.size_bytes)}).`
                    : `No Companion release published for ${PLATFORM_LABELS[platform]} yet. You can still use the manual downloads and checksums below.`}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0 self-start md:self-auto">
            {onOpenInstallExtension && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={onOpenInstallExtension}
              >
                <PuzzleIcon className="w-4 h-4" />
                <span>Install Extension</span>
              </button>
            )}
            {primaryInstaller ? (
              <a
                href={primaryInstaller.url}
                target="_blank"
                rel="noopener noreferrer"
                className="btn btn-primary btn-sm"
              >
                <DownloadIcon className="w-4 h-4" />
                <span>{primaryInstaller.label}</span>
              </a>
            ) : (
              companion &&
              safeCompanionUrl && (
                <a
                  href={safeCompanionUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="btn btn-primary btn-sm"
                >
                  <DownloadIcon className="w-4 h-4" />
                  <span>Download v{companion.version}</span>
                </a>
              )
            )}
          </div>
        </div>

        {companion && (
          <div className="flex flex-col gap-2 pt-2 border-t border-[var(--border)]">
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
                If Windows SmartScreen appears on the unsigned installer, click <strong>More info</strong> &rarr; <strong>Run anyway</strong>.
              </p>
            )}
            <details className="text-xs">
              <summary className="cursor-pointer font-medium text-[var(--brand)] select-none">
                Advanced: archive download, SHA-256 &amp; release notes
              </summary>
              <div className="mt-2 flex flex-col gap-2">
                {safeCompanionUrl && (
                  <a
                    href={safeCompanionUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-[var(--brand)] font-medium hover:underline self-start"
                  >
                    <DownloadIcon className="w-3.5 h-3.5" />
                    <span>Self-update / CLI archive ({formatBytes(companion.size_bytes)})</span>
                  </a>
                )}
                <div className="code-copy-box">
                  <span className="text-[var(--text-muted)] font-semibold shrink-0">SHA-256:</span>
                  <code className="font-mono">{companion.sha256}</code>
                  <CopyButton value={companion.sha256} label="Copy Companion SHA-256 checksum" compact />
                </div>
                <div className="code-copy-box">
                  <code className="font-mono">{companionVerifyCmd}</code>
                  <CopyButton value={companionVerifyCmd} label="Copy Companion verify command" compact />
                </div>
                {companion.release_notes && (
                  <p className="m-0 text-xs text-[var(--text-secondary)] whitespace-pre-wrap">
                    {companion.release_notes}
                  </p>
                )}
              </div>
            </details>
          </div>
        )}
      </aside>

      {/* Filters */}
      <search>
        <form
          onSubmit={(e) => e.preventDefault()}
          className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-end"
        >
          <div className="relative flex-1 min-w-0">
            <SearchIcon className="w-4 h-4 absolute start-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)] pointer-events-none" />
            <label htmlFor="catalog-search" className="visually-hidden">
              Search catalog
            </label>
            <input
              id="catalog-search"
              type="search"
              className="input ps-9"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search extensions, utility apps, and Android apps…"
            />
          </div>
          <div className="sm:w-52">
            <label htmlFor="catalog-type-filter" className="visually-hidden">
              Filter by item type
            </label>
            <select
              id="catalog-type-filter"
              className="select"
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value as 'all' | CatalogItemType)}
            >
              <option value="all">All items ({items.length})</option>
              <option value="chrome_extension">Chrome Extensions</option>
              <option value="utility_app">Utility Apps</option>
              <option value="android_app">Android Apps</option>
            </select>
          </div>
        </form>
      </search>

      {itemsError && (
        <div className="alert alert-danger" role="alert">
          <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="flex-1">{itemsError}</div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void loadItems()}>
            Retry
          </button>
        </div>
      )}

      {itemsLoading && items.length === 0 ? (
        <div className="panel p-12 flex flex-col items-center justify-center gap-3 text-[var(--text-muted)]">
          <span className="spinner spinner-lg" aria-hidden="true" />
          <p className="m-0 text-sm">Loading catalog…</p>
        </div>
      ) : items.length === 0 && !itemsError ? (
        <div className="panel p-12 flex flex-col items-center justify-center text-center gap-3">
          <span className="w-11 h-11 rounded-full bg-[var(--brand-soft)] text-[var(--brand)] flex items-center justify-center border border-[var(--brand-border)]">
            <StoreIcon className="w-5 h-5" />
          </span>
          <div>
            <p className="m-0 font-semibold text-[var(--text-primary)]">No software assigned yet</p>
            <p className="mt-1 mb-0 text-sm text-[var(--text-muted)] max-w-md">
              Ask your administrator to grant your account access or mark items as team-wide.
            </p>
          </div>
        </div>
      ) : filtered.length === 0 ? (
        <div className="panel p-10 text-center text-sm text-[var(--text-muted)]">
          No catalog items match your filter.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {filtered.map((item) => {
            const safeHomepage = safeHttpsUrl(item.homepage_url);
            const artifact = item.artifacts.find((a) => a.platform === platform);
            const safeArtifactUrl = safeHttpsUrl(artifact?.url);
            const safeUpdateUrl = safeHttpsUrl(item.update_xml_url);
            const safeApkUrl = safeHttpsUrl(item.apk_url);
            const safePlayUrl = safeHttpsUrl(item.play_store_url);
            const apkFilename = item.apk_filename || apkFilenameFromUrl(safeApkUrl) || null;
            const apkVerifyCmd = apkFilename ? buildVerifyCommand('linux-arm64', apkFilename) : null;
            const pmCommand = artifact ? buildPackageManagerCommand(artifact) : null;
            const verifyCmd = artifact?.filename
              ? buildVerifyCommand(platform, artifact.filename)
              : null;

            return (
              <article key={item.id} className="panel p-5 flex flex-col gap-3.5">
                <div className="flex items-start gap-3">
                  <ExtensionIcon name={item.name} iconUrl={item.icon_url} size="md" />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <h3 className="m-0 text-base font-semibold text-[var(--text-primary)]">
                        {item.name}
                      </h3>
                      <span className={`badge ${ITEM_TYPE_BADGE_CLASSES[item.type]}`}>
                        {item.type === 'chrome_extension' ? (
                          <>
                            <PuzzleIcon className="w-3 h-3" />
                            <span>Extension</span>
                          </>
                        ) : item.type === 'android_app' ? (
                          <>
                            <SmartphoneIcon className="w-3 h-3" />
                            <span>Android app</span>
                          </>
                        ) : (
                          <>
                            <PackageIcon className="w-3 h-3" />
                            <span>Utility app</span>
                          </>
                        )}
                      </span>
                      {item.version && (
                        <code className="badge font-mono">v{item.version}</code>
                      )}
                      {item.type === 'android_app' && item.min_android_version && (
                        <span className="badge text-[10px]">{item.min_android_version}</span>
                      )}
                      <span className="badge text-[10px]">{item.access}</span>
                    </div>
                    <p className="m-0 mt-1 text-sm text-[var(--text-secondary)]">
                      {item.description || 'No description provided.'}
                    </p>
                  </div>
                </div>

                {item.type === 'chrome_extension' ? (
                  <div className="surface-subtle p-3.5 flex flex-col gap-2.5 text-xs mt-auto">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[var(--text-muted)] font-semibold">Extension ID</span>
                      <div className="inline-flex items-center gap-1 min-w-0">
                        <code className="font-mono text-[var(--text-primary)] truncate" title={item.id}>
                          {shortenMiddle(item.id, 10, 8)}
                        </code>
                        <CopyButton value={item.id} label={`Copy extension ID for ${item.name}`} compact />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2">
                      {!isCwsUpdateUrl(safeUpdateUrl) ? (
                        <>
                          <div className="flex flex-wrap items-center gap-2">
                            <a
                              href={`/api/extensions/crx/${encodeURIComponent(item.id)}.crx`}
                              className="btn btn-primary btn-sm"
                            >
                              <DownloadIcon className="w-3.5 h-3.5" />
                              <span>Install in Chrome</span>
                            </a>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm shrink-0"
                              onClick={() => setManualTarget(item)}
                            >
                              <DownloadIcon className="w-3.5 h-3.5" />
                              <span>Manual Install</span>
                            </button>
                          </div>
                          {safeUpdateUrl && (
                            <a
                              href={safeUpdateUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 text-[var(--brand)] font-medium hover:underline"
                            >
                              <span>Open update.xml</span>
                              <ExternalLinkIcon className="w-3.5 h-3.5" />
                            </a>
                          )}
                        </>
                      ) : (
                        <>
                          <a
                            href={`https://chromewebstore.google.com/detail/${encodeURIComponent(item.id)}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="btn btn-primary btn-sm"
                          >
                            <ExternalLinkIcon className="w-3.5 h-3.5" />
                            <span>Open in Chrome Web Store</span>
                          </a>
                          {safeUpdateUrl && (
                            <a
                              href={safeUpdateUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1 text-[var(--brand)] font-medium hover:underline"
                            >
                              <span>Open CWS update URL</span>
                              <ExternalLinkIcon className="w-3.5 h-3.5" />
                            </a>
                          )}
                        </>
                      )}
                    </div>

                    <p className="m-0 text-[var(--text-muted)] border-t border-[var(--border)] pt-2">
                      {isCwsUpdateUrl(safeUpdateUrl)
                        ? 'Install directly from the Chrome Web Store with no organization needed, or via the ExtManager Chrome Extension.'
                        : 'Click Install in Chrome for instant 1-click install (requires Chrome Enterprise Core Cloud Allowlist), or Manual Install to download the ZIP and load it unpacked yourself without joining an organization.'}
                    </p>
                  </div>
                ) : item.type === 'android_app' ? (
                  <div className="surface-subtle p-3.5 flex flex-col gap-2.5 text-xs mt-auto">
                    {item.package_name && (
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[var(--text-muted)] font-semibold">Package ID</span>
                        <div className="inline-flex items-center gap-1 min-w-0">
                          <code className="font-mono text-[var(--text-primary)] truncate" title={item.package_name}>
                            {item.package_name}
                          </code>
                          <CopyButton value={item.package_name} label={`Copy package ID for ${item.name}`} compact />
                        </div>
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        {safeApkUrl && (
                          <a
                            href={safeApkUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="btn btn-primary btn-sm"
                          >
                            <DownloadIcon className="w-3.5 h-3.5" />
                            <span>
                              Download APK
                              {item.apk_size_bytes ? ` (${formatBytes(item.apk_size_bytes)})` : ''}
                            </span>
                          </a>
                        )}
                        {safePlayUrl && (
                          <a
                            href={safePlayUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className={`btn btn-sm ${safeApkUrl ? 'btn-secondary' : 'btn-primary'}`}
                          >
                            <ExternalLinkIcon className="w-3.5 h-3.5" />
                            <span>Open in Google Play</span>
                          </a>
                        )}
                      </div>
                      {!safeApkUrl && !safePlayUrl && (
                        <span className="text-[var(--text-muted)]">No download link configured.</span>
                      )}
                    </div>

                    {item.apk_sha256 && (
                      <div className="code-copy-box">
                        <span className="text-[var(--text-muted)] font-semibold shrink-0">SHA-256:</span>
                        <code className="font-mono">{item.apk_sha256}</code>
                        <CopyButton
                          value={item.apk_sha256}
                          label={`Copy SHA-256 for ${item.name}`}
                          compact
                        />
                      </div>
                    )}

                    {safeApkUrl && (
                      <details className="border-t border-[var(--border)] pt-2">
                        <summary className="cursor-pointer font-medium text-[var(--brand)] select-none inline-flex items-center gap-1">
                          <SmartphoneIcon className="w-3.5 h-3.5" />
                          <span>Verify &amp; Install on Android</span>
                        </summary>
                        <div className="mt-2 flex flex-col gap-2">
                          <p className="m-0 text-[var(--text-muted)]">
                            Open this page on your Android phone, tap <strong>Download APK</strong>, then open the downloaded file. If prompted, allow your browser to install unknown apps.
                          </p>
                          {apkVerifyCmd && item.apk_sha256 && (
                            <div>
                              <div className="text-[var(--text-muted)] mb-1">
                                Verify checksum (desktop or Termux):
                              </div>
                              <div className="code-copy-box">
                                <code className="font-mono">{apkVerifyCmd}</code>
                                <CopyButton
                                  value={apkVerifyCmd}
                                  label={`Copy verification command for ${item.name}`}
                                  compact
                                />
                              </div>
                            </div>
                          )}
                        </div>
                      </details>
                    )}
                  </div>
                ) : (
                  <div className="surface-subtle p-3.5 flex flex-col gap-2.5 text-xs mt-auto">
                    {!artifact ? (
                      <div className="flex flex-col gap-2">
                        <p className="m-0 text-[var(--text-muted)]">
                          No build published for <strong>{PLATFORM_LABELS[platform]}</strong>.
                        </p>
                        {item.artifacts.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="text-[var(--text-muted)]">Available for:</span>
                            {item.artifacts.map((a) => (
                              <button
                                key={a.platform}
                                type="button"
                                className="badge badge-info cursor-pointer hover:underline bg-transparent"
                                onClick={() => setPlatform(a.platform)}
                              >
                                {a.platform}
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    ) : (
                      <>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="badge badge-info">{STRATEGY_LABELS[artifact.strategy]}</span>
                            <code className="badge font-mono">v{artifact.version}</code>
                            {artifact.size_bytes !== null && (
                              <span className="text-[var(--text-muted)]">{formatBytes(artifact.size_bytes)}</span>
                            )}
                          </div>
                          {safeArtifactUrl && (
                            <a
                              href={safeArtifactUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="btn btn-primary btn-sm"
                            >
                              <DownloadIcon className="w-3.5 h-3.5" />
                              <span>Download</span>
                            </a>
                          )}
                        </div>

                        {artifact.sha256 && (
                          <div className="code-copy-box">
                            <span className="text-[var(--text-muted)] font-semibold shrink-0">SHA-256:</span>
                            <code className="font-mono">{artifact.sha256}</code>
                            <CopyButton
                              value={artifact.sha256}
                              label={`Copy SHA-256 for ${item.name}`}
                              compact
                            />
                          </div>
                        )}

                        <details className="border-t border-[var(--border)] pt-2">
                          <summary className="cursor-pointer font-medium text-[var(--brand)] select-none inline-flex items-center gap-1">
                            <TerminalIcon className="w-3.5 h-3.5" />
                            <span>Manual Verify &amp; Install</span>
                          </summary>
                          <div className="mt-2 flex flex-col gap-2">
                            {verifyCmd && (
                              <div>
                                <div className="text-[var(--text-muted)] mb-1">
                                  Verify checksum ({isPlatformWindows(platform) ? 'PowerShell' : 'Linux shell'}):
                                </div>
                                <div className="code-copy-box">
                                  <code className="font-mono">{verifyCmd}</code>
                                  <CopyButton
                                    value={verifyCmd}
                                    label={`Copy verification command for ${item.name}`}
                                    compact
                                  />
                                </div>
                              </div>
                            )}

                            {pmCommand && (
                              <div>
                                <div className="text-[var(--text-muted)] mb-1">
                                  Package manager install ({artifact.pm_kind}):
                                </div>
                                <div className="code-copy-box">
                                  <code className="font-mono">{pmCommand}</code>
                                  <CopyButton
                                    value={pmCommand}
                                    label={`Copy package manager command for ${item.name}`}
                                    compact
                                  />
                                </div>
                              </div>
                            )}

                            {artifact.strategy === 'installer' &&
                              artifact.installer_kind === 'deb' &&
                              artifact.filename && (
                                <div>
                                  <div className="text-[var(--text-muted)] mb-1">Debian package install:</div>
                                  <div className="code-copy-box">
                                    <code className="font-mono">{`sudo apt-get install "./${artifact.filename}"`}</code>
                                    <CopyButton
                                      value={`sudo apt-get install "./${artifact.filename}"`}
                                      label={`Copy apt install command for ${item.name}`}
                                      compact
                                    />
                                  </div>
                                </div>
                              )}

                            {artifact.strategy === 'portable_archive' && artifact.entrypoint && (
                              <p className="m-0 text-[var(--text-muted)]">
                                After verifying the SHA-256 hash, extract the archive and run{' '}
                                <code className="font-mono">{artifact.entrypoint}</code>.
                              </p>
                            )}

                            {artifact.strategy === 'single_binary' &&
                              !isPlatformWindows(platform) &&
                              artifact.filename && (
                                <p className="m-0 text-[var(--text-muted)]">
                                  After verifying the SHA-256 hash, run{' '}
                                  <code className="font-mono">{`chmod +x "${artifact.filename}"`}</code> before launching.
                                </p>
                              )}
                          </div>
                        </details>

                        {item.has_tool_secrets && (
                          <p className="m-0 text-[11px] text-[var(--text-muted)]">
                            Receives team-configured tool secrets when launched via the Companion App.
                          </p>
                        )}
                      </>
                    )}
                  </div>
                )}

                {safeHomepage && (
                  <div className="flex justify-end">
                    <a
                      href={safeHomepage}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-xs font-medium text-[var(--brand)] hover:underline"
                    >
                      <span>Project homepage</span>
                      <ExternalLinkIcon className="w-3.5 h-3.5" />
                    </a>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}

      <ManualInstallDialog
        item={manualTarget}
        platform={platform}
        cachedPackage={manualTarget ? (manualPackages[manualTarget.id] ?? null) : null}
        onResolved={handleManualPackageResolved}
        onClose={() => setManualTarget(null)}
      />
    </section>
  );
}
