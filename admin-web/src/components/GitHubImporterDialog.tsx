import { useEffect, useState, type FormEvent } from 'react';
import {
  INSTALL_STRATEGIES,
  PLATFORMS,
  type ArchiveFormat,
  type GitHubImportResult,
  type InstallStrategy,
  type InstallerKind,
  type Platform,
} from '@extmanager/shared';
import { api, formatApiError } from '../api';
import { ModalDialog } from './Dialog';
import { Field } from './Field';
import {
  AlertTriangleIcon,
  CheckIcon,
  ExternalLinkIcon,
  ImportIcon,
} from './Icons';
import {
  ITEM_TYPE_LABELS,
  PLATFORM_LABELS,
  STRATEGY_LABELS,
  formatBytes,
  safeHttpsUrl,
  shortenMiddle,
} from '../utils';

export interface ImportedAssetDraft {
  filename: string;
  url: string;
  size_bytes: number;
  platform: Platform | '';
  strategy: InstallStrategy | '';
  archive_format: ArchiveFormat | null;
  installer_kind: InstallerKind | null;
  sha256: string | null;
  sha256_source: 'checksums_file' | 'github_digest' | 'server_tofu' | 'none';
  selected: boolean;
}

interface GitHubImporterDialogProps {
  open: boolean;
  mode: 'item' | 'companion';
  onClose: () => void;
  onApplyItem?: (result: GitHubImportResult, assets: ImportedAssetDraft[]) => void;
  onApplyCompanion?: (asset: ImportedAssetDraft, version: string, releaseNotes: string) => void;
}

export function GitHubImporterDialog({
  open,
  mode,
  onClose,
  onApplyItem,
  onApplyCompanion,
}: GitHubImporterDialogProps) {
  const [repo, setRepo] = useState('');
  const [tag, setTag] = useState('');
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<GitHubImportResult | null>(null);
  const [assets, setAssets] = useState<ImportedAssetDraft[]>([]);
  const [hashingUrls, setHashingUrls] = useState<Set<string>>(new Set());
  const [hashErrors, setHashErrors] = useState<Map<string, string>>(new Map());

  useEffect(() => {
    if (!open) return;
    setError(null);
    setHashErrors(new Map());
  }, [open]);

  const handleImport = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setHashErrors(new Map());
    const trimmedRepo = repo.trim();
    if (!trimmedRepo) {
      setError('Enter an owner/repo or a full GitHub release URL.');
      return;
    }

    setImporting(true);
    try {
      const data = await api.importGitHubRelease({
        repo: trimmedRepo,
        tag: tag.trim() || undefined,
      });
      setResult(data);
      setAssets(
        data.assets.map((asset) => ({
          filename: asset.filename,
          url: asset.url,
          size_bytes: asset.size_bytes,
          platform: asset.detected_platform ?? '',
          strategy: asset.detected_strategy ?? '',
          archive_format: asset.detected_archive_format,
          installer_kind: asset.detected_installer_kind,
          sha256: asset.sha256,
          sha256_source: asset.sha256_source,
          selected:
            data.suggested_type === 'android_app'
              ? Boolean(data.apk_url && asset.url === data.apk_url)
              : Boolean(asset.detected_platform),
        })),
      );
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setImporting(false);
    }
  };

  const handleComputeSha = async (asset: ImportedAssetDraft) => {
    if (hashingUrls.has(asset.url)) return;
    setHashingUrls((prev) => new Set(prev).add(asset.url));
    setHashErrors((prev) => {
      const next = new Map(prev);
      next.delete(asset.url);
      return next;
    });
    try {
      const computed = await api.computeSha256({ url: asset.url });
      setAssets((prev) =>
        prev.map((item) =>
          item.url === asset.url
            ? {
                ...item,
                sha256: computed.sha256,
                size_bytes: computed.size_bytes || item.size_bytes,
                sha256_source: computed.source,
              }
            : item,
        ),
      );
    } catch (err) {
      setHashErrors((prev) => {
        const next = new Map(prev);
        next.set(asset.url, formatApiError(err));
        return next;
      });
    } finally {
      setHashingUrls((prev) => {
        const next = new Set(prev);
        next.delete(asset.url);
        return next;
      });
    }
  };

  const updateAsset = (index: number, patch: Partial<ImportedAssetDraft>) => {
    setAssets((prev) => prev.map((a, i) => (i === index ? { ...a, ...patch } : a)));
  };

  const safeReleaseUrl = safeHttpsUrl(result?.release_url);

  const handleApplyAll = () => {
    if (!result) return;
    onApplyItem?.(result, assets.filter((a) => a.selected));
    onClose();
  };

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title="Import from GitHub Release"
      subtitle="Fetches release metadata server-side and pre-fills the form for your review. Nothing is saved automatically."
      xl
    >
      <div className="dialog-body">
        <form onSubmit={handleImport} noValidate className="flex flex-col gap-3">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <Field
                label="Repository or release URL"
                hint="e.g. acme/my-tool or https://github.com/acme/my-tool/releases/tag/v1.2.0"
                required
              >
                {(props) => (
                  <input
                    {...props}
                    name="repo"
                    type="text"
                    className="input font-mono text-sm"
                    value={repo}
                    onChange={(e) => setRepo(e.target.value)}
                    disabled={importing}
                    autoFocus
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    placeholder="owner/repo"
                  />
                )}
              </Field>
            </div>
            <Field label="Tag (optional)" hint="Blank = latest release">
              {(props) => (
                <input
                  {...props}
                  name="tag"
                  type="text"
                  className="input font-mono text-sm"
                  value={tag}
                  onChange={(e) => setTag(e.target.value)}
                  disabled={importing}
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="v1.0.0"
                />
              )}
            </Field>
          </div>
          <div className="flex justify-end">
            <button type="submit" className="btn btn-primary btn-sm" disabled={importing}>
              <ImportIcon className="w-4 h-4" />
              <span>{importing ? 'Fetching release…' : 'Fetch release'}</span>
            </button>
          </div>
        </form>

        {error && (
          <div className="alert alert-danger" role="alert">
            <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        {result && (
          <div className="flex flex-col gap-4 border-t border-[var(--border)] pt-4">
            <div className="surface-subtle p-3.5 flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <span className="font-semibold text-sm text-[var(--text-primary)]">
                    {result.repo}
                  </span>
                  <code className="badge badge-brand font-mono">{result.tag}</code>
                  <span className="badge">
                    {ITEM_TYPE_LABELS[result.suggested_type]}
                  </span>
                  {result.suggested_version && (
                    <span className="badge font-mono">v{result.suggested_version}</span>
                  )}
                </div>
                {safeReleaseUrl && (
                  <a
                    href={safeReleaseUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-xs font-medium text-[var(--brand)] hover:underline"
                  >
                    <span>View release</span>
                    <ExternalLinkIcon className="w-3.5 h-3.5" />
                  </a>
                )}
              </div>
              {result.release_name && (
                <p className="m-0 text-xs text-[var(--text-secondary)]">{result.release_name}</p>
              )}
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-[var(--text-muted)]">
                {result.published_at && <span>Published: {result.published_at}</span>}
                <span>
                  Checksums file:{' '}
                  <strong className="text-[var(--text-secondary)]">
                    {result.checksums_file ?? 'none detected'}
                  </strong>
                </span>
              </div>
              {result.update_xml_url && (
                <div className="text-xs">
                  <span className="text-[var(--text-muted)]">Detected update.xml: </span>
                  <code className="font-mono text-[var(--text-primary)] break-all">
                    {result.update_xml_url}
                  </code>
                </div>
              )}
              {result.crx_url && (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="badge badge-success">
                    <CheckIcon className="w-3 h-3" />
                    <span>Detected signed .crx release asset</span>
                  </span>
                  <code className="font-mono text-[var(--text-primary)] break-all">
                    {result.crx_url}
                  </code>
                </div>
              )}
              {result.apk_url && (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="badge badge-info">
                    <CheckIcon className="w-3 h-3" />
                    <span>Detected Android APK</span>
                  </span>
                  <code className="font-mono text-[var(--text-primary)] break-all">
                    {result.apk_filename ?? result.apk_url}
                  </code>
                  {result.apk_size_bytes !== null && result.apk_size_bytes !== undefined && (
                    <span className="text-[var(--text-muted)]">
                      ({formatBytes(result.apk_size_bytes)})
                    </span>
                  )}
                </div>
              )}
            </div>

            {assets.length === 0 ? (
              <p className="m-0 text-sm text-[var(--text-muted)] text-center py-3">
                No downloadable release assets were detected.
              </p>
            ) : (
              <div className="flex flex-col gap-2">
                <p className="m-0 text-xs text-[var(--text-muted)]">
                  Assets computed with <strong>Compute SHA-256 (TOFU)</strong> use Trust-On-First-Use hashing by the server — verify hashes independently when possible.
                  {result.suggested_type === 'android_app' &&
                    ' For Android releases, check the single APK you want to pre-fill.'}
                </p>
                <div className="table-wrapper" tabIndex={0} role="region" aria-label="Detected release assets">
                  <table className="data-table text-xs">
                    <thead>
                      <tr>
                        {mode === 'item' && <th scope="col">Use</th>}
                        <th scope="col">Asset</th>
                        <th scope="col">Platform</th>
                        {mode === 'item' && <th scope="col">Strategy</th>}
                        <th scope="col">SHA-256</th>
                        {mode === 'companion' && <th scope="col" className="text-end">Action</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {assets.map((asset, index) => {
                        const hashing = hashingUrls.has(asset.url);
                        const hashErr = hashErrors.get(asset.url);
                        const isApk = asset.filename.toLowerCase().endsWith('.apk');
                        return (
                          <tr key={asset.url}>
                            {mode === 'item' && (
                              <td>
                                <input
                                  type="checkbox"
                                  className="matrix-checkbox"
                                  checked={asset.selected}
                                  aria-label={`Include ${asset.filename}`}
                                  onChange={(e) => {
                                    const checked = e.target.checked;
                                    if (isApk && checked && result.suggested_type === 'android_app') {
                                      // Selecting an APK picks it as the primary Android package.
                                      setAssets((prev) =>
                                        prev.map((a, i) =>
                                          a.filename.toLowerCase().endsWith('.apk')
                                            ? { ...a, selected: i === index }
                                            : a,
                                        ),
                                      );
                                    } else {
                                      updateAsset(index, { selected: checked });
                                    }
                                  }}
                                />
                              </td>
                            )}
                            <td className="min-w-[160px] max-w-[220px]">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span
                                  className="font-mono font-medium text-[var(--text-primary)] truncate"
                                  title={asset.filename}
                                >
                                  {asset.filename}
                                </span>
                                {isApk && (
                                  <span className="badge badge-info text-[10px] shrink-0">APK</span>
                                )}
                              </div>
                              <div className="text-[var(--text-muted)]">
                                {formatBytes(asset.size_bytes)}
                              </div>
                            </td>
                            <td className="whitespace-nowrap">
                              <select
                                className="select text-xs min-block-size-[32px] py-1 px-2"
                                aria-label={`Platform for ${asset.filename}`}
                                value={asset.platform}
                                onChange={(e) =>
                                  updateAsset(index, {
                                    platform: e.target.value as Platform | '',
                                    selected: Boolean(e.target.value),
                                  })
                                }
                              >
                                <option value="">{isApk ? 'Android (APK)' : 'Unassigned'}</option>
                                {PLATFORMS.map((p) => (
                                  <option key={p} value={p}>
                                    {PLATFORM_LABELS[p]}
                                  </option>
                                ))}
                              </select>
                            </td>
                            {mode === 'item' && (
                              <td className="whitespace-nowrap">
                                <select
                                  className="select text-xs min-block-size-[32px] py-1 px-2"
                                  aria-label={`Strategy for ${asset.filename}`}
                                  value={asset.strategy}
                                  onChange={(e) =>
                                    updateAsset(index, {
                                      strategy: e.target.value as InstallStrategy | '',
                                    })
                                  }
                                >
                                  <option value="">{isApk ? 'APK download' : 'Auto / none'}</option>
                                  {INSTALL_STRATEGIES.map((s) => (
                                    <option key={s} value={s}>
                                      {STRATEGY_LABELS[s]}
                                    </option>
                                  ))}
                                </select>
                              </td>
                            )}
                            <td className="min-w-[170px]">
                              {asset.sha256 ? (
                                <div className="flex flex-col items-start gap-1">
                                  <code className="text-[11px] text-[var(--text-primary)]" title={asset.sha256}>
                                    {shortenMiddle(asset.sha256, 10, 6)}
                                  </code>
                                  {asset.sha256_source === 'checksums_file' ? (
                                    <span className="badge badge-success text-[10px]">
                                      <CheckIcon className="w-3 h-3" />
                                      from SHA256SUMS
                                    </span>
                                  ) : asset.sha256_source === 'github_digest' ? (
                                    <span className="badge badge-success text-[10px]">
                                      <CheckIcon className="w-3 h-3" />
                                      from GitHub digest
                                    </span>
                                  ) : (
                                    <span
                                      className="badge badge-warning text-[10px]"
                                      title="Computed server-side (Trust On First Use)"
                                    >
                                      <AlertTriangleIcon className="w-3 h-3" />
                                      TOFU (server)
                                    </span>
                                  )}
                                </div>
                              ) : (
                                <div className="flex flex-col items-start gap-1">
                                  <span className="badge text-[10px]">missing</span>
                                  <button
                                    type="button"
                                    className="btn btn-secondary btn-sm text-[11px] px-2 py-0.5 min-block-size-[26px]"
                                    disabled={hashing}
                                    onClick={() => void handleComputeSha(asset)}
                                  >
                                    {hashing ? 'Hashing…' : 'Compute SHA-256 (TOFU)'}
                                  </button>
                                  {hashErr && (
                                    <span className="text-[11px] text-[var(--danger)]">{hashErr}</span>
                                  )}
                                </div>
                              )}
                            </td>
                            {mode === 'companion' && (
                              <td className="whitespace-nowrap text-end">
                                <button
                                  type="button"
                                  className="btn btn-primary btn-sm text-xs"
                                  disabled={!asset.platform}
                                  onClick={() => {
                                    onApplyCompanion?.(
                                      asset,
                                      result.suggested_version,
                                      result.suggested_description,
                                    );
                                    onClose();
                                  }}
                                >
                                  Apply to form
                                </button>
                              </td>
                            )}
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="dialog-footer">
        <button type="button" className="btn btn-secondary" onClick={onClose}>
          Close
        </button>
        {mode === 'item' && result && (
          <button type="button" className="btn btn-primary" onClick={handleApplyAll}>
            Apply to form
          </button>
        )}
      </div>
    </ModalDialog>
  );
}
