import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  MAX_ARTIFACT_SIZE_BYTES,
  PLATFORMS,
  isAllowedDownloadUrl,
  isValidSemver,
  isValidSha256,
  type CompanionRelease,
  type CompanionReleaseInput,
  type Platform,
} from '@extmanager/shared';
import { api, formatApiError } from '../api';
import { ConfirmDialog, ModalDialog } from '../components/Dialog';
import { Field } from '../components/Field';
import {
  GitHubImporterDialog,
  type ImportedAssetDraft,
} from '../components/GitHubImporterDialog';
import {
  AlertTriangleIcon,
  EditIcon,
  ExternalLinkIcon,
  ImportIcon,
  LaptopIcon,
  RefreshIcon,
  TrashIcon,
} from '../components/Icons';
import { useToast } from '../components/Toast';
import {
  PLATFORM_LABELS,
  formatBytes,
  formatDownloadHostsHint,
  formatIsoUtc,
  formatTimestamp,
  safeHttpsUrl,
  shortenMiddle,
} from '../utils';

interface CompanionReleasesTabProps {
  allowedGithubOwners: string[];
  r2PublicHost: string | null;
}

interface ReleaseDraft {
  platform: Platform;
  version: string;
  url: string;
  sha256: string;
  size_bytes: string;
  release_notes: string;
}

export function CompanionReleasesTab({
  allowedGithubOwners,
  r2PublicHost,
}: CompanionReleasesTabProps) {
  const toast = useToast();
  const [releases, setReleases] = useState<CompanionRelease[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [editing, setEditing] = useState<ReleaseDraft | null>(null);
  const [formErrors, setFormErrors] = useState<Partial<Record<string, string>>>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const [importerOpen, setImporterOpen] = useState(false);
  const [deletingPlatform, setDeletingPlatform] = useState<Platform | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setLoadError(null);
    try {
      const data = await api.listCompanionReleases(signal);
      setReleases(data);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setLoadError(formatApiError(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const openEdit = (platform: Platform) => {
    const existing = releases.find((r) => r.platform === platform);
    setEditing({
      platform,
      version: existing?.version ?? '',
      url: existing?.url ?? '',
      sha256: existing?.sha256 ?? '',
      size_bytes:
        existing?.size_bytes !== null && existing?.size_bytes !== undefined
          ? String(existing.size_bytes)
          : '',
      release_notes: existing?.release_notes ?? '',
    });
    setFormErrors({});
    setServerError(null);
  };

  const handleApplyImport = (
    asset: ImportedAssetDraft,
    version: string,
    releaseNotes: string,
  ) => {
    if (!asset.platform) return;
    setEditing({
      platform: asset.platform,
      version,
      url: asset.url,
      sha256: asset.sha256 ?? '',
      size_bytes: String(asset.size_bytes || ''),
      release_notes: releaseNotes,
    });
    setFormErrors({});
    setServerError(null);
    toast.info(`Pre-filled ${PLATFORM_LABELS[asset.platform]} release from GitHub. Review and save.`);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    setServerError(null);
    const errs: Partial<Record<string, string>> = {};
    if (!isValidSemver(editing.version.trim())) {
      errs.version = 'Enter a semantic version (e.g. 2.0.0).';
    }
    if (
      !isAllowedDownloadUrl(editing.url.trim(), {
        allowedGithubOwners,
        r2PublicHost,
        allowCwsUpdateUrl: false,
      })
    ) {
      errs.url = `Must use HTTPS on an allowed host (${formatDownloadHostsHint(allowedGithubOwners, r2PublicHost, false)}).`;
    }
    if (!isValidSha256(editing.sha256.trim().toLowerCase())) {
      errs.sha256 = 'Enter a 64-character lowercase hex SHA-256 checksum.';
    }
    if (editing.size_bytes.trim() !== '') {
      const n = Number(editing.size_bytes.trim());
      if (!Number.isInteger(n) || n <= 0 || n > MAX_ARTIFACT_SIZE_BYTES) {
        errs.size_bytes = 'Enter a positive integer size in bytes (max 2 GiB).';
      }
    }
    setFormErrors(errs);
    if (Object.keys(errs).length > 0) return;

    const payload: CompanionReleaseInput = {
      version: editing.version.trim(),
      url: editing.url.trim(),
      sha256: editing.sha256.trim().toLowerCase(),
      size_bytes: editing.size_bytes.trim() === '' ? null : Number(editing.size_bytes.trim()),
      release_notes: editing.release_notes.trim(),
    };

    setSaving(true);
    try {
      const saved = await api.upsertCompanionRelease(editing.platform, payload);
      setReleases((prev) => [
        ...prev.filter((r) => r.platform !== saved.platform),
        saved,
      ]);
      toast.success(`Published Companion v${saved.version} for ${PLATFORM_LABELS[saved.platform]}.`);
      setEditing(null);
    } catch (err) {
      setServerError(formatApiError(err));
    } finally {
      setSaving(false);
    }
  };

  const confirmDelete = async () => {
    if (!deletingPlatform) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await api.deleteCompanionRelease(deletingPlatform);
      setReleases((prev) => prev.filter((r) => r.platform !== deletingPlatform));
      toast.success(`Removed Companion release for ${PLATFORM_LABELS[deletingPlatform]}.`);
      setDeletingPlatform(null);
    } catch (err) {
      setDeleteError(formatApiError(err));
    } finally {
      setDeleteBusy(false);
    }
  };

  return (
    <section aria-labelledby="companion-heading" className="flex flex-col gap-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 id="companion-heading" className="m-0 text-xl font-semibold tracking-tight text-[var(--text-primary)]">
            Companion Releases
          </h2>
          <p className="mt-1 mb-0 text-sm text-[var(--text-muted)]">
            Publish verified Companion App builds per OS/architecture. Publishing requires recent Google re-authentication.
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <button type="button" className="btn btn-secondary" onClick={() => setImporterOpen(true)}>
            <ImportIcon className="w-4 h-4" />
            <span>Import from GitHub</span>
          </button>
          <button type="button" className="btn btn-secondary" onClick={() => void load()} disabled={loading}>
            <RefreshIcon className="w-4 h-4" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {loadError && (
        <div className="alert alert-danger" role="alert">
          <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="flex-1">{loadError}</div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
            Retry
          </button>
        </div>
      )}

      {loading && releases.length === 0 ? (
        <div className="panel p-12 flex flex-col items-center justify-center gap-3 text-[var(--text-muted)]">
          <span className="spinner spinner-lg" aria-hidden="true" />
          <p className="m-0 text-sm">Loading companion releases…</p>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {PLATFORMS.map((platform) => {
            const rel = releases.find((r) => r.platform === platform);
            const safeUrl = safeHttpsUrl(rel?.url);
            return (
              <article key={platform} className="panel p-5 flex flex-col gap-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <span className="w-9 h-9 rounded-lg bg-[var(--brand-soft)] text-[var(--brand)] border border-[var(--brand-border)] flex items-center justify-center shrink-0">
                      <LaptopIcon className="w-4 h-4" />
                    </span>
                    <div>
                      <h3 className="m-0 text-sm font-semibold text-[var(--text-primary)]">
                        {PLATFORM_LABELS[platform]}
                      </h3>
                      <code className="text-xs text-[var(--text-muted)]">{platform}</code>
                    </div>
                  </div>
                  {rel ? (
                    <code className="badge badge-success font-mono">v{rel.version}</code>
                  ) : (
                    <span className="badge">Not published</span>
                  )}
                </div>

                {rel ? (
                  <div className="surface-subtle p-3 flex flex-col gap-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[var(--text-muted)] font-semibold">Download</span>
                      {safeUrl ? (
                        <a
                          href={safeUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-[var(--brand)] font-mono hover:underline max-w-[220px]"
                          title={safeUrl}
                        >
                          <span className="truncate">{new URL(safeUrl).pathname.split('/').pop()}</span>
                          <ExternalLinkIcon className="w-3 h-3 shrink-0" />
                        </a>
                      ) : (
                        <span className="badge badge-danger">Invalid URL</span>
                      )}
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[var(--text-muted)] font-semibold">SHA-256</span>
                      <code className="font-mono text-[var(--text-primary)]" title={rel.sha256}>
                        {shortenMiddle(rel.sha256, 12, 8)}
                      </code>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[var(--text-muted)] font-semibold">Size</span>
                      <span>{formatBytes(rel.size_bytes)}</span>
                    </div>
                    {rel.release_notes && (
                      <p className="m-0 pt-1.5 border-t border-[var(--border)] text-[var(--text-secondary)] whitespace-pre-wrap line-clamp-3">
                        {rel.release_notes}
                      </p>
                    )}
                    <div className="pt-1.5 border-t border-[var(--border)] text-[var(--text-muted)] flex flex-wrap justify-between gap-1">
                      <span>By {rel.updated_by}</span>
                      <time dateTime={formatIsoUtc(rel.updated_at)} title={formatIsoUtc(rel.updated_at)}>
                        {formatTimestamp(rel.updated_at)}
                      </time>
                    </div>
                  </div>
                ) : (
                  <p className="m-0 text-sm text-[var(--text-muted)] py-3">
                    No release published for this platform yet.
                  </p>
                )}

                <div className="flex items-center justify-end gap-2 mt-auto pt-1">
                  {rel && (
                    <button
                      type="button"
                      className="btn btn-danger-outline btn-sm"
                      onClick={() => {
                        setDeleteError(null);
                        setDeletingPlatform(platform);
                      }}
                    >
                      <TrashIcon className="w-3.5 h-3.5" />
                      <span>Delete</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => openEdit(platform)}
                  >
                    <EditIcon className="w-3.5 h-3.5" />
                    <span>{rel ? 'Update release' : 'Publish release'}</span>
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}

      <ModalDialog
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={
          editing ? `Publish Companion — ${PLATFORM_LABELS[editing.platform]}` : 'Publish Companion'
        }
        subtitle="Changes require recent Google re-authentication (step-up auth)."
        wide
      >
        {editing && (
          <form onSubmit={handleSubmit} noValidate>
            <div className="dialog-body">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <Field label="Version" hint="Semver (e.g. 2.1.0)" error={formErrors.version} required>
                  {(props) => (
                    <input
                      {...props}
                      type="text"
                      className="input font-mono text-sm"
                      value={editing.version}
                      onChange={(e) => setEditing({ ...editing, version: e.target.value })}
                      disabled={saving}
                      autoFocus
                      autoComplete="off"
                      spellCheck={false}
                    />
                  )}
                </Field>
                <Field label="Size (bytes)" hint="Optional, max 2 GiB." error={formErrors.size_bytes}>
                  {(props) => (
                    <input
                      {...props}
                      type="text"
                      inputMode="numeric"
                      className="input font-mono text-sm"
                      value={editing.size_bytes}
                      onChange={(e) => setEditing({ ...editing, size_bytes: e.target.value })}
                      disabled={saving}
                      autoComplete="off"
                    />
                  )}
                </Field>
              </div>

              <Field
                label="Download URL"
                hint={`Allowed HTTPS hosts: ${formatDownloadHostsHint(allowedGithubOwners, r2PublicHost, false)}.`}
                error={formErrors.url}
                required
              >
                {(props) => (
                  <input
                    {...props}
                    type="url"
                    className="input font-mono text-sm"
                    value={editing.url}
                    onChange={(e) => setEditing({ ...editing, url: e.target.value })}
                    disabled={saving}
                    autoComplete="off"
                    spellCheck={false}
                  />
                )}
              </Field>

              <Field
                label="SHA-256 checksum"
                hint="64 lowercase hex characters."
                error={formErrors.sha256}
                required
              >
                {(props) => (
                  <input
                    {...props}
                    type="text"
                    className="input font-mono text-sm"
                    value={editing.sha256}
                    onChange={(e) =>
                      setEditing({ ...editing, sha256: e.target.value.toLowerCase() })
                    }
                    disabled={saving}
                    autoComplete="off"
                    spellCheck={false}
                    maxLength={64}
                  />
                )}
              </Field>

              <Field label="Release notes" hint="Shown in the Team Catalog download bar.">
                {(props) => (
                  <textarea
                    {...props}
                    className="textarea"
                    value={editing.release_notes}
                    onChange={(e) => setEditing({ ...editing, release_notes: e.target.value })}
                    disabled={saving}
                    rows={3}
                    maxLength={2000}
                  />
                )}
              </Field>

              {serverError && (
                <div className="alert alert-danger" role="alert">
                  <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{serverError}</span>
                </div>
              )}
            </div>

            <div className="dialog-footer">
              <button type="button" className="btn btn-secondary" onClick={() => setEditing(null)} disabled={saving}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={saving}>
                {saving ? 'Publishing…' : 'Save release'}
              </button>
            </div>
          </form>
        )}
      </ModalDialog>

      <GitHubImporterDialog
        open={importerOpen}
        mode="companion"
        onClose={() => setImporterOpen(false)}
        onApplyCompanion={handleApplyImport}
      />

      <ConfirmDialog
        open={deletingPlatform !== null}
        onClose={() => {
          setDeletingPlatform(null);
          setDeleteError(null);
        }}
        onConfirm={() => void confirmDelete()}
        title={
          deletingPlatform
            ? `Delete ${PLATFORM_LABELS[deletingPlatform]} release?`
            : 'Delete release'
        }
        confirmLabel="Delete release"
        danger
        busy={deleteBusy}
        error={deleteError}
      >
        <p className="m-0 text-sm text-[var(--text-secondary)]">
          Remove the published Companion release for{' '}
          <strong className="text-[var(--text-primary)]">
            {deletingPlatform ? PLATFORM_LABELS[deletingPlatform] : ''}
          </strong>
          ? Users on that platform will no longer see a download banner.
        </p>
      </ConfirmDialog>
    </section>
  );
}
