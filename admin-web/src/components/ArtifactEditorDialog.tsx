import { useEffect, useState, type FormEvent } from 'react';
import {
  ARCHIVE_FORMATS,
  INSTALL_STRATEGIES,
  MAX_ARTIFACT_SIZE_BYTES,
  MAX_LAUNCH_ARGS,
  PLATFORMS,
  PM_VERSION_RE,
  isAllowedDownloadUrl,
  isPlatformWindows,
  isSafeCliShimName,
  isSafeFilename,
  isSafeLaunchArg,
  isSafeRelativePath,
  isValidDebPackageName,
  isValidPackageId,
  isValidSemver,
  isValidSha256,
  type ArchiveFormat,
  type CatalogItem,
  type InstallStrategy,
  type InstallerKind,
  type ItemArtifact,
  type ItemArtifactInput,
  type PackageManagerKind,
  type Platform,
} from '@extmanager/shared';
import { api, formatApiError } from '../api';
import { ConfirmDialog, ModalDialog } from './Dialog';
import { Field } from './Field';
import { AlertTriangleIcon, LockIcon, PlusIcon, TrashIcon, XIcon } from './Icons';
import { useToast } from './Toast';
import {
  PLATFORM_LABELS,
  STRATEGY_LABELS,
  formatDownloadHostsHint,
} from '../utils';

interface ArtifactEditorDialogProps {
  open: boolean;
  item: CatalogItem | null;
  allowedGithubOwners: string[];
  r2PublicHost: string | null;
  onClose: () => void;
  onItemUpdated: (item: CatalogItem) => void;
}

interface DraftState {
  strategy: InstallStrategy;
  version: string;
  url: string;
  sha256: string;
  size_bytes: string;
  filename: string;
  archive_format: ArchiveFormat;
  entrypoint: string;
  launch_args: string[];
  installer_kind: InstallerKind;
  deb_package: string;
  pm_kind: PackageManagerKind;
  pm_package_id: string;
  pm_version: string;
  create_shortcut: boolean;
  cli_shim_name: string;
}

function defaultInstallerKind(platform: Platform): InstallerKind {
  return isPlatformWindows(platform) ? 'msi' : 'deb';
}

function defaultPmKind(platform: Platform): PackageManagerKind {
  return isPlatformWindows(platform) ? 'winget' : 'flatpak';
}

function defaultArchiveFormat(platform: Platform): ArchiveFormat {
  return isPlatformWindows(platform) ? 'zip' : 'tar.gz';
}

function draftFromArtifact(
  platform: Platform,
  artifact: ItemArtifact | undefined,
  itemVersion: string,
): DraftState {
  const isWin = isPlatformWindows(platform);
  const instKind =
    artifact?.installer_kind &&
    (isWin
      ? artifact.installer_kind === 'msi' || artifact.installer_kind === 'exe'
      : artifact.installer_kind === 'deb')
      ? artifact.installer_kind
      : defaultInstallerKind(platform);
  const pmKind =
    artifact?.pm_kind &&
    (isWin
      ? artifact.pm_kind === 'winget'
      : artifact.pm_kind === 'flatpak' || artifact.pm_kind === 'apt')
      ? artifact.pm_kind
      : defaultPmKind(platform);

  return {
    strategy: artifact?.strategy ?? 'portable_archive',
    version: artifact?.version || itemVersion || '',
    url: artifact?.url ?? '',
    sha256: artifact?.sha256 ?? '',
    size_bytes: artifact?.size_bytes !== null && artifact?.size_bytes !== undefined ? String(artifact.size_bytes) : '',
    filename: artifact?.filename ?? '',
    archive_format: artifact?.archive_format ?? defaultArchiveFormat(platform),
    entrypoint: artifact?.entrypoint ?? '',
    launch_args: artifact?.launch_args ? [...artifact.launch_args] : [],
    installer_kind: instKind,
    deb_package: artifact?.deb_package ?? '',
    pm_kind: pmKind,
    pm_package_id: artifact?.pm_package_id ?? '',
    pm_version: artifact?.pm_version ?? '',
    create_shortcut: artifact?.create_shortcut ?? false,
    cli_shim_name: artifact?.cli_shim_name ?? '',
  };
}

type FieldErrors = Partial<Record<string, string>>;

function validateDraft(
  platform: Platform,
  draft: DraftState,
  allowedGithubOwners: string[],
  r2PublicHost: string | null,
): FieldErrors {
  const errs: FieldErrors = {};
  if (!isValidSemver(draft.version.trim())) {
    errs.version = 'Enter a semantic version (e.g. 1.2.3 or 1.2.3-beta.1).';
  }

  if (draft.strategy !== 'package_manager') {
    const url = draft.url.trim();
    if (
      !isAllowedDownloadUrl(url, {
        allowedGithubOwners,
        r2PublicHost,
        allowCwsUpdateUrl: false,
      })
    ) {
      errs.url = `Must be an HTTPS URL on an allowed host (${formatDownloadHostsHint(allowedGithubOwners, r2PublicHost, false)}).`;
    }
    const sha = draft.sha256.trim().toLowerCase();
    if (!isValidSha256(sha)) {
      errs.sha256 = 'Enter a 64-character lowercase hex SHA-256 checksum.';
    }
    const filename = draft.filename.trim();
    if (!isSafeFilename(filename)) {
      errs.filename = 'Enter a safe filename (no slashes, colons, semicolons, or control chars).';
    }
    if (draft.size_bytes.trim() !== '') {
      const parsed = Number(draft.size_bytes.trim());
      if (!Number.isInteger(parsed) || parsed <= 0 || parsed > MAX_ARTIFACT_SIZE_BYTES) {
        errs.size_bytes = `Enter a positive integer up to ${MAX_ARTIFACT_SIZE_BYTES.toLocaleString()} bytes (2 GiB).`;
      }
    }
  }

  if (draft.strategy === 'portable_archive') {
    if (!isSafeRelativePath(draft.entrypoint.trim())) {
      errs.entrypoint = 'Enter a relative entrypoint path (no leading/trailing slash, no "..", no "\\", no ":").';
    }
  }

  if (draft.strategy === 'single_binary' && draft.entrypoint.trim() !== '') {
    if (!isSafeRelativePath(draft.entrypoint.trim())) {
      errs.entrypoint = 'Enter a valid relative path with no "..", leading slash, or backslashes.';
    }
  }

  if (draft.strategy === 'portable_archive' || draft.strategy === 'single_binary') {
    if (draft.cli_shim_name.trim() !== '' && !isSafeCliShimName(draft.cli_shim_name.trim())) {
      errs.cli_shim_name = 'Use lowercase letters, numbers, dot, underscore, or hyphen (1–63 chars).';
    }
    if (draft.launch_args.length > MAX_LAUNCH_ARGS) {
      errs.launch_args = `Maximum of ${MAX_LAUNCH_ARGS} launch arguments allowed.`;
    } else if (draft.launch_args.some((arg) => !isSafeLaunchArg(arg))) {
      errs.launch_args = 'Each argument must match ^[A-Za-z0-9_./:=@+-]{1,128}$ and must not contain "..".';
    }
  }

  if (draft.strategy === 'installer') {
    const isWin = isPlatformWindows(platform);
    const validKind = isWin
      ? draft.installer_kind === 'msi' || draft.installer_kind === 'exe'
      : draft.installer_kind === 'deb';
    if (!validKind) {
      errs.installer_kind = isWin
        ? 'Windows installers must be msi or exe.'
        : 'Linux installers must be deb.';
    }
    if (draft.installer_kind === 'deb' && !isValidDebPackageName(draft.deb_package.trim())) {
      errs.deb_package = 'Enter a valid Debian package name (lowercase, digits, +, ., -).';
    }
  }

  if (draft.strategy === 'package_manager') {
    const isWin = isPlatformWindows(platform);
    const validPm = isWin
      ? draft.pm_kind === 'winget'
      : draft.pm_kind === 'flatpak' || draft.pm_kind === 'apt';
    if (!validPm) {
      errs.pm_kind = isWin
        ? 'Windows package manager must be winget.'
        : 'Linux package manager must be flatpak or apt.';
    }
    if (!isValidPackageId(draft.pm_kind, draft.pm_package_id.trim())) {
      errs.pm_package_id =
        draft.pm_kind === 'winget'
          ? 'Enter a valid winget ID (must contain a dot, e.g. Publisher.App).'
          : draft.pm_kind === 'flatpak'
            ? 'Enter a valid Flatpak reverse-DNS ID (e.g. org.example.App).'
            : 'Enter a valid apt package name.';
    }
    if (draft.pm_version.trim() !== '' && !PM_VERSION_RE.test(draft.pm_version.trim())) {
      errs.pm_version = 'Invalid package manager version string.';
    }
  }

  return errs;
}

export function ArtifactEditorDialog({
  open,
  item,
  allowedGithubOwners,
  r2PublicHost,
  onClose,
  onItemUpdated,
}: ArtifactEditorDialogProps) {
  const toast = useToast();
  const [platform, setPlatform] = useState<Platform>('win-x64');
  const [draft, setDraft] = useState<DraftState>(() => draftFromArtifact('win-x64', undefined, ''));
  const [argInput, setArgInput] = useState('');
  const [argError, setArgError] = useState<string | null>(null);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);

  const currentArtifact = item?.artifacts.find((a) => a.platform === platform);
  const isWin = isPlatformWindows(platform);

  useEffect(() => {
    if (!open || !item) return;
    const existing = item.artifacts.find((a) => a.platform === platform);
    setDraft(draftFromArtifact(platform, existing, item.version));
    setArgInput('');
    setArgError(null);
    setErrors({});
    setServerError(null);
  }, [open, item, platform]);

  const addLaunchArg = () => {
    const val = argInput.trim();
    if (!val) return;
    if (draft.launch_args.length >= MAX_LAUNCH_ARGS) {
      setArgError(`At most ${MAX_LAUNCH_ARGS} launch arguments allowed.`);
      return;
    }
    if (!isSafeLaunchArg(val)) {
      setArgError('Allowed chars: A–Z, a–z, 0–9, _ . / : = @ + - (no "..").');
      return;
    }
    setArgError(null);
    setDraft((prev) => ({ ...prev, launch_args: [...prev.launch_args, val] }));
    setArgInput('');
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!item) return;
    setServerError(null);
    const errs = validateDraft(platform, draft, allowedGithubOwners, r2PublicHost);
    setErrors(errs);
    if (Object.keys(errs).length > 0) return;

    const isPm = draft.strategy === 'package_manager';
    const isArchive = draft.strategy === 'portable_archive';
    const isBinary = draft.strategy === 'single_binary';
    const isInstaller = draft.strategy === 'installer';

    const payload: ItemArtifactInput = {
      platform,
      strategy: draft.strategy,
      version: draft.version.trim(),
      url: isPm ? null : draft.url.trim(),
      sha256: isPm ? null : draft.sha256.trim().toLowerCase(),
      size_bytes: isPm || draft.size_bytes.trim() === '' ? null : Number(draft.size_bytes.trim()),
      filename: isPm ? null : draft.filename.trim(),
      archive_format: isArchive ? draft.archive_format : null,
      entrypoint:
        isArchive || (isBinary && draft.entrypoint.trim() !== '') ? draft.entrypoint.trim() : null,
      launch_args: isArchive || isBinary ? draft.launch_args : [],
      installer_kind: isInstaller ? draft.installer_kind : null,
      deb_package: isInstaller && draft.installer_kind === 'deb' ? draft.deb_package.trim() : null,
      pm_kind: isPm ? draft.pm_kind : null,
      pm_package_id: isPm ? draft.pm_package_id.trim() : null,
      pm_version: isPm && draft.pm_version.trim() !== '' ? draft.pm_version.trim() : null,
      create_shortcut: isArchive || isBinary ? draft.create_shortcut : false,
      cli_shim_name:
        (isArchive || isBinary) && draft.cli_shim_name.trim() !== ''
          ? draft.cli_shim_name.trim()
          : null,
    };

    setSaving(true);
    try {
      const saved = await api.upsertArtifact(item.id, payload);
      const nextArtifacts = [
        ...item.artifacts.filter((a) => a.platform !== platform),
        saved,
      ];
      onItemUpdated({ ...item, artifacts: nextArtifacts });
      toast.success(`Saved ${PLATFORM_LABELS[platform]} artifact for ${item.name}.`);
    } catch (err) {
      setServerError(formatApiError(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!item || !currentArtifact) return;
    setDeleting(true);
    setServerError(null);
    try {
      await api.deleteArtifact(item.id, platform);
      const nextArtifacts = item.artifacts.filter((a) => a.platform !== platform);
      onItemUpdated({ ...item, artifacts: nextArtifacts });
      setConfirmDeleteOpen(false);
      toast.success(`Removed ${PLATFORM_LABELS[platform]} artifact from ${item.name}.`);
    } catch (err) {
      setServerError(formatApiError(err));
      setConfirmDeleteOpen(false);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <>
      <ModalDialog
        open={open && item !== null}
        onClose={onClose}
        title={item ? `Artifacts: ${item.name}` : 'Artifacts'}
        subtitle="Configure per-platform verified downloads or package-manager installs. Saving requires recent Google re-authentication."
        wide
      >
        <div className="dialog-body">
          <div className="alert alert-info">
            <LockIcon className="w-4 h-4 shrink-0 mt-0.5" />
            <span>
              Zero arbitrary shell commands are permitted. All descriptors are Ed25519-signed by the server when issuing install tickets.
            </span>
          </div>

          <div role="tablist" aria-label="Target platforms" className="tablist-scroller border-b border-[var(--border)]">
            {PLATFORMS.map((p) => {
              const hasArtifact = Boolean(item?.artifacts.some((a) => a.platform === p));
              const selected = platform === p;
              return (
                <button
                  key={p}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  className="tab-btn text-xs"
                  onClick={() => setPlatform(p)}
                >
                  <span>{p}</span>
                  {hasArtifact && (
                    <span className="badge badge-success text-[10px] py-0 px-1.5">set</span>
                  )}
                </button>
              );
            })}
          </div>

          <form onSubmit={handleSubmit} noValidate className="flex flex-col gap-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <Field label="Install strategy" required>
                {(props) => (
                  <select
                    {...props}
                    name="strategy"
                    className="select"
                    value={draft.strategy}
                    onChange={(e) => {
                      const nextStrategy = e.target.value as InstallStrategy;
                      setDraft((prev) => ({
                        ...prev,
                        strategy: nextStrategy,
                        installer_kind: defaultInstallerKind(platform),
                        pm_kind: defaultPmKind(platform),
                        archive_format: defaultArchiveFormat(platform),
                      }));
                      setErrors({});
                    }}
                    disabled={saving}
                  >
                    {INSTALL_STRATEGIES.map((s) => (
                      <option key={s} value={s}>
                        {STRATEGY_LABELS[s]}
                      </option>
                    ))}
                  </select>
                )}
              </Field>

              <Field label="Version" hint="Semantic version (e.g. 1.2.3)" error={errors.version} required>
                {(props) => (
                  <input
                    {...props}
                    name="version"
                    type="text"
                    className="input font-mono text-sm"
                    value={draft.version}
                    onChange={(e) => setDraft((prev) => ({ ...prev, version: e.target.value }))}
                    disabled={saving}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="1.0.0"
                  />
                )}
              </Field>
            </div>

            {draft.strategy !== 'package_manager' && (
              <>
                <Field
                  label="Download URL"
                  hint={`Allowed HTTPS hosts: ${formatDownloadHostsHint(allowedGithubOwners, r2PublicHost, false)}.`}
                  error={errors.url}
                  required
                >
                  {(props) => (
                    <input
                      {...props}
                      name="url"
                      type="url"
                      className="input font-mono text-sm"
                      value={draft.url}
                      onChange={(e) => setDraft((prev) => ({ ...prev, url: e.target.value }))}
                      disabled={saving}
                      autoComplete="off"
                      spellCheck={false}
                      placeholder="https://github.com/org/repo/releases/download/v1.0.0/tool.zip"
                    />
                  )}
                </Field>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                  <div className="sm:col-span-2">
                    <Field label="Filename" hint="Safe basename only (no paths)." error={errors.filename} required>
                      {(props) => (
                        <input
                          {...props}
                          name="filename"
                          type="text"
                          className="input font-mono text-sm"
                          value={draft.filename}
                          onChange={(e) => setDraft((prev) => ({ ...prev, filename: e.target.value }))}
                          disabled={saving}
                          autoComplete="off"
                          spellCheck={false}
                          placeholder={isWin ? 'tool-win-x64.zip' : 'tool-linux-x64.tar.gz'}
                        />
                      )}
                    </Field>
                  </div>
                  <Field label="Size (bytes)" hint="Optional, max 2 GiB." error={errors.size_bytes}>
                    {(props) => (
                      <input
                        {...props}
                        name="size_bytes"
                        type="text"
                        inputMode="numeric"
                        className="input font-mono text-sm"
                        value={draft.size_bytes}
                        onChange={(e) => setDraft((prev) => ({ ...prev, size_bytes: e.target.value }))}
                        disabled={saving}
                        autoComplete="off"
                        placeholder="12345678"
                      />
                    )}
                  </Field>
                </div>

                <Field
                  label="SHA-256 checksum"
                  hint="64 lowercase hex characters verified before extraction or execution."
                  error={errors.sha256}
                  required
                >
                  {(props) => (
                    <input
                      {...props}
                      name="sha256"
                      type="text"
                      className="input font-mono text-sm"
                      value={draft.sha256}
                      onChange={(e) => setDraft((prev) => ({ ...prev, sha256: e.target.value.toLowerCase() }))}
                      disabled={saving}
                      autoComplete="off"
                      spellCheck={false}
                      maxLength={64}
                      placeholder="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    />
                  )}
                </Field>
              </>
            )}

            {draft.strategy === 'portable_archive' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <Field label="Archive format" required>
                  {(props) => (
                    <select
                      {...props}
                      name="archive_format"
                      className="select"
                      value={draft.archive_format}
                      onChange={(e) =>
                        setDraft((prev) => ({ ...prev, archive_format: e.target.value as ArchiveFormat }))
                      }
                      disabled={saving}
                    >
                      {ARCHIVE_FORMATS.map((fmt) => (
                        <option key={fmt} value={fmt}>
                          {fmt}
                        </option>
                      ))}
                    </select>
                  )}
                </Field>
                <Field
                  label="Entrypoint (relative path)"
                  hint={isWin ? 'e.g. bin/mytool.exe' : 'e.g. bin/mytool'}
                  error={errors.entrypoint}
                  required
                >
                  {(props) => (
                    <input
                      {...props}
                      name="entrypoint"
                      type="text"
                      className="input font-mono text-sm"
                      value={draft.entrypoint}
                      onChange={(e) => setDraft((prev) => ({ ...prev, entrypoint: e.target.value }))}
                      disabled={saving}
                      autoComplete="off"
                      spellCheck={false}
                    />
                  )}
                </Field>
              </div>
            )}

            {draft.strategy === 'single_binary' && (
              <Field
                label="Entrypoint (optional relative path)"
                hint="Leave blank to launch the downloaded binary filename directly."
                error={errors.entrypoint}
              >
                {(props) => (
                  <input
                    {...props}
                    name="entrypoint"
                    type="text"
                    className="input font-mono text-sm"
                    value={draft.entrypoint}
                    onChange={(e) => setDraft((prev) => ({ ...prev, entrypoint: e.target.value }))}
                    disabled={saving}
                    autoComplete="off"
                    spellCheck={false}
                  />
                )}
              </Field>
            )}

            {(draft.strategy === 'portable_archive' || draft.strategy === 'single_binary') && (
              <>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-end">
                  <Field
                    label="CLI shim name (optional)"
                    hint={isWin ? 'Creates .cmd shim in managed bin dir.' : 'Creates symlink in ~/.local/bin.'}
                    error={errors.cli_shim_name}
                  >
                    {(props) => (
                      <input
                        {...props}
                        name="cli_shim_name"
                        type="text"
                        className="input font-mono text-sm"
                        value={draft.cli_shim_name}
                        onChange={(e) => setDraft((prev) => ({ ...prev, cli_shim_name: e.target.value }))}
                        disabled={saving}
                        autoComplete="off"
                        spellCheck={false}
                        placeholder="mytool"
                      />
                    )}
                  </Field>
                  <label className="switch-label pb-2">
                    <input
                      type="checkbox"
                      className="switch-input"
                      checked={draft.create_shortcut}
                      onChange={(e) => setDraft((prev) => ({ ...prev, create_shortcut: e.target.checked }))}
                      disabled={saving}
                    />
                    <span className="text-sm font-medium">Create desktop/menu shortcut</span>
                  </label>
                </div>

                <div className="field">
                  <label htmlFor="artifact-launch-arg" className="field-label">
                    Static launch arguments ({draft.launch_args.length}/{MAX_LAUNCH_ARGS})
                  </label>
                  <p className="field-hint">
                    Admin-defined argv entries only (no shell interpolation, no &quot;..&quot;).
                  </p>
                  <div className="flex gap-2">
                    <input
                      id="artifact-launch-arg"
                      type="text"
                      className="input font-mono text-sm flex-1"
                      value={argInput}
                      onChange={(e) => {
                        setArgInput(e.target.value);
                        if (argError) setArgError(null);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          addLaunchArg();
                        }
                      }}
                      disabled={saving}
                      autoComplete="off"
                      spellCheck={false}
                      placeholder="e.g. serve or --port=8080"
                    />
                    <button type="button" className="btn btn-secondary" onClick={addLaunchArg} disabled={saving}>
                      <PlusIcon className="w-4 h-4" />
                      <span>Add</span>
                    </button>
                  </div>
                  {(argError || errors.launch_args) && (
                    <p className="field-error">Error: {argError ?? errors.launch_args}</p>
                  )}
                  {draft.launch_args.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 mt-1">
                      {draft.launch_args.map((arg, idx) => (
                        <span key={`${arg}-${idx}`} className="badge font-mono">
                          <span>{arg}</span>
                          <button
                            type="button"
                            className="bg-transparent border-0 p-0 cursor-pointer text-[var(--text-muted)] hover:text-[var(--danger)] inline-flex"
                            onClick={() =>
                              setDraft((prev) => ({
                                ...prev,
                                launch_args: prev.launch_args.filter((_, i) => i !== idx),
                              }))
                            }
                            aria-label={`Remove argument ${arg}`}
                          >
                            <XIcon className="w-3 h-3" />
                          </button>
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}

            {draft.strategy === 'installer' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <Field label="Installer kind" error={errors.installer_kind} required>
                  {(props) => (
                    <select
                      {...props}
                      name="installer_kind"
                      className="select"
                      value={draft.installer_kind}
                      onChange={(e) =>
                        setDraft((prev) => ({ ...prev, installer_kind: e.target.value as InstallerKind }))
                      }
                      disabled={saving}
                    >
                      {isWin ? (
                        <>
                          <option value="msi">msi (Windows Installer)</option>
                          <option value="exe">exe (Interactive setup)</option>
                        </>
                      ) : (
                        <option value="deb">deb (Debian package)</option>
                      )}
                    </select>
                  )}
                </Field>
                {!isWin && draft.installer_kind === 'deb' && (
                  <Field
                    label="Expected Debian package name"
                    hint="Verified via dpkg-deb before install."
                    error={errors.deb_package}
                    required
                  >
                    {(props) => (
                      <input
                        {...props}
                        name="deb_package"
                        type="text"
                        className="input font-mono text-sm"
                        value={draft.deb_package}
                        onChange={(e) => setDraft((prev) => ({ ...prev, deb_package: e.target.value }))}
                        disabled={saving}
                        autoComplete="off"
                        spellCheck={false}
                        placeholder="my-internal-tool"
                      />
                    )}
                  </Field>
                )}
              </div>
            )}

            {draft.strategy === 'package_manager' && (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <Field label="Package manager" error={errors.pm_kind} required>
                  {(props) => (
                    <select
                      {...props}
                      name="pm_kind"
                      className="select"
                      value={draft.pm_kind}
                      onChange={(e) =>
                        setDraft((prev) => ({ ...prev, pm_kind: e.target.value as PackageManagerKind }))
                      }
                      disabled={saving}
                    >
                      {isWin ? (
                        <option value="winget">winget</option>
                      ) : (
                        <>
                          <option value="flatpak">flatpak</option>
                          <option value="apt">apt</option>
                        </>
                      )}
                    </select>
                  )}
                </Field>
                <Field
                  label="Package ID"
                  hint={
                    draft.pm_kind === 'winget'
                      ? 'e.g. GitHub.cli'
                      : draft.pm_kind === 'flatpak'
                        ? 'e.g. org.example.Tool'
                        : 'e.g. ripgrep'
                  }
                  error={errors.pm_package_id}
                  required
                >
                  {(props) => (
                    <input
                      {...props}
                      name="pm_package_id"
                      type="text"
                      className="input font-mono text-sm"
                      value={draft.pm_package_id}
                      onChange={(e) => setDraft((prev) => ({ ...prev, pm_package_id: e.target.value }))}
                      disabled={saving}
                      autoComplete="off"
                      spellCheck={false}
                    />
                  )}
                </Field>
                <Field label="Pinned version (optional)" error={errors.pm_version}>
                  {(props) => (
                    <input
                      {...props}
                      name="pm_version"
                      type="text"
                      className="input font-mono text-sm"
                      value={draft.pm_version}
                      onChange={(e) => setDraft((prev) => ({ ...prev, pm_version: e.target.value }))}
                      disabled={saving}
                      autoComplete="off"
                      spellCheck={false}
                      placeholder="1.2.3"
                    />
                  )}
                </Field>
              </div>
            )}

            {serverError && (
              <div className="alert alert-danger" role="alert">
                <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{serverError}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-[var(--border)]">
              <div>
                {currentArtifact && (
                  <button
                    type="button"
                    className="btn btn-danger-outline btn-sm"
                    disabled={saving || deleting}
                    onClick={() => setConfirmDeleteOpen(true)}
                  >
                    <TrashIcon className="w-3.5 h-3.5" />
                    <span>Delete {platform}</span>
                  </button>
                )}
              </div>
              <div className="flex items-center gap-2">
                <button type="button" className="btn btn-secondary" onClick={onClose} disabled={saving}>
                  Close
                </button>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  {saving ? 'Saving…' : `Save ${platform}`}
                </button>
              </div>
            </div>
          </form>
        </div>
      </ModalDialog>

      <ConfirmDialog
        open={confirmDeleteOpen}
        onClose={() => setConfirmDeleteOpen(false)}
        onConfirm={() => void handleDelete()}
        title={`Delete ${platform} artifact?`}
        confirmLabel="Delete artifact"
        danger
        busy={deleting}
      >
        <p className="m-0 text-sm text-[var(--text-secondary)]">
          Remove the <strong>{PLATFORM_LABELS[platform]}</strong> artifact from{' '}
          <strong className="text-[var(--text-primary)]">{item?.name}</strong>? Requires recent Google re-authentication.
        </p>
      </ConfirmDialog>
    </>
  );
}
