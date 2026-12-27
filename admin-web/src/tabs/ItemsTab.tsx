import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  ITEM_TYPES,
  MAX_ARTIFACT_SIZE_BYTES,
  isAllowedDownloadUrl,
  isAllowedUpdateUrl,
  isPlatformWindows,
  isValidAndroidPackageName,
  isValidItemId,
  isValidMinAndroidVersion,
  isValidSemver,
  isValidSha256,
  type CatalogItem,
  type CatalogItemInput,
  type CatalogItemType,
  type CatalogItemUpdate,
  type GitHubImportResult,
  type ItemArtifactInput,
  type Platform,
} from '@extmanager/shared';
import { ApiClientError, api, formatApiError } from '../api';
import { ArtifactEditorDialog } from '../components/ArtifactEditorDialog';
import { ModalDialog } from '../components/Dialog';
import { ExtensionIcon } from '../components/ExtensionIcon';
import { Field } from '../components/Field';
import {
  GitHubImporterDialog,
  type ImportedAssetDraft,
} from '../components/GitHubImporterDialog';
import {
  AlertTriangleIcon,
  CheckIcon,
  CopyIcon,
  EditIcon,
  ImportIcon,
  LayersIcon,
  PackageIcon,
  PlusIcon,
  PuzzleIcon,
  RefreshIcon,
  SearchIcon,
  SmartphoneIcon,
  TrashIcon,
} from '../components/Icons';
import { useToast } from '../components/Toast';
import {
  ITEM_TYPE_BADGE_CLASSES,
  ITEM_TYPE_LABELS,
  STRATEGY_LABELS,
  apkFilenameFromUrl,
  formatDownloadHostsHint,
  safeHttpsUrl,
  shortenMiddle,
} from '../utils';

interface ItemsTabProps {
  allowedGithubOwners: string[];
  r2PublicHost: string | null;
}

interface ItemFormState {
  type: CatalogItemType;
  id: string;
  name: string;
  description: string;
  version: string;
  icon_url: string;
  homepage_url: string;
  update_xml_url: string;
  crx_url: string;
  package_name: string;
  apk_url: string;
  apk_sha256: string;
  apk_size_bytes: string;
  apk_filename: string;
  play_store_url: string;
  min_android_version: string;
  is_active: boolean;
  is_public_to_team: boolean;
  allow_downgrade: boolean;
}

type FormErrorKey =
  | 'id'
  | 'name'
  | 'version'
  | 'icon_url'
  | 'homepage_url'
  | 'update_xml_url'
  | 'crx_url'
  | 'package_name'
  | 'apk_url'
  | 'apk_sha256'
  | 'apk_size_bytes'
  | 'apk_filename'
  | 'play_store_url'
  | 'min_android_version';

type FormErrors = Partial<Record<FormErrorKey, string>>;

function validateItemForm(
  form: ItemFormState,
  isEdit: boolean,
  allowedGithubOwners: string[],
  r2PublicHost: string | null,
): FormErrors {
  const errs: FormErrors = {};
  if (!isEdit && !isValidItemId(form.id.trim(), form.type)) {
    errs.id =
      form.type === 'chrome_extension'
        ? 'Enter a 32-character Chrome extension ID using lowercase letters a–p.'
        : 'Use 2–63 lowercase letters, digits, or hyphens (cannot be global, companion, system, or admin).';
  }
  if (form.name.trim().length === 0) {
    errs.name = 'Enter a display name.';
  } else if (form.name.trim().length > 120) {
    errs.name = 'Name must be 120 characters or fewer.';
  }
  if (form.version.trim().length > 0 && !isValidSemver(form.version.trim())) {
    errs.version = 'Enter a valid semantic version (e.g. 1.2.3).';
  }
  if (form.icon_url.trim().length > 0 && !safeHttpsUrl(form.icon_url.trim())) {
    errs.icon_url = 'Enter a valid https:// image URL without credentials.';
  }
  if (form.homepage_url.trim().length > 0 && !safeHttpsUrl(form.homepage_url.trim())) {
    errs.homepage_url = 'Enter a valid https:// URL without credentials.';
  }
  if (form.type === 'chrome_extension') {
    if (!isAllowedUpdateUrl(form.update_xml_url.trim(), allowedGithubOwners, r2PublicHost)) {
      errs.update_xml_url = `URL must use https:// on an allowed host (${formatDownloadHostsHint(allowedGithubOwners, r2PublicHost, true)}).`;
    }
    if (
      form.crx_url.trim().length > 0 &&
      !isAllowedDownloadUrl(form.crx_url.trim(), { allowedGithubOwners, r2PublicHost })
    ) {
      errs.crx_url = `URL must use https:// on an allowed host (${formatDownloadHostsHint(allowedGithubOwners, r2PublicHost)}).`;
    }
  }
  if (form.type === 'android_app') {
    const apkUrl = form.apk_url.trim();
    const playUrl = form.play_store_url.trim();
    if (!apkUrl && !playUrl) {
      errs.apk_url = 'Provide an APK download URL or a Play Store URL.';
    }
    if (
      apkUrl.length > 0 &&
      !isAllowedDownloadUrl(apkUrl, { allowedGithubOwners, r2PublicHost, allowCwsUpdateUrl: false })
    ) {
      errs.apk_url = `URL must use https:// on an allowed host (${formatDownloadHostsHint(allowedGithubOwners, r2PublicHost, false)}).`;
    }
    if (playUrl.length > 0 && !safeHttpsUrl(playUrl)) {
      errs.play_store_url = 'Enter a valid https:// URL without credentials.';
    }
    const pkg = form.package_name.trim();
    if (pkg.length > 0 && !isValidAndroidPackageName(pkg)) {
      errs.package_name = 'Enter a valid Android applicationId (e.g. com.example.app).';
    }
    const sha = form.apk_sha256.trim().toLowerCase();
    if (sha.length > 0 && !isValidSha256(sha)) {
      errs.apk_sha256 = 'Enter a 64-character lowercase hex SHA-256 checksum.';
    }
    const sizeRaw = form.apk_size_bytes.trim();
    if (sizeRaw.length > 0) {
      const parsed = Number(sizeRaw);
      if (!Number.isInteger(parsed) || parsed <= 0 || parsed > MAX_ARTIFACT_SIZE_BYTES) {
        errs.apk_size_bytes = `Enter a positive integer up to ${MAX_ARTIFACT_SIZE_BYTES.toLocaleString()} bytes (2 GiB).`;
      }
    }
    const fname = form.apk_filename.trim();
    if (fname.length > 0 && (fname === '.' || fname === '..' || /[\/\\:;\u0000-\u001f\u007f-\u009f]/.test(fname))) {
      errs.apk_filename = 'Enter a safe filename without slashes, colons, or control characters.';
    }
    const minVer = form.min_android_version.trim();
    if (minVer.length > 0 && !isValidMinAndroidVersion(minVer)) {
      errs.min_android_version = 'Use 1–32 letters, numbers, spaces, dots, +, or -.';
    }
  }
  return errs;
}

function buildStagedArtifacts(
  assets: ImportedAssetDraft[],
  version: string,
): ItemArtifactInput[] {
  const result: ItemArtifactInput[] = [];
  const seen = new Set<Platform>();
  for (const a of assets) {
    if (!a.platform || seen.has(a.platform) || !a.strategy) continue;
    seen.add(a.platform);
    const isWin = isPlatformWindows(a.platform);
    result.push({
      platform: a.platform,
      strategy: a.strategy,
      version: version || '0.1.0',
      url: a.strategy === 'package_manager' ? null : a.url,
      sha256: a.strategy === 'package_manager' ? null : a.sha256,
      size_bytes: a.strategy === 'package_manager' ? null : a.size_bytes,
      filename: a.strategy === 'package_manager' ? null : a.filename,
      archive_format:
        a.strategy === 'portable_archive'
          ? (a.archive_format ?? (isWin ? 'zip' : 'tar.gz'))
          : null,
      entrypoint: null,
      installer_kind:
        a.strategy === 'installer'
          ? (a.installer_kind ?? (isWin ? 'msi' : 'deb'))
          : null,
      deb_package: null,
      pm_kind: null,
      pm_package_id: null,
      pm_version: null,
      create_shortcut: false,
      cli_shim_name: null,
      launch_args: [],
    });
  }
  return result;
}

interface ItemFormDialogProps {
  open: boolean;
  editing: CatalogItem | null;
  allowedGithubOwners: string[];
  r2PublicHost: string | null;
  initialImport?: { result: GitHubImportResult; assets: ImportedAssetDraft[] } | null;
  onClose: () => void;
  onOpenImporter: () => void;
  onSaved: (item: CatalogItem, isEdit: boolean) => void;
}

const EMPTY_FORM_STATE: ItemFormState = {
  type: 'chrome_extension',
  id: '',
  name: '',
  description: '',
  version: '',
  icon_url: '',
  homepage_url: '',
  update_xml_url: '',
  crx_url: '',
  package_name: '',
  apk_url: '',
  apk_sha256: '',
  apk_size_bytes: '',
  apk_filename: '',
  play_store_url: '',
  min_android_version: '',
  is_active: true,
  is_public_to_team: false,
  allow_downgrade: false,
};

function ItemFormDialog({
  open,
  editing,
  allowedGithubOwners,
  r2PublicHost,
  initialImport,
  onClose,
  onOpenImporter,
  onSaved,
}: ItemFormDialogProps) {
  const isEdit = editing !== null;
  const [form, setForm] = useState<ItemFormState>(EMPTY_FORM_STATE);
  const [stagedArtifacts, setStagedArtifacts] = useState<ItemArtifactInput[]>([]);
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const [errors, setErrors] = useState<FormErrors>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);

  useEffect(() => {
    if (!open) return;
    setForm(
      editing
        ? {
            type: editing.type,
            id: editing.id,
            name: editing.name,
            description: editing.description,
            version: editing.version,
            icon_url: editing.icon_url ?? '',
            homepage_url: editing.homepage_url ?? '',
            update_xml_url: editing.update_xml_url ?? '',
            crx_url: editing.crx_url ?? '',
            package_name: editing.package_name ?? '',
            apk_url: editing.apk_url ?? '',
            apk_sha256: editing.apk_sha256 ?? '',
            apk_size_bytes:
              editing.apk_size_bytes !== null && editing.apk_size_bytes !== undefined
                ? String(editing.apk_size_bytes)
                : '',
            apk_filename: editing.apk_filename ?? '',
            play_store_url: editing.play_store_url ?? '',
            min_android_version: editing.min_android_version ?? '',
            is_active: editing.is_active,
            is_public_to_team: editing.is_public_to_team,
            allow_downgrade: editing.allow_downgrade,
          }
        : { ...EMPTY_FORM_STATE },
    );
    setStagedArtifacts([]);
    setTouched({});
    setErrors({});
    setServerError(null);
    setSaving(false);
  }, [open, editing]);

  // Apply pre-filled GitHub release import without auto-saving.
  useEffect(() => {
    if (!open || !initialImport) return;
    const { result, assets } = initialImport;
    const repoName = result.repo.split('/')[1] ?? result.repo;
    const slug = repoName.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
    const selectedApk = assets.find((a) => a.filename.toLowerCase().endsWith('.apk'));
    setForm((prev) => {
      const nextType = isEdit ? prev.type : result.suggested_type;
      const shouldApplyApk = nextType === 'android_app' && Boolean(selectedApk || result.apk_url);
      return {
        ...prev,
        type: nextType,
        id: isEdit
          ? prev.id
          : nextType !== 'chrome_extension' && !prev.id
            ? slug.slice(0, 62)
            : prev.id,
        name: prev.name || result.release_name || repoName,
        version: result.suggested_version || prev.version,
        description: prev.description || result.suggested_description,
        homepage_url: prev.homepage_url || result.release_url,
        ...(nextType === 'chrome_extension'
          ? {
              update_xml_url: result.update_xml_url ?? prev.update_xml_url,
              crx_url: result.crx_url ?? '',
            }
          : {}),
        ...(shouldApplyApk
          ? {
              apk_url: selectedApk?.url ?? result.apk_url ?? prev.apk_url,
              apk_filename: selectedApk?.filename ?? result.apk_filename ?? prev.apk_filename,
              apk_size_bytes:
                selectedApk?.size_bytes !== undefined
                  ? String(selectedApk.size_bytes)
                  : result.apk_size_bytes !== null && result.apk_size_bytes !== undefined
                    ? String(result.apk_size_bytes)
                    : prev.apk_size_bytes,
              apk_sha256: selectedApk?.sha256 ?? result.apk_sha256 ?? prev.apk_sha256,
            }
          : {}),
      };
    });
    if (!isEdit && result.suggested_type === 'utility_app') {
      setStagedArtifacts(buildStagedArtifacts(assets, result.suggested_version));
    }
    setServerError(null);
  }, [open, initialImport, isEdit]);

  const updateField = <K extends keyof ItemFormState>(key: K, value: ItemFormState[K]) => {
    const next = { ...form, [key]: value };
    setForm(next);
    setServerError(null);
    if (key in errors && errors[key as keyof FormErrors]) {
      const nextErrs = validateItemForm(next, isEdit, allowedGithubOwners, r2PublicHost);
      setErrors((prev) => ({ ...prev, [key]: nextErrs[key as keyof FormErrors] }));
    }
    // Clear cross-field apk_url error when play_store_url is entered.
    if (key === 'play_store_url' && errors.apk_url) {
      const nextErrs = validateItemForm(next, isEdit, allowedGithubOwners, r2PublicHost);
      setErrors((prev) => ({ ...prev, apk_url: nextErrs.apk_url }));
    }
  };

  const handleBlur = (key: keyof FormErrors) => {
    let current = form;
    if (key === 'apk_url' && !form.apk_filename.trim()) {
      const derived = apkFilenameFromUrl(form.apk_url);
      if (derived) {
        current = { ...form, apk_filename: derived };
        setForm(current);
      }
    }
    setTouched((prev) => ({ ...prev, [key]: true }));
    const nextErrs = validateItemForm(current, isEdit, allowedGithubOwners, r2PublicHost);
    setErrors((prev) => ({ ...prev, [key]: nextErrs[key] }));
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setServerError(null);
    const nextErrs = validateItemForm(form, isEdit, allowedGithubOwners, r2PublicHost);
    setErrors(nextErrs);
    setTouched({
      id: true,
      name: true,
      version: true,
      icon_url: true,
      homepage_url: true,
      update_xml_url: true,
      crx_url: true,
      package_name: true,
      apk_url: true,
      apk_sha256: true,
      apk_size_bytes: true,
      apk_filename: true,
      play_store_url: true,
      min_android_version: true,
    });

    const firstInvalid = (
      [
        'id',
        'name',
        'version',
        'update_xml_url',
        'crx_url',
        'apk_url',
        'play_store_url',
        'apk_filename',
        'apk_size_bytes',
        'apk_sha256',
        'package_name',
        'min_android_version',
        'icon_url',
        'homepage_url',
      ] as const
    ).find((k) => Boolean(nextErrs[k]));
    if (firstInvalid) {
      const el = formRef.current?.elements.namedItem(firstInvalid);
      if (el instanceof HTMLElement) el.focus();
      return;
    }

    const incompleteStaged = stagedArtifacts.filter(
      (a) => a.strategy !== 'package_manager' && !isValidSha256(a.sha256 ?? ''),
    );

    const androidPayload =
      form.type === 'android_app'
        ? {
            package_name: form.package_name.trim() || null,
            apk_url: form.apk_url.trim() || null,
            apk_sha256: form.apk_sha256.trim().toLowerCase() || null,
            apk_size_bytes: form.apk_size_bytes.trim() ? Number(form.apk_size_bytes.trim()) : null,
            apk_filename:
              form.apk_filename.trim() || apkFilenameFromUrl(form.apk_url.trim()) || null,
            play_store_url: form.play_store_url.trim() || null,
            min_android_version: form.min_android_version.trim() || null,
          }
        : {};

    setSaving(true);
    try {
      if (isEdit && editing) {
        const update: CatalogItemUpdate = {
          name: form.name.trim(),
          description: form.description.trim(),
          version: form.version.trim(),
          icon_url: form.icon_url.trim() || null,
          homepage_url: form.homepage_url.trim() || null,
          ...(editing.type === 'chrome_extension'
            ? {
                update_xml_url: form.update_xml_url.trim(),
                crx_url: form.crx_url.trim() || null,
              }
            : {}),
          ...androidPayload,
          is_active: form.is_active,
          is_public_to_team: form.is_public_to_team,
          allow_downgrade: editing.type === 'android_app' ? false : form.allow_downgrade,
        };
        const updated = await api.updateItem(editing.id, update);
        onSaved(updated, true);
      } else {
        const validStaged =
          form.type === 'utility_app'
            ? stagedArtifacts.filter(
                (a) =>
                  a.strategy === 'package_manager' ||
                  (a.strategy !== 'portable_archive' && isValidSha256(a.sha256 ?? '')),
              )
            : undefined;
        if (incompleteStaged.length > 0 && form.type === 'utility_app') {
          setServerError(
            'One or more imported assets are missing a SHA-256 hash. Remove them from the staged import or compute SHA-256 in the GitHub Importer first, then configure full details (like entrypoints) in the Artifacts Editor.',
          );
          setSaving(false);
          return;
        }
        const input: CatalogItemInput = {
          id: form.id.trim(),
          type: form.type,
          name: form.name.trim(),
          description: form.description.trim(),
          version: form.version.trim(),
          icon_url: form.icon_url.trim() || null,
          homepage_url: form.homepage_url.trim() || null,
          ...(form.type === 'chrome_extension'
            ? {
                update_xml_url: form.update_xml_url.trim(),
                crx_url: form.crx_url.trim() || null,
              }
            : {}),
          ...androidPayload,
          is_active: form.is_active,
          is_public_to_team: form.is_public_to_team,
          allow_downgrade: form.type === 'android_app' ? false : form.allow_downgrade,
          artifacts: validStaged && validStaged.length > 0 ? validStaged : undefined,
        };
        const created = await api.createItem(input);
        onSaved(created, false);
      }
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'CONFLICT') {
        setServerError('A catalog item with this ID already exists.');
      } else {
        setServerError(formatApiError(err));
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title={isEdit ? 'Edit catalog item' : 'Add catalog item'}
      subtitle={
        isEdit
          ? `Updating ${editing?.name ?? ''} (${editing ? ITEM_TYPE_LABELS[editing.type] : ''}).`
          : 'Register a Chrome extension, desktop utility app, or Android app.'
      }
      wide
    >
      <form ref={formRef} onSubmit={handleSubmit} noValidate className="flex flex-col min-h-0">
        <div className="dialog-body">
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <fieldset className="m-0 border-0 p-0">
              <legend className="field-label mb-1.5">Item type</legend>
              <div className="flex flex-wrap gap-3">
                {ITEM_TYPES.map((t) => (
                  <label
                    key={t}
                    className={`inline-flex items-center gap-2 text-sm px-3 py-1.5 rounded-lg border cursor-pointer ${
                      form.type === t
                        ? 'border-[var(--brand)] bg-[var(--brand-soft)] text-[var(--text-primary)] font-medium'
                        : 'border-[var(--border)] text-[var(--text-secondary)]'
                    } ${isEdit ? 'opacity-70 cursor-not-allowed' : ''}`}
                  >
                    <input
                      type="radio"
                      name="type"
                      value={t}
                      checked={form.type === t}
                      disabled={isEdit || saving}
                      onChange={() => {
                        setForm((prev) => ({ ...prev, type: t }));
                        setErrors({});
                        setStagedArtifacts([]);
                      }}
                    />
                    <span>{ITEM_TYPE_LABELS[t]}</span>
                  </label>
                ))}
              </div>
            </fieldset>

            <button
              type="button"
              className="btn btn-secondary btn-sm self-end"
              onClick={onOpenImporter}
              disabled={saving}
            >
              <ImportIcon className="w-4 h-4" />
              <span>Import from GitHub</span>
            </button>
          </div>

          <Field
            label="Item ID"
            hint={
              isEdit
                ? 'IDs and item types are immutable after creation.'
                : form.type === 'chrome_extension'
                  ? '32 lowercase characters from a–p (Chrome extension ID).'
                  : form.type === 'android_app'
                    ? 'Slug: 2–63 lowercase letters, digits, or hyphens (e.g. smart-manga-reader).'
                    : 'Slug: 2–63 lowercase letters, digits, or hyphens (e.g. dev-cli).'
            }
            error={touched.id ? errors.id : undefined}
            required={!isEdit}
          >
            {(props) => (
              <input
                {...props}
                name="id"
                type="text"
                className="input font-mono text-sm"
                value={form.id}
                onChange={(e) => updateField('id', e.target.value)}
                onBlur={() => handleBlur('id')}
                readOnly={isEdit}
                disabled={isEdit || saving}
                required={!isEdit}
                autoFocus={!isEdit}
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                maxLength={63}
                placeholder={
                  form.type === 'chrome_extension'
                    ? 'abcdefghijklmnopabcdefghijklmnop'
                    : form.type === 'android_app'
                      ? 'my-android-app'
                      : 'my-utility-tool'
                }
              />
            )}
          </Field>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="sm:col-span-2">
              <Field label="Name" error={touched.name ? errors.name : undefined} required>
                {(props) => (
                  <input
                    {...props}
                    name="name"
                    type="text"
                    className="input"
                    value={form.name}
                    onChange={(e) => updateField('name', e.target.value)}
                    onBlur={() => handleBlur('name')}
                    disabled={saving}
                    required
                    autoFocus={isEdit}
                    maxLength={120}
                  />
                )}
              </Field>
            </div>
            <Field label="Version" hint="Semver (e.g. 1.2.3)" error={touched.version ? errors.version : undefined}>
              {(props) => (
                <input
                  {...props}
                  name="version"
                  type="text"
                  className="input font-mono text-sm"
                  value={form.version}
                  onChange={(e) => updateField('version', e.target.value)}
                  onBlur={() => handleBlur('version')}
                  disabled={saving}
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  maxLength={64}
                  placeholder="1.0.0"
                />
              )}
            </Field>
          </div>

          <Field label="Description">
            {(props) => (
              <textarea
                {...props}
                name="description"
                className="textarea"
                value={form.description}
                onChange={(e) => updateField('description', e.target.value)}
                disabled={saving}
                maxLength={1000}
                rows={3}
              />
            )}
          </Field>

          {form.type === 'chrome_extension' && (
            <>
              <Field
                label="Update XML URL"
                hint={`Allowed HTTPS hosts: ${formatDownloadHostsHint(allowedGithubOwners, r2PublicHost, true)}. Use clients2.google.com/service/update2/crx for Unlisted CWS extensions on unmanaged Windows.`}
                error={touched.update_xml_url ? errors.update_xml_url : undefined}
                required
              >
                {(props) => (
                  <input
                    {...props}
                    name="update_xml_url"
                    type="url"
                    className="input font-mono text-sm"
                    value={form.update_xml_url}
                    onChange={(e) => updateField('update_xml_url', e.target.value)}
                    onBlur={() => handleBlur('update_xml_url')}
                    disabled={saving}
                    required
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    maxLength={2048}
                    placeholder="https://raw.githubusercontent.com/org/repo/main/update.xml"
                  />
                )}
              </Field>

              <Field
                label="Direct CRX URL (optional)"
                hint={`Optional signed .crx asset URL for 1-click Chrome install (${formatDownloadHostsHint(allowedGithubOwners, r2PublicHost)}).`}
                error={touched.crx_url ? errors.crx_url : undefined}
              >
                {(props) => (
                  <input
                    {...props}
                    name="crx_url"
                    type="url"
                    className="input font-mono text-sm"
                    value={form.crx_url}
                    onChange={(e) => updateField('crx_url', e.target.value)}
                    onBlur={() => handleBlur('crx_url')}
                    disabled={saving}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    maxLength={2048}
                    placeholder="https://github.com/org/repo/releases/download/v1.0.0/extension.crx"
                  />
                )}
              </Field>
            </>
          )}

          {form.type === 'android_app' && (
            <fieldset className="surface-subtle p-3.5 m-0 flex flex-col gap-3">
              <legend className="text-xs font-semibold uppercase tracking-wide text-[var(--text-secondary)] px-1">
                Android package details
              </legend>
              <p className="m-0 text-xs text-[var(--text-muted)]">
                Provide at least an APK download URL or a Google Play / store URL. Android apps appear on the web portal only (not in the Chrome extension).
              </p>

              <Field
                label="APK download URL"
                hint={`Allowed HTTPS hosts: ${formatDownloadHostsHint(allowedGithubOwners, r2PublicHost, false)}.`}
                error={touched.apk_url ? errors.apk_url : undefined}
              >
                {(props) => (
                  <input
                    {...props}
                    name="apk_url"
                    type="url"
                    className="input font-mono text-sm"
                    value={form.apk_url}
                    onChange={(e) => updateField('apk_url', e.target.value)}
                    onBlur={() => handleBlur('apk_url')}
                    disabled={saving}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    maxLength={2048}
                    placeholder="https://github.com/org/repo/releases/download/v1.0.0/app-release.apk"
                  />
                )}
              </Field>

              <Field
                label="Play Store URL (optional)"
                hint="Optional HTTPS Google Play or alternate store listing URL."
                error={touched.play_store_url ? errors.play_store_url : undefined}
              >
                {(props) => (
                  <input
                    {...props}
                    name="play_store_url"
                    type="url"
                    className="input font-mono text-sm"
                    value={form.play_store_url}
                    onChange={(e) => updateField('play_store_url', e.target.value)}
                    onBlur={() => handleBlur('play_store_url')}
                    disabled={saving}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    maxLength={2048}
                    placeholder="https://play.google.com/store/apps/details?id=com.example.app"
                  />
                )}
              </Field>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className="sm:col-span-2">
                  <Field
                    label="APK filename (optional)"
                    hint="Safe basename shown in verification commands."
                    error={touched.apk_filename ? errors.apk_filename : undefined}
                  >
                    {(props) => (
                      <input
                        {...props}
                        name="apk_filename"
                        type="text"
                        className="input font-mono text-sm"
                        value={form.apk_filename}
                        onChange={(e) => updateField('apk_filename', e.target.value)}
                        onBlur={() => handleBlur('apk_filename')}
                        disabled={saving}
                        autoComplete="off"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        maxLength={200}
                        placeholder="app-release.apk"
                      />
                    )}
                  </Field>
                </div>
                <Field
                  label="APK size (bytes)"
                  hint="Optional, max 2 GiB."
                  error={touched.apk_size_bytes ? errors.apk_size_bytes : undefined}
                >
                  {(props) => (
                    <input
                      {...props}
                      name="apk_size_bytes"
                      type="text"
                      inputMode="numeric"
                      className="input font-mono text-sm"
                      value={form.apk_size_bytes}
                      onChange={(e) => updateField('apk_size_bytes', e.target.value)}
                      onBlur={() => handleBlur('apk_size_bytes')}
                      disabled={saving}
                      autoComplete="off"
                      placeholder="12345678"
                    />
                  )}
                </Field>
              </div>

              <Field
                label="APK SHA-256 checksum (optional)"
                hint="64 lowercase hex characters displayed for manual verification."
                error={touched.apk_sha256 ? errors.apk_sha256 : undefined}
              >
                {(props) => (
                  <input
                    {...props}
                    name="apk_sha256"
                    type="text"
                    className="input font-mono text-sm"
                    value={form.apk_sha256}
                    onChange={(e) => updateField('apk_sha256', e.target.value.toLowerCase())}
                    onBlur={() => handleBlur('apk_sha256')}
                    disabled={saving}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    maxLength={64}
                    placeholder="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                  />
                )}
              </Field>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <Field
                  label="Package name (optional)"
                  hint="Android applicationId (e.g. com.example.app)."
                  error={touched.package_name ? errors.package_name : undefined}
                >
                  {(props) => (
                    <input
                      {...props}
                      name="package_name"
                      type="text"
                      className="input font-mono text-sm"
                      value={form.package_name}
                      onChange={(e) => updateField('package_name', e.target.value)}
                      onBlur={() => handleBlur('package_name')}
                      disabled={saving}
                      autoComplete="off"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      maxLength={150}
                      placeholder="com.example.app"
                    />
                  )}
                </Field>
                <Field
                  label="Minimum Android version (optional)"
                  hint="Shown as a badge on the catalog card."
                  error={touched.min_android_version ? errors.min_android_version : undefined}
                >
                  {(props) => (
                    <input
                      {...props}
                      name="min_android_version"
                      type="text"
                      className="input text-sm"
                      value={form.min_android_version}
                      onChange={(e) => updateField('min_android_version', e.target.value)}
                      onBlur={() => handleBlur('min_android_version')}
                      disabled={saving}
                      autoComplete="off"
                      maxLength={32}
                      placeholder="Android 10+"
                    />
                  )}
                </Field>
              </div>
            </fieldset>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="flex items-start gap-2.5">
              <div className="flex-1 min-w-0">
                <Field
                  label="Icon URL"
                  hint="Optional HTTPS image (no referrer)."
                  error={touched.icon_url ? errors.icon_url : undefined}
                >
                  {(props) => (
                    <input
                      {...props}
                      name="icon_url"
                      type="url"
                      className="input text-sm"
                      value={form.icon_url}
                      onChange={(e) => updateField('icon_url', e.target.value)}
                      onBlur={() => handleBlur('icon_url')}
                      disabled={saving}
                      autoComplete="off"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                    />
                  )}
                </Field>
              </div>
              <div className="pt-7 shrink-0">
                <ExtensionIcon name={form.name || 'IT'} iconUrl={safeHttpsUrl(form.icon_url)} size="md" />
              </div>
            </div>

            <Field
              label="Homepage URL"
              hint="Optional HTTPS docs or repo URL."
              error={touched.homepage_url ? errors.homepage_url : undefined}
            >
              {(props) => (
                <input
                  {...props}
                  name="homepage_url"
                  type="url"
                  className="input text-sm"
                  value={form.homepage_url}
                  onChange={(e) => updateField('homepage_url', e.target.value)}
                  onBlur={() => handleBlur('homepage_url')}
                  disabled={saving}
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                />
              )}
            </Field>
          </div>

          {!isEdit && form.type === 'utility_app' && stagedArtifacts.length > 0 && (
            <div className="surface-subtle p-3.5 flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-[var(--text-primary)]">
                  Staged artifacts from GitHub import ({stagedArtifacts.length})
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm text-xs py-0.5 min-block-size-[26px]"
                  onClick={() => setStagedArtifacts([])}
                >
                  Clear staged
                </button>
              </div>
              <p className="m-0 text-xs text-[var(--text-muted)]">
                Portable archives require an entrypoint path, so save the item first and configure full launch fields in the <strong>Artifacts</strong> editor.
              </p>
              <ul className="m-0 ps-4 text-xs text-[var(--text-secondary)] flex flex-col gap-1">
                {stagedArtifacts.map((a) => (
                  <li key={a.platform}>
                    <code className="font-mono font-semibold">{a.platform}</code> —{' '}
                    {STRATEGY_LABELS[a.strategy]} — <span className="font-mono">{a.filename}</span>{' '}
                    {a.sha256 ? (
                      <span className="badge badge-success text-[10px]">sha256 ready</span>
                    ) : (
                      <span className="badge badge-warning text-[10px]">sha256 missing</span>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <fieldset className="surface-subtle p-3.5 m-0 flex flex-col gap-3">
            <legend className="text-xs font-semibold uppercase tracking-wide text-[var(--text-secondary)] px-1">
              {form.type === 'android_app'
                ? 'Status & visibility'
                : 'Status, visibility & rollback policy'}
            </legend>
            <div className="flex flex-col sm:flex-row flex-wrap gap-4">
              <label className="switch-label">
                <input
                  type="checkbox"
                  name="is_active"
                  className="switch-input"
                  checked={form.is_active}
                  onChange={(e) => updateField('is_active', e.target.checked)}
                  disabled={saving}
                />
                <span className="text-sm font-medium">Active in catalog</span>
              </label>
              <label className="switch-label">
                <input
                  type="checkbox"
                  name="is_public_to_team"
                  className="switch-input"
                  checked={form.is_public_to_team}
                  onChange={(e) => updateField('is_public_to_team', e.target.checked)}
                  disabled={saving}
                />
                <span className="text-sm font-medium">Team-wide</span>
              </label>
              {form.type !== 'android_app' && (
                <label className="switch-label">
                  <input
                    type="checkbox"
                    name="allow_downgrade"
                    className="switch-input"
                    checked={form.allow_downgrade}
                    onChange={(e) => updateField('allow_downgrade', e.target.checked)}
                    disabled={saving}
                  />
                  <span className="text-sm font-medium">Allow downgrade</span>
                </label>
              )}
            </div>
            {form.type !== 'android_app' && form.allow_downgrade && (
              <div className="alert alert-warning py-2 text-xs">
                <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
                <span>
                  Security warning: enabling downgrades disables anti-rollback protection on signed install tickets for this item.
                </span>
              </div>
            )}
          </fieldset>

          {serverError && (
            <div className="alert alert-danger" role="alert">
              <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{serverError}</span>
            </div>
          )}
        </div>

        <div className="dialog-footer">
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={saving}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={saving}>
            {saving ? 'Saving…' : isEdit ? 'Save changes' : 'Create item'}
          </button>
        </div>
      </form>
    </ModalDialog>
  );
}

function DeleteItemDialog({
  target,
  onClose,
  onDeleted,
}: {
  target: CatalogItem | null;
  onClose: () => void;
  onDeleted: (id: string) => void;
}) {
  const [confirmText, setConfirmText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setConfirmText('');
    setBusy(false);
    setError(null);
  }, [target]);

  const matches = target !== null && confirmText.trim() === target.id;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!target || !matches) return;
    setBusy(true);
    setError(null);
    try {
      await api.deleteItem(target.id);
      onDeleted(target.id);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <ModalDialog
      open={target !== null}
      onClose={onClose}
      title="Delete catalog item"
      subtitle={target?.name}
    >
      <form onSubmit={handleSubmit} noValidate>
        <div className="dialog-body">
          <div className="alert alert-danger">
            <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
            <div>
              <p className="m-0 font-semibold">This action cannot be undone.</p>
              <p className="mt-1 mb-0">
                Deleting this item permanently removes it along with all{' '}
                <strong>platform artifacts</strong>, <strong>item-scoped secrets</strong>, and{' '}
                <strong>user access grants</strong>.
              </p>
            </div>
          </div>
          {target && (
            <Field label="Type the item ID to confirm" hint={`Expected ID: ${target.id}`}>
              {(props) => (
                <input
                  {...props}
                  type="text"
                  className="input font-mono text-sm"
                  value={confirmText}
                  onChange={(e) => setConfirmText(e.target.value)}
                  disabled={busy}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={target.id}
                />
              )}
            </Field>
          )}
          {error && (
            <div className="alert alert-danger" role="alert">
              <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}
        </div>
        <div className="dialog-footer">
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy} autoFocus>
            Cancel
          </button>
          <button type="submit" className="btn btn-danger" disabled={!matches || busy}>
            {busy ? 'Deleting…' : 'Delete item'}
          </button>
        </div>
      </form>
    </ModalDialog>
  );
}

export function ItemsTab({ allowedGithubOwners, r2PublicHost }: ItemsTabProps) {
  const toast = useToast();
  const [items, setItems] = useState<CatalogItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | CatalogItemType>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'inactive'>('all');

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<CatalogItem | null>(null);
  const [pendingImport, setPendingImport] = useState<{
    result: GitHubImportResult;
    assets: ImportedAssetDraft[];
  } | null>(null);
  const [importerOpen, setImporterOpen] = useState(false);
  const [artifactItemId, setArtifactItemId] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<CatalogItem | null>(null);
  const [pendingToggles, setPendingToggles] = useState<Set<string>>(new Set());
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setLoadError(null);
    try {
      const data = await api.listItems(signal);
      setItems(data);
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

  const artifactItem = useMemo(
    () => (artifactItemId ? items.find((i) => i.id === artifactItemId) ?? null : null),
    [artifactItemId, items],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (typeFilter !== 'all' && item.type !== typeFilter) return false;
      if (statusFilter === 'active' && !item.is_active) return false;
      if (statusFilter === 'inactive' && item.is_active) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q)
      );
    });
  }, [items, typeFilter, statusFilter, query]);

  const handleToggle = async (
    item: CatalogItem,
    field: 'is_active' | 'is_public_to_team',
    nextValue: boolean,
  ) => {
    const key = `${item.id}:${field}`;
    if (pendingToggles.has(key)) return;
    const prevVal = item[field];
    setPendingToggles((prev) => new Set(prev).add(key));
    setItems((prev) => prev.map((it) => (it.id === item.id ? { ...it, [field]: nextValue } : it)));

    try {
      const updated = await api.updateItem(item.id, { [field]: nextValue });
      setItems((prev) => prev.map((it) => (it.id === item.id ? updated : it)));
      const baseMsg =
        field === 'is_active'
          ? `${item.name} ${nextValue ? 'activated' : 'deactivated'}.`
          : `${item.name} set to ${nextValue ? 'team-wide' : 'explicit grants only'}.`;
      if (updated.policy_sync?.attempted) {
        if (updated.policy_sync.ok) {
          toast.success(`${baseMsg} · Synced to Chrome Cloud Policy`);
        } else {
          toast.success(baseMsg);
          toast.warning(
            updated.policy_sync.error || 'Chrome Cloud Policy sync failed.',
          );
        }
      } else {
        toast.success(baseMsg);
      }
    } catch (err) {
      setItems((prev) => prev.map((it) => (it.id === item.id ? { ...it, [field]: prevVal } : it)));
      toast.error(`Failed to update ${item.name}: ${formatApiError(err)}`);
    } finally {
      setPendingToggles((prev) => {
        const next = new Set(prev);
        next.delete(key);
        return next;
      });
    }
  };

  const handleCopyId = async (id: string) => {
    try {
      await navigator.clipboard.writeText(id);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1800);
    } catch {
      toast.error('Unable to copy ID.');
    }
  };

  return (
    <section aria-labelledby="items-heading" className="flex flex-col gap-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 id="items-heading" className="m-0 text-xl font-semibold tracking-tight text-[var(--text-primary)]">
            Items
          </h2>
          <p className="mt-1 mb-0 text-sm text-[var(--text-muted)]">
            Manage Chrome extensions, desktop utility apps, Android apps, per-platform artifacts, and GitHub Release imports.
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => setImporterOpen(true)}
          >
            <ImportIcon className="w-4 h-4" />
            <span>Import from GitHub</span>
          </button>
          <button type="button" className="btn btn-secondary" onClick={() => void load()} disabled={loading}>
            <RefreshIcon className="w-4 h-4" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              setEditing(null);
              setPendingImport(null);
              setFormOpen(true);
            }}
          >
            <PlusIcon className="w-4 h-4" />
            <span>Add item</span>
          </button>
        </div>
      </div>

      <search>
        <form onSubmit={(e) => e.preventDefault()} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1 min-w-0">
            <SearchIcon className="w-4 h-4 absolute start-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)] pointer-events-none" />
            <label htmlFor="items-search" className="visually-hidden">Search items</label>
            <input
              id="items-search"
              type="search"
              className="input ps-9"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by name, ID, or description…"
            />
          </div>
          <select
            aria-label="Filter by item type"
            className="select sm:w-48"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value as 'all' | CatalogItemType)}
          >
            <option value="all">All types</option>
            <option value="chrome_extension">Chrome Extensions</option>
            <option value="utility_app">Utility Apps</option>
            <option value="android_app">Android Apps</option>
          </select>
          <select
            aria-label="Filter by status"
            className="select sm:w-40"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'all' | 'active' | 'inactive')}
          >
            <option value="all">All statuses</option>
            <option value="active">Active only</option>
            <option value="inactive">Inactive only</option>
          </select>
        </form>
      </search>

      {loadError && (
        <div className="alert alert-danger" role="alert">
          <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="flex-1">{loadError}</div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
            Retry
          </button>
        </div>
      )}

      {loading && items.length === 0 ? (
        <div className="panel p-12 flex flex-col items-center justify-center gap-3 text-[var(--text-muted)]">
          <span className="spinner spinner-lg" aria-hidden="true" />
          <p className="m-0 text-sm">Loading catalog items…</p>
        </div>
      ) : items.length === 0 && !loadError ? (
        <div className="panel p-12 flex flex-col items-center justify-center text-center gap-3">
          <span className="w-11 h-11 rounded-full bg-[var(--brand-soft)] text-[var(--brand)] flex items-center justify-center border border-[var(--brand-border)]">
            <LayersIcon className="w-5 h-5" />
          </span>
          <div>
            <p className="m-0 font-semibold text-[var(--text-primary)]">No items registered</p>
            <p className="mt-1 mb-0 text-sm text-[var(--text-muted)] max-w-md">
              Add a Chrome extension, utility app, or Android app manually, or import a release directly from GitHub.
            </p>
          </div>
          <div className="flex gap-2 mt-1">
            <button type="button" className="btn btn-secondary" onClick={() => setImporterOpen(true)}>
              <ImportIcon className="w-4 h-4" />
              <span>Import from GitHub</span>
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                setEditing(null);
                setPendingImport(null);
                setFormOpen(true);
              }}
            >
              <PlusIcon className="w-4 h-4" />
              <span>Add item</span>
            </button>
          </div>
        </div>
      ) : filtered.length === 0 ? (
        <div className="panel p-10 text-center text-sm text-[var(--text-muted)]">
          No items match your current filter.
        </div>
      ) : (
        <div tabIndex={0} role="region" aria-labelledby="items-table-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="items-table-caption" className="visually-hidden">
              Catalog items registry
            </caption>
            <thead>
              <tr>
                <th scope="col">Item</th>
                <th scope="col">Type</th>
                <th scope="col">ID</th>
                <th scope="col">Version</th>
                <th scope="col">Platforms / Source</th>
                <th scope="col">Active</th>
                <th scope="col">Team-wide</th>
                <th scope="col" className="text-end">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((item) => {
                const activeBusy = pendingToggles.has(`${item.id}:is_active`);
                const teamBusy = pendingToggles.has(`${item.id}:is_public_to_team`);
                return (
                  <tr key={item.id}>
                    <th scope="row" className="text-start font-normal min-w-[200px] max-w-[280px]">
                      <div className="flex items-start gap-3">
                        <ExtensionIcon name={item.name} iconUrl={item.icon_url} />
                        <div className="min-w-0">
                          <div className="font-semibold text-[var(--text-primary)] truncate" title={item.name}>
                            {item.name}
                          </div>
                          <p className="m-0 mt-0.5 text-xs text-[var(--text-muted)] line-clamp-2">
                            {item.description || 'No description'}
                          </p>
                        </div>
                      </div>
                    </th>
                    <td className="whitespace-nowrap">
                      <span className={`badge ${ITEM_TYPE_BADGE_CLASSES[item.type]}`}>
                        {item.type === 'chrome_extension' ? (
                          <>
                            <PuzzleIcon className="w-3 h-3" />
                            <span>Extension</span>
                          </>
                        ) : item.type === 'android_app' ? (
                          <>
                            <SmartphoneIcon className="w-3 h-3" />
                            <span>Android</span>
                          </>
                        ) : (
                          <>
                            <PackageIcon className="w-3 h-3" />
                            <span>Utility</span>
                          </>
                        )}
                      </span>
                    </td>
                    <td className="whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <code className="text-xs px-1.5 py-0.5 rounded bg-[var(--bg-subtle)] border border-[var(--border)]" title={item.id}>
                          {shortenMiddle(item.id, 8, 6)}
                        </code>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm px-1.5"
                          onClick={() => void handleCopyId(item.id)}
                          aria-label={`Copy ID for ${item.name}`}
                        >
                          {copiedId === item.id ? (
                            <CheckIcon className="w-3.5 h-3.5 text-[var(--success)]" />
                          ) : (
                            <CopyIcon className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    </td>
                    <td className="whitespace-nowrap">
                      {item.version ? (
                        <code className="text-xs text-[var(--text-secondary)]">v{item.version}</code>
                      ) : (
                        <span className="text-[var(--text-muted)]">—</span>
                      )}
                    </td>
                    <td>
                      {item.type === 'chrome_extension' ? (
                        (() => {
                          const safeUrl = safeHttpsUrl(item.update_xml_url);
                          if (!safeUrl) return <span className="text-[var(--text-muted)]">—</span>;
                          return (
                            <span className="text-xs font-mono text-[var(--text-muted)] max-w-[200px] truncate block" title={safeUrl}>
                              {new URL(safeUrl).hostname}
                            </span>
                          );
                        })()
                      ) : item.type === 'android_app' ? (
                        <div className="flex flex-col gap-1">
                          <div className="flex flex-wrap gap-1">
                            {item.apk_url && <span className="badge badge-info text-[10px]">APK</span>}
                            {item.play_store_url && <span className="badge badge-success text-[10px]">Play Store</span>}
                            {!item.apk_url && !item.play_store_url && (
                              <span className="badge badge-warning text-[10px]">no source</span>
                            )}
                          </div>
                          {item.package_name && (
                            <span className="text-[11px] font-mono text-[var(--text-muted)] max-w-[200px] truncate" title={item.package_name}>
                              {item.package_name}
                            </span>
                          )}
                        </div>
                      ) : item.artifacts.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {item.artifacts.map((a) => (
                            <span key={a.platform} className="badge badge-info text-[10px]">
                              {a.platform}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="badge badge-warning text-[10px]">no builds</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap">
                      <label className="switch-label">
                        <input
                          type="checkbox"
                          className="switch-input"
                          checked={item.is_active}
                          disabled={activeBusy}
                          aria-label={`Toggle active status for ${item.name}`}
                          onChange={(e) => void handleToggle(item, 'is_active', e.target.checked)}
                        />
                      </label>
                    </td>
                    <td className="whitespace-nowrap">
                      <label className="switch-label">
                        <input
                          type="checkbox"
                          className="switch-input"
                          checked={item.is_public_to_team}
                          disabled={teamBusy}
                          aria-label={`Toggle team-wide visibility for ${item.name}`}
                          onChange={(e) =>
                            void handleToggle(item, 'is_public_to_team', e.target.checked)
                          }
                        />
                      </label>
                    </td>
                    <td className="whitespace-nowrap text-end">
                      <div className="inline-flex items-center justify-end gap-1.5">
                        {item.type === 'utility_app' && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => setArtifactItemId(item.id)}
                            aria-label={`Manage artifacts for ${item.name}`}
                          >
                            <LayersIcon className="w-3.5 h-3.5" />
                            <span>Artifacts</span>
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => {
                            setEditing(item);
                            setPendingImport(null);
                            setFormOpen(true);
                          }}
                          aria-label={`Edit ${item.name}`}
                        >
                          <EditIcon className="w-3.5 h-3.5" />
                          <span>Edit</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger-outline btn-sm"
                          onClick={() => setDeleting(item)}
                          aria-label={`Delete ${item.name}`}
                        >
                          <TrashIcon className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <ItemFormDialog
        open={formOpen}
        editing={editing}
        allowedGithubOwners={allowedGithubOwners}
        r2PublicHost={r2PublicHost}
        initialImport={pendingImport}
        onClose={() => {
          setFormOpen(false);
          setPendingImport(null);
        }}
        onOpenImporter={() => setImporterOpen(true)}
        onSaved={(saved, isEdit) => {
          setFormOpen(false);
          setPendingImport(null);
          if (isEdit) {
            setItems((prev) => prev.map((it) => (it.id === saved.id ? saved : it)));
          } else {
            setItems((prev) => [saved, ...prev]);
          }
          const baseMsg = isEdit ? `Saved changes to ${saved.name}.` : `Created ${saved.name}.`;
          if (saved.policy_sync?.attempted) {
            if (saved.policy_sync.ok) {
              toast.success(`${baseMsg} · Synced to Chrome Cloud Policy`);
            } else {
              toast.success(baseMsg);
              toast.warning(
                saved.policy_sync.error || 'Chrome Cloud Policy sync failed.',
              );
            }
          } else {
            toast.success(baseMsg);
          }
        }}
      />

      <GitHubImporterDialog
        open={importerOpen}
        mode="item"
        onClose={() => setImporterOpen(false)}
        onApplyItem={(result, assets) => {
          setPendingImport({ result, assets });
          if (!formOpen) {
            setEditing(null);
            setFormOpen(true);
          }
          toast.info('GitHub release pre-filled into the form. Review fields before saving.');
        }}
      />

      <ArtifactEditorDialog
        open={artifactItem !== null}
        item={artifactItem}
        allowedGithubOwners={allowedGithubOwners}
        r2PublicHost={r2PublicHost}
        onClose={() => setArtifactItemId(null)}
        onItemUpdated={(updated) => {
          setItems((prev) => prev.map((it) => (it.id === updated.id ? updated : it)));
        }}
      />

      <DeleteItemDialog
        target={deleting}
        onClose={() => setDeleting(null)}
        onDeleted={(id) => {
          const name = deleting?.name ?? id;
          setDeleting(null);
          setItems((prev) => prev.filter((it) => it.id !== id));
          toast.success(`Deleted ${name} along with its artifacts, scoped secrets, and grants.`);
        }}
      />
    </section>
  );
}
