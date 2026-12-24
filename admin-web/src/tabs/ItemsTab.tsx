import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  ITEM_TYPES,
  isAllowedDownloadUrl,
  isAllowedUpdateUrl,
  isPlatformWindows,
  isValidItemId,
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
  TrashIcon,
} from '../components/Icons';
import { useToast } from '../components/Toast';
import {
  STRATEGY_LABELS,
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
  is_active: boolean;
  is_public_to_team: boolean;
  allow_downgrade: boolean;
}

type FormErrors = Partial<
  Record<
    'id' | 'name' | 'version' | 'icon_url' | 'homepage_url' | 'update_xml_url' | 'crx_url',
    string
  >
>;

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
  const [form, setForm] = useState<ItemFormState>({
    type: 'chrome_extension',
    id: '',
    name: '',
    description: '',
    version: '',
    icon_url: '',
    homepage_url: '',
    update_xml_url: '',
    crx_url: '',
    is_active: true,
    is_public_to_team: false,
    allow_downgrade: false,
  });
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
            is_active: editing.is_active,
            is_public_to_team: editing.is_public_to_team,
            allow_downgrade: editing.allow_downgrade,
          }
        : {
            type: 'chrome_extension',
            id: '',
            name: '',
            description: '',
            version: '',
            icon_url: '',
            homepage_url: '',
            update_xml_url: '',
            crx_url: '',
            is_active: true,
            is_public_to_team: false,
            allow_downgrade: false,
          },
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
    setForm((prev) => ({
      ...prev,
      type: isEdit ? prev.type : result.suggested_type,
      id: isEdit
        ? prev.id
        : result.suggested_type === 'utility_app' && !prev.id
          ? slug.slice(0, 62)
          : prev.id,
      name: prev.name || result.release_name || repoName,
      version: result.suggested_version || prev.version,
      description: prev.description || result.suggested_description,
      homepage_url: prev.homepage_url || result.release_url,
      update_xml_url:
        result.update_xml_url ?? prev.update_xml_url,
      crx_url: result.crx_url ?? '',
    }));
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
  };

  const handleBlur = (key: keyof FormErrors) => {
    setTouched((prev) => ({ ...prev, [key]: true }));
    const nextErrs = validateItemForm(form, isEdit, allowedGithubOwners, r2PublicHost);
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
    });

    const firstInvalid = (
      ['id', 'name', 'version', 'update_xml_url', 'crx_url', 'icon_url', 'homepage_url'] as const
    ).find((k) => Boolean(nextErrs[k]));
    if (firstInvalid) {
      const el = formRef.current?.elements.namedItem(firstInvalid);
      if (el instanceof HTMLElement) el.focus();
      return;
    }

    const incompleteStaged = stagedArtifacts.filter(
      (a) => a.strategy !== 'package_manager' && !isValidSha256(a.sha256 ?? ''),
    );

    setSaving(true);
    try {
      if (isEdit && editing) {
        const update: CatalogItemUpdate = {
          name: form.name.trim(),
          description: form.description.trim(),
          version: form.version.trim(),
          icon_url: form.icon_url.trim() || null,
          homepage_url: form.homepage_url.trim() || null,
          update_xml_url:
            editing.type === 'chrome_extension' ? form.update_xml_url.trim() : null,
          crx_url:
            editing.type === 'chrome_extension' ? form.crx_url.trim() || null : null,
          is_active: form.is_active,
          is_public_to_team: form.is_public_to_team,
          allow_downgrade: form.allow_downgrade,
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
          update_xml_url:
            form.type === 'chrome_extension' ? form.update_xml_url.trim() : null,
          crx_url:
            form.type === 'chrome_extension' ? form.crx_url.trim() || null : null,
          is_active: form.is_active,
          is_public_to_team: form.is_public_to_team,
          allow_downgrade: form.allow_downgrade,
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
          ? `Updating ${editing?.name ?? ''} (${editing?.type === 'chrome_extension' ? 'Chrome Extension' : 'Utility App'}).`
          : 'Register a Chrome extension or cross-platform desktop utility app.'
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
                    <span>{t === 'chrome_extension' ? 'Chrome Extension' : 'Utility App'}</span>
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
                    spellCheck={false}
                    maxLength={2048}
                    placeholder="https://github.com/org/repo/releases/download/v1.0.0/extension.crx"
                  />
                )}
              </Field>
            </>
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
              Status, visibility &amp; rollback policy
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
            </div>
            {form.allow_downgrade && (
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
            Manage Chrome extensions, desktop utility apps, per-platform artifacts, and GitHub Release imports.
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
              Add a Chrome extension or utility app manually, or import a release directly from GitHub.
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
                      <span className={`badge ${item.type === 'chrome_extension' ? 'badge-brand' : 'badge-success'}`}>
                        {item.type === 'chrome_extension' ? (
                          <>
                            <PuzzleIcon className="w-3 h-3" />
                            <span>Extension</span>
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
