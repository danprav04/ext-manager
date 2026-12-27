import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  SECRET_MAX_VALUE_LEN,
  SECRET_NAME_RE,
  type CatalogItem,
  type SecretCreate,
  type SecretMetadata,
  type SecretScope,
  type SecretUpdate,
} from '@extmanager/shared';
import { ApiClientError, api, formatApiError } from '../api';
import { ConfirmDialog, ModalDialog } from '../components/Dialog';
import { Field } from '../components/Field';
import {
  AlertTriangleIcon,
  CheckIcon,
  CopyIcon,
  EditIcon,
  EyeIcon,
  EyeOffIcon,
  KeyIcon,
  LockIcon,
  PlusIcon,
  RefreshIcon,
  SearchIcon,
  TrashIcon,
} from '../components/Icons';
import { useToast } from '../components/Toast';
import { formatIsoUtc, formatTimestamp, shortenMiddle } from '../utils';

const REVEAL_TIMEOUT_SECONDS = 30;

function scopeLabel(scope: SecretScope, itemMap: Map<string, CatalogItem>): string {
  if (scope === 'global') return 'Global';
  const item = itemMap.get(scope);
  return item ? item.name : `Item ${shortenMiddle(scope, 6, 4)}`;
}

interface SecretFormDialogProps {
  open: boolean;
  editing: SecretMetadata | null;
  items: CatalogItem[];
  onClose: () => void;
  onSaved: (secret: SecretMetadata, isEdit: boolean, rotated: boolean) => void;
}

type SecretFormErrors = Partial<Record<'name' | 'value', string>>;

function SecretFormDialog({
  open,
  editing,
  items,
  onClose,
  onSaved,
}: SecretFormDialogProps) {
  const isEdit = editing !== null;
  const [name, setName] = useState('');
  const [scope, setScope] = useState<SecretScope>('global');
  const [value, setValue] = useState('');
  const [description, setDescription] = useState('');
  const [toolReadable, setToolReadable] = useState(false);
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const [errors, setErrors] = useState<SecretFormErrors>({});
  const [serverError, setServerError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);

  const extensions = useMemo(() => items.filter((i) => i.type === 'chrome_extension'), [items]);
  const utilityApps = useMemo(() => items.filter((i) => i.type === 'utility_app'), [items]);
  const androidApps = useMemo(() => items.filter((i) => i.type === 'android_app'), [items]);

  useEffect(() => {
    if (!open) {
      setValue('');
      return;
    }
    setName(editing?.name ?? '');
    setScope(editing?.scope ?? 'global');
    setValue('');
    setDescription(editing?.description ?? '');
    setToolReadable(editing?.tool_readable ?? false);
    setTouched({});
    setErrors({});
    setServerError(null);
    setSaving(false);
  }, [open, editing]);

  const validate = (nextName: string, nextValue: string): SecretFormErrors => {
    const errs: SecretFormErrors = {};
    if (!SECRET_NAME_RE.test(nextName.trim())) {
      errs.name = 'Use 1–128 characters: letters, numbers, underscore, dot, or hyphen.';
    }
    if (!isEdit && nextValue.length === 0) {
      errs.value = 'Enter a secret value.';
    } else if (nextValue.length > SECRET_MAX_VALUE_LEN) {
      errs.value = `Value must be ${SECRET_MAX_VALUE_LEN.toLocaleString()} characters or fewer.`;
    }
    return errs;
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setServerError(null);
    const nextErrors = validate(name, value);
    setErrors(nextErrors);
    setTouched({ name: true, value: true });

    const firstInvalid = (['name', 'value'] as const).find((k) => Boolean(nextErrors[k]));
    if (firstInvalid) {
      const el = formRef.current?.elements.namedItem(firstInvalid);
      if (el instanceof HTMLElement) el.focus();
      return;
    }

    setSaving(true);
    try {
      if (isEdit && editing) {
        const update: SecretUpdate = {
          name: name.trim(),
          scope,
          description: description.trim(),
          tool_readable: toolReadable,
        };
        const rotated = value.length > 0;
        if (rotated) update.value = value;
        const updated = await api.updateSecret(editing.id, update);
        setValue('');
        onSaved(updated, true, rotated);
      } else {
        const create: SecretCreate = {
          name: name.trim(),
          scope,
          value,
          description: description.trim(),
          tool_readable: toolReadable,
        };
        const created = await api.createSecret(create);
        setValue('');
        onSaved(created, false, false);
      }
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'CONFLICT') {
        setServerError('A secret with this name already exists in the selected scope.');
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
      title={isEdit ? 'Edit / rotate secret' : 'Add secret'}
      subtitle={
        isEdit
          ? `Modify metadata, scope, or tool visibility — or enter a new value to rotate ${editing?.name ?? ''}.`
          : 'Encrypted at rest with AES-GCM and masked in all list responses.'
      }
      wide
    >
      <form ref={formRef} onSubmit={handleSubmit} noValidate className="flex flex-col min-h-0">
        <div className="dialog-body">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <Field
              label="Name"
              hint="Allowed: A–Z, a–z, 0–9, _, ., - (1–128 chars)"
              error={touched.name ? errors.name : undefined}
              required
            >
              {(props) => (
                <input
                  {...props}
                  name="name"
                  type="text"
                  className="input font-mono text-sm"
                  value={name}
                  onChange={(e) => {
                    const v = e.target.value;
                    setName(v);
                    if (errors.name) setErrors((prev) => ({ ...prev, name: validate(v, value).name }));
                  }}
                  onBlur={() => {
                    setTouched((prev) => ({ ...prev, name: true }));
                    setErrors((prev) => ({ ...prev, name: validate(name, value).name }));
                  }}
                  disabled={saving}
                  required
                  autoFocus
                  autoComplete="off"
                  spellCheck={false}
                  maxLength={128}
                  placeholder="API_TOKEN"
                />
              )}
            </Field>

            <Field
              label="Scope"
              hint="Global, a Chrome extension, a utility app, or an Android app."
              required
            >
              {(props) => (
                <select
                  {...props}
                  name="scope"
                  className="select"
                  value={scope}
                  onChange={(e) => setScope(e.target.value)}
                  disabled={saving}
                >
                  <optgroup label="Global">
                    <option value="global">Global</option>
                  </optgroup>
                  {extensions.length > 0 && (
                    <optgroup label="Chrome Extensions">
                      {extensions.map((ext) => (
                        <option key={ext.id} value={ext.id}>
                          {ext.name} ({shortenMiddle(ext.id, 6, 4)})
                        </option>
                      ))}
                    </optgroup>
                  )}
                  {utilityApps.length > 0 && (
                    <optgroup label="Utility Apps">
                      {utilityApps.map((app) => (
                        <option key={app.id} value={app.id}>
                          {app.name} ({app.id})
                        </option>
                      ))}
                    </optgroup>
                  )}
                  {androidApps.length > 0 && (
                    <optgroup label="Android Apps">
                      {androidApps.map((app) => (
                        <option key={app.id} value={app.id}>
                          {app.name} ({app.id})
                        </option>
                      ))}
                    </optgroup>
                  )}
                  {editing &&
                    editing.scope !== 'global' &&
                    !items.some((it) => it.id === editing.scope) && (
                      <option value={editing.scope}>Unknown item ({editing.scope})</option>
                    )}
                </select>
              )}
            </Field>
          </div>

          <Field
            label={isEdit ? 'New value (optional — rotate)' : 'Secret value'}
            hint={
              isEdit
                ? `Leave blank to keep the current encrypted value (${value.length.toLocaleString()} / ${SECRET_MAX_VALUE_LEN.toLocaleString()}).`
                : `Encrypted server-side; max ${SECRET_MAX_VALUE_LEN.toLocaleString()} characters (${value.length.toLocaleString()} / ${SECRET_MAX_VALUE_LEN.toLocaleString()}).`
            }
            error={touched.value ? errors.value : undefined}
            required={!isEdit}
          >
            {(props) => (
              <textarea
                {...props}
                name="value"
                className="textarea font-mono text-sm"
                value={value}
                onChange={(e) => {
                  const v = e.target.value;
                  setValue(v);
                  if (errors.value) setErrors((prev) => ({ ...prev, value: validate(name, v).value }));
                }}
                onBlur={() => {
                  setTouched((prev) => ({ ...prev, value: true }));
                  setErrors((prev) => ({ ...prev, value: validate(name, value).value }));
                }}
                disabled={saving}
                required={!isEdit}
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                maxLength={SECRET_MAX_VALUE_LEN}
                rows={4}
                placeholder={isEdit ? 'Leave blank to keep existing value…' : 'Paste secret value…'}
              />
            )}
          </Field>

          <Field label="Description" hint="Optional context (never put the secret itself here).">
            {(props) => (
              <input
                {...props}
                name="description"
                type="text"
                className="input"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                disabled={saving}
                maxLength={500}
              />
            )}
          </Field>

          <div className="surface-subtle p-3.5 flex flex-col gap-2.5">
            <label className="switch-label">
              <input
                type="checkbox"
                className="switch-input"
                checked={toolReadable}
                onChange={(e) => setToolReadable(e.target.checked)}
                disabled={saving}
              />
              <span className="text-sm font-semibold text-[var(--text-primary)]">
                Tool-readable (deliver via short-lived launch token)
              </span>
            </label>
            <p className="m-0 text-xs text-[var(--text-muted)]">
              When enabled, authorized users launching the scoped utility app receive a 10-minute token that can fetch this secret from <code>GET /api/tool/secrets</code>. Every fetch is audit-logged.
            </p>
            {toolReadable && scope === 'global' && (
              <div className="alert alert-warning py-2 text-xs">
                <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
                <span>
                  <strong>Global tool-readable warning:</strong> Any authorized utility app can request this secret via a short-lived token.
                </span>
              </div>
            )}
          </div>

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
            {saving
              ? 'Saving…'
              : isEdit
                ? value.length > 0
                  ? 'Save & rotate secret'
                  : 'Save changes'
                : 'Create secret'}
          </button>
        </div>
      </form>
    </ModalDialog>
  );
}

interface RevealSecretDialogProps {
  target: SecretMetadata;
  scopeText: string;
  onClose: () => void;
}

function RevealSecretDialog({ target, scopeText, onClose }: RevealSecretDialogProps) {
  const toast = useToast();
  const [phase, setPhase] = useState<'confirm' | 'revealed'>('confirm');
  const [revealedValue, setRevealedValue] = useState<string>('');
  const [masked, setMasked] = useState(false);
  const [secondsLeft, setSecondsLeft] = useState(REVEAL_TIMEOUT_SECONDS);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const abortRef = useRef<AbortController | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const handleClose = useCallback(() => {
    abortRef.current?.abort();
    setRevealedValue('');
    onCloseRef.current();
  }, []);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      setRevealedValue('');
    };
  }, []);

  useEffect(() => {
    if (phase !== 'revealed') return;
    setSecondsLeft(REVEAL_TIMEOUT_SECONDS);
    const deadline = Date.now() + REVEAL_TIMEOUT_SECONDS * 1000;

    const interval = window.setInterval(() => {
      const remaining = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
      setSecondsLeft(remaining);
    }, 500);

    const timeout = window.setTimeout(() => {
      window.clearInterval(interval);
      setRevealedValue('');
      onCloseRef.current();
    }, REVEAL_TIMEOUT_SECONDS * 1000);

    return () => {
      window.clearInterval(interval);
      window.clearTimeout(timeout);
    };
  }, [phase]);

  const handleConfirmReveal = async () => {
    setBusy(true);
    setError(null);
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      const result = await api.revealSecret(target.id, controller.signal);
      setRevealedValue(result.value);
      setMasked(false);
      setPhase('revealed');
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(revealedValue);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error('Unable to copy secret to clipboard.');
    }
  };

  return (
    <ModalDialog
      open
      onClose={handleClose}
      title={phase === 'confirm' ? 'Reveal secret value?' : `Secret: ${target.name}`}
      subtitle={`Scope: ${scopeText}`}
    >
      <div className="dialog-body">
        {phase === 'confirm' ? (
          <>
            <div className="alert alert-warning">
              <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
              <div>
                <p className="m-0 font-semibold">This access will be audit-logged.</p>
                <p className="mt-1 mb-0">
                  Revealing <code className="font-mono">{target.name}</code> records a{' '}
                  <code className="font-mono">secret.reveal</code> event under your admin account.
                  The value automatically hides after {REVEAL_TIMEOUT_SECONDS} seconds.
                </p>
              </div>
            </div>
            {error && (
              <div className="alert alert-danger" role="alert">
                <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{error}</span>
              </div>
            )}
          </>
        ) : (
          <>
            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2 text-xs text-[var(--text-secondary)]">
                <span className="inline-flex items-center gap-1.5 font-medium text-[var(--warning)]">
                  <LockIcon className="w-3.5 h-3.5" />
                  <span>Auto-hiding in {secondsLeft}s</span>
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm text-xs"
                  onClick={() => setMasked((m) => !m)}
                  aria-pressed={masked}
                >
                  {masked ? (
                    <>
                      <EyeIcon className="w-3.5 h-3.5" />
                      <span>Show</span>
                    </>
                  ) : (
                    <>
                      <EyeOffIcon className="w-3.5 h-3.5" />
                      <span>Mask</span>
                    </>
                  )}
                </button>
              </div>
              <progress
                className="countdown-bar"
                value={secondsLeft}
                max={REVEAL_TIMEOUT_SECONDS}
                aria-label={`Seconds remaining before secret hides: ${secondsLeft}`}
              >
                {secondsLeft} seconds
              </progress>
            </div>
            <div className="field">
              <label htmlFor="revealed-secret-value" className="field-label">
                Decrypted value (read-only)
              </label>
              {masked ? (
                <input
                  id="revealed-secret-value"
                  type="password"
                  className="input font-mono text-sm"
                  value={revealedValue}
                  readOnly
                  autoComplete="off"
                  spellCheck={false}
                />
              ) : (
                <textarea
                  id="revealed-secret-value"
                  className="textarea font-mono text-sm"
                  value={revealedValue}
                  readOnly
                  autoComplete="off"
                  spellCheck={false}
                  rows={5}
                />
              )}
            </div>
          </>
        )}
      </div>

      <div className="dialog-footer">
        {phase === 'confirm' ? (
          <>
            <button type="button" className="btn btn-secondary" onClick={handleClose} disabled={busy} autoFocus>
              Cancel
            </button>
            <button type="button" className="btn btn-danger" onClick={() => void handleConfirmReveal()} disabled={busy}>
              {busy ? 'Decrypting…' : 'Reveal secret'}
            </button>
          </>
        ) : (
          <>
            <button type="button" className="btn btn-secondary" onClick={() => void handleCopy()}>
              {copied ? (
                <>
                  <CheckIcon className="w-4 h-4 text-[var(--success)]" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <CopyIcon className="w-4 h-4" />
                  <span>Copy value</span>
                </>
              )}
            </button>
            <button type="button" className="btn btn-primary" onClick={handleClose} autoFocus>
              Hide &amp; close
            </button>
          </>
        )}
      </div>
    </ModalDialog>
  );
}

export function SecretsTab() {
  const toast = useToast();
  const [secrets, setSecrets] = useState<SecretMetadata[]>([]);
  const [items, setItems] = useState<CatalogItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [scopeFilter, setScopeFilter] = useState<string>('all');
  const [search, setSearch] = useState('');

  const [formOpen, setFormOpen] = useState(false);
  const [editing, setEditing] = useState<SecretMetadata | null>(null);
  const [revealTarget, setRevealTarget] = useState<SecretMetadata | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<SecretMetadata | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setLoadError(null);
    try {
      const [secretList, itemList] = await Promise.all([
        api.listSecrets(undefined, signal),
        api.listItems(signal),
      ]);
      setSecrets(secretList);
      setItems(itemList);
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
    return () => {
      controller.abort();
      setRevealTarget(null);
    };
  }, [load]);

  const itemMap = useMemo(() => {
    const map = new Map<string, CatalogItem>();
    for (const it of items) map.set(it.id, it);
    return map;
  }, [items]);

  const extensions = useMemo(() => items.filter((i) => i.type === 'chrome_extension'), [items]);
  const utilityApps = useMemo(() => items.filter((i) => i.type === 'utility_app'), [items]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return secrets.filter((s) => {
      if (scopeFilter !== 'all' && s.scope !== scopeFilter) return false;
      if (!q) return true;
      return (
        s.name.toLowerCase().includes(q) ||
        s.description.toLowerCase().includes(q) ||
        scopeLabel(s.scope, itemMap).toLowerCase().includes(q)
      );
    });
  }, [secrets, scopeFilter, search, itemMap]);

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await api.deleteSecret(deleteTarget.id);
      setSecrets((prev) => prev.filter((item) => item.id !== deleteTarget.id));
      toast.success(`Deleted secret ${deleteTarget.name}.`);
      setDeleteTarget(null);
    } catch (err) {
      setDeleteError(formatApiError(err));
    } finally {
      setDeleteBusy(false);
    }
  };

  return (
    <section aria-labelledby="secrets-heading" className="flex flex-col gap-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 id="secrets-heading" className="m-0 text-xl font-semibold tracking-tight text-[var(--text-primary)]">
            Secrets
          </h2>
          <p className="mt-1 mb-0 text-sm text-[var(--text-muted)]">
            AES-GCM vault scoped globally, to a Chrome extension, or to a desktop utility app.
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <button type="button" className="btn btn-secondary" onClick={() => void load()} disabled={loading}>
            <RefreshIcon className="w-4 h-4" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              setEditing(null);
              setFormOpen(true);
            }}
          >
            <PlusIcon className="w-4 h-4" />
            <span>Add secret</span>
          </button>
        </div>
      </div>

      <search>
        <form onSubmit={(e) => e.preventDefault()} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1 min-w-0">
            <SearchIcon className="w-4 h-4 absolute start-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)] pointer-events-none" />
            <label htmlFor="secrets-search" className="visually-hidden">Search secrets</label>
            <input
              id="secrets-search"
              type="search"
              className="input ps-9"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by secret name, scope, or description…"
            />
          </div>
          <select
            aria-label="Filter by scope"
            className="select sm:w-64"
            value={scopeFilter}
            onChange={(e) => setScopeFilter(e.target.value)}
          >
            <option value="all">All scopes</option>
            <optgroup label="Global">
              <option value="global">Global</option>
            </optgroup>
            {extensions.length > 0 && (
              <optgroup label="Chrome Extensions">
                {extensions.map((ext) => (
                  <option key={ext.id} value={ext.id}>{ext.name}</option>
                ))}
              </optgroup>
            )}
            {utilityApps.length > 0 && (
              <optgroup label="Utility Apps">
                {utilityApps.map((app) => (
                  <option key={app.id} value={app.id}>{app.name}</option>
                ))}
              </optgroup>
            )}
          </select>
        </form>
      </search>

      {loadError && (
        <div className="alert alert-danger" role="alert">
          <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="flex-1">{loadError}</div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>Retry</button>
        </div>
      )}

      {loading && secrets.length === 0 ? (
        <div className="panel p-12 flex flex-col items-center justify-center gap-3 text-[var(--text-muted)]">
          <span className="spinner spinner-lg" aria-hidden="true" />
          <p className="m-0 text-sm">Loading secrets metadata…</p>
        </div>
      ) : secrets.length === 0 && !loadError ? (
        <div className="panel p-12 flex flex-col items-center justify-center text-center gap-3">
          <span className="w-11 h-11 rounded-full bg-[var(--brand-soft)] text-[var(--brand)] flex items-center justify-center border border-[var(--brand-border)]">
            <KeyIcon className="w-5 h-5" />
          </span>
          <p className="m-0 font-semibold text-[var(--text-primary)]">No secrets stored</p>
          <button
            type="button"
            className="btn btn-primary mt-1"
            onClick={() => {
              setEditing(null);
              setFormOpen(true);
            }}
          >
            <PlusIcon className="w-4 h-4" />
            <span>Add secret</span>
          </button>
        </div>
      ) : filtered.length === 0 ? (
        <div className="panel p-10 text-center text-sm text-[var(--text-muted)]">
          No secrets match your current filter.
        </div>
      ) : (
        <div tabIndex={0} role="region" aria-labelledby="secrets-table-caption" className="table-wrapper">
          <table className="data-table">
            <caption id="secrets-table-caption" className="visually-hidden">
              Encrypted secrets metadata
            </caption>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Scope</th>
                <th scope="col">Value</th>
                <th scope="col">Description</th>
                <th scope="col">Updated</th>
                <th scope="col" className="text-end">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((secret) => {
                const label = scopeLabel(secret.scope, itemMap);
                return (
                  <tr key={secret.id}>
                    <th scope="row" className="text-start font-normal whitespace-nowrap">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <code className="text-sm font-semibold text-[var(--text-primary)]">{secret.name}</code>
                        <span className="badge text-[10px]">v{secret.key_version}</span>
                        {secret.tool_readable && (
                          <span
                            className={`badge text-[10px] ${secret.scope === 'global' ? 'badge-warning' : 'badge-info'}`}
                            title="Accessible via short-lived tool launch token"
                          >
                            Tool-readable
                          </span>
                        )}
                      </div>
                    </th>
                    <td className="whitespace-nowrap">
                      <span className={`badge ${secret.scope === 'global' ? 'badge-info' : ''}`}>{label}</span>
                    </td>
                    <td className="whitespace-nowrap">
                      <span className="font-mono text-sm tracking-widest text-[var(--text-muted)]" aria-label="Masked value">
                        {secret.masked}
                      </span>
                    </td>
                    <td className="max-w-[260px]">
                      {secret.description ? (
                        <span className="text-sm text-[var(--text-secondary)] line-clamp-2">{secret.description}</span>
                      ) : (
                        <span className="text-[var(--text-muted)]">—</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap">
                      <div className="text-xs text-[var(--text-primary)]">{secret.updated_by}</div>
                      <time className="text-xs text-[var(--text-muted)]" dateTime={formatIsoUtc(secret.updated_at)} title={formatIsoUtc(secret.updated_at)}>
                        {formatTimestamp(secret.updated_at)}
                      </time>
                    </td>
                    <td className="whitespace-nowrap text-end">
                      <div className="inline-flex items-center justify-end gap-1.5">
                        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setRevealTarget(secret)}>
                          <EyeIcon className="w-3.5 h-3.5" />
                          <span>Reveal</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => {
                            setEditing(secret);
                            setFormOpen(true);
                          }}
                        >
                          <EditIcon className="w-3.5 h-3.5" />
                          <span>Edit</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger-outline btn-sm"
                          onClick={() => {
                            setDeleteError(null);
                            setDeleteTarget(secret);
                          }}
                          aria-label={`Delete ${secret.name}`}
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

      <SecretFormDialog
        open={formOpen}
        editing={editing}
        items={items}
        onClose={() => setFormOpen(false)}
        onSaved={(saved, isEdit, rotated) => {
          setFormOpen(false);
          if (isEdit) {
            setSecrets((prev) => prev.map((item) => (item.id === saved.id ? saved : item)));
            toast.success(rotated ? `Rotated secret ${saved.name}.` : `Updated ${saved.name}.`);
          } else {
            setSecrets((prev) => [saved, ...prev]);
            toast.success(`Created secret ${saved.name}.`);
          }
        }}
      />

      {revealTarget && (
        <RevealSecretDialog
          target={revealTarget}
          scopeText={scopeLabel(revealTarget.scope, itemMap)}
          onClose={() => setRevealTarget(null)}
        />
      )}

      <ConfirmDialog
        open={deleteTarget !== null}
        onClose={() => {
          setDeleteTarget(null);
          setDeleteError(null);
        }}
        onConfirm={() => void confirmDelete()}
        title="Delete secret"
        confirmLabel="Delete secret"
        danger
        busy={deleteBusy}
        error={deleteError}
      >
        {deleteTarget && (
          <div className="alert alert-danger">
            <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
            <p className="m-0">
              Permanently delete <code className="font-mono font-semibold">{deleteTarget.name}</code> ({scopeLabel(deleteTarget.scope, itemMap)})?
            </p>
          </div>
        )}
      </ConfirmDialog>
    </section>
  );
}
