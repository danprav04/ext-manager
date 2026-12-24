import { useCallback, useEffect, useState, type FormEvent } from 'react';
import type {
  ChromePolicyOrgUnitsResponse,
  ChromePolicyStatus,
} from '@extmanager/shared';
import { api, formatApiError } from '../api';
import { ConfirmDialog } from '../components/Dialog';
import { Field } from '../components/Field';
import {
  AlertTriangleIcon,
  CheckIcon,
  CopyIcon,
  RefreshIcon,
  ShieldCheckIcon,
} from '../components/Icons';
import { useToast } from '../components/Toast';
import { formatIsoUtc, formatTimestamp } from '../utils';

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

export function ChromePolicyTab() {
  const toast = useToast();

  const [status, setStatus] = useState<ChromePolicyStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [orgUnitsData, setOrgUnitsData] = useState<ChromePolicyOrgUnitsResponse | null>(null);
  const [orgUnitsLoading, setOrgUnitsLoading] = useState(false);
  const [orgUnitsError, setOrgUnitsError] = useState<string | null>(null);

  const [customerId, setCustomerId] = useState('my_customer');
  const [orgUnitId, setOrgUnitId] = useState('');
  const [orgUnitName, setOrgUnitName] = useState('');
  const [autoSync, setAutoSync] = useState(true);

  const [savingConfig, setSavingConfig] = useState(false);
  const [configError, setConfigError] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);

  const [disconnectOpen, setDisconnectOpen] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [disconnectError, setDisconnectError] = useState<string | null>(null);

  const syncFormFromStatus = useCallback((next: ChromePolicyStatus) => {
    setCustomerId(next.customer_id || 'my_customer');
    setOrgUnitId(next.org_unit_id ?? '');
    setOrgUnitName(next.org_unit_name ?? '');
    setAutoSync(next.auto_sync);
  }, []);

  const loadOrgUnits = useCallback(async (signal?: AbortSignal) => {
    setOrgUnitsLoading(true);
    setOrgUnitsError(null);
    try {
      const data = await api.listChromePolicyOrgUnits(signal);
      setOrgUnitsData(data);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setOrgUnitsError(formatApiError(err));
    } finally {
      setOrgUnitsLoading(false);
    }
  }, []);

  const loadStatus = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setLoadError(null);
      try {
        const data = await api.getChromePolicyStatus(signal);
        setStatus(data);
        syncFormFromStatus(data);
        if (data.connected) {
          void loadOrgUnits(signal);
        } else {
          setOrgUnitsData(null);
          setOrgUnitsError(null);
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        setLoadError(formatApiError(err));
      } finally {
        setLoading(false);
      }
    },
    [loadOrgUnits, syncFormFromStatus],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadStatus(controller.signal);
    return () => controller.abort();
  }, [loadStatus]);

  const handleSaveConfig = async (e: FormEvent) => {
    e.preventDefault();
    setConfigError(null);
    setSavingConfig(true);
    try {
      const updated = await api.updateChromePolicyConfig({
        customer_id: customerId.trim() || 'my_customer',
        org_unit_id: orgUnitId.trim() || null,
        org_unit_name: orgUnitName.trim() || null,
        auto_sync: autoSync,
      });
      setStatus(updated);
      syncFormFromStatus(updated);
      toast.success('Chrome Cloud Policy configuration saved.');
    } catch (err) {
      setConfigError(formatApiError(err));
    } finally {
      setSavingConfig(false);
    }
  };

  const handleSyncNow = async () => {
    if (!status?.connected || !orgUnitId.trim() || syncing) return;
    setSyncError(null);
    setConfigError(null);
    setSyncing(true);
    try {
      const trimmedOuId = orgUnitId.trim();
      const trimmedOuName = orgUnitName.trim();
      const trimmedCustomer = customerId.trim() || 'my_customer';

      const configDirty =
        trimmedOuId !== (status.org_unit_id ?? '') ||
        trimmedOuName !== (status.org_unit_name ?? '') ||
        trimmedCustomer !== status.customer_id ||
        autoSync !== status.auto_sync;

      if (configDirty) {
        const updated = await api.updateChromePolicyConfig({
          customer_id: trimmedCustomer,
          org_unit_id: trimmedOuId || null,
          org_unit_name: trimmedOuName || null,
          auto_sync: autoSync,
        });
        setStatus(updated);
        syncFormFromStatus(updated);
      }

      const result = await api.syncChromePolicy();
      if (result.ok) {
        toast.success(
          `Synced ${result.synced_extension_ids.length} extension(s) to Chrome Cloud Policy.`,
        );
      } else {
        const errMsg = result.error || 'Chrome Policy sync returned an error.';
        setSyncError(errMsg);
        toast.warning(`Chrome Policy sync warning: ${errMsg}`);
      }
      const refreshed = await api.getChromePolicyStatus();
      setStatus(refreshed);
      syncFormFromStatus(refreshed);
    } catch (err) {
      const message = formatApiError(err);
      setSyncError(message);
      toast.error(`Chrome Policy sync failed: ${message}`);
    } finally {
      setSyncing(false);
    }
  };

  const handleDisconnect = async () => {
    setDisconnecting(true);
    setDisconnectError(null);
    try {
      const updated = await api.disconnectChromePolicy();
      setStatus(updated);
      syncFormFromStatus(updated);
      setOrgUnitsData(null);
      setOrgUnitsError(null);
      setDisconnectOpen(false);
      toast.success('Disconnected Google Admin Chrome Policy sync.');
    } catch (err) {
      setDisconnectError(formatApiError(err));
    } finally {
      setDisconnecting(false);
    }
  };

  const selectedOuInList =
    orgUnitsData?.org_units.some((ou) => ou.org_unit_id === orgUnitId.trim()) ?? false;

  return (
    <section aria-labelledby="chrome-policy-heading" className="flex flex-col gap-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2
            id="chrome-policy-heading"
            className="m-0 text-xl font-semibold tracking-tight text-[var(--text-primary)]"
          >
            Chrome Cloud Policy (CBCM)
          </h2>
          <p className="mt-1 mb-0 text-sm text-[var(--text-muted)] max-w-3xl">
            Connecting Google Admin automatically pushes <code>AppExtensionInstallSources</code> (
            <code>https://tools.danprav.me/*</code>) and <code>ALLOWED</code> mode for all active
            catalog extensions to your CBCM Org Unit so users get 1-click CWS-style installs with
            zero manual Admin Console steps and zero UAC prompts.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-secondary self-start sm:self-auto"
          onClick={() => void loadStatus()}
          disabled={loading}
        >
          <RefreshIcon className="w-4 h-4" />
          <span>Refresh</span>
        </button>
      </div>

      {loadError && (
        <div className="alert alert-danger" role="alert">
          <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="flex-1">{loadError}</div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void loadStatus()}
          >
            Retry
          </button>
        </div>
      )}

      {loading && !status ? (
        <div className="panel p-12 flex flex-col items-center justify-center gap-3 text-[var(--text-muted)]">
          <span className="spinner spinner-lg" aria-hidden="true" />
          <p className="m-0 text-sm">Loading Chrome Cloud Policy status…</p>
        </div>
      ) : (
        status && (
          <>
            {/* Connection Status Card */}
            <div className="panel p-5 flex flex-col gap-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div className="flex items-start gap-3 min-w-0">
                  <span
                    className={`w-10 h-10 rounded-lg border flex items-center justify-center shrink-0 ${
                      status.connected
                        ? 'bg-[var(--success-soft)] text-[var(--success)] border-[var(--success-border)]'
                        : 'bg-[var(--warning-soft)] text-[var(--warning)] border-[var(--warning-border)]'
                    }`}
                  >
                    <ShieldCheckIcon className="w-5 h-5" />
                  </span>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="m-0 text-base font-semibold text-[var(--text-primary)]">
                        Google Admin Connection
                      </h3>
                      {status.connected ? (
                        <span className="badge badge-success">
                          Connected as {status.admin_email || status.connected_by || 'Google Admin'}
                        </span>
                      ) : (
                        <span className="badge badge-warning">Not connected</span>
                      )}
                      {status.uses_dedicated_admin_oauth && (
                        <span className="badge badge-info">Dedicated Admin OAuth</span>
                      )}
                    </div>
                    <p className="m-0 mt-1 text-xs text-[var(--text-muted)]">
                      {status.connected
                        ? `Authorized ${formatTimestamp(status.connected_at)}${status.connected_by ? ` by ${status.connected_by}` : ''}.`
                        : 'Authorize a Google Workspace / Cloud Identity administrator to manage Chrome Enterprise Core extension policies.'}
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <a
                    href="/api/admin/chrome-policy/connect"
                    className={`btn btn-sm ${status.connected ? 'btn-secondary' : 'btn-primary'}`}
                  >
                    <ShieldCheckIcon className="w-4 h-4" />
                    <span>
                      {status.connected ? 'Reconnect Google Admin' : 'Connect Google Admin'}
                    </span>
                  </a>
                  {status.connected && (
                    <button
                      type="button"
                      className="btn btn-danger-outline btn-sm"
                      onClick={() => {
                        setDisconnectError(null);
                        setDisconnectOpen(true);
                      }}
                    >
                      Disconnect
                    </button>
                  )}
                </div>
              </div>

              <details className="surface-subtle p-3.5 text-sm" open={!status.connected}>
                <summary className="cursor-pointer font-semibold text-[var(--text-primary)] select-none">
                  One-Time Setup Guide
                </summary>
                <ol className="mt-3 mb-0 ps-5 flex flex-col gap-2.5 text-xs text-[var(--text-secondary)] leading-relaxed">
                  <li>
                    In Google Cloud Console under your <code>danprav.me</code> org, enable{' '}
                    <strong>Chrome Policy API</strong> (and optionally{' '}
                    <strong>Admin SDK API</strong> to browse Org Units).
                  </li>
                  <li>
                    Create an <strong>Internal</strong> OAuth 2.0 Web client (so refresh tokens
                    never expire in 7 days and require no verification) and add this exact Redirect
                    URI:
                    <div className="code-copy-box mt-1.5">
                      <code className="font-mono">{status.oauth_redirect_uri}</code>
                      <CopyButton
                        value={status.oauth_redirect_uri}
                        label="Copy OAuth Redirect URI"
                        compact
                      />
                    </div>
                  </li>
                  <li>
                    Set Worker secrets <code>GOOGLE_ADMIN_CLIENT_ID</code> and{' '}
                    <code>GOOGLE_ADMIN_CLIENT_SECRET</code> (or reuse your default client if already
                    Internal).
                  </li>
                  <li>
                    Click <strong>Connect Google Admin</strong> above and sign in as your Google
                    Admin (e.g. <code>contact@danprav.me</code>).
                  </li>
                </ol>
              </details>
            </div>

            {/* Org Unit & Auto-Sync Configuration Form */}
            <form
              onSubmit={handleSaveConfig}
              noValidate
              aria-labelledby="cbcm-config-heading"
              className="panel p-5 flex flex-col gap-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3
                    id="cbcm-config-heading"
                    className="m-0 text-base font-semibold text-[var(--text-primary)]"
                  >
                    Org Unit &amp; Auto-Sync Configuration
                  </h3>
                  <p className="m-0 mt-0.5 text-xs text-[var(--text-muted)]">
                    Target CBCM Organizational Unit where extension allowlist and install sources
                    are applied.
                  </p>
                </div>
                {status.connected && (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void loadOrgUnits()}
                    disabled={orgUnitsLoading}
                  >
                    <RefreshIcon className="w-3.5 h-3.5" />
                    <span>{orgUnitsLoading ? 'Loading OUs…' : 'Reload Org Units'}</span>
                  </button>
                )}
              </div>

              {status.connected && orgUnitsError && (
                <div className="alert alert-warning py-2 text-xs" role="status">
                  <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>Could not fetch Org Units: {orgUnitsError}</span>
                </div>
              )}

              {status.connected &&
                orgUnitsData?.directory_api_available &&
                orgUnitsData.org_units.length > 0 && (
                  <Field
                    label="Select Org Unit (Admin SDK)"
                    hint="Choosing an Org Unit populates the Org Unit ID and display name below."
                  >
                    {(props) => (
                      <select
                        {...props}
                        name="org_unit_picker"
                        className="select text-sm"
                        value={selectedOuInList ? orgUnitId.trim() : ''}
                        disabled={savingConfig || syncing}
                        onChange={(e) => {
                          const picked = orgUnitsData.org_units.find(
                            (ou) => ou.org_unit_id === e.target.value,
                          );
                          if (picked) {
                            setOrgUnitId(picked.org_unit_id);
                            setOrgUnitName(picked.name);
                          }
                        }}
                      >
                        <option value="">— Choose an Organizational Unit —</option>
                        {orgUnitsData.org_units.map((ou) => (
                          <option key={ou.org_unit_id} value={ou.org_unit_id}>
                            {ou.name} ({ou.org_unit_path}) — {ou.org_unit_id}
                          </option>
                        ))}
                      </select>
                    )}
                  </Field>
                )}

              {status.connected &&
                orgUnitsData &&
                !orgUnitsData.directory_api_available &&
                orgUnitsData.hint && (
                  <div className="alert alert-info py-2 text-xs">
                    <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{orgUnitsData.hint}</span>
                  </div>
                )}

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <Field
                  label="Org Unit ID"
                  hint="CBCM Org Unit ID (e.g. id:03ph8a2z...)"
                >
                  {(props) => (
                    <input
                      {...props}
                      name="org_unit_id"
                      type="text"
                      className="input font-mono text-sm"
                      value={orgUnitId}
                      onChange={(e) => setOrgUnitId(e.target.value)}
                      disabled={savingConfig || syncing}
                      autoComplete="off"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      placeholder="id:03ph8a2z..."
                    />
                  )}
                </Field>

                <Field
                  label="Org Unit Name (optional)"
                  hint="Friendly display label for this OU."
                >
                  {(props) => (
                    <input
                      {...props}
                      name="org_unit_name"
                      type="text"
                      className="input text-sm"
                      value={orgUnitName}
                      onChange={(e) => setOrgUnitName(e.target.value)}
                      disabled={savingConfig || syncing}
                      placeholder="Root / Engineering"
                    />
                  )}
                </Field>

                <Field
                  label="Customer ID"
                  hint="Google Workspace customer ID (default: my_customer)."
                >
                  {(props) => (
                    <input
                      {...props}
                      name="customer_id"
                      type="text"
                      className="input font-mono text-sm"
                      value={customerId}
                      onChange={(e) => setCustomerId(e.target.value)}
                      disabled={savingConfig || syncing}
                      autoComplete="off"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      placeholder="my_customer"
                    />
                  )}
                </Field>
              </div>

              <div className="surface-subtle p-3.5">
                <label className="switch-label">
                  <input
                    type="checkbox"
                    name="auto_sync"
                    {...({ switch: '' } as Record<string, string>)}
                    checked={autoSync}
                    onChange={(e) => setAutoSync(e.target.checked)}
                    disabled={savingConfig || syncing}
                  />
                  <span className="text-sm font-medium text-[var(--text-primary)]">
                    Auto-sync to Chrome Cloud Policy whenever Chrome extensions are saved or deleted
                  </span>
                </label>
              </div>

              {configError && (
                <div className="alert alert-danger" role="alert">
                  <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{configError}</span>
                </div>
              )}

              {syncError && (
                <div className="alert alert-danger" role="alert">
                  <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{syncError}</span>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-end gap-2.5 pt-1">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void handleSyncNow()}
                  disabled={!status.connected || !orgUnitId.trim() || syncing || savingConfig}
                >
                  <RefreshIcon className="w-4 h-4" />
                  <span>{syncing ? 'Syncing Allowlist…' : 'Sync Allowlist Now'}</span>
                </button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={savingConfig || syncing}
                >
                  <span>{savingConfig ? 'Saving…' : 'Save Configuration'}</span>
                </button>
              </div>
            </form>

            {/* Live Sync Summary & Unified update.xml Card */}
            <div className="panel p-5 flex flex-col gap-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="m-0 text-base font-semibold text-[var(--text-primary)]">
                  Live Sync Summary &amp; Unified <code>update.xml</code>
                </h3>
                {status.last_sync_status === 'ok' ? (
                  <span className="badge badge-success">Last sync OK</span>
                ) : status.last_sync_status === 'error' ? (
                  <span className="badge badge-danger">Last sync failed</span>
                ) : (
                  <span className="badge">Not synced yet</span>
                )}
              </div>

              {status.last_sync_status === 'error' && status.last_sync_error && (
                <div className="alert alert-danger" role="alert">
                  <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{status.last_sync_error}</span>
                </div>
              )}

              <dl className="grid grid-cols-1 sm:grid-cols-3 gap-3 m-0">
                <div className="surface-subtle p-3.5">
                  <dt className="text-xs font-semibold text-[var(--text-muted)]">
                    Active extensions allowlisted
                  </dt>
                  <dd className="m-0 mt-1 text-lg font-semibold text-[var(--text-primary)]">
                    {status.active_extension_count}
                    {status.last_sync_at !== null && (
                      <span className="ms-2 text-xs font-normal text-[var(--text-muted)]">
                        ({status.last_synced_count} pushed last sync)
                      </span>
                    )}
                  </dd>
                </div>

                <div className="surface-subtle p-3.5">
                  <dt className="text-xs font-semibold text-[var(--text-muted)]">Last sync</dt>
                  <dd className="m-0 mt-1 text-sm font-medium text-[var(--text-primary)]">
                    {status.last_sync_at !== null ? (
                      <time dateTime={formatIsoUtc(status.last_sync_at)}>
                        {formatTimestamp(status.last_sync_at)}
                      </time>
                    ) : (
                      'Never'
                    )}
                  </dd>
                </div>

                <div className="surface-subtle p-3.5">
                  <dt className="text-xs font-semibold text-[var(--text-muted)]">
                    Target Org Unit
                  </dt>
                  <dd className="m-0 mt-1 text-sm font-medium text-[var(--text-primary)] truncate">
                    {status.org_unit_name || status.org_unit_id ? (
                      <>
                        {status.org_unit_name ? `${status.org_unit_name} ` : ''}
                        {status.org_unit_id && (
                          <code className="font-mono text-xs text-[var(--text-muted)]">
                            ({status.org_unit_id})
                          </code>
                        )}
                      </>
                    ) : (
                      <span className="text-[var(--text-muted)]">Not configured</span>
                    )}
                  </dd>
                </div>
              </dl>

              <div className="flex flex-col gap-1.5">
                <div className="text-xs font-semibold text-[var(--text-muted)]">
                  Install Sources pushed (<code>AppExtensionInstallSources</code>)
                </div>
                {status.install_sources.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {status.install_sources.map((src) => (
                      <code key={src} className="badge font-mono">
                        {src}
                      </code>
                    ))}
                  </div>
                ) : (
                  <span className="text-xs text-[var(--text-muted)]">None configured</span>
                )}
              </div>

              <div className="flex flex-col gap-1.5 border-t border-[var(--border)] pt-3">
                <div className="text-xs font-semibold text-[var(--text-primary)]">
                  Unified <code>update.xml</code> URL
                </div>
                <p className="m-0 text-xs text-[var(--text-muted)]">
                  Extension repositories can point <code>manifest.json</code>&apos;s{' '}
                  <code>update_url</code> to this endpoint for automatic Omaha updates:
                </p>
                <div className="code-copy-box">
                  <code className="font-mono">{status.unified_update_xml_url}</code>
                  <CopyButton
                    value={status.unified_update_xml_url}
                    label="Copy Unified update.xml URL"
                    compact
                  />
                </div>
              </div>
            </div>
          </>
        )
      )}

      <ConfirmDialog
        open={disconnectOpen}
        onClose={() => setDisconnectOpen(false)}
        onConfirm={() => void handleDisconnect()}
        title="Disconnect Google Admin?"
        confirmLabel="Disconnect"
        danger
        busy={disconnecting}
        error={disconnectError}
      >
        <p className="m-0 text-sm text-[var(--text-secondary)]">
          This removes the stored Google Admin OAuth refresh token and stops automatic Chrome Cloud
          Policy syncing. Existing policies already pushed to Google Admin Console remain until
          changed manually or reconnected.
        </p>
      </ConfirmDialog>
    </section>
  );
}
