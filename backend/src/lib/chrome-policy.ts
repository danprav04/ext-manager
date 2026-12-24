import type {
  ChromePolicyInlineSyncStatus,
  ChromePolicyOrgUnit,
  ChromePolicyOrgUnitsResponse,
  ChromePolicyStatus,
  ChromePolicySyncResult,
} from '@extmanager/shared';
import { isValidExtensionId } from '@extmanager/shared';
import { normalizeOrigin, nowEpochSeconds, type WorkerEnv } from '../env';
import { decryptSecret } from './crypto';
import { AppError } from './errors';
import { refreshGoogleAccessToken } from './google';

export const CHROME_POLICY_CONFIG_ID = 'default' as const;
export const CHROME_POLICY_SECRET_AAD = {
  scope: 'system',
  name: 'chrome_policy_refresh_token',
  id: 'default',
} as const;

const ORG_UNIT_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const DIRECTORY_API_BASE = 'https://admin.googleapis.com/admin/directory/v1';
const CHROME_POLICY_API_BASE = 'https://chromepolicy.googleapis.com/v1';
const BATCH_CHUNK_SIZE = 50;
const CWS_UPDATE_HOST = 'clients2.google.com';
const CWS_UPDATE_PATH = '/service/update2/crx';

function isSelfHostedExtension(updateXmlUrl: string | null, crxUrl: string | null): boolean {
  if (crxUrl && crxUrl.trim().length > 0) return true;
  if (!updateXmlUrl) return true;
  try {
    const u = new URL(updateXmlUrl);
    return !(u.hostname.toLowerCase() === CWS_UPDATE_HOST && u.pathname === CWS_UPDATE_PATH);
  } catch {
    return true;
  }
}

export interface ChromePolicyConfigRow {
  id: string;
  customer_id: string;
  org_unit_id: string | null;
  org_unit_name: string | null;
  admin_email: string | null;
  refresh_token_ciphertext_b64: string | null;
  refresh_token_iv_b64: string | null;
  key_version: number;
  auto_sync: number;
  last_sync_at: number | null;
  last_sync_status: string | null;
  last_sync_error: string | null;
  last_synced_count: number;
  connected_by: string | null;
  connected_at: number | null;
  updated_at: number;
}

export function getAdminOAuthCredentials(env: WorkerEnv): {
  clientId: string;
  clientSecret: string;
  dedicated: boolean;
} {
  const adminClientId = env.GOOGLE_ADMIN_CLIENT_ID?.trim() ?? '';
  const adminClientSecret = env.GOOGLE_ADMIN_CLIENT_SECRET?.trim() ?? '';
  if (adminClientId.length > 0 && adminClientSecret.length > 0) {
    return {
      clientId: adminClientId,
      clientSecret: adminClientSecret,
      dedicated: true,
    };
  }
  return {
    clientId: env.GOOGLE_CLIENT_ID?.trim() ?? '',
    clientSecret: env.GOOGLE_CLIENT_SECRET?.trim() ?? '',
    dedicated: false,
  };
}

export function normalizeOrgUnitId(raw: string | null | undefined): string | null {
  if (raw === null || raw === undefined) return null;
  let val = raw.trim();
  if (val.length === 0) return null;
  if (val.toLowerCase().startsWith('orgunits/')) {
    val = val.slice('orgunits/'.length);
  }
  if (val.toLowerCase().startsWith('id:')) {
    val = val.slice('id:'.length);
  }
  return ORG_UNIT_ID_RE.test(val) ? val : null;
}

export function buildInstallSources(env: WorkerEnv): string[] {
  const sources = new Set<string>();
  const publicOrigin = normalizeOrigin(env.PUBLIC_BASE_URL);
  if (publicOrigin && (publicOrigin.startsWith('https://') || publicOrigin.startsWith('http://'))) {
    sources.add(`${publicOrigin}/*`);
  }
  const extId = env.MANAGER_EXTENSION_ID?.trim() ?? '';
  if (isValidExtensionId(extId)) {
    sources.add(`chrome-extension://${extId}/*`);
  }
  return Array.from(sources);
}

export function buildUnifiedUpdateXmlUrl(env: WorkerEnv): string {
  const publicOrigin = normalizeOrigin(env.PUBLIC_BASE_URL);
  return `${publicOrigin}/api/extensions/update.xml`;
}

export async function getDecryptedRefreshToken(
  env: WorkerEnv,
  row: Pick<ChromePolicyConfigRow, 'refresh_token_ciphertext_b64' | 'refresh_token_iv_b64'>,
): Promise<string> {
  if (!row.refresh_token_ciphertext_b64 || !row.refresh_token_iv_b64) {
    throw new AppError(400, 'BAD_REQUEST', 'Chrome Policy Google Admin is not connected');
  }
  return decryptSecret(
    env.MASTER_ENCRYPTION_KEY,
    row.refresh_token_ciphertext_b64,
    row.refresh_token_iv_b64,
    CHROME_POLICY_SECRET_AAD,
  );
}

async function loadChromePolicyConfigRow(db: D1Database): Promise<ChromePolicyConfigRow | null> {
  return db
    .prepare(
      `SELECT id, customer_id, org_unit_id, org_unit_name, admin_email,
              refresh_token_ciphertext_b64, refresh_token_iv_b64, key_version, auto_sync,
              last_sync_at, last_sync_status, last_sync_error, last_synced_count,
              connected_by, connected_at, updated_at
       FROM chrome_policy_config
       WHERE id = ?`,
    )
    .bind(CHROME_POLICY_CONFIG_ID)
    .first<ChromePolicyConfigRow>();
}

export async function getChromePolicyStatus(env: WorkerEnv): Promise<ChromePolicyStatus> {
  const managerExtId = env.MANAGER_EXTENSION_ID?.trim() ?? '';
  const [row, countRow] = await Promise.all([
    loadChromePolicyConfigRow(env.DB),
    env.DB.prepare(
      `SELECT COUNT(*) AS cnt
       FROM catalog_items
       WHERE type = 'chrome_extension' AND is_active = 1 AND id != ?`,
    )
      .bind(managerExtId)
      .first<{ cnt: number }>(),
  ]);

  const creds = getAdminOAuthCredentials(env);
  const publicOrigin = normalizeOrigin(env.PUBLIC_BASE_URL);
  const connected = Boolean(row?.refresh_token_ciphertext_b64 && row?.refresh_token_iv_b64);

  return {
    connected,
    uses_dedicated_admin_oauth: creds.dedicated,
    oauth_redirect_uri: `${publicOrigin}/auth/chrome-policy/callback`,
    customer_id: row?.customer_id ?? 'my_customer',
    org_unit_id: row?.org_unit_id ?? null,
    org_unit_name: row?.org_unit_name ?? null,
    admin_email: row?.admin_email ?? null,
    auto_sync: row ? row.auto_sync === 1 : true,
    install_sources: buildInstallSources(env),
    unified_update_xml_url: buildUnifiedUpdateXmlUrl(env),
    active_extension_count: Number(countRow?.cnt ?? 0),
    last_sync_at: row?.last_sync_at ?? null,
    last_sync_status:
      row?.last_sync_status === 'ok' || row?.last_sync_status === 'error'
        ? row.last_sync_status
        : null,
    last_sync_error: row?.last_sync_error ?? null,
    last_synced_count: row?.last_synced_count ?? 0,
    connected_by: row?.connected_by ?? null,
    connected_at: row?.connected_at ?? null,
  };
}

async function extractGoogleApiErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const data = (await res.json()) as { error?: { message?: unknown } } | null;
    if (data && typeof data.error?.message === 'string' && data.error.message.trim().length > 0) {
      return `${fallback}: ${data.error.message.trim()}`.slice(0, 500);
    }
  } catch {
    // Ignore non-JSON error bodies.
  }
  return fallback;
}

export async function listChromePolicyOrgUnits(
  env: WorkerEnv,
): Promise<ChromePolicyOrgUnitsResponse> {
  const row = await loadChromePolicyConfigRow(env.DB);
  if (!row || !row.refresh_token_ciphertext_b64 || !row.refresh_token_iv_b64) {
    throw new AppError(400, 'BAD_REQUEST', 'Chrome Policy Google Admin is not connected');
  }

  const refreshToken = await getDecryptedRefreshToken(env, row);
  const creds = getAdminOAuthCredentials(env);
  if (!creds.clientId || !creds.clientSecret) {
    throw new AppError(500, 'INTERNAL', 'Google OAuth credentials are not configured');
  }

  let accessToken: string;
  try {
    ({ accessToken } = await refreshGoogleAccessToken({
      refreshToken,
      clientId: creds.clientId,
      clientSecret: creds.clientSecret,
    }));
  } catch (err) {
    throw new AppError(
      502,
      'UPSTREAM_ERROR',
      err instanceof Error ? err.message : 'Failed to refresh Google access token',
    );
  }

  const customerId = row.customer_id || 'my_customer';
  const url = `${DIRECTORY_API_BASE}/customer/${encodeURIComponent(customerId)}/orgunits?type=all`;
  let res: Response;
  try {
    res = await fetch(url, {
      method: 'GET',
      headers: { Authorization: `Bearer ${accessToken}` },
    });
  } catch (err) {
    throw new AppError(
      502,
      'UPSTREAM_ERROR',
      `Failed to query Google Admin Directory API: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (res.status === 403 || res.status === 404) {
    return {
      org_units: [],
      directory_api_available: false,
      hint: 'Enable Admin SDK API in GCP to browse OUs, or paste your Org Unit ID manually.',
    };
  }

  if (!res.ok) {
    const msg = await extractGoogleApiErrorMessage(res, `Directory API returned HTTP ${res.status}`);
    throw new AppError(502, 'UPSTREAM_ERROR', msg);
  }

  const payload = (await res.json()) as {
    organizationUnits?: Array<{
      orgUnitId?: unknown;
      name?: unknown;
      orgUnitPath?: unknown;
    }>;
  };

  const rawUnits = Array.isArray(payload.organizationUnits) ? payload.organizationUnits : [];
  const orgUnits: ChromePolicyOrgUnit[] = [];
  for (const unit of rawUnits) {
    if (typeof unit.orgUnitId !== 'string') continue;
    const normalizedId = normalizeOrgUnitId(unit.orgUnitId);
    if (!normalizedId) continue;
    const orgUnitPath =
      typeof unit.orgUnitPath === 'string' && unit.orgUnitPath.length > 0 ? unit.orgUnitPath : '/';
    const name =
      typeof unit.name === 'string' && unit.name.trim().length > 0 ? unit.name.trim() : orgUnitPath;
    orgUnits.push({
      org_unit_id: normalizedId,
      name,
      org_unit_path: orgUnitPath,
    });
  }

  return {
    org_units: orgUnits,
    directory_api_available: true,
  };
}

export async function syncAllowlistToChromePolicy(
  env: WorkerEnv,
  opts?: { removedExtensionIds?: string[] },
): Promise<ChromePolicySyncResult> {
  const row = await loadChromePolicyConfigRow(env.DB);
  if (!row || !row.refresh_token_ciphertext_b64 || !row.refresh_token_iv_b64) {
    throw new AppError(400, 'BAD_REQUEST', 'Chrome Policy Google Admin is not connected');
  }

  const orgUnitId = normalizeOrgUnitId(row.org_unit_id);
  if (!orgUnitId) {
    throw new AppError(400, 'BAD_REQUEST', 'Target Chrome Org Unit ID is not configured');
  }

  const managerExtId = env.MANAGER_EXTENSION_ID?.trim() ?? '';
  const { results: activeRows } = await env.DB.prepare(
    `SELECT ci.id, cm.update_xml_url, cm.crx_url
     FROM catalog_items ci
     LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id
     WHERE ci.type = 'chrome_extension' AND ci.is_active = 1
     ORDER BY ci.id ASC`,
  ).all<{ id: string; update_xml_url: string | null; crx_url: string | null }>();

  const syncedExtensions = activeRows.filter(
    (r) => r.id !== managerExtId && isValidExtensionId(r.id),
  );
  const syncedExtensionIds = syncedExtensions.map((r) => r.id);
  const unifiedUpdateXmlUrl = buildUnifiedUpdateXmlUrl(env);

  const removedIds = Array.from(
    new Set(
      (opts?.removedExtensionIds ?? []).filter(
        (id) => id !== managerExtId && isValidExtensionId(id),
      ),
    ),
  );

  const installSources = buildInstallSources(env);
  const customerId = row.customer_id || 'my_customer';
  const targetResource = `orgunits/${orgUnitId}`;
  const now = nowEpochSeconds();

  try {
    const refreshToken = await getDecryptedRefreshToken(env, row);
    const creds = getAdminOAuthCredentials(env);
    if (!creds.clientId || !creds.clientSecret) {
      throw new Error('Google OAuth credentials are not configured');
    }

    const { accessToken } = await refreshGoogleAccessToken({
      refreshToken,
      clientId: creds.clientId,
      clientSecret: creds.clientSecret,
    });

    const batchModifyUrl = `${CHROME_POLICY_API_BASE}/customers/${encodeURIComponent(customerId)}/policies/orgunits:batchModify`;
    const batchInheritUrl = `${CHROME_POLICY_API_BASE}/customers/${encodeURIComponent(customerId)}/policies/orgunits:batchInherit`;

    // Note: Chrome Policy API requires all targets in a single batchModify call to share the same
    // additionalTargetKeys key names, so AppExtensionInstallSources (no additionalTargetKeys) and
    // per-app InstallType/AppInstallationUrl (app_id additionalTargetKey) are sent separately.
    if (installSources.length > 0) {
      const installSourcesRes = await fetch(batchModifyUrl, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          requests: [
            {
              policyTargetKey: { targetResource },
              policyValue: {
                policySchema: 'chrome.users.appsconfig.AppExtensionInstallSources',
                value: { extensionInstallSources: installSources },
              },
              updateMask: { paths: 'extensionInstallSources' },
            },
          ],
        }),
      });
      if (!installSourcesRes.ok) {
        throw new Error(
          await extractGoogleApiErrorMessage(
            installSourcesRes,
            `Chrome Policy AppExtensionInstallSources batchModify failed with HTTP ${installSourcesRes.status}`,
          ),
        );
      }
    }

    for (let i = 0; i < syncedExtensions.length; i += BATCH_CHUNK_SIZE) {
      const chunk = syncedExtensions.slice(i, i + BATCH_CHUNK_SIZE);
      const requests: Array<Record<string, unknown>> = [];
      for (const ext of chunk) {
        const policyTargetKey = {
          targetResource,
          additionalTargetKeys: { app_id: `chrome:${ext.id}` },
        };
        requests.push({
          policyTargetKey,
          policyValue: {
            policySchema: 'chrome.users.apps.InstallType',
            value: { appInstallType: 'ALLOWED' },
          },
          updateMask: { paths: 'appInstallType' },
        });
        // Google Chrome Policy API requires an explicit AppInstallationUrl for self-hosted (non-CWS) apps.
        if (isSelfHostedExtension(ext.update_xml_url, ext.crx_url)) {
          requests.push({
            policyTargetKey,
            policyValue: {
              policySchema: 'chrome.users.apps.AppInstallationUrl',
              value: { installationUrl: unifiedUpdateXmlUrl },
            },
            updateMask: { paths: 'installationUrl' },
          });
        }
      }

      const installTypeRes = await fetch(batchModifyUrl, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ requests }),
      });
      if (!installTypeRes.ok) {
        throw new Error(
          await extractGoogleApiErrorMessage(
            installTypeRes,
            `Chrome Policy InstallType batchModify failed with HTTP ${installTypeRes.status}`,
          ),
        );
      }
    }

    for (let i = 0; i < removedIds.length; i += BATCH_CHUNK_SIZE) {
      const chunk = removedIds.slice(i, i + BATCH_CHUNK_SIZE);
      const inheritRes = await fetch(batchInheritUrl, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          requests: chunk.map((extId) => ({
            policyTargetKey: {
              targetResource,
              additionalTargetKeys: { app_id: `chrome:${extId}` },
            },
            policySchema: 'chrome.users.apps.*',
          })),
        }),
      });
      if (!inheritRes.ok) {
        throw new Error(
          await extractGoogleApiErrorMessage(
            inheritRes,
            `Chrome Policy batchInherit failed with HTTP ${inheritRes.status}`,
          ),
        );
      }
    }

    await env.DB.prepare(
      `UPDATE chrome_policy_config
       SET last_sync_at = ?, last_sync_status = 'ok', last_sync_error = NULL,
           last_synced_count = ?, updated_at = ?
       WHERE id = ?`,
    )
      .bind(now, syncedExtensionIds.length, now, CHROME_POLICY_CONFIG_ID)
      .run();

    return {
      ok: true,
      synced_extension_ids: syncedExtensionIds,
      install_sources: installSources,
      org_unit_id: orgUnitId,
      synced_at: now,
    };
  } catch (err) {
    const errorMessage = (err instanceof Error ? err.message : String(err)).slice(0, 500);
    await env.DB.prepare(
      `UPDATE chrome_policy_config
       SET last_sync_at = ?, last_sync_status = 'error', last_sync_error = ?, updated_at = ?
       WHERE id = ?`,
    )
      .bind(now, errorMessage, now, CHROME_POLICY_CONFIG_ID)
      .run();

    return {
      ok: false,
      synced_extension_ids: [],
      install_sources: installSources,
      org_unit_id: orgUnitId,
      synced_at: now,
      error: errorMessage,
    };
  }
}

export async function tryAutoSyncChromePolicy(
  env: WorkerEnv,
  opts?: { removedExtensionIds?: string[] },
): Promise<ChromePolicyInlineSyncStatus> {
  try {
    const row = await loadChromePolicyConfigRow(env.DB);
    if (
      !row ||
      !row.refresh_token_ciphertext_b64 ||
      !row.refresh_token_iv_b64 ||
      !normalizeOrgUnitId(row.org_unit_id) ||
      row.auto_sync !== 1
    ) {
      return { attempted: false, ok: true };
    }

    const result = await syncAllowlistToChromePolicy(env, opts);
    if (!result.ok) {
      return {
        attempted: true,
        ok: false,
        error: result.error ?? 'Chrome Policy sync failed',
      };
    }

    return {
      attempted: true,
      ok: true,
      synced_count: result.synced_extension_ids.length,
    };
  } catch (err) {
    return {
      attempted: true,
      ok: false,
      error: (err instanceof Error ? err.message : String(err)).slice(0, 500),
    };
  }
}
