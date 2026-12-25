import type {
  CatalogItem,
  ChromePolicyOrgUnitsResponse,
  ChromePolicyStatus,
  ChromePolicySyncResult,
  GitHubImportResult,
  UserCatalogItem,
} from '@extmanager/shared';
import { env, exports } from 'cloudflare:workers';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  nowEpochSeconds,
  REAUTH_WINDOW_SECONDS,
  SESSION_COOKIE_NAME,
  WEB_SESSION_TTL_SECONDS,
} from '../src/env';
import { CHROME_POLICY_SECRET_AAD, normalizeOrgUnitId } from '../src/lib/chrome-policy';
import { encryptSecret } from '../src/lib/crypto';
import { buildGoogleAdminAuthUrl, CHROME_POLICY_SCOPES } from '../src/lib/google';
import { hmacSha256Hex } from '../src/lib/tokens';
import { runScheduledCleanup } from '../src/scheduled';

const BASE = 'https://ext-manager.test';
const MANAGER_EXT_ID = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const EXT_ID_1 = 'abcdefghijklmnopabcdefghijklmnop';
const EXT_ID_2 = 'ponmlkjihgfedcbaponmlkjihgfedcba';
const CWS_EXT_ID = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
const UPDATE_URL_1 = 'https://github.com/myorg/myext/releases/latest/download/update.xml';
const CRX_URL_1 = 'https://github.com/myorg/myext/releases/download/v1.0.0/myext.crx';
const CRX_URL_2 = 'https://github.com/myorg/otherext/releases/download/v2.0.0/other.crx';
const CWS_UPDATE_URL = 'https://clients2.google.com/service/update2/crx';

async function resetDb(): Promise<void> {
  await env.DB.batch([
    env.DB.prepare('DELETE FROM audit_logs'),
    env.DB.prepare('DELETE FROM tool_tokens'),
    env.DB.prepare('DELETE FROM item_access'),
    env.DB.prepare('DELETE FROM item_artifacts'),
    env.DB.prepare('DELETE FROM chrome_extension_meta'),
    env.DB.prepare('DELETE FROM catalog_items'),
    env.DB.prepare('DELETE FROM companion_releases'),
    env.DB.prepare('DELETE FROM secrets'),
    env.DB.prepare('DELETE FROM sessions'),
    env.DB.prepare('DELETE FROM oauth_states'),
    env.DB.prepare('DELETE FROM chrome_policy_oauth_states'),
    env.DB.prepare('DELETE FROM chrome_policy_config'),
    env.DB.prepare('DELETE FROM auth_handoffs'),
    env.DB.prepare('DELETE FROM users'),
  ]);
}

async function seedUserAndSession(opts: {
  email: string;
  role: 'admin' | 'user';
  rawToken: string;
  authTime?: number;
}): Promise<void> {
  const now = nowEpochSeconds();
  const tokenHash = await hmacSha256Hex(env.JWT_SECRET, opts.rawToken);
  const authTime = opts.authTime ?? now;

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO users (id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at)
       VALUES (?, ?, ?, NULL, ?, 'approved', 'system:test', ?, ?, ?)
       ON CONFLICT(email) DO NOTHING`,
    ).bind(crypto.randomUUID(), opts.email, 'Admin', opts.role, now, now, now),
    env.DB.prepare(
      `INSERT INTO sessions (token_hash, id, email, client, created_at, last_seen_at, expires_at, auth_time, user_agent, ip)
       VALUES (?, ?, ?, 'web', ?, ?, ?, ?, 'vitest', '127.0.0.1')`,
    ).bind(tokenHash, crypto.randomUUID(), opts.email, now, now, now + WEB_SESSION_TTL_SECONDS, authTime),
  ]);
}

async function seedConnectedChromePolicy(opts?: {
  orgUnitId?: string | null;
  orgUnitName?: string | null;
  autoSync?: boolean;
  customerId?: string;
}): Promise<void> {
  const now = nowEpochSeconds();
  const encrypted = await encryptSecret(
    env.MASTER_ENCRYPTION_KEY,
    'test-refresh-token-value',
    CHROME_POLICY_SECRET_AAD,
  );
  await env.DB.prepare(
    `INSERT INTO chrome_policy_config (
       id, customer_id, org_unit_id, org_unit_name, admin_email,
       refresh_token_ciphertext_b64, refresh_token_iv_b64, key_version,
       auto_sync, connected_by, connected_at, updated_at
     )
     VALUES ('default', ?, ?, ?, 'gadmin@example.com', ?, ?, ?, ?, 'admin@example.com', ?, ?)`,
  )
    .bind(
      opts?.customerId ?? 'my_customer',
      opts?.orgUnitId !== undefined ? opts.orgUnitId : '03ph8a2z2211223',
      opts?.orgUnitName !== undefined ? opts.orgUnitName : 'Engineering',
      encrypted.ciphertext_b64,
      encrypted.iv_b64,
      encrypted.key_version,
      opts?.autoSync === false ? 0 : 1,
      now,
      now,
    )
    .run();
}

function workerFetch(path: string, init?: RequestInit): Promise<Response> {
  return exports.default.fetch(new Request(`${BASE}${path}`, init));
}

function cookieHeaders(token: string): Record<string, string> {
  return {
    Cookie: `${SESSION_COOKIE_NAME}=${token}`,
    'Content-Type': 'application/json',
    Origin: BASE,
    'X-EM-CSRF': '1',
  };
}

describe('Architecture 1: Public CRX/Omaha endpoints & Chrome Policy API sync', () => {
  beforeEach(async () => {
    await resetDb();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('serves unauthenticated Omaha update.xml filtered by x param and excludes CWS-only extensions', async () => {
    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', rawToken: 'adm-tok' });

    // Create 2 self-hosted extensions + 1 CWS-only extension + 1 inactive extension
    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        id: EXT_ID_1,
        type: 'chrome_extension',
        name: 'Ext One',
        version: '1.2.3',
        update_xml_url: UPDATE_URL_1,
        crx_url: CRX_URL_1,
        is_public_to_team: true,
      }),
    });
    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        id: EXT_ID_2,
        type: 'chrome_extension',
        name: 'Ext Two',
        version: '2.0.0',
        update_xml_url: 'https://github.com/myorg/otherext/releases/latest/download/update.xml',
      }),
    });
    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        id: CWS_EXT_ID,
        type: 'chrome_extension',
        name: 'CWS Ext',
        version: '3.0.0',
        update_xml_url: CWS_UPDATE_URL,
      }),
    });

    // Unauthenticated request without x params returns all active self-hosted extensions
    const allRes = await workerFetch('/api/extensions/update.xml');
    expect(allRes.status).toBe(200);
    expect(allRes.headers.get('Content-Type')).toBe('application/xml; charset=utf-8');
    const allXml = await allRes.text();
    expect(allXml).toContain(`appid="${EXT_ID_1}"`);
    expect(allXml).toContain(`codebase="${BASE}/api/extensions/crx/${EXT_ID_1}.crx"`);
    expect(allXml).toContain('version="1.2.3"');
    expect(allXml).toContain(`appid="${EXT_ID_2}"`);
    expect(allXml).not.toContain(CWS_EXT_ID);

    // Filtered by Omaha x param
    const filteredRes = await workerFetch(
      `/api/extensions/update.xml?x=${encodeURIComponent(`id=${EXT_ID_1}&v=1.0.0&uc`)}`,
    );
    expect(filteredRes.status).toBe(200);
    const filteredXml = await filteredRes.text();
    expect(filteredXml).toContain(`appid="${EXT_ID_1}"`);
    expect(filteredXml).not.toContain(`appid="${EXT_ID_2}"`);
  });

  it('streams .crx from crx_url or resolves codebase from update_xml_url without Content-Disposition', async () => {
    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', rawToken: 'adm-tok' });

    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        id: EXT_ID_1,
        type: 'chrome_extension',
        name: 'Direct CRX Ext',
        version: '1.0.0',
        update_xml_url: UPDATE_URL_1,
        crx_url: CRX_URL_1,
      }),
    });

    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        id: EXT_ID_2,
        type: 'chrome_extension',
        name: 'Manifest CRX Ext',
        version: '2.0.0',
        update_xml_url: 'https://github.com/myorg/otherext/releases/latest/download/update.xml',
      }),
    });

    const crxBytes = new Uint8Array([0x43, 0x72, 0x32, 0x34, 0x03, 0x00, 0x00, 0x00]); // "Cr24..."
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url === CRX_URL_1) {
        return new Response(null, {
          status: 302,
          headers: {
            Location: 'https://objects.githubusercontent.com/github-production-release-asset/123/myext.crx',
          },
        });
      }
      if (url === 'https://objects.githubusercontent.com/github-production-release-asset/123/myext.crx') {
        return new Response(crxBytes, {
          status: 200,
          headers: { 'Content-Length': String(crxBytes.byteLength) },
        });
      }
      if (url === 'https://github.com/myorg/otherext/releases/latest/download/update.xml') {
        const xml = `<?xml version="1.0" encoding="UTF-8"?>
          <gupdate xmlns="http://www.google.com/update2/response" protocol="2.0">
            <app appid="${EXT_ID_1}">
              <updatecheck codebase="https://github.com/myorg/wrong/releases/download/v1/wrong.crx" version="1.0.0" />
            </app>
            <app appid="${EXT_ID_2}">
              <updatecheck codebase="https://github.com/myorg/otherext/releases/download/v2.0.0/other.crx?a=1&amp;b=2" version="2.0.0" />
            </app>
          </gupdate>`;
        return new Response(xml, { status: 200 });
      }
      if (url === `${CRX_URL_2}?a=1&b=2`) {
        return new Response(crxBytes, {
          status: 200,
          headers: { 'Content-Length': String(crxBytes.byteLength) },
        });
      }
      return new Response('Not found', { status: 404 });
    });

    // 1) Direct crx_url with GitHub -> objects.githubusercontent.com redirect
    const res1 = await workerFetch(`/api/extensions/crx/${EXT_ID_1}.crx`);
    expect(res1.status).toBe(200);
    expect(res1.headers.get('Content-Type')).toBe('application/x-chrome-extension');
    expect(res1.headers.get('Content-Disposition')).toBeNull();
    expect(res1.headers.get('Cache-Control')).toBe('no-store');
    expect(res1.headers.get('Content-Length')).toBe(String(crxBytes.byteLength));
    expect(new Uint8Array(await res1.arrayBuffer())).toEqual(crxBytes);

    // 2) Fallback resolution from update_xml_url matching correct appid and decoding &amp;
    const res2 = await workerFetch(`/api/extensions/crx/${EXT_ID_2}.crx`);
    expect(res2.status).toBe(200);
    expect(res2.headers.get('Content-Type')).toBe('application/x-chrome-extension');
    expect(new Uint8Array(await res2.arrayBuffer())).toEqual(crxBytes);

    expect(fetchSpy).toHaveBeenCalled();

    // 3) Invalid ID / missing / non-.crx rejected with 404
    expect((await workerFetch('/api/extensions/crx/invalid.crx')).status).toBe(404);
    expect((await workerFetch(`/api/extensions/crx/${CWS_EXT_ID}.crx`)).status).toBe(404);
  });

  it('serves escaped install HTML page with meta refresh and redirects CWS-only extensions', async () => {
    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', rawToken: 'adm-tok' });

    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        id: EXT_ID_1,
        type: 'chrome_extension',
        name: 'My <script>alert(1)</script> Ext',
        description: 'Safe & "quoted" description',
        version: '1.0.0',
        update_xml_url: UPDATE_URL_1,
        crx_url: CRX_URL_1,
      }),
    });

    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        id: CWS_EXT_ID,
        type: 'chrome_extension',
        name: 'Store Ext',
        version: '1.0.0',
        update_xml_url: CWS_UPDATE_URL,
      }),
    });

    const installRes = await workerFetch(`/api/extensions/install/${EXT_ID_1}`);
    expect(installRes.status).toBe(200);
    expect(installRes.headers.get('Content-Type')).toBe('text/html; charset=utf-8');
    expect(installRes.headers.get('Referrer-Policy')).toBe('same-origin');
    expect(installRes.headers.get('Content-Security-Policy')).toContain("default-src 'self'");
    const html = await installRes.text();
    expect(html).toContain(`<meta http-equiv="refresh" content="0;url=/api/extensions/crx/${EXT_ID_1}.crx">`);
    expect(html).toContain(`href="/api/extensions/crx/${EXT_ID_1}.crx"`);
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('Safe &amp; &quot;quoted&quot; description');
    expect(html).not.toContain('<script>');

    const cwsRes = await workerFetch(`/api/extensions/install/${CWS_EXT_ID}`, {
      redirect: 'manual',
    });
    expect(cwsRes.status).toBe(302);
    expect(cwsRes.headers.get('Location')).toBe(`https://chromewebstore.google.com/detail/${CWS_EXT_ID}`);
  });

  it('builds Google Admin OAuth URL with offline access and Chrome Policy scopes', async () => {
    const authUrl = await buildGoogleAdminAuthUrl({
      clientId: 'admin-client-id',
      redirectUri: `${BASE}/auth/chrome-policy/callback`,
      state: 'state-123',
      nonce: 'nonce-456',
      codeVerifier: 'verifier_value_that_is_long_enough_for_pkce_checks_123456',
    });
    const parsed = new URL(authUrl);
    expect(parsed.searchParams.get('access_type')).toBe('offline');
    expect(parsed.searchParams.get('prompt')).toBe('consent select_account');
    expect(parsed.searchParams.get('include_granted_scopes')).toBe('true');
    expect(parsed.searchParams.get('code_challenge_method')).toBe('S256');
    expect(parsed.searchParams.get('scope')).toBe(CHROME_POLICY_SCOPES.join(' '));
  });

  it('manages Chrome Policy config, OU listing, manual & auto-sync, batchInherit, and disconnect', async () => {
    expect(normalizeOrgUnitId('id:03ph8a2z2211223')).toBe('03ph8a2z2211223');
    expect(normalizeOrgUnitId('orgunits/03ph8a2z2211223')).toBe('03ph8a2z2211223');
    expect(normalizeOrgUnitId('  invalid space  ')).toBeNull();

    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', rawToken: 'adm-tok' });

    // 1) Initial status (disconnected)
    const initStatusRes = await workerFetch('/api/admin/chrome-policy/status', {
      headers: cookieHeaders('adm-tok'),
    });
    expect(initStatusRes.status).toBe(200);
    const initStatus = (await initStatusRes.json()) as ChromePolicyStatus;
    expect(initStatus.connected).toBe(false);
    expect(initStatus.install_sources).toEqual([
      `${BASE}/*`,
      `chrome-extension://${MANAGER_EXT_ID}/*`,
    ]);
    expect(initStatus.unified_update_xml_url).toBe(`${BASE}/api/extensions/update.xml`);

    // 2) Start OAuth connect stores state and redirects
    const connectRes = await workerFetch('/api/admin/chrome-policy/connect', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=adm-tok` },
      redirect: 'manual',
    });
    expect(connectRes.status).toBe(302);
    const location = connectRes.headers.get('Location') ?? '';
    expect(location).toContain('https://accounts.google.com/o/oauth2/v2/auth');
    expect(location).toContain('access_type=offline');

    // Callback with invalid state redirects with chrome_policy_error
    const badCbRes = await workerFetch('/auth/chrome-policy/callback?state=bad&code=abc', {
      redirect: 'manual',
    });
    expect(badCbRes.status).toBe(302);
    expect(badCbRes.headers.get('Location')).toBe('/?tab=chrome-policy&chrome_policy_error=invalid_state');

    // 3) PUT /config requires fresh auth
    const staleTime = nowEpochSeconds() - REAUTH_WINDOW_SECONDS - 60;
    await seedUserAndSession({
      email: 'admin@example.com',
      role: 'admin',
      rawToken: 'stale-tok',
      authTime: staleTime,
    });
    const staleCfgRes = await workerFetch('/api/admin/chrome-policy/config', {
      method: 'PUT',
      headers: cookieHeaders('stale-tok'),
      body: JSON.stringify({ org_unit_id: 'id:03ph8a2z2211223', auto_sync: true }),
    });
    expect(staleCfgRes.status).toBe(403);
    expect(((await staleCfgRes.json()) as { error: { code: string } }).error.code).toBe('REAUTH_REQUIRED');

    // Fresh PUT /config normalizes org_unit_id
    const cfgRes = await workerFetch('/api/admin/chrome-policy/config', {
      method: 'PUT',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        org_unit_id: 'id:03ph8a2z2211223',
        org_unit_name: 'Engineering',
        customer_id: 'my_customer',
        auto_sync: true,
      }),
    });
    expect(cfgRes.status).toBe(200);
    const cfgStatus = (await cfgRes.json()) as ChromePolicyStatus;
    expect(cfgStatus.org_unit_id).toBe('03ph8a2z2211223');
    expect(cfgStatus.org_unit_name).toBe('Engineering');

    // 4) Sync before connected fails with 400 BAD_REQUEST
    const unconnSync = await workerFetch('/api/admin/chrome-policy/sync', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
    });
    expect(unconnSync.status).toBe(400);

    // 5) Seed connected state & test OU listing + Directory API 403 fallback + sync
    await env.DB.prepare('DELETE FROM chrome_policy_config').run();
    await seedConnectedChromePolicy({ orgUnitId: '03ph8a2z2211223', autoSync: true });

    // Seed Manager extension (MUST be excluded from ALLOWED) + one regular extension
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO catalog_items (id, type, name, version, is_active, is_public_to_team, allow_downgrade, created_at, updated_at)
         VALUES (?, 'chrome_extension', 'Manager', '1.0.0', 1, 1, 0, 1, 1)`,
      ).bind(MANAGER_EXT_ID),
      env.DB.prepare(
        `INSERT INTO chrome_extension_meta (item_id, update_xml_url) VALUES (?, ?)`,
      ).bind(MANAGER_EXT_ID, UPDATE_URL_1),
      env.DB.prepare(
        `INSERT INTO catalog_items (id, type, name, version, is_active, is_public_to_team, allow_downgrade, created_at, updated_at)
         VALUES (?, 'chrome_extension', 'Ext One', '1.0.0', 1, 1, 0, 1, 1)`,
      ).bind(EXT_ID_1),
      env.DB.prepare(
        `INSERT INTO chrome_extension_meta (item_id, update_xml_url, crx_url) VALUES (?, ?, ?)`,
      ).bind(EXT_ID_1, UPDATE_URL_1, CRX_URL_1),
    ]);

    const recordedPolicyCalls: Array<{ url: string; body: unknown }> = [];
    let directoryStatus = 200;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url === 'https://oauth2.googleapis.com/token') {
        return new Response(
          JSON.stringify({ access_token: 'mock-access-token', expires_in: 3600 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.startsWith('https://admin.googleapis.com/admin/directory/v1/')) {
        if (directoryStatus === 403) {
          return new Response(JSON.stringify({ error: { message: 'API disabled' } }), { status: 403 });
        }
        return new Response(
          JSON.stringify({
            organizationUnits: [
              { orgUnitId: 'id:03ph8a2z2211223', name: 'Engineering', orgUnitPath: '/Engineering' },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.startsWith('https://chromepolicy.googleapis.com/v1/')) {
        const parsedBody = typeof init?.body === 'string' ? JSON.parse(init.body) : null;
        recordedPolicyCalls.push({ url, body: parsedBody });
        return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('Unexpected fetch', { status: 500 });
    });

    // OU listing (200)
    const ouRes = await workerFetch('/api/admin/chrome-policy/orgunits', {
      headers: cookieHeaders('adm-tok'),
    });
    expect(ouRes.status).toBe(200);
    const ouBody = (await ouRes.json()) as ChromePolicyOrgUnitsResponse;
    expect(ouBody.directory_api_available).toBe(true);
    expect(ouBody.org_units).toEqual([
      { org_unit_id: '03ph8a2z2211223', name: 'Engineering', org_unit_path: '/Engineering' },
    ]);

    // OU listing (403 fallback)
    directoryStatus = 403;
    const ouFallbackRes = await workerFetch('/api/admin/chrome-policy/orgunits', {
      headers: cookieHeaders('adm-tok'),
    });
    expect(ouFallbackRes.status).toBe(200);
    const ouFallback = (await ouFallbackRes.json()) as ChromePolicyOrgUnitsResponse;
    expect(ouFallback.directory_api_available).toBe(false);
    expect(ouFallback.org_units).toEqual([]);
    expect(ouFallback.hint).toBeTruthy();

    // Manual sync verifies AppExtensionInstallSources + InstallType=ALLOWED + Manager excluded
    const syncRes = await workerFetch('/api/admin/chrome-policy/sync', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
    });
    expect(syncRes.status).toBe(200);
    const syncBody = (await syncRes.json()) as ChromePolicySyncResult;
    expect(syncBody.ok).toBe(true);
    expect(syncBody.synced_extension_ids).toEqual([EXT_ID_1]);
    expect(syncBody.synced_extension_ids).not.toContain(MANAGER_EXT_ID);

    const modifyCalls = recordedPolicyCalls.filter((c) => c.url.endsWith(':batchModify'));
    expect(modifyCalls).toHaveLength(2);
    expect(modifyCalls[0]?.body).toEqual({
      requests: [
        {
          policyTargetKey: { targetResource: 'orgunits/03ph8a2z2211223' },
          policyValue: {
            policySchema: 'chrome.users.appsconfig.AppExtensionInstallSources',
            value: {
              extensionInstallSources: [`${BASE}/*`, `chrome-extension://${MANAGER_EXT_ID}/*`],
            },
          },
          updateMask: { paths: 'extensionInstallSources' },
        },
      ],
    });
    expect(modifyCalls[1]?.body).toEqual({
      requests: [
        {
          policyTargetKey: {
            targetResource: 'orgunits/03ph8a2z2211223',
            additionalTargetKeys: { app_id: `chrome:${EXT_ID_1}` },
          },
          policyValue: {
            policySchema: 'chrome.users.apps.InstallType',
            value: { appInstallType: 'ALLOWED' },
          },
          updateMask: { paths: 'appInstallType' },
        },
        {
          policyTargetKey: {
            targetResource: 'orgunits/03ph8a2z2211223',
            additionalTargetKeys: { app_id: `chrome:${EXT_ID_1}` },
          },
          policyValue: {
            policySchema: 'chrome.users.apps.AppInstallationUrl',
            value: { installationUrl: `${BASE}/api/extensions/update.xml` },
          },
          updateMask: { paths: 'installationUrl' },
        },
      ],
    });

    // Auto-sync on POST /api/admin/items
    recordedPolicyCalls.length = 0;
    const createExt2Res = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        id: EXT_ID_2,
        type: 'chrome_extension',
        name: 'Ext Two',
        version: '2.0.0',
        update_xml_url: UPDATE_URL_1,
        crx_url: CRX_URL_2,
        is_public_to_team: true,
      }),
    });
    expect(createExt2Res.status).toBe(201);
    const createdExt2 = (await createExt2Res.json()) as CatalogItem;
    expect(createdExt2.crx_url).toBe(CRX_URL_2);
    expect(createdExt2.policy_sync).toEqual({ attempted: true, ok: true, synced_count: 2 });

    // Catalog GET /api/items exposes crx_url
    const userCatalogRes = await workerFetch('/api/items', {
      headers: cookieHeaders('adm-tok'),
    });
    expect(userCatalogRes.status).toBe(200);
    const userCatalog = (await userCatalogRes.json()) as UserCatalogItem[];
    expect(userCatalog.find((i) => i.id === EXT_ID_2)?.crx_url).toBe(CRX_URL_2);

    // PUT deactivation triggers batchInherit for EXT_ID_2
    recordedPolicyCalls.length = 0;
    const deactivateRes = await workerFetch(`/api/admin/items/${EXT_ID_2}`, {
      method: 'PUT',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({ is_active: false }),
    });
    expect(deactivateRes.status).toBe(200);
    const deactivated = (await deactivateRes.json()) as CatalogItem;
    expect(deactivated.policy_sync).toEqual({ attempted: true, ok: true, synced_count: 1 });
    const inheritOnDeactivate = recordedPolicyCalls.find((c) => c.url.endsWith(':batchInherit'));
    expect(inheritOnDeactivate?.body).toEqual({
      requests: [
        {
          policyTargetKey: {
            targetResource: 'orgunits/03ph8a2z2211223',
            additionalTargetKeys: { app_id: `chrome:${EXT_ID_2}` },
          },
          policySchema: 'chrome.users.apps.*',
        },
      ],
    });

    // DELETE triggers batchInherit for EXT_ID_1
    recordedPolicyCalls.length = 0;
    const deleteRes = await workerFetch(`/api/admin/items/${EXT_ID_1}`, {
      method: 'DELETE',
      headers: cookieHeaders('adm-tok'),
    });
    expect(deleteRes.status).toBe(204);
    const inheritOnDelete = recordedPolicyCalls.find((c) => c.url.endsWith(':batchInherit'));
    expect(inheritOnDelete?.body).toEqual({
      requests: [
        {
          policyTargetKey: {
            targetResource: 'orgunits/03ph8a2z2211223',
            additionalTargetKeys: { app_id: `chrome:${EXT_ID_1}` },
          },
          policySchema: 'chrome.users.apps.*',
        },
      ],
    });

    // Disconnect requires fresh auth & clears credentials
    const staleDisconnect = await workerFetch('/api/admin/chrome-policy/disconnect', {
      method: 'POST',
      headers: cookieHeaders('stale-tok'),
    });
    expect(staleDisconnect.status).toBe(403);

    const disconnectRes = await workerFetch('/api/admin/chrome-policy/disconnect', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
    });
    expect(disconnectRes.status).toBe(200);
    const disconnectedStatus = (await disconnectRes.json()) as ChromePolicyStatus;
    expect(disconnectedStatus.connected).toBe(false);
    expect(disconnectedStatus.admin_email).toBeNull();
  });

  it('detects .crx asset in GitHub Release Importer and purges expired chrome_policy_oauth_states in cron', async () => {
    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', rawToken: 'adm-tok' });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url === 'https://api.github.com/repos/myorg/myext/releases/latest') {
        return new Response(
          JSON.stringify({
            tag_name: 'v1.4.0',
            html_url: 'https://github.com/myorg/myext/releases/tag/v1.4.0',
            name: 'v1.4.0',
            body: 'Extension release',
            published_at: '2026-12-24T00:00:00Z',
            assets: [
              {
                name: 'update.xml',
                browser_download_url: UPDATE_URL_1,
                size: 256,
              },
              {
                name: 'myext-1.4.0.crx',
                browser_download_url: CRX_URL_1,
                size: 4096,
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('Not found', { status: 404 });
    });

    const importRes = await workerFetch('/api/admin/github/import', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({ repo: 'myorg/myext' }),
    });
    expect(importRes.status).toBe(200);
    const imported = (await importRes.json()) as GitHubImportResult;
    expect(imported.suggested_type).toBe('chrome_extension');
    expect(imported.update_xml_url).toBe(UPDATE_URL_1);
    expect(imported.crx_url).toBe(CRX_URL_1);

    // Scheduled cleanup purges expired chrome_policy_oauth_states
    const now = nowEpochSeconds();
    await env.DB.prepare(
      `INSERT INTO chrome_policy_oauth_states (state_hash, code_verifier, nonce, actor_email, created_at, expires_at)
       VALUES ('expired-hash', 'v', 'n', 'admin@example.com', ?, ?)`,
    )
      .bind(now - 1000, now - 10)
      .run();

    const cleanup = await runScheduledCleanup(env, now);
    expect(cleanup.purged_chrome_policy_oauth_states).toBe(1);
  });
});
