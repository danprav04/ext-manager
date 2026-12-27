import type {
  AccessChangeResponse,
  AuditLogPage,
  AuthTokenResponse,
  CatalogItem,
  CompanionRelease,
  CompanionUpdateTicketPayload,
  ExtensionManualPackage,
  InstallTicketPayload,
  ItemArtifact,
  MeResponse,
  SecretMetadata,
  SecretRevealResponse,
  SessionSummary,
  SignedTicketEnvelope,
  ToolSecretsResponse,
  ToolTokenResponse,
  User,
  UserCatalogItem,
  UserSummary,
} from '@extmanager/shared';
import { env, exports } from 'cloudflare:workers';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  EXTENSION_SESSION_TTL_SECONDS,
  nowEpochSeconds,
  SESSION_COOKIE_NAME,
  TOOL_TOKEN_MAX_USES,
  WEB_SESSION_TTL_SECONDS,
} from '../src/env';
import { verifyTicket } from '../src/lib/signing';
import { computePkceChallenge, hmacSha256Hex, sha256Hex } from '../src/lib/tokens';
import { runScheduledCleanup } from '../src/scheduled';

const BASE = 'https://ext-manager.test';
const EXT_ORIGIN = 'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const EXT_ID_1 = 'abcdefghijklmnopabcdefghijklmnop';
const EXT_ID_2 = 'ponmlkjihgfedcbaponmlkjihgfedcba';
const APP_ID_1 = 'my-cli-tool';
const APP_ID_2 = 'team-desktop-app';
const UPDATE_URL = 'https://github.com/myorg/myext/releases/latest/download/update.xml';
const ARTIFACT_URL = 'https://github.com/myorg/mytool/releases/download/v1.0.0/tool-win-x64.zip';
const COMPANION_URL = 'https://github.com/myorg/companion/releases/download/v2.0.0/companion.zip';
const VALID_SHA = 'a'.repeat(64);
// Test-only Ed25519 keypair matching scripts/gen-signing-key.mjs (and injected into env.SIGNING_PRIVATE_KEY below? No: vitest uses RFC vector!).
// Let's also verify generated keypair in our route test by swapping signing key or using crypto.
const TEST_GENERATED_PRIV_B64 = 'MC4CAQAwBQYDK2VwBCIEIIYVZjTbHy5Ked5h2fkg2CkOVTxW7zTsav2cnAFa7S2A';
const TEST_GENERATED_PUB_B64 = 'FYYIvXYsBkaOVNWXYSkRPoToWrwn0BA/+9ol+iNkSxA=';

async function resetDb(): Promise<void> {
  await env.DB.batch([
    env.DB.prepare('DELETE FROM audit_logs'),
    env.DB.prepare('DELETE FROM tool_tokens'),
    env.DB.prepare('DELETE FROM item_access'),
    env.DB.prepare('DELETE FROM item_artifacts'),
    env.DB.prepare('DELETE FROM chrome_extension_meta'),
    env.DB.prepare('DELETE FROM android_app_meta'),
    env.DB.prepare('DELETE FROM catalog_items'),
    env.DB.prepare('DELETE FROM companion_releases'),
    env.DB.prepare('DELETE FROM secrets'),
    env.DB.prepare('DELETE FROM sessions'),
    env.DB.prepare('DELETE FROM oauth_states'),
    env.DB.prepare('DELETE FROM auth_handoffs'),
    env.DB.prepare('DELETE FROM users'),
  ]);
}

async function seedUserAndSession(opts: {
  email: string;
  role: 'admin' | 'user';
  approvalStatus?: 'pending' | 'approved';
  client?: 'web' | 'extension';
  rawToken: string;
  authTime?: number;
  sessionId?: string;
}): Promise<string> {
  const now = nowEpochSeconds();
  const client = opts.client ?? 'web';
  const approvalStatus = opts.approvalStatus ?? 'approved';
  const approvedBy = approvalStatus === 'approved' ? 'system:test' : null;
  const approvedAt = approvalStatus === 'approved' ? now : null;
  const ttl = client === 'web' ? WEB_SESSION_TTL_SECONDS : EXTENSION_SESSION_TTL_SECONDS;
  const tokenHash = await hmacSha256Hex(env.JWT_SECRET, opts.rawToken);
  const sessionId = opts.sessionId ?? crypto.randomUUID();
  const authTime = opts.authTime ?? now;

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO users (id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at)
       VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(email) DO NOTHING`,
    ).bind(
      crypto.randomUUID(),
      opts.email,
      opts.email.split('@')[0] ?? null,
      opts.role,
      approvalStatus,
      approvedBy,
      approvedAt,
      now,
      now,
    ),
    env.DB.prepare(
      `INSERT INTO sessions (token_hash, id, email, client, created_at, last_seen_at, expires_at, auth_time, user_agent, ip)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'vitest', '127.0.0.1')`,
    ).bind(tokenHash, sessionId, opts.email, client, now, now, now + ttl, authTime),
  ]);
  return sessionId;
}

function workerFetch(path: string, init?: RequestInit): Promise<Response> {
  return exports.default.fetch(new Request(`${BASE}${path}`, init));
}

function cookieHeaders(token: string, includeCsrf = true, origin = BASE): Record<string, string> {
  const headers: Record<string, string> = {
    Cookie: `${SESSION_COOKIE_NAME}=${token}`,
    'Content-Type': 'application/json',
  };
  if (includeCsrf) {
    headers['Origin'] = origin;
    headers['X-EM-CSRF'] = '1';
  }
  return headers;
}

describe('Phase 2 backend routes', () => {
  beforeEach(async () => {
    await resetDb();
  });

  it('rejects unauthenticated requests with 401 and sets security headers', async () => {
    const protectedPaths = [
      '/api/me',
      '/api/items',
      '/api/companion/latest?platform=linux-x64',
      '/api/admin/items',
      '/api/admin/companion-releases',
      '/api/admin/access',
      '/api/admin/users',
      '/api/admin/secrets',
      '/api/admin/audit-logs',
    ];
    for (const p of protectedPaths) {
      const res = await workerFetch(p);
      expect(res.status, p).toBe(401);
      expect(res.headers.get('Cache-Control')).toBe('no-store');
      expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
      expect(res.headers.get('X-Frame-Options')).toBe('DENY');
      expect(res.headers.get('Content-Security-Policy')).toContain("frame-ancestors 'none'");
    }
    expect((await workerFetch('/auth/logout', { method: 'POST' })).status).toBe(401);
    expect((await workerFetch('/api/tool/secrets')).status).toBe(401);
  });

  it('supports unified catalog CRUD (extensions & utility apps) and validates IDs and platform/strategy', async () => {
    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', rawToken: 'adm-tok' });

    // Reserved ID rejected
    const reservedRes = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({ id: 'global', type: 'utility_app', name: 'Bad' }),
    });
    expect(reservedRes.status).toBe(400);

    // Create Chrome extension
    const extRes = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        id: EXT_ID_1,
        type: 'chrome_extension',
        name: 'Team Ext',
        version: '1.2.0',
        update_xml_url: UPDATE_URL,
        is_public_to_team: true,
      }),
    });
    expect(extRes.status).toBe(201);
    const ext = (await extRes.json()) as CatalogItem;
    expect(ext.type).toBe('chrome_extension');
    expect(ext.is_active).toBe(true);
    expect(ext.is_public_to_team).toBe(true);
    expect(ext.allow_downgrade).toBe(false);
    expect(ext.update_xml_url).toBe(UPDATE_URL);
    expect(ext.artifacts).toEqual([]);

    // Create utility app with valid win-x64 portable_archive artifact
    const appRes = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        id: APP_ID_1,
        type: 'utility_app',
        name: 'My CLI Tool',
        version: '1.0.0',
        artifacts: [
          {
            platform: 'win-x64',
            strategy: 'portable_archive',
            version: '1.0.0',
            url: ARTIFACT_URL,
            sha256: VALID_SHA,
            archive_format: 'zip',
            entrypoint: 'bin/tool.exe',
            launch_args: ['--serve'],
            cli_shim_name: 'mytool',
          },
        ],
      }),
    });
    expect(appRes.status).toBe(201);
    const appItem = (await appRes.json()) as CatalogItem;
    expect(appItem.artifacts).toHaveLength(1);
    expect(appItem.artifacts[0]?.create_shortcut).toBe(false);

    // Reject platform-strategy mismatches
    const debOnWin = await workerFetch(`/api/admin/items/${APP_ID_1}/artifacts/win-x64`, {
      method: 'PUT',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        platform: 'win-x64',
        strategy: 'installer',
        version: '1.0.0',
        url: ARTIFACT_URL,
        sha256: VALID_SHA,
        installer_kind: 'deb',
        deb_package: 'mytool',
      }),
    });
    expect(debOnWin.status).toBe(400);

    const wingetOnLinux = await workerFetch(`/api/admin/items/${APP_ID_1}/artifacts/linux-x64`, {
      method: 'PUT',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        platform: 'linux-x64',
        strategy: 'package_manager',
        version: '1.0.0',
        pm_kind: 'winget',
        pm_package_id: 'Vendor.Tool',
      }),
    });
    expect(wingetOnLinux.status).toBe(400);

    // Reject invalid package_manager ID
    const badFlatpak = await workerFetch(`/api/admin/items/${APP_ID_1}/artifacts/linux-x64`, {
      method: 'PUT',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        platform: 'linux-x64',
        strategy: 'package_manager',
        version: '1.0.0',
        pm_kind: 'flatpak',
        pm_package_id: 'not-reverse-dns',
      }),
    });
    expect(badFlatpak.status).toBe(400);

    // Valid winget artifact on win-arm64 succeeds
    const goodPm = await workerFetch(`/api/admin/items/${APP_ID_1}/artifacts/win-arm64`, {
      method: 'PUT',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        platform: 'win-arm64',
        strategy: 'package_manager',
        version: '1.0.1',
        pm_kind: 'winget',
        pm_package_id: 'Vendor.MyTool',
        pm_version: '1.0.1',
      }),
    });
    expect(goodPm.status).toBe(200);
    expect(((await goodPm.json()) as ItemArtifact).pm_package_id).toBe('Vendor.MyTool');

    // Installer missing filename -> 400
    const installerNoFile = await workerFetch(`/api/admin/items/${APP_ID_1}/artifacts/win-x64`, {
      method: 'PUT',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        platform: 'win-x64',
        strategy: 'installer',
        version: '1.0.0',
        url: ARTIFACT_URL,
        sha256: VALID_SHA,
        installer_kind: 'msi',
      }),
    });
    expect(installerNoFile.status).toBe(400);

    // single_binary without filename and with nested entrypoint -> 400
    const singleNested = await workerFetch(`/api/admin/items/${APP_ID_1}/artifacts/win-x64`, {
      method: 'PUT',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        platform: 'win-x64',
        strategy: 'single_binary',
        version: '1.0.0',
        url: ARTIFACT_URL,
        sha256: VALID_SHA,
        entrypoint: 'bin/mytool.exe',
      }),
    });
    expect(singleNested.status).toBe(400);

    // single_binary without filename and single safe filename entrypoint -> defaults filename
    const singleDefault = await workerFetch(`/api/admin/items/${APP_ID_1}/artifacts/win-x64`, {
      method: 'PUT',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        platform: 'win-x64',
        strategy: 'single_binary',
        version: '1.0.0',
        url: ARTIFACT_URL,
        sha256: VALID_SHA,
        entrypoint: 'mytool.exe',
      }),
    });
    expect(singleDefault.status).toBe(200);
    expect(((await singleDefault.json()) as ItemArtifact).filename).toBe('mytool.exe');
  });

  it('issues signed install tickets with authz checks and missing artifact 404', async () => {
    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', rawToken: 'adm-tok' });
    await seedUserAndSession({
      email: 'alice@example.com',
      role: 'user',
      client: 'extension',
      rawToken: 'usr-tok',
    });

    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        id: APP_ID_1,
        type: 'utility_app',
        name: 'My CLI Tool',
        version: '1.0.0',
        artifacts: [
          {
            platform: 'win-x64',
            strategy: 'portable_archive',
            version: '1.0.0',
            url: ARTIFACT_URL,
            sha256: VALID_SHA,
            archive_format: 'zip',
            entrypoint: 'tool.exe',
          },
        ],
      }),
    });

    // Unauthorized user -> 403
    const unauthTicket = await workerFetch(`/api/items/${APP_ID_1}/install-ticket`, {
      method: 'POST',
      headers: { Authorization: 'Bearer usr-tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({ platform: 'win-x64', op: 'install' }),
    });
    expect(unauthTicket.status).toBe(403);

    // Grant access -> succeeds
    await workerFetch('/api/admin/access/grant', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({ email: 'alice@example.com', item_ids: [APP_ID_1] }),
    });

    // Missing platform artifact -> 404
    const missingPlat = await workerFetch(`/api/items/${APP_ID_1}/install-ticket`, {
      method: 'POST',
      headers: { Authorization: 'Bearer usr-tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({ platform: 'linux-x64', op: 'install' }),
    });
    expect(missingPlat.status).toBe(404);

    // Valid ticket issued & payload decoded cleanly
    const ticketRes = await workerFetch(`/api/items/${APP_ID_1}/install-ticket`, {
      method: 'POST',
      headers: { Authorization: 'Bearer usr-tok', 'Content-Type': 'application/json' },
      body: JSON.stringify({ platform: 'win-x64', op: 'install' }),
    });
    expect(ticketRes.status).toBe(200);
    expect(ticketRes.headers.get('Cache-Control')).toBe('no-store');
    const envelope = (await ticketRes.json()) as SignedTicketEnvelope;
    expect(envelope.kid).toBe('k1');
    const payload = JSON.parse(
      atob(envelope.payload_b64.replace(/-/g, '+').replace(/_/g, '/')),
    ) as InstallTicketPayload;
    expect(payload.kind).toBe('item');
    expect(payload.sub).toBe('alice@example.com');
    expect(payload.item.id).toBe(APP_ID_1);
    expect(payload.artifact?.sha256).toBe(VALID_SHA);

    // Direct verifyTicket check with test generated keypair
    const signedWithKnown = await (await import('../src/lib/signing')).signTicket(
      payload,
      TEST_GENERATED_PRIV_B64,
      'k1',
    );
    expect(await verifyTicket<InstallTicketPayload>(signedWithKnown, TEST_GENERATED_PUB_B64)).toEqual(
      payload,
    );
  });

  it('enforces step-up re-auth (403 REAUTH_REQUIRED) on stale auth_time', async () => {
    const staleAuthTime = nowEpochSeconds() - 700; // > 10 minutes ago
    await seedUserAndSession({
      email: 'admin@example.com',
      role: 'admin',
      rawToken: 'stale-adm',
      authTime: staleAuthTime,
    });
    await seedUserAndSession({
      email: 'fresh@example.com',
      role: 'admin',
      rawToken: 'fresh-adm',
      authTime: nowEpochSeconds(),
    });

    // Create utility app (no artifacts -> allowed without step-up)
    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('stale-adm'),
      body: JSON.stringify({ id: APP_ID_2, type: 'utility_app', name: 'Desktop App' }),
    });

    // Artifact upsert with stale auth -> 403 REAUTH_REQUIRED
    const staleArt = await workerFetch(`/api/admin/items/${APP_ID_2}/artifacts/win-x64`, {
      method: 'PUT',
      headers: cookieHeaders('stale-adm'),
      body: JSON.stringify({
        platform: 'win-x64',
        strategy: 'single_binary',
        version: '1.0.0',
        url: ARTIFACT_URL,
        sha256: VALID_SHA,
        filename: 'app.exe',
      }),
    });
    expect(staleArt.status).toBe(403);
    expect(((await staleArt.json()) as { error: { code: string } }).error.code).toBe('REAUTH_REQUIRED');

    // Role change with stale auth -> 403 REAUTH_REQUIRED
    const staleRole = await workerFetch('/api/admin/users/someone%40example.com/role', {
      method: 'PATCH',
      headers: cookieHeaders('stale-adm'),
      body: JSON.stringify({ role: 'admin' }),
    });
    expect(staleRole.status).toBe(403);
    expect(((await staleRole.json()) as { error: { code: string } }).error.code).toBe('REAUTH_REQUIRED');

    // Companion release upsert with stale auth -> 403 REAUTH_REQUIRED
    const staleRelease = await workerFetch('/api/admin/companion-releases/win-x64', {
      method: 'PUT',
      headers: cookieHeaders('stale-adm'),
      body: JSON.stringify({
        version: '2.0.0',
        url: COMPANION_URL,
        sha256: VALID_SHA,
      }),
    });
    expect(staleRelease.status).toBe(403);
    expect(((await staleRelease.json()) as { error: { code: string } }).error.code).toBe(
      'REAUTH_REQUIRED',
    );

    // Same calls succeed with fresh auth_time
    const freshRelease = await workerFetch('/api/admin/companion-releases/win-x64', {
      method: 'PUT',
      headers: cookieHeaders('fresh-adm'),
      body: JSON.stringify({
        version: '2.0.0',
        url: COMPANION_URL,
        sha256: VALID_SHA,
        release_notes: 'v2 release',
      }),
    });
    expect(freshRelease.status).toBe(200);
    expect(((await freshRelease.json()) as CompanionRelease).version).toBe('2.0.0');

    // GET /api/companion/latest + POST /api/companion/update-ticket
    const latestRes = await workerFetch('/api/companion/latest?platform=win-x64', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=fresh-adm` },
    });
    expect(latestRes.status).toBe(200);
    expect(((await latestRes.json()) as { release: CompanionRelease | null }).release?.version).toBe('2.0.0');

    const updateTicketRes = await workerFetch('/api/companion/update-ticket', {
      method: 'POST',
      headers: cookieHeaders('fresh-adm'),
      body: JSON.stringify({ platform: 'win-x64' }),
    });
    expect(updateTicketRes.status).toBe(200);
    const updEnv = (await updateTicketRes.json()) as SignedTicketEnvelope;
    const updPayload = JSON.parse(
      atob(updEnv.payload_b64.replace(/-/g, '+').replace(/_/g, '/')),
    ) as CompanionUpdateTicketPayload;
    expect(updPayload.kind).toBe('companion_update');
    expect(updPayload.version).toBe('2.0.0');
  });

  it('lists and revokes sessions without ever exposing token_hash', async () => {
    const admSid = await seedUserAndSession({
      email: 'admin@example.com',
      role: 'admin',
      rawToken: 'adm-1',
    });
    const usrSid1 = await seedUserAndSession({
      email: 'bob@example.com',
      role: 'user',
      rawToken: 'bob-1',
    });
    await seedUserAndSession({
      email: 'bob@example.com',
      role: 'user',
      client: 'extension',
      rawToken: 'bob-2',
    });

    // GET /api/me includes session id + auth_time + config
    const meRes = await workerFetch('/api/me', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=adm-1` },
    });
    expect(meRes.status).toBe(200);
    const me = (await meRes.json()) as MeResponse;
    expect(me.session.id).toBe(admSid);
    expect(me.session.reauth_valid_until).toBe(me.session.auth_time + 600);
    expect(me.config.r2_public_host).toBe('downloads.example.com');

    // List Bob's sessions -> never contains token_hash
    const listRes = await workerFetch('/api/admin/users/bob%40example.com/sessions', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=adm-1` },
    });
    expect(listRes.status).toBe(200);
    const rawText = await listRes.text();
    expect(rawText).not.toContain('token_hash');
    const sessions = JSON.parse(rawText) as SessionSummary[];
    expect(sessions).toHaveLength(2);
    expect(sessions.every((s) => s.is_current === false)).toBe(true);

    // Revoke single session
    const revOne = await workerFetch(`/api/admin/sessions/${usrSid1}`, {
      method: 'DELETE',
      headers: cookieHeaders('adm-1'),
    });
    expect(revOne.status).toBe(204);
    expect((await workerFetch('/api/me', { headers: { Cookie: `${SESSION_COOKIE_NAME}=bob-1` } })).status).toBe(
      401,
    );
    expect(
      (await workerFetch('/api/me', { headers: { Authorization: 'Bearer bob-2' } })).status,
    ).toBe(200);

    // Revoke all sessions for Bob
    const revAll = await workerFetch('/api/admin/users/bob%40example.com/sessions', {
      method: 'DELETE',
      headers: cookieHeaders('adm-1'),
    });
    expect(revAll.status).toBe(200);
    expect(((await revAll.json()) as { revoked: number }).revoked).toBe(1);
    expect(
      (await workerFetch('/api/me', { headers: { Authorization: 'Bearer bob-2' } })).status,
    ).toBe(401);
  });

  it('issues tool tokens, serves only tool_readable secrets, checks revocation, and enforces 30-use limit', async () => {
    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', rawToken: 'adm-tok' });
    await seedUserAndSession({
      email: 'alice@example.com',
      role: 'user',
      client: 'extension',
      rawToken: 'usr-tok',
    });

    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({ id: APP_ID_1, type: 'utility_app', name: 'Tool' }),
    });
    await workerFetch('/api/admin/access/grant', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({ email: 'alice@example.com', item_ids: [APP_ID_1] }),
    });

    // Seed 3 secrets: 1 tool_readable scoped, 1 NOT tool_readable scoped, 1 tool_readable global
    await workerFetch('/api/admin/secrets', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        name: 'TOOL_KEY',
        scope: APP_ID_1,
        value: 'tool-secret-val',
        tool_readable: true,
      }),
    });
    await workerFetch('/api/admin/secrets', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        name: 'ADMIN_ONLY_KEY',
        scope: APP_ID_1,
        value: 'admin-only-val',
        tool_readable: false,
      }),
    });
    await workerFetch('/api/admin/secrets', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({
        name: 'GLOBAL_TOOL_KEY',
        scope: 'global',
        value: 'global-val',
        tool_readable: true,
      }),
    });

    // Catalog reports has_tool_secrets: true
    const catRes = await workerFetch('/api/items', {
      headers: { Authorization: 'Bearer usr-tok' },
    });
    const cat = (await catRes.json()) as UserCatalogItem[];
    expect(cat[0]?.has_tool_secrets).toBe(true);

    // Issue tool token
    const tokRes = await workerFetch(`/api/items/${APP_ID_1}/tool-token`, {
      method: 'POST',
      headers: { Authorization: 'Bearer usr-tok' },
    });
    expect(tokRes.status).toBe(200);
    const toolTok = (await tokRes.json()) as ToolTokenResponse;
    expect(toolTok.token.startsWith('tt_')).toBe(true);

    // Cookie auth is rejected on /api/tool/secrets
    expect(
      (
        await workerFetch('/api/tool/secrets', {
          headers: { Cookie: `${SESSION_COOKIE_NAME}=adm-tok` },
        })
      ).status,
    ).toBe(401);

    // Valid tool token returns ONLY tool_readable secrets
    const secRes = await workerFetch('/api/tool/secrets', {
      headers: { Authorization: `Bearer ${toolTok.token}` },
    });
    expect(secRes.status).toBe(200);
    expect(secRes.headers.get('Cache-Control')).toBe('no-store');
    const secBody = (await secRes.json()) as ToolSecretsResponse;
    expect(secBody.secrets.map((s) => s.name).sort()).toEqual(['GLOBAL_TOOL_KEY', 'TOOL_KEY']);

    // Verify audit log recorded secret.tool_fetch without secret values
    const auditRes = await workerFetch('/api/admin/audit-logs?action=secret.tool_fetch', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=adm-tok` },
    });
    const auditText = await auditRes.text();
    expect(auditText).not.toContain('tool-secret-val');
    expect((JSON.parse(auditText) as AuditLogPage).items).toHaveLength(1);

    // Force uses to TOOL_TOKEN_MAX_USES -> 429 RATE_LIMITED
    const tokenHash = await hmacSha256Hex(env.JWT_SECRET, toolTok.token);
    await env.DB.prepare(`UPDATE tool_tokens SET uses = ? WHERE token_hash = ?`)
      .bind(TOOL_TOKEN_MAX_USES, tokenHash)
      .run();
    const rateRes = await workerFetch('/api/tool/secrets', {
      headers: { Authorization: `Bearer ${toolTok.token}` },
    });
    expect(rateRes.status).toBe(429);
    expect(((await rateRes.json()) as { error: { code: string } }).error.code).toBe('RATE_LIMITED');

    // Reset uses, revoke user access -> 403 FORBIDDEN
    await env.DB.prepare(`UPDATE tool_tokens SET uses = 0 WHERE token_hash = ?`)
      .bind(tokenHash)
      .run();
    await workerFetch('/api/admin/access/revoke', {
      method: 'POST',
      headers: cookieHeaders('adm-tok'),
      body: JSON.stringify({ email: 'alice@example.com', item_ids: [APP_ID_1] }),
    });
    const revokedRes = await workerFetch('/api/tool/secrets', {
      headers: { Authorization: `Bearer ${toolTok.token}` },
    });
    expect(revokedRes.status).toBe(403);
  });

  it('keeps CSRF, last-admin guard, pre-provisioned users, secrets list safety, CORS, PKCE, and cron cleanup working', async () => {
    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', rawToken: 'adm-1' });

    // CSRF required on cookie POST
    expect(
      (
        await workerFetch('/api/admin/items', {
          method: 'POST',
          headers: cookieHeaders('adm-1', false),
          body: JSON.stringify({ id: EXT_ID_1, type: 'chrome_extension', name: 'X', update_xml_url: UPDATE_URL }),
        })
      ).status,
    ).toBe(403);

    // Body size > 64 KB -> 413 PAYLOAD_TOO_LARGE
    const huge = await workerFetch('/api/admin/secrets', {
      method: 'POST',
      headers: cookieHeaders('adm-1'),
      body: JSON.stringify({ name: 'BIG', scope: 'global', value: 'x'.repeat(70_000) }),
    });
    expect(huge.status).toBe(413);
    expect(((await huge.json()) as { error: { code: string } }).error.code).toBe('PAYLOAD_TOO_LARGE');

    // Last-admin guard on demote & delete
    const demoteSole = await workerFetch('/api/admin/users/admin%40example.com/role', {
      method: 'PATCH',
      headers: cookieHeaders('adm-1'),
      body: JSON.stringify({ role: 'user' }),
    });
    expect(demoteSole.status).toBe(409);
    expect(((await demoteSole.json()) as { error: { code: string } }).error.code).toBe('LAST_ADMIN');

    const delSole = await workerFetch('/api/admin/users/admin%40example.com', {
      method: 'DELETE',
      headers: cookieHeaders('adm-1'),
    });
    expect(delSole.status).toBe(409);

    // Create item + pre-provisioned grant -> appears in GET /api/admin/users with granted_item_ids
    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-1'),
      body: JSON.stringify({ id: EXT_ID_2, type: 'chrome_extension', name: 'E2', update_xml_url: UPDATE_URL }),
    });
    const grantRes = await workerFetch('/api/admin/access/grant', {
      method: 'POST',
      headers: cookieHeaders('adm-1'),
      body: JSON.stringify({ email: 'future@example.com', item_ids: [EXT_ID_2] }),
    });
    expect(((await grantRes.json()) as AccessChangeResponse).changed).toBe(1);

    const users = (await (
      await workerFetch('/api/admin/users', { headers: { Cookie: `${SESSION_COOKIE_NAME}=adm-1` } })
    ).json()) as UserSummary[];
    expect(users.find((u) => u.email === 'future@example.com')).toEqual({
      email: 'future@example.com',
      name: null,
      avatar_url: null,
      role: 'user',
      approval_status: 'pending',
      approved_by: null,
      approved_at: null,
      has_logged_in: false,
      last_login_at: null,
      active_session_count: 0,
      granted_item_ids: [EXT_ID_2],
    });
    expect(users.find((u) => u.email === 'admin@example.com')?.active_session_count).toBe(1);

    // Secrets list hides ciphertext/plaintext and reveal audits
    const secCreate = (await (
      await workerFetch('/api/admin/secrets', {
        method: 'POST',
        headers: cookieHeaders('adm-1'),
        body: JSON.stringify({ name: 'API_KEY', scope: EXT_ID_2, value: 'top-secret-xyz' }),
      })
    ).json()) as SecretMetadata;
    expect(secCreate.tool_readable).toBe(false);
    const listText = await (
      await workerFetch('/api/admin/secrets', { headers: { Cookie: `${SESSION_COOKIE_NAME}=adm-1` } })
    ).text();
    expect(listText).not.toContain('top-secret-xyz');
    expect(listText).not.toContain('ciphertext');

    const revealed = (await (
      await workerFetch(`/api/admin/secrets/${secCreate.id}/reveal`, {
        method: 'POST',
        headers: cookieHeaders('adm-1'),
      })
    ).json()) as SecretRevealResponse;
    expect(revealed.value).toBe('top-secret-xyz');

    // Deleting item removes scoped secret
    expect(
      (
        await workerFetch(`/api/admin/items/${EXT_ID_2}`, {
          method: 'DELETE',
          headers: cookieHeaders('adm-1'),
        })
      ).status,
    ).toBe(204);
    expect(
      (await env.DB.prepare('SELECT COUNT(*) AS cnt FROM secrets').first<{ cnt: number }>())?.cnt,
    ).toBe(0);

    // OAuth reauth=1 sets max_age=0
    const reauthStart = await workerFetch('/auth/google?client=web&reauth=1', { redirect: 'manual' });
    expect(reauthStart.status).toBe(302);
    expect(new URL(reauthStart.headers.get('Location')!).searchParams.get('max_age')).toBe('0');

    // PKCE handoff single-use
    const now = nowEpochSeconds();
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const challenge = await computePkceChallenge(verifier);
    await env.DB.prepare(
      `INSERT INTO auth_handoffs (code_hash, email, ext_code_challenge, expires_at)
       VALUES (?, 'admin@example.com', ?, ?)`,
    )
      .bind(await sha256Hex('hc-1'), challenge, now + 60)
      .run();
    const tokResp = (await (
      await workerFetch('/auth/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: 'hc-1', code_verifier: verifier }),
      })
    ).json()) as AuthTokenResponse;
    expect(tokResp.token_type).toBe('Bearer');

    // Exact CORS allow-list
    const extPre = await workerFetch('/api/me', {
      method: 'OPTIONS',
      headers: { Origin: EXT_ORIGIN },
    });
    expect(extPre.headers.get('Access-Control-Allow-Origin')).toBe(EXT_ORIGIN);
    expect(extPre.headers.get('Access-Control-Allow-Credentials')).toBeNull();

    // Add second admin and verify demote revokes session
    await seedUserAndSession({ email: 'admin2@example.com', role: 'admin', rawToken: 'adm-2' });
    const demote2 = await workerFetch('/api/admin/users/admin2%40example.com/role', {
      method: 'PATCH',
      headers: cookieHeaders('adm-1'),
      body: JSON.stringify({ role: 'user' }),
    });
    expect(((await demote2.json()) as User).role).toBe('user');
    expect((await workerFetch('/api/me', { headers: { Cookie: `${SESSION_COOKIE_NAME}=adm-2` } })).status).toBe(
      401,
    );

    // Scheduled cleanup purges expired tool_tokens too
    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-1'),
      body: JSON.stringify({ id: APP_ID_1, type: 'utility_app', name: 'A1' }),
    });
    await env.DB.prepare(
      `INSERT INTO tool_tokens (token_hash, email, item_id, uses, created_at, expires_at)
       VALUES ('exp-tt', 'admin@example.com', ?, 0, ?, ?)`,
    )
      .bind(APP_ID_1, now - 1000, now - 1)
      .run();
    const cleanup = await runScheduledCleanup(env, now);
    expect(cleanup.purged_tool_tokens).toBe(1);
  });

  it('resolves manual extension ZIP packages safely via update.xml, CWS, and GitHub API fallback', async () => {
    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', rawToken: 'adm-1' });
    await seedUserAndSession({ email: 'alice@example.com', role: 'user', rawToken: 'usr-1' });

    const cwsExtId = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    const altExtId = 'cccccccccccccccccccccccccccccccc';

    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-1'),
      body: JSON.stringify({
        id: EXT_ID_1,
        type: 'chrome_extension',
        name: 'AutoDark',
        version: '1.0.0',
        update_xml_url: UPDATE_URL,
        is_public_to_team: false,
      }),
    });
    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-1'),
      body: JSON.stringify({
        id: cwsExtId,
        type: 'chrome_extension',
        name: 'CWS Ext',
        version: '2.0.0',
        update_xml_url: 'https://clients2.google.com/service/update2/crx',
        is_public_to_team: true,
      }),
    });
    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-1'),
      body: JSON.stringify({
        id: altExtId,
        type: 'chrome_extension',
        name: 'Alt Ext',
        version: '1.0.0',
        update_xml_url: 'https://github.com/myorg/alt/releases/latest/download/update.xml',
        is_public_to_team: true,
      }),
    });
    await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders('adm-1'),
      body: JSON.stringify({
        id: APP_ID_1,
        type: 'utility_app',
        name: 'CLI App',
      }),
    });

    // Unauthenticated -> 401
    expect((await workerFetch(`/api/items/${EXT_ID_1}/manual-package`)).status).toBe(401);

    // Unauthorized user -> 403
    expect(
      (
        await workerFetch(`/api/items/${EXT_ID_1}/manual-package`, {
          headers: { Cookie: `${SESSION_COOKIE_NAME}=usr-1` },
        })
      ).status,
    ).toBe(403);

    // Utility app -> 400
    expect(
      (
        await workerFetch(`/api/items/${APP_ID_1}/manual-package`, {
          headers: { Cookie: `${SESSION_COOKIE_NAME}=adm-1` },
        })
      ).status,
    ).toBe(400);

    // Grant access to Alice
    await workerFetch('/api/admin/access/grant', {
      method: 'POST',
      headers: cookieHeaders('adm-1'),
      body: JSON.stringify({ email: 'alice@example.com', item_ids: [EXT_ID_1] }),
    });

    const originalFetch = globalThis.fetch;
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    try {
      // 1) CWS extension: zero outbound fetches
      fetchSpy.mockClear();
      const cwsRes = await workerFetch(`/api/items/${cwsExtId}/manual-package`, {
        headers: { Cookie: `${SESSION_COOKIE_NAME}=usr-1` },
      });
      expect(cwsRes.status).toBe(200);
      expect(cwsRes.headers.get('Cache-Control')).toBe('no-store');
      const cwsPkg = (await cwsRes.json()) as ExtensionManualPackage;
      expect(cwsPkg).toMatchObject({
        item_id: cwsExtId,
        source: 'cws',
        download_url: null,
        cws_url: `https://chromewebstore.google.com/detail/${cwsExtId}`,
      });
      expect(fetchSpy).not.toHaveBeenCalled();

      // 2) Fast path via update.xml -> sibling .zip HEAD + SHA256SUMS.txt
      const expectedZipHash = 'd'.repeat(64);
      const xmlBody = `<?xml version="1.0" encoding="UTF-8"?>
<gupdate xmlns="http://www.google.com/update2/response" protocol="2.0">
  <app appid="${EXT_ID_1}">
    <updatecheck version="1.2.3" codebase="https://github.com/myorg/myext/releases/download/v1.2.3/myext-1.2.3.crx" />
  </app>
</gupdate>`;
      fetchSpy.mockImplementation(async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const method = init?.method ?? 'GET';
        if (url === UPDATE_URL) {
          return new Response(null, {
            status: 302,
            headers: {
              Location: 'https://release-assets.githubusercontent.com/myext-update.xml',
            },
          });
        }
        if (url === 'https://release-assets.githubusercontent.com/myext-update.xml') {
          return new Response(xmlBody, { status: 200, headers: { 'Content-Type': 'application/xml' } });
        }
        if (
          url === 'https://github.com/myorg/myext/releases/download/v1.2.3/myext-1.2.3.zip' &&
          method === 'HEAD'
        ) {
          return new Response(null, {
            status: 200,
            headers: { 'Content-Type': 'application/zip', 'Content-Length': '4567' },
          });
        }
        if (url === 'https://github.com/myorg/myext/releases/download/v1.2.3/SHA256SUMS.txt') {
          return new Response(`${expectedZipHash}  myext-1.2.3.zip\n`, { status: 200 });
        }
        return new Response('not found', { status: 404 });
      });

      const zipRes = await workerFetch(`/api/items/${EXT_ID_1}/manual-package`, {
        headers: { Cookie: `${SESSION_COOKIE_NAME}=usr-1` },
      });
      expect(zipRes.status).toBe(200);
      const zipPkg = (await zipRes.json()) as ExtensionManualPackage;
      expect(zipPkg).toEqual({
        item_id: EXT_ID_1,
        version: '1.2.3',
        source: 'zip',
        download_url: 'https://github.com/myorg/myext/releases/download/v1.2.3/myext-1.2.3.zip',
        filename: 'myext-1.2.3.zip',
        size_bytes: 4567,
        sha256: expectedZipHash,
        release_url: 'https://github.com/myorg/myext/releases/tag/v1.2.3',
        cws_url: null,
      });

      // 3) GitHub API fallback picks extension zip instead of companion zip
      const apiZipHash = 'e'.repeat(64);
      fetchSpy.mockImplementation(async (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const method = init?.method ?? 'GET';
        if (url === 'https://github.com/myorg/alt/releases/latest/download/update.xml') {
          return new Response(
            `<gupdate><app appid="${altExtId}"><updatecheck codebase="https://github.com/myorg/alt/releases/download/v2.1.0/alt.crx" version="2.1.0" /></app></gupdate>`,
            { status: 200 },
          );
        }
        if (
          url === 'https://github.com/myorg/alt/releases/download/v2.1.0/alt.zip' &&
          method === 'HEAD'
        ) {
          return new Response(null, { status: 404 });
        }
        if (url === 'https://api.github.com/repos/myorg/alt/releases/tags/v2.1.0') {
          return new Response(
            JSON.stringify({
              tag_name: 'v2.1.0',
              html_url: 'https://github.com/myorg/alt/releases/tag/v2.1.0',
              assets: [
                {
                  name: 'alt-companion-2.1.0-win-x64.zip',
                  browser_download_url: 'https://github.com/myorg/alt/releases/download/v2.1.0/alt-companion-2.1.0-win-x64.zip',
                  size: 99999,
                },
                {
                  name: 'alt-extension-2.1.0.zip',
                  browser_download_url: 'https://github.com/myorg/alt/releases/download/v2.1.0/alt-extension-2.1.0.zip',
                  size: 12345,
                },
                {
                  name: 'SHA256SUMS.txt',
                  browser_download_url: 'https://github.com/myorg/alt/releases/download/v2.1.0/SHA256SUMS.txt',
                  size: 128,
                },
              ],
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url === 'https://github.com/myorg/alt/releases/download/v2.1.0/SHA256SUMS.txt') {
          return new Response(`${apiZipHash} *alt-extension-2.1.0.zip\n`, { status: 200 });
        }
        return new Response('not found', { status: 404 });
      });

      const apiRes = await workerFetch(`/api/items/${altExtId}/manual-package`, {
        headers: { Cookie: `${SESSION_COOKIE_NAME}=usr-1` },
      });
      expect(apiRes.status).toBe(200);
      const apiPkg = (await apiRes.json()) as ExtensionManualPackage;
      expect(apiPkg).toEqual({
        item_id: altExtId,
        version: '2.1.0',
        source: 'zip',
        download_url: 'https://github.com/myorg/alt/releases/download/v2.1.0/alt-extension-2.1.0.zip',
        filename: 'alt-extension-2.1.0.zip',
        size_bytes: 12345,
        sha256: apiZipHash,
        release_url: 'https://github.com/myorg/alt/releases/tag/v2.1.0',
        cws_url: null,
      });

      // 4) Untrusted codebase host in update.xml is never returned as download_url, and mismatched appid is ignored
      fetchSpy.mockImplementation(async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === 'https://github.com/myorg/alt/releases/latest/download/update.xml') {
          return new Response(
            `<gupdate><app appid="${EXT_ID_2}"><updatecheck codebase="https://github.com/myorg/other/releases/download/v1.0.0/other.crx" version="1.0.0" /></app><app appid="${altExtId}"><updatecheck codebase="https://evil.example/payload.crx" version="9.9.9" /></app></gupdate>`,
            { status: 200 },
          );
        }
        return new Response('not found', { status: 404 });
      });

      const blockedRes = await workerFetch(`/api/items/${altExtId}/manual-package`, {
        headers: { Cookie: `${SESSION_COOKIE_NAME}=usr-1` },
      });
      expect(blockedRes.status).toBe(200);
      const blockedPkg = (await blockedRes.json()) as ExtensionManualPackage;
      expect(blockedPkg.source).toBe('release');
      expect(blockedPkg.download_url).toBeNull();
      expect(blockedPkg.release_url).toBe('https://github.com/myorg/alt/releases/latest');

      // Also check extractUpdateCheckInfo directly for entity decoding and mismatched appid
      const { extractUpdateCheckInfo } = await import('../src/routes/catalog');
      expect(
        extractUpdateCheckInfo(
          `<gupdate><app appid="${EXT_ID_1}"><updatecheck codebase="https://github.com/a/b/releases/download/v1/x.crx?foo=1&amp;bar=2" version="1.0.0"/></app></gupdate>`,
          EXT_ID_1,
        ),
      ).toEqual({
        codebase: 'https://github.com/a/b/releases/download/v1/x.crx?foo=1&bar=2',
        version: '1.0.0',
      });
      expect(
        extractUpdateCheckInfo(
          `<gupdate><app appid="${EXT_ID_2}"><updatecheck codebase="https://github.com/a/b/releases/download/v1/x.crx" version="1.0.0"/></app></gupdate>`,
          EXT_ID_1,
        ),
      ).toEqual({ codebase: null, version: null });
    } finally {
      fetchSpy.mockRestore();
      globalThis.fetch = originalFetch;
    }
  });

  it('enforces admin approval gate across all user/companion/ticket/secret endpoints, step-up approval, revocation, and OAuth state CSRF', async () => {
    const now = nowEpochSeconds();
    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', rawToken: 'adm-fresh' });
    await seedUserAndSession({
      email: 'admin@example.com',
      role: 'admin',
      rawToken: 'adm-stale',
      authTime: now - 700,
    });

    // Seed a team-public extension, utility app + artifact, tool-readable secret, and companion release.
    expect(
      (
        await workerFetch('/api/admin/items', {
          method: 'POST',
          headers: cookieHeaders('adm-fresh'),
          body: JSON.stringify({
            id: EXT_ID_1,
            type: 'chrome_extension',
            name: 'Team Ext',
            update_xml_url: UPDATE_URL,
            is_public_to_team: true,
          }),
        })
      ).status,
    ).toBe(201);
    expect(
      (
        await workerFetch('/api/admin/items', {
          method: 'POST',
          headers: cookieHeaders('adm-fresh'),
          body: JSON.stringify({
            id: APP_ID_1,
            type: 'utility_app',
            name: 'Team App',
            is_public_to_team: true,
            artifacts: [
              {
                platform: 'win-x64',
                strategy: 'single_binary',
                version: '1.0.0',
                url: ARTIFACT_URL,
                sha256: VALID_SHA,
                filename: 'tool.exe',
              },
            ],
          }),
        })
      ).status,
    ).toBe(201);
    expect(
      (
        await workerFetch('/api/admin/secrets', {
          method: 'POST',
          headers: cookieHeaders('adm-fresh'),
          body: JSON.stringify({
            name: 'APP_KEY',
            scope: APP_ID_1,
            value: 'secret-val',
            tool_readable: true,
          }),
        })
      ).status,
    ).toBe(201);
    expect(
      (
        await workerFetch('/api/admin/companion-releases/win-x64', {
          method: 'PUT',
          headers: cookieHeaders('adm-fresh'),
          body: JSON.stringify({
            version: '2.4.0',
            url: COMPANION_URL,
            sha256: VALID_SHA,
            size_bytes: 12345,
          }),
        })
      ).status,
    ).toBe(200);

    // 1. Verify schema default is 'pending' when inserting a brand-new non-admin user without approval_status.
    await env.DB.prepare(
      `INSERT INTO users (id, email, name, avatar_url, role, created_at, last_login_at)
       VALUES (?, 'newbie@example.com', 'Newbie', NULL, 'user', ?, ?)`,
    )
      .bind(crypto.randomUUID(), now, now)
      .run();
    const pendingWebHash = await hmacSha256Hex(env.JWT_SECRET, 'pending-web');
    const pendingExtHash = await hmacSha256Hex(env.JWT_SECRET, 'pending-ext');
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO sessions (token_hash, id, email, client, created_at, last_seen_at, expires_at, auth_time, user_agent, ip)
         VALUES (?, ?, 'newbie@example.com', 'web', ?, ?, ?, ?, 'vitest', '127.0.0.1')`,
      ).bind(pendingWebHash, crypto.randomUUID(), now, now, now + WEB_SESSION_TTL_SECONDS, now),
      env.DB.prepare(
        `INSERT INTO sessions (token_hash, id, email, client, created_at, last_seen_at, expires_at, auth_time, user_agent, ip)
         VALUES (?, ?, 'newbie@example.com', 'extension', ?, ?, ?, ?, 'vitest', '127.0.0.1')`,
      ).bind(pendingExtHash, crypto.randomUUID(), now, now, now + WEB_SESSION_TTL_SECONDS, now),
    ]);

    // Even if an admin explicitly granted an item to the pending user, they remain blocked until approved.
    expect(
      (
        await workerFetch('/api/admin/access/grant', {
          method: 'POST',
          headers: cookieHeaders('adm-fresh'),
          body: JSON.stringify({ email: 'newbie@example.com', item_ids: [APP_ID_1] }),
        })
      ).status,
    ).toBe(200);

    // 2. /api/me returns pending status with config completely redacted.
    const pendingMeRes = await workerFetch('/api/me', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=pending-web` },
    });
    expect(pendingMeRes.status).toBe(200);
    const pendingMe = (await pendingMeRes.json()) as MeResponse;
    expect(pendingMe.user.approval_status).toBe('pending');
    expect(pendingMe.user.approved_by).toBeNull();
    expect(pendingMe.config).toEqual({
      r2_public_host: null,
      allowed_github_owners: [],
      manager_extension_id: null,
    });

    // 3. Every catalog, companion, ticket, tool-token, and admin endpoint rejects pending users with 403 ACCOUNT_PENDING.
    const pendingChecks: Array<[string, RequestInit]> = [
      ['/api/items', { headers: { Cookie: `${SESSION_COOKIE_NAME}=pending-web` } }],
      ['/api/items', { headers: { Authorization: 'Bearer pending-ext' } }],
      [
        `/api/items/${APP_ID_1}/install-ticket`,
        {
          method: 'POST',
          headers: { Authorization: 'Bearer pending-ext', 'Content-Type': 'application/json' },
          body: JSON.stringify({ platform: 'win-x64', op: 'install' }),
        },
      ],
      [
        `/api/items/${APP_ID_1}/tool-token`,
        {
          method: 'POST',
          headers: { Authorization: 'Bearer pending-ext', 'Content-Type': 'application/json' },
          body: JSON.stringify({}),
        },
      ],
      [
        `/api/items/${EXT_ID_1}/manual-package`,
        { headers: { Cookie: `${SESSION_COOKIE_NAME}=pending-web` } },
      ],
      [
        '/api/companion/latest?platform=win-x64',
        { headers: { Cookie: `${SESSION_COOKIE_NAME}=pending-web` } },
      ],
      [
        '/api/companion/latest?platform=win-x64',
        { headers: { Authorization: 'Bearer pending-ext' } },
      ],
      [
        '/api/companion/update-ticket',
        {
          method: 'POST',
          headers: { Authorization: 'Bearer pending-ext', 'Content-Type': 'application/json' },
          body: JSON.stringify({ platform: 'win-x64' }),
        },
      ],
      ['/api/admin/users', { headers: { Cookie: `${SESSION_COOKIE_NAME}=pending-web` } }],
      [
        '/api/admin/users/newbie%40example.com/approval',
        {
          method: 'PATCH',
          headers: cookieHeaders('pending-web'),
          body: JSON.stringify({ approval_status: 'approved' }),
        },
      ],
    ];
    for (const [path, init] of pendingChecks) {
      const res = await workerFetch(path, init);
      expect(res.status, `${path} should be 403 for pending user`).toBe(403);
      const body = (await res.json()) as { error: { code: string } };
      expect(body.error.code, `${path} should return ACCOUNT_PENDING`).toBe('ACCOUNT_PENDING');
    }

    // 4. Stale admin cannot approve (403 REAUTH_REQUIRED).
    const staleApprove = await workerFetch('/api/admin/users/newbie%40example.com/approval', {
      method: 'PATCH',
      headers: cookieHeaders('adm-stale'),
      body: JSON.stringify({ approval_status: 'approved' }),
    });
    expect(staleApprove.status).toBe(403);
    expect(((await staleApprove.json()) as { error: { code: string } }).error.code).toBe(
      'REAUTH_REQUIRED',
    );

    // 5. Fresh admin approves newbie@example.com -> unlocks catalog, companion (with updated_by redacted), and tool secrets.
    const approveRes = await workerFetch('/api/admin/users/newbie%40example.com/approval', {
      method: 'PATCH',
      headers: cookieHeaders('adm-fresh'),
      body: JSON.stringify({ approval_status: 'approved' }),
    });
    expect(approveRes.status).toBe(200);
    const approvedUser = (await approveRes.json()) as User;
    expect(approvedUser.approval_status).toBe('approved');
    expect(approvedUser.approved_by).toBe('admin@example.com');
    expect(approvedUser.approved_at).toBeGreaterThan(0);

    const approvedMe = (await (
      await workerFetch('/api/me', { headers: { Cookie: `${SESSION_COOKIE_NAME}=pending-web` } })
    ).json()) as MeResponse;
    expect(approvedMe.user.approval_status).toBe('approved');
    expect(approvedMe.user.approved_by).toBeNull(); // admin email redacted for non-admin
    expect(approvedMe.config.r2_public_host).toBe('downloads.example.com');

    const itemsAfterApprove = await workerFetch('/api/items', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=pending-web` },
    });
    expect(itemsAfterApprove.status).toBe(200);
    expect(((await itemsAfterApprove.json()) as UserCatalogItem[]).length).toBe(2);

    const compAfterApprove = await workerFetch('/api/companion/latest?platform=win-x64', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=pending-web` },
    });
    expect(compAfterApprove.status).toBe(200);
    const compBody = (await compAfterApprove.json()) as { release: { version: string; updated_by: string } | null };
    expect(compBody.release?.version).toBe('2.4.0');
    expect(compBody.release?.updated_by).toBe(''); // admin email redacted for non-admin

    // Mint a live tool token + in-flight auth handoff before revoking approval.
    const ttRes = await workerFetch(`/api/items/${APP_ID_1}/tool-token`, {
      method: 'POST',
      headers: { Authorization: 'Bearer pending-ext', 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    expect(ttRes.status).toBe(200);
    const tt = (await ttRes.json()) as ToolTokenResponse;

    const handoffCode = 'handoff-before-revoke';
    const verifier = 'a'.repeat(64);
    const challenge = await computePkceChallenge(verifier);
    await env.DB.prepare(
      `INSERT INTO auth_handoffs (code_hash, email, ext_code_challenge, expires_at)
       VALUES (?, 'newbie@example.com', ?, ?)`,
    )
      .bind(await sha256Hex(handoffCode), challenge, now + 60)
      .run();

    // 6. Cannot revoke approval of an admin directly (409 CONFLICT).
    const unapproveAdmin = await workerFetch('/api/admin/users/admin%40example.com/approval', {
      method: 'PATCH',
      headers: cookieHeaders('adm-stale'),
      body: JSON.stringify({ approval_status: 'pending' }),
    });
    expect(unapproveAdmin.status).toBe(409);

    // 7. Revoking approval works immediately (even without fresh step-up) and invalidates sessions, tool tokens, and handoffs.
    const revokeRes = await workerFetch('/api/admin/users/newbie%40example.com/approval', {
      method: 'PATCH',
      headers: cookieHeaders('adm-stale'),
      body: JSON.stringify({ approval_status: 'pending' }),
    });
    expect(revokeRes.status).toBe(200);
    const revokedUser = (await revokeRes.json()) as User;
    expect(revokedUser.approval_status).toBe('pending');
    expect(revokedUser.approved_by).toBeNull();

    expect(
      (await workerFetch('/api/me', { headers: { Cookie: `${SESSION_COOKIE_NAME}=pending-web` } })).status,
    ).toBe(401);
    expect(
      (await workerFetch('/api/me', { headers: { Authorization: 'Bearer pending-ext' } })).status,
    ).toBe(401);
    expect(
      (await workerFetch('/api/tool/secrets', { headers: { Authorization: `Bearer ${tt.token}` } })).status,
    ).toBe(401);
    expect(
      (
        await workerFetch('/auth/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ code: handoffCode, code_verifier: verifier }),
        })
      ).status,
    ).toBe(401);

    // Defense-in-depth: even if a tool_token row existed for a pending user, /api/tool/secrets rejects with 403.
    const manualTt = 'tt_manual_pending_check_token_123456';
    await env.DB.prepare(
      `INSERT INTO tool_tokens (token_hash, email, item_id, uses, created_at, expires_at)
       VALUES (?, 'newbie@example.com', ?, 0, ?, ?)`,
    )
      .bind(await hmacSha256Hex(env.JWT_SECRET, manualTt), APP_ID_1, now, now + 600)
      .run();
    expect(
      (await workerFetch('/api/tool/secrets', { headers: { Authorization: `Bearer ${manualTt}` } })).status,
    ).toBe(403);

    // 8. Pre-approve a never-signed-in email + promoting a pending user to admin auto-approves them + deleting item_access-only email succeeds.
    expect(
      (
        await workerFetch('/api/admin/access/grant', {
          method: 'POST',
          headers: cookieHeaders('adm-fresh'),
          body: JSON.stringify({ email: 'grantonly@example.com', item_ids: [APP_ID_1] }),
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await workerFetch('/api/admin/users/grantonly%40example.com', {
          method: 'DELETE',
          headers: cookieHeaders('adm-fresh'),
        })
      ).status,
    ).toBe(204);

    const preApproveRes = await workerFetch('/api/admin/users/preapproved%40example.com/approval', {
      method: 'PATCH',
      headers: cookieHeaders('adm-fresh'),
      body: JSON.stringify({ approval_status: 'approved' }),
    });
    expect(preApproveRes.status).toBe(200);
    const preApproved = (await preApproveRes.json()) as User;
    expect(preApproved.approval_status).toBe('approved');
    expect(preApproved.last_login_at).toBeNull();

    const promotePendingRes = await workerFetch('/api/admin/users/newbie%40example.com/role', {
      method: 'PATCH',
      headers: cookieHeaders('adm-fresh'),
      body: JSON.stringify({ role: 'admin' }),
    });
    expect(promotePendingRes.status).toBe(200);
    const promoted = (await promotePendingRes.json()) as User;
    expect(promoted.role).toBe('admin');
    expect(promoted.approval_status).toBe('approved');

    // 9. OAuth Login CSRF cookie binding on web /auth/google -> /auth/callback.
    const startRes = await workerFetch('/auth/google?client=web', { redirect: 'manual' });
    expect(startRes.status).toBe(302);
    const setCookie = startRes.headers.get('Set-Cookie') ?? '';
    expect(setCookie).toContain('em_oauth_state=');
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('SameSite=Lax');
    const googleLoc = new URL(startRes.headers.get('Location') ?? '');
    const stateVal = googleLoc.searchParams.get('state') ?? '';
    expect(stateVal.length).toBeGreaterThan(10);

    // Missing em_oauth_state cookie -> rejected as invalid_state WITHOUT burning oauth_states row or clearing cookie.
    const csrfCallbackRes = await workerFetch(
      `/auth/callback?state=${encodeURIComponent(stateVal)}&code=fake-code`,
      { redirect: 'manual' },
    );
    expect(csrfCallbackRes.status).toBe(302);
    expect(csrfCallbackRes.headers.get('Location')).toBe('/?auth_error=invalid_state');
    expect(csrfCallbackRes.headers.get('Set-Cookie')).toBeNull();
    const preservedState = await env.DB.prepare(
      `SELECT state_hash FROM oauth_states WHERE state_hash = ?`,
    )
      .bind(await sha256Hex(stateVal))
      .first<{ state_hash: string }>();
    expect(preservedState).not.toBeNull();
  });

  it('creates pending users on fresh Google OAuth login, preserves pending on re-login, and auto-approves ADMIN_EMAIL / pre-approved users', async () => {
    const { publicKey, privateKey } = await generateKeyPair('RS256');
    const pubJwk = { ...(await exportJWK(publicKey)), kid: 'test-google-key-1', alg: 'RS256', use: 'sig' };
    const now = nowEpochSeconds();

    // Seed a pre-approved user before they ever sign in.
    await env.DB.prepare(
      `INSERT INTO users (id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at)
       VALUES (?, 'preapproved@example.com', NULL, NULL, 'user', 'approved', 'admin@example.com', ?, ?, NULL)`,
    )
      .bind(crypto.randomUUID(), now, now)
      .run();

    let nextEmail = 'stranger@gmail.com';
    let nextNonce = '';
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input.url;
      if (url === 'https://www.googleapis.com/oauth2/v3/certs') {
        return new Response(JSON.stringify({ keys: [pubJwk] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Cache-Control': 'max-age=60' },
        });
      }
      if (url === 'https://oauth2.googleapis.com/token') {
        const idToken = await new SignJWT({
          email: nextEmail,
          email_verified: true,
          name: nextEmail.split('@')[0],
          nonce: nextNonce,
          auth_time: nowEpochSeconds(),
        })
          .setProtectedHeader({ alg: 'RS256', kid: 'test-google-key-1' })
          .setIssuer('https://accounts.google.com')
          .setAudience(env.GOOGLE_CLIENT_ID)
          .setIssuedAt()
          .setExpirationTime('10m')
          .sign(privateKey);

        return new Response(JSON.stringify({ id_token: idToken }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('unexpected fetch', { status: 500 });
    });

    async function completeWebOAuthLogin(email: string): Promise<{ sessionToken: string }> {
      nextEmail = email;
      const startRes = await workerFetch('/auth/google?client=web', { redirect: 'manual' });
      expect(startRes.status).toBe(302);
      const googleUrl = new URL(startRes.headers.get('Location') ?? '');
      const state = googleUrl.searchParams.get('state') ?? '';
      nextNonce = googleUrl.searchParams.get('nonce') ?? '';
      const oauthCookieHeader = (startRes.headers.get('Set-Cookie') ?? '').split(';')[0] ?? '';

      const cbRes = await workerFetch(
        `/auth/callback?state=${encodeURIComponent(state)}&code=mock-auth-code`,
        {
          headers: { Cookie: oauthCookieHeader },
          redirect: 'manual',
        },
      );
      expect(cbRes.status).toBe(302);
      expect(cbRes.headers.get('Location')).toBe('/');
      const setCookies = cbRes.headers.getSetCookie();
      const sessionCookie = setCookies.find((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`));
      expect(sessionCookie).toBeTruthy();
      expect(setCookies.some((c) => c.startsWith('em_oauth_state=;'))).toBe(true);
      const sessionToken = sessionCookie!.split(';')[0]!.slice(`${SESSION_COOKIE_NAME}=`.length);
      return { sessionToken };
    }

    try {
      // 1. Brand-new Google user -> lands in 'pending', blocked from /api/items and /api/companion/latest.
      const firstLogin = await completeWebOAuthLogin('stranger@gmail.com');
      const me1 = (await (
        await workerFetch('/api/me', { headers: { Cookie: `${SESSION_COOKIE_NAME}=${firstLogin.sessionToken}` } })
      ).json()) as MeResponse;
      expect(me1.user.email).toBe('stranger@gmail.com');
      expect(me1.user.role).toBe('user');
      expect(me1.user.approval_status).toBe('pending');
      expect(me1.config.manager_extension_id).toBeNull();
      expect(
        (
          await workerFetch('/api/items', {
            headers: { Cookie: `${SESSION_COOKIE_NAME}=${firstLogin.sessionToken}` },
          })
        ).status,
      ).toBe(403);
      expect(
        (
          await workerFetch('/api/companion/latest?platform=win-x64', {
            headers: { Cookie: `${SESSION_COOKIE_NAME}=${firstLogin.sessionToken}` },
          })
        ).status,
      ).toBe(403);

      // 2. Logging in again as stranger@gmail.com MUST remain 'pending'.
      const secondLogin = await completeWebOAuthLogin('stranger@gmail.com');
      const me2 = (await (
        await workerFetch('/api/me', { headers: { Cookie: `${SESSION_COOKIE_NAME}=${secondLogin.sessionToken}` } })
      ).json()) as MeResponse;
      expect(me2.user.approval_status).toBe('pending');

      // 3. Configured ADMIN_EMAIL auto-promotes AND auto-approves on login.
      const adminLogin = await completeWebOAuthLogin('admin@example.com');
      const adminMe = (await (
        await workerFetch('/api/me', { headers: { Cookie: `${SESSION_COOKIE_NAME}=${adminLogin.sessionToken}` } })
      ).json()) as MeResponse;
      expect(adminMe.user.role).toBe('admin');
      expect(adminMe.user.approval_status).toBe('approved');
      expect(
        (
          await workerFetch('/api/admin/users', {
            headers: { Cookie: `${SESSION_COOKIE_NAME}=${adminLogin.sessionToken}` },
          })
        ).status,
      ).toBe(200);

      // 4. Pre-approved user stays approved on first Google login.
      const preLogin = await completeWebOAuthLogin('preapproved@example.com');
      const preMe = (await (
        await workerFetch('/api/me', { headers: { Cookie: `${SESSION_COOKIE_NAME}=${preLogin.sessionToken}` } })
      ).json()) as MeResponse;
      expect(preMe.user.approval_status).toBe('approved');
      expect(
        (
          await workerFetch('/api/items', {
            headers: { Cookie: `${SESSION_COOKIE_NAME}=${preLogin.sessionToken}` },
          })
        ).status,
      ).toBe(200);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('supports android_app CRUD, filters it out of extension sessions, blocks tickets/artifacts, and imports APKs from GitHub', async () => {
    const adminToken = 'adm-android-tok';
    const memberWebToken = 'mem-web-tok';
    const memberExtToken = 'mem-ext-tok';
    const oldAuthTime = nowEpochSeconds() - 3600;
    await seedUserAndSession({ email: 'admin@example.com', role: 'admin', client: 'web', rawToken: adminToken });
    await seedUserAndSession({ email: 'stale-admin@example.com', role: 'admin', client: 'web', rawToken: 'stale-adm', authTime: oldAuthTime });
    await seedUserAndSession({ email: 'member@example.com', role: 'user', client: 'web', rawToken: memberWebToken });
    await seedUserAndSession({ email: 'member@example.com', role: 'user', client: 'extension', rawToken: memberExtToken });

    // Seed an extension and utility app too so we can confirm filtering and cross-type rejection
    const extRes = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders(adminToken),
      body: JSON.stringify({
        id: EXT_ID_1,
        type: 'chrome_extension',
        name: 'Test Extension',
        version: '1.0.0',
        update_xml_url: UPDATE_URL,
        is_public_to_team: true,
      }),
    });
    expect(extRes.status).toBe(201);

    // Reject android_app with neither apk_url nor play_store_url
    const emptyRes = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders(adminToken),
      body: JSON.stringify({
        id: 'empty-android',
        type: 'android_app',
        name: 'Empty Android',
        version: '1.0.0',
      }),
    });
    expect(emptyRes.status).toBe(400);

    // Reject invalid package_name and non-allowlisted apk_url
    const badPkgRes = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders(adminToken),
      body: JSON.stringify({
        id: 'bad-pkg-app',
        type: 'android_app',
        name: 'Bad Pkg',
        package_name: 'notapackagename',
        apk_url: 'https://github.com/myorg/app/releases/download/v1.0.0/app.apk',
      }),
    });
    expect(badPkgRes.status).toBe(400);

    const badUrlRes = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders(adminToken),
      body: JSON.stringify({
        id: 'bad-url-app',
        type: 'android_app',
        name: 'Bad URL',
        apk_url: 'https://evil.example.com/app.apk',
      }),
    });
    expect(badUrlRes.status).toBe(400);

    // Reject chrome_extension/utility_app fields on android_app
    const badFieldRes = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders(adminToken),
      body: JSON.stringify({
        id: 'bad-field-app',
        type: 'android_app',
        name: 'Bad Field',
        apk_url: 'https://github.com/myorg/app/releases/download/v1.0.0/app.apk',
        update_xml_url: UPDATE_URL,
      }),
    });
    expect(badFieldRes.status).toBe(400);

    // Reject android fields on chrome_extension
    const extWithAndroidRes = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders(adminToken),
      body: JSON.stringify({
        id: EXT_ID_2,
        type: 'chrome_extension',
        name: 'Ext With Android',
        update_xml_url: UPDATE_URL,
        apk_url: 'https://github.com/myorg/app/releases/download/v1.0.0/app.apk',
      }),
    });
    expect(extWithAndroidRes.status).toBe(400);

    // Create android_app with APK + Play Store + metadata
    const apkUrl = 'https://github.com/myorg/manga/releases/download/v1.5.6/build-1.5.6.apk';
    const playUrl = 'https://play.google.com/store/apps/details?id=com.myorg.manga';
    const createRes = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders(adminToken),
      body: JSON.stringify({
        id: 'smart-manga',
        type: 'android_app',
        name: 'Smart Manga Reader',
        description: 'Android reader app',
        version: '1.5.6',
        package_name: 'com.myorg.manga',
        apk_url: apkUrl,
        apk_sha256: VALID_SHA,
        apk_size_bytes: 12345678,
        apk_filename: 'build-1.5.6.apk',
        play_store_url: playUrl,
        min_android_version: 'Android 10+',
        is_public_to_team: true,
      }),
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as CatalogItem;
    expect(created.type).toBe('android_app');
    expect(created.package_name).toBe('com.myorg.manga');
    expect(created.apk_url).toBe(apkUrl);
    expect(created.apk_sha256).toBe(VALID_SHA);
    expect(created.apk_size_bytes).toBe(12345678);
    expect(created.apk_filename).toBe('build-1.5.6.apk');
    expect(created.play_store_url).toBe(playUrl);
    expect(created.min_android_version).toBe('Android 10+');
    expect(created.artifacts).toEqual([]);

    // Play-Store-only android_app also succeeds
    const playOnlyRes = await workerFetch('/api/admin/items', {
      method: 'POST',
      headers: cookieHeaders(adminToken),
      body: JSON.stringify({
        id: 'play-only-app',
        type: 'android_app',
        name: 'Play Only App',
        version: '2.0.0',
        play_store_url: 'https://play.google.com/store/apps/details?id=com.myorg.playonly',
        is_public_to_team: true,
      }),
    });
    expect(playOnlyRes.status).toBe(201);

    // Partial update preserves untouched android fields
    const patchRes = await workerFetch('/api/admin/items/smart-manga', {
      method: 'PUT',
      headers: cookieHeaders(adminToken),
      body: JSON.stringify({
        description: 'Updated Android reader description',
        min_android_version: 'Android 11+',
      }),
    });
    expect(patchRes.status).toBe(200);
    const patched = (await patchRes.json()) as CatalogItem;
    expect(patched.description).toBe('Updated Android reader description');
    expect(patched.min_android_version).toBe('Android 11+');
    expect(patched.apk_url).toBe(apkUrl);
    expect(patched.apk_sha256).toBe(VALID_SHA);
    expect(patched.play_store_url).toBe(playUrl);

    // Updating apk_url requires fresh auth
    const staleUpdateRes = await workerFetch('/api/admin/items/smart-manga', {
      method: 'PUT',
      headers: cookieHeaders('stale-adm'),
      body: JSON.stringify({
        apk_url: 'https://github.com/myorg/manga/releases/download/v1.6.0/build-1.6.0.apk',
      }),
    });
    expect(staleUpdateRes.status).toBe(403);

    // Web session sees android_app items; extension session does NOT!
    const webItemsRes = await workerFetch('/api/items', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=${memberWebToken}` },
    });
    expect(webItemsRes.status).toBe(200);
    const webItems = (await webItemsRes.json()) as UserCatalogItem[];
    expect(webItems.some((i) => i.id === 'smart-manga' && i.type === 'android_app')).toBe(true);
    expect(webItems.some((i) => i.id === EXT_ID_1)).toBe(true);

    const extItemsRes = await workerFetch('/api/items', {
      headers: { Authorization: `Bearer ${memberExtToken}` },
    });
    expect(extItemsRes.status).toBe(200);
    const extItems = (await extItemsRes.json()) as UserCatalogItem[];
    expect(extItems.some((i) => i.id === EXT_ID_1)).toBe(true);
    expect(extItems.some((i) => i.type === 'android_app')).toBe(false);

    // Admin web session also sees android_app items
    const adminItemsRes = await workerFetch('/api/items', {
      headers: { Cookie: `${SESSION_COOKIE_NAME}=${adminToken}` },
    });
    const adminItems = (await adminItemsRes.json()) as UserCatalogItem[];
    expect(adminItems.filter((i) => i.type === 'android_app').length).toBe(2);

    // Install tickets and desktop artifacts are rejected for android_app
    const ticketRes = await workerFetch('/api/items/smart-manga/install-ticket', {
      method: 'POST',
      headers: cookieHeaders(memberWebToken),
      body: JSON.stringify({ platform: 'linux-x64', op: 'install' }),
    });
    expect(ticketRes.status).toBe(400);

    const artifactRes = await workerFetch('/api/admin/items/smart-manga/artifacts/win-x64', {
      method: 'PUT',
      headers: cookieHeaders(adminToken),
      body: JSON.stringify({
        platform: 'win-x64',
        strategy: 'single_binary',
        version: '1.5.6',
        url: 'https://github.com/myorg/manga/releases/download/v1.5.6/manga.exe',
        sha256: VALID_SHA,
        filename: 'manga.exe',
      }),
    });
    expect(artifactRes.status).toBe(400);

    // Public Omaha update.xml excludes android_app
    const updateXmlRes = await workerFetch('/api/extensions/update.xml');
    expect(updateXmlRes.status).toBe(200);
    const xml = await updateXmlRes.text();
    expect(xml).toContain(EXT_ID_1);
    expect(xml).not.toContain('smart-manga');

    // Deleting android_app cascades android_app_meta cleanly
    const delRes = await workerFetch('/api/admin/items/smart-manga', {
      method: 'DELETE',
      headers: cookieHeaders(adminToken),
    });
    expect(delRes.status).toBe(204);
    const metaRow = await env.DB.prepare('SELECT item_id FROM android_app_meta WHERE item_id = ?')
      .bind('smart-manga')
      .first();
    expect(metaRow).toBeNull();

    // GitHub importer detects APKs, ignores older.* prefix, and extracts GitHub digest SHA-256
    const digestHex = 'c'.repeat(64);
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementationOnce(async () =>
      new Response(
        JSON.stringify({
          tag_name: 'v1.5.6',
          html_url: 'https://github.com/myorg/tour/releases/tag/v1.5.6',
          name: 'Release v1.5.6',
          body: 'Android release',
          published_at: '2026-08-11T01:12:01Z',
          assets: [
            {
              name: 'older.build-1.5.1.apk',
              browser_download_url: 'https://github.com/myorg/tour/releases/download/v1.5.6/older.build-1.5.1.apk',
              size: 1000,
              digest: `sha256:${'d'.repeat(64)}`,
            },
            {
              name: 'build-1.5.6.apk',
              browser_download_url: 'https://github.com/myorg/tour/releases/download/v1.5.6/build-1.5.6.apk',
              size: 2000,
              digest: `sha256:${digestHex.toUpperCase()}`,
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );
    try {
      const importRes = await workerFetch('/api/admin/github/import', {
        method: 'POST',
        headers: cookieHeaders(adminToken),
        body: JSON.stringify({ repo: 'myorg/tour' }),
      });
      expect(importRes.status).toBe(200);
      const imported = (await importRes.json()) as {
        suggested_type: string;
        apk_filename: string;
        apk_sha256: string;
        apk_sha256_source: string;
      };
      expect(imported.suggested_type).toBe('android_app');
      expect(imported.apk_filename).toBe('build-1.5.6.apk');
      expect(imported.apk_sha256).toBe(digestHex);
      expect(imported.apk_sha256_source).toBe('github_digest');
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
