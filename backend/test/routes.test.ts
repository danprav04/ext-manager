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
  client?: 'web' | 'extension';
  rawToken: string;
  authTime?: number;
  sessionId?: string;
}): Promise<string> {
  const now = nowEpochSeconds();
  const client = opts.client ?? 'web';
  const ttl = client === 'web' ? WEB_SESSION_TTL_SECONDS : EXTENSION_SESSION_TTL_SECONDS;
  const tokenHash = await hmacSha256Hex(env.JWT_SECRET, opts.rawToken);
  const sessionId = opts.sessionId ?? crypto.randomUUID();
  const authTime = opts.authTime ?? now;

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO users (id, email, name, avatar_url, role, created_at, last_login_at)
       VALUES (?, ?, ?, NULL, ?, ?, ?)
       ON CONFLICT(email) DO NOTHING`,
    ).bind(crypto.randomUUID(), opts.email, opts.email.split('@')[0] ?? null, opts.role, now, now),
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
});
