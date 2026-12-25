import { Hono } from 'hono';
import { z } from 'zod';
import {
  type AppEnv,
  normalizeOrigin,
  nowEpochSeconds,
  OAUTH_STATE_TTL_SECONDS,
} from '../env';
import { getClientIp, writeAudit } from '../lib/audit';
import {
  CHROME_POLICY_CONFIG_ID,
  CHROME_POLICY_SECRET_AAD,
  getAdminOAuthCredentials,
  getChromePolicyStatus,
  listChromePolicyOrgUnits,
  normalizeOrgUnitId,
  syncAllowlistToChromePolicy,
} from '../lib/chrome-policy';
import { encryptSecret } from '../lib/crypto';
import { AppError } from '../lib/errors';
import {
  buildGoogleAdminAuthUrl,
  exchangeGoogleAdminCode,
  verifyGoogleIdToken,
} from '../lib/google';
import { randomBytesBase64Url, sha256Hex } from '../lib/tokens';
import { validate } from '../lib/validate';
import { requireFreshAuth } from '../middleware/reauth';

interface ChromePolicyOAuthStateRow {
  state_hash: string;
  code_verifier: string;
  nonce: string;
  actor_email: string;
  created_at: number;
  expires_at: number;
}

const configUpdateSchema = z.object({
  org_unit_id: z.string().max(256).nullable().optional(),
  org_unit_name: z.string().trim().max(200).nullable().optional(),
  customer_id: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9_]{1,64}$/, 'customer_id must match ^[A-Za-z0-9_]{1,64}$')
    .optional(),
  auto_sync: z.boolean().optional(),
});

function webRedirectBase(publicBaseUrl: string, adminWebOrigin: string): string {
  const pub = normalizeOrigin(publicBaseUrl);
  const admin = normalizeOrigin(adminWebOrigin);
  if (admin && pub && admin !== pub) {
    return admin;
  }
  return '';
}

function redirectToChromePolicyTab(
  env: AppEnv['Bindings'],
  query: Record<string, string>,
): Response {
  const base = webRedirectBase(env.PUBLIC_BASE_URL, env.ADMIN_WEB_ORIGIN);
  const params = new URLSearchParams({ tab: 'chrome-policy', ...query });
  return new Response(null, {
    status: 302,
    headers: { Location: `${base}/?${params.toString()}` },
  });
}

export const adminChromePolicyRoutes = new Hono<AppEnv>();

adminChromePolicyRoutes.get('/status', async (c) => {
  const status = await getChromePolicyStatus(c.env);
  return c.json(status, 200);
});

adminChromePolicyRoutes.put(
  '/config',
  requireFreshAuth,
  validate('json', configUpdateSchema),
  async (c) => {
    const input = c.req.valid('json');
    const actor = c.get('user');
    const now = nowEpochSeconds();

    const existing = await c.env.DB.prepare(
      `SELECT customer_id, org_unit_id, org_unit_name, auto_sync
       FROM chrome_policy_config
       WHERE id = ?`,
    )
      .bind(CHROME_POLICY_CONFIG_ID)
      .first<{
        customer_id: string;
        org_unit_id: string | null;
        org_unit_name: string | null;
        auto_sync: number;
      }>();

    let nextOrgUnitId = existing?.org_unit_id ?? null;
    if (input.org_unit_id !== undefined) {
      if (input.org_unit_id === null || input.org_unit_id.trim() === '') {
        nextOrgUnitId = null;
      } else {
        const normalized = normalizeOrgUnitId(input.org_unit_id);
        if (!normalized) {
          throw new AppError(400, 'VALIDATION_FAILED', 'Invalid org_unit_id format');
        }
        nextOrgUnitId = normalized;
      }
    }

    let nextOrgUnitName = existing?.org_unit_name ?? null;
    if (input.org_unit_name !== undefined) {
      nextOrgUnitName =
        input.org_unit_name === null || input.org_unit_name.length === 0
          ? null
          : input.org_unit_name;
    }

    const nextCustomerId = input.customer_id ?? existing?.customer_id ?? 'my_customer';
    const nextAutoSync =
      input.auto_sync !== undefined ? (input.auto_sync ? 1 : 0) : (existing?.auto_sync ?? 1);

    await c.env.DB.prepare(
      `INSERT INTO chrome_policy_config (id, customer_id, org_unit_id, org_unit_name, auto_sync, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         customer_id = excluded.customer_id,
         org_unit_id = excluded.org_unit_id,
         org_unit_name = excluded.org_unit_name,
         auto_sync = excluded.auto_sync,
         updated_at = excluded.updated_at`,
    )
      .bind(
        CHROME_POLICY_CONFIG_ID,
        nextCustomerId,
        nextOrgUnitId,
        nextOrgUnitName,
        nextAutoSync,
        now,
      )
      .run();

    await writeAudit(c.env.DB, {
      actorEmail: actor.email,
      action: 'chrome_policy.update',
      targetType: 'chrome_policy',
      targetId: CHROME_POLICY_CONFIG_ID,
      metadata: {
        customer_id: nextCustomerId,
        org_unit_id: nextOrgUnitId,
        org_unit_name: nextOrgUnitName,
        auto_sync: nextAutoSync === 1,
      },
      ip: getClientIp(c),
      createdAt: now,
    });

    const status = await getChromePolicyStatus(c.env);
    return c.json(status, 200);
  },
);

adminChromePolicyRoutes.get('/orgunits', async (c) => {
  const result = await listChromePolicyOrgUnits(c.env);
  return c.json(result, 200);
});

adminChromePolicyRoutes.post('/sync', async (c) => {
  const actor = c.get('user');
  const result = await syncAllowlistToChromePolicy(c.env);

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'chrome_policy.sync',
    targetType: 'chrome_policy',
    targetId: CHROME_POLICY_CONFIG_ID,
    metadata: {
      ok: result.ok,
      org_unit_id: result.org_unit_id,
      synced_count: result.synced_extension_ids.length,
      ...(result.error ? { error: result.error } : {}),
    },
    ip: getClientIp(c),
    createdAt: result.synced_at,
  });

  return c.json(result, 200);
});

adminChromePolicyRoutes.post('/disconnect', requireFreshAuth, async (c) => {
  const actor = c.get('user');
  const now = nowEpochSeconds();

  await c.env.DB.prepare(
    `UPDATE chrome_policy_config
     SET admin_email = NULL,
         refresh_token_ciphertext_b64 = NULL,
         refresh_token_iv_b64 = NULL,
         connected_by = NULL,
         connected_at = NULL,
         updated_at = ?
     WHERE id = ?`,
  )
    .bind(now, CHROME_POLICY_CONFIG_ID)
    .run();

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'chrome_policy.disconnect',
    targetType: 'chrome_policy',
    targetId: CHROME_POLICY_CONFIG_ID,
    metadata: {},
    ip: getClientIp(c),
    createdAt: now,
  });

  const status = await getChromePolicyStatus(c.env);
  return c.json(status, 200);
});

adminChromePolicyRoutes.get('/connect', async (c) => {
  const actor = c.get('user');
  const publicBase = normalizeOrigin(c.env.PUBLIC_BASE_URL);
  const creds = getAdminOAuthCredentials(c.env);

  if (!publicBase || !creds.clientId || !creds.clientSecret) {
    throw new AppError(500, 'INTERNAL', 'Google OAuth is not configured');
  }

  const state = randomBytesBase64Url(32);
  const nonce = randomBytesBase64Url(32);
  const codeVerifier = randomBytesBase64Url(64);
  const stateHash = await sha256Hex(state);
  const now = nowEpochSeconds();

  await c.env.DB.prepare(
    `INSERT INTO chrome_policy_oauth_states (state_hash, code_verifier, nonce, actor_email, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  )
    .bind(stateHash, codeVerifier, nonce, actor.email, now, now + OAUTH_STATE_TTL_SECONDS)
    .run();

  const authUrl = await buildGoogleAdminAuthUrl({
    clientId: creds.clientId,
    redirectUri: `${publicBase}/auth/chrome-policy/callback`,
    state,
    nonce,
    codeVerifier,
  });

  return c.redirect(authUrl, 302);
});

export const chromePolicyAuthCallbackRoutes = new Hono<AppEnv>();

chromePolicyAuthCallbackRoutes.get('/callback', async (c) => {
  const stateParam = c.req.query('state');
  const codeParam = c.req.query('code');
  const errorParam = c.req.query('error');
  const now = nowEpochSeconds();

  if (!stateParam || stateParam.length > 512) {
    return redirectToChromePolicyTab(c.env, { chrome_policy_error: 'invalid_state' });
  }

  const stateHash = await sha256Hex(stateParam);
  const stateRow = await c.env.DB.prepare(
    `DELETE FROM chrome_policy_oauth_states
     WHERE state_hash = ? AND expires_at > ?
     RETURNING state_hash, code_verifier, nonce, actor_email, created_at, expires_at`,
  )
    .bind(stateHash, now)
    .first<ChromePolicyOAuthStateRow>();

  if (!stateRow) {
    return redirectToChromePolicyTab(c.env, { chrome_policy_error: 'invalid_state' });
  }

  // Re-verify the initiating actor is still an approved admin in D1.
  const actorRow = await c.env.DB.prepare(
    `SELECT role, approval_status FROM users WHERE email = ?`,
  )
    .bind(stateRow.actor_email)
    .first<{ role: string; approval_status: string }>();

  if (!actorRow || actorRow.role !== 'admin' || actorRow.approval_status !== 'approved') {
    return redirectToChromePolicyTab(c.env, { chrome_policy_error: 'forbidden' });
  }

  if (errorParam) {
    return redirectToChromePolicyTab(c.env, { chrome_policy_error: 'oauth_denied' });
  }

  if (!codeParam || codeParam.length > 2048) {
    return redirectToChromePolicyTab(c.env, { chrome_policy_error: 'missing_code' });
  }

  const publicBase = normalizeOrigin(c.env.PUBLIC_BASE_URL);
  const creds = getAdminOAuthCredentials(c.env);
  if (!publicBase || !creds.clientId || !creds.clientSecret) {
    console.error(JSON.stringify({ event: 'chrome_policy_oauth_misconfigured' }));
    return redirectToChromePolicyTab(c.env, { chrome_policy_error: 'server_misconfigured' });
  }

  let tokenRes: Awaited<ReturnType<typeof exchangeGoogleAdminCode>>;
  try {
    tokenRes = await exchangeGoogleAdminCode({
      code: codeParam,
      codeVerifier: stateRow.code_verifier,
      clientId: creds.clientId,
      clientSecret: creds.clientSecret,
      redirectUri: `${publicBase}/auth/chrome-policy/callback`,
    });
  } catch (err) {
    console.error(
      JSON.stringify({
        event: 'chrome_policy_token_exchange_failed',
        error_message: err instanceof Error ? err.message : String(err),
      }),
    );
    return redirectToChromePolicyTab(c.env, { chrome_policy_error: 'token_exchange_failed' });
  }

  let profile: { email: string };
  try {
    profile = await verifyGoogleIdToken(tokenRes.idToken, {
      clientId: creds.clientId,
      expectedNonce: stateRow.nonce,
    });
  } catch (err) {
    console.error(
      JSON.stringify({
        event: 'chrome_policy_id_token_invalid',
        error_message: err instanceof Error ? err.message : String(err),
      }),
    );
    return redirectToChromePolicyTab(c.env, { chrome_policy_error: 'invalid_token' });
  }

  if (!tokenRes.refreshToken) {
    return redirectToChromePolicyTab(c.env, { chrome_policy_error: 'missing_refresh_token' });
  }

  const encrypted = await encryptSecret(
    c.env.MASTER_ENCRYPTION_KEY,
    tokenRes.refreshToken,
    CHROME_POLICY_SECRET_AAD,
  );

  await c.env.DB.prepare(
    `INSERT INTO chrome_policy_config (
       id, admin_email, refresh_token_ciphertext_b64, refresh_token_iv_b64,
       key_version, connected_by, connected_at, updated_at
     )
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       admin_email = excluded.admin_email,
       refresh_token_ciphertext_b64 = excluded.refresh_token_ciphertext_b64,
       refresh_token_iv_b64 = excluded.refresh_token_iv_b64,
       key_version = excluded.key_version,
       connected_by = excluded.connected_by,
       connected_at = excluded.connected_at,
       updated_at = excluded.updated_at`,
  )
    .bind(
      CHROME_POLICY_CONFIG_ID,
      profile.email,
      encrypted.ciphertext_b64,
      encrypted.iv_b64,
      encrypted.key_version,
      stateRow.actor_email,
      now,
      now,
    )
    .run();

  await writeAudit(c.env.DB, {
    actorEmail: stateRow.actor_email,
    action: 'chrome_policy.connect',
    targetType: 'chrome_policy',
    targetId: CHROME_POLICY_CONFIG_ID,
    metadata: {
      admin_email: profile.email,
      dedicated_oauth: creds.dedicated,
    },
    ip: getClientIp(c),
    createdAt: now,
  });

  return redirectToChromePolicyTab(c.env, { chrome_policy: 'connected' });
});
