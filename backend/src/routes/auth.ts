import type { AuthTokenResponse, ClientKind, Role, User } from '@extmanager/shared';
import { isValidExtensionId } from '@extmanager/shared';
import { Hono } from 'hono';
import { z } from 'zod';
import {
  type AppEnv,
  AUTH_HANDOFF_TTL_SECONDS,
  EXTENSION_SESSION_TTL_SECONDS,
  getAllowedEmailDomains,
  getExtensionRedirectUri,
  normalizeOrigin,
  nowEpochSeconds,
  OAUTH_STATE_TTL_SECONDS,
  SESSION_COOKIE_NAME,
  WEB_SESSION_TTL_SECONDS,
} from '../env';
import { getClientIp, writeAudit } from '../lib/audit';
import { AppError } from '../lib/errors';
import { buildGoogleAuthUrl, exchangeGoogleCode, verifyGoogleIdToken } from '../lib/google';
import {
  CODE_CHALLENGE_RE,
  CODE_VERIFIER_RE,
  computePkceChallenge,
  constantTimeEqual,
  hmacSha256Hex,
  randomBytesBase64Url,
  sha256Hex,
} from '../lib/tokens';
import { validate } from '../lib/validate';
import { requireSession } from '../middleware/session';

const MAX_REAUTH_CLOCK_SKEW_SECONDS = 300;

interface OAuthStateRow {
  state_hash: string;
  code_verifier: string;
  nonce: string;
  client: ClientKind;
  ext_code_challenge: string | null;
  is_reauth: number;
  created_at: number;
  expires_at: number;
}

interface AuthHandoffRow {
  code_hash: string;
  email: string;
  ext_code_challenge: string;
  expires_at: number;
}

interface UserRow {
  id: string;
  email: string;
  name: string | null;
  avatar_url: string | null;
  role: Role;
  created_at: number;
  last_login_at: number | null;
}

const googleStartQuerySchema = z
  .object({
    client: z.enum(['web', 'extension']),
    code_challenge: z.string().regex(CODE_CHALLENGE_RE, 'Invalid PKCE code_challenge').optional(),
    reauth: z.enum(['0', '1']).optional(),
  })
  .superRefine((val, ctx) => {
    if (val.client === 'extension' && !val.code_challenge) {
      ctx.addIssue({
        code: 'custom',
        path: ['code_challenge'],
        message: 'code_challenge is required when client=extension',
      });
    }
    if (val.client === 'web' && val.code_challenge !== undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['code_challenge'],
        message: 'code_challenge is only accepted when client=extension',
      });
    }
    if (val.client === 'extension' && val.reauth === '1') {
      ctx.addIssue({
        code: 'custom',
        path: ['reauth'],
        message: 'reauth=1 is only supported when client=web',
      });
    }
  });

const tokenExchangeSchema = z.object({
  code: z.string().min(1).max(256),
  code_verifier: z.string().regex(CODE_VERIFIER_RE, 'Invalid PKCE code_verifier'),
});

function buildSessionCookie(token: string, maxAge: number): string {
  return `${SESSION_COOKIE_NAME}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

function webRedirectBase(publicBaseUrl: string, adminWebOrigin: string): string {
  const pub = normalizeOrigin(publicBaseUrl);
  const admin = normalizeOrigin(adminWebOrigin);
  if (admin && pub && admin !== pub) {
    return admin;
  }
  return '';
}

function redirectToError(
  client: ClientKind,
  code: string,
  env: AppEnv['Bindings'],
): Response {
  if (client === 'extension') {
    const extId = env.MANAGER_EXTENSION_ID?.trim() ?? '';
    if (isValidExtensionId(extId)) {
      const target = `${getExtensionRedirectUri(extId)}?error=${encodeURIComponent(code)}`;
      return Response.redirect(target, 302);
    }
  }
  const base = webRedirectBase(env.PUBLIC_BASE_URL, env.ADMIN_WEB_ORIGIN);
  return new Response(null, {
    status: 302,
    headers: { Location: `${base}/?auth_error=${encodeURIComponent(code)}` },
  });
}

function toUser(row: UserRow): User {
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    avatar_url: row.avatar_url,
    role: row.role,
    created_at: row.created_at,
    last_login_at: row.last_login_at,
  };
}

export const authRoutes = new Hono<AppEnv>();

authRoutes.get('/google', validate('query', googleStartQuerySchema), async (c) => {
  const { client, code_challenge, reauth } = c.req.valid('query');
  const isReauth = client === 'web' && reauth === '1';
  const publicBase = normalizeOrigin(c.env.PUBLIC_BASE_URL);
  const clientId = c.env.GOOGLE_CLIENT_ID?.trim();

  if (!publicBase || !clientId) {
    throw new AppError(500, 'INTERNAL', 'Google OAuth is not configured');
  }

  if (client === 'extension') {
    const extId = c.env.MANAGER_EXTENSION_ID?.trim() ?? '';
    if (!isValidExtensionId(extId)) {
      throw new AppError(500, 'INTERNAL', 'MANAGER_EXTENSION_ID is not configured');
    }
  }

  const state = randomBytesBase64Url(32);
  const nonce = randomBytesBase64Url(32);
  const codeVerifier = randomBytesBase64Url(64);
  const stateHash = await sha256Hex(state);
  const now = nowEpochSeconds();

  await c.env.DB.prepare(
    `INSERT INTO oauth_states (state_hash, code_verifier, nonce, client, ext_code_challenge, is_reauth, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      stateHash,
      codeVerifier,
      nonce,
      client,
      client === 'extension' ? (code_challenge ?? null) : null,
      isReauth ? 1 : 0,
      now,
      now + OAUTH_STATE_TTL_SECONDS,
    )
    .run();

  const authUrl = await buildGoogleAuthUrl({
    clientId,
    redirectUri: `${publicBase}/auth/callback`,
    state,
    nonce,
    codeVerifier,
    maxAge: isReauth ? 0 : undefined,
  });

  return c.redirect(authUrl, 302);
});

authRoutes.get('/callback', async (c) => {
  const stateParam = c.req.query('state');
  const codeParam = c.req.query('code');
  const errorParam = c.req.query('error');
  const now = nowEpochSeconds();

  if (!stateParam || stateParam.length > 512) {
    return redirectToError('web', 'invalid_state', c.env);
  }

  const stateHash = await sha256Hex(stateParam);
  const stateRow = await c.env.DB.prepare(
    `DELETE FROM oauth_states
     WHERE state_hash = ? AND expires_at > ?
     RETURNING state_hash, code_verifier, nonce, client, ext_code_challenge, is_reauth, created_at, expires_at`,
  )
    .bind(stateHash, now)
    .first<OAuthStateRow>();

  if (!stateRow) {
    return redirectToError('web', 'invalid_state', c.env);
  }

  if (errorParam) {
    return redirectToError(stateRow.client, 'oauth_denied', c.env);
  }

  if (!codeParam || codeParam.length > 2048) {
    return redirectToError(stateRow.client, 'missing_code', c.env);
  }

  const publicBase = normalizeOrigin(c.env.PUBLIC_BASE_URL);
  const clientId = c.env.GOOGLE_CLIENT_ID?.trim();
  const clientSecret = c.env.GOOGLE_CLIENT_SECRET;

  if (!publicBase || !clientId || !clientSecret) {
    console.error(JSON.stringify({ event: 'oauth_callback_misconfigured' }));
    return redirectToError(stateRow.client, 'server_misconfigured', c.env);
  }

  let idToken: string;
  try {
    idToken = await exchangeGoogleCode({
      code: codeParam,
      codeVerifier: stateRow.code_verifier,
      clientId,
      clientSecret,
      redirectUri: `${publicBase}/auth/callback`,
    });
  } catch (err) {
    console.error(
      JSON.stringify({
        event: 'oauth_token_exchange_failed',
        client: stateRow.client,
        error_message: err instanceof Error ? err.message : String(err),
      }),
    );
    return redirectToError(stateRow.client, 'token_exchange_failed', c.env);
  }

  let profile: { email: string; name: string | null; avatar_url: string | null; auth_time: number | null };
  try {
    profile = await verifyGoogleIdToken(idToken, {
      clientId,
      expectedNonce: stateRow.nonce,
    });
  } catch (err) {
    console.error(
      JSON.stringify({
        event: 'oauth_id_token_invalid',
        client: stateRow.client,
        error_message: err instanceof Error ? err.message : String(err),
      }),
    );
    return redirectToError(stateRow.client, 'invalid_token', c.env);
  }

  // On step-up re-auth, verify Google auth_time freshness if Google included the claim.
  const isReauth = stateRow.is_reauth === 1;
  if (isReauth && profile.auth_time !== null && Math.abs(now - profile.auth_time) > MAX_REAUTH_CLOCK_SKEW_SECONDS) {
    return redirectToError(stateRow.client, 'reauth_stale', c.env);
  }

  const allowedDomains = getAllowedEmailDomains(c.env.ALLOWED_EMAIL_DOMAINS);
  if (allowedDomains.length > 0) {
    const domain = profile.email.split('@')[1]?.toLowerCase() ?? '';
    if (!allowedDomains.includes(domain)) {
      return redirectToError(stateRow.client, 'domain_not_allowed', c.env);
    }
  }

  const adminEmail = c.env.ADMIN_EMAIL ? c.env.ADMIN_EMAIL.trim().toLowerCase() : '';
  const isConfiguredAdmin = adminEmail.length > 0 && profile.email === adminEmail;

  const existing = await c.env.DB.prepare(
    `SELECT id, email, name, avatar_url, role, created_at, last_login_at FROM users WHERE email = ?`,
  )
    .bind(profile.email)
    .first<UserRow>();

  const shouldPromote = isConfiguredAdmin && existing?.role !== 'admin';
  const newUserId = crypto.randomUUID();
  const initialRole: Role = shouldPromote ? 'admin' : 'user';

  const upserted = await c.env.DB.prepare(
    `INSERT INTO users (id, email, name, avatar_url, role, created_at, last_login_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(email) DO UPDATE SET
       name = excluded.name,
       avatar_url = excluded.avatar_url,
       last_login_at = excluded.last_login_at,
       role = CASE WHEN ? = 1 THEN 'admin' ELSE users.role END
     RETURNING id, email, name, avatar_url, role, created_at, last_login_at`,
  )
    .bind(
      newUserId,
      profile.email,
      profile.name,
      profile.avatar_url,
      initialRole,
      now,
      now,
      isConfiguredAdmin ? 1 : 0,
    )
    .first<UserRow>();

  if (!upserted) {
    return redirectToError(stateRow.client, 'user_upsert_failed', c.env);
  }

  const ip = getClientIp(c);
  if (shouldPromote && upserted.role === 'admin') {
    await writeAudit(c.env.DB, {
      actorEmail: profile.email,
      action: 'user.auto_promote',
      targetType: 'user',
      targetId: profile.email,
      metadata: { reason: 'ADMIN_EMAIL', previous_role: existing?.role ?? null },
      ip,
      createdAt: now,
    });
  }

  await writeAudit(c.env.DB, {
    actorEmail: profile.email,
    action: isReauth ? 'auth.reauth' : 'auth.login',
    targetType: 'session',
    targetId: null,
    metadata: { client: stateRow.client },
    ip,
    createdAt: now,
  });

  if (stateRow.client === 'extension') {
    const extId = c.env.MANAGER_EXTENSION_ID?.trim() ?? '';
    if (!isValidExtensionId(extId) || !stateRow.ext_code_challenge) {
      return redirectToError('extension', 'server_misconfigured', c.env);
    }
    const handoffCode = randomBytesBase64Url(32);
    const codeHash = await sha256Hex(handoffCode);
    await c.env.DB.prepare(
      `INSERT INTO auth_handoffs (code_hash, email, ext_code_challenge, expires_at)
       VALUES (?, ?, ?, ?)`,
    )
      .bind(codeHash, profile.email, stateRow.ext_code_challenge, now + AUTH_HANDOFF_TTL_SECONDS)
      .run();

    const redirectTarget = `${getExtensionRedirectUri(extId)}?code=${encodeURIComponent(handoffCode)}`;
    return new Response(null, {
      status: 302,
      headers: { Location: redirectTarget },
    });
  }

  const rawToken = randomBytesBase64Url(32);
  const tokenHash = await hmacSha256Hex(c.env.JWT_SECRET, rawToken);
  const sessionId = crypto.randomUUID();
  const userAgent = c.req.header('User-Agent')?.slice(0, 512) ?? null;

  await c.env.DB.prepare(
    `INSERT INTO sessions (token_hash, id, email, client, created_at, last_seen_at, expires_at, auth_time, user_agent, ip)
     VALUES (?, ?, ?, 'web', ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      tokenHash,
      sessionId,
      profile.email,
      now,
      now,
      now + WEB_SESSION_TTL_SECONDS,
      now,
      userAgent,
      ip,
    )
    .run();

  const base = webRedirectBase(c.env.PUBLIC_BASE_URL, c.env.ADMIN_WEB_ORIGIN);
  return new Response(null, {
    status: 302,
    headers: {
      Location: `${base}/`,
      'Set-Cookie': buildSessionCookie(rawToken, WEB_SESSION_TTL_SECONDS),
    },
  });
});

authRoutes.post('/token', validate('json', tokenExchangeSchema), async (c) => {
  const { code, code_verifier } = c.req.valid('json');
  const now = nowEpochSeconds();
  const codeHash = await sha256Hex(code);

  const handoff = await c.env.DB.prepare(
    `DELETE FROM auth_handoffs
     WHERE code_hash = ? AND expires_at > ?
     RETURNING code_hash, email, ext_code_challenge, expires_at`,
  )
    .bind(codeHash, now)
    .first<AuthHandoffRow>();

  if (!handoff) {
    throw new AppError(401, 'UNAUTHENTICATED', 'Invalid or expired authorization code');
  }

  const computedChallenge = await computePkceChallenge(code_verifier);
  const validVerifier = await constantTimeEqual(computedChallenge, handoff.ext_code_challenge);
  if (!validVerifier) {
    throw new AppError(401, 'UNAUTHENTICATED', 'Invalid PKCE code_verifier');
  }

  const userRow = await c.env.DB.prepare(
    `SELECT id, email, name, avatar_url, role, created_at, last_login_at
     FROM users
     WHERE email = ?`,
  )
    .bind(handoff.email)
    .first<UserRow>();

  if (!userRow) {
    throw new AppError(401, 'UNAUTHENTICATED', 'User account not found');
  }

  const rawToken = randomBytesBase64Url(32);
  const tokenHash = await hmacSha256Hex(c.env.JWT_SECRET, rawToken);
  const sessionId = crypto.randomUUID();
  const expiresAt = now + EXTENSION_SESSION_TTL_SECONDS;
  const userAgent = c.req.header('User-Agent')?.slice(0, 512) ?? null;
  const ip = getClientIp(c);

  await c.env.DB.prepare(
    `INSERT INTO sessions (token_hash, id, email, client, created_at, last_seen_at, expires_at, auth_time, user_agent, ip)
     VALUES (?, ?, ?, 'extension', ?, ?, ?, ?, ?, ?)`,
  )
    .bind(tokenHash, sessionId, handoff.email, now, now, expiresAt, now, userAgent, ip)
    .run();

  const body: AuthTokenResponse = {
    token: rawToken,
    token_type: 'Bearer',
    expires_at: expiresAt,
    user: toUser(userRow),
  };

  return c.json(body, 200);
});

authRoutes.post('/logout', requireSession, async (c) => {
  const user = c.get('user');
  const session = c.get('session');

  await c.env.DB.prepare(`DELETE FROM sessions WHERE token_hash = ?`).bind(session.tokenHash).run();

  await writeAudit(c.env.DB, {
    actorEmail: user.email,
    action: 'auth.logout',
    targetType: 'session',
    targetId: session.id,
    metadata: { client: session.client },
    ip: getClientIp(c),
  });

  return new Response(null, {
    status: 204,
    headers: {
      'Set-Cookie': buildSessionCookie('', 0),
    },
  });
});
