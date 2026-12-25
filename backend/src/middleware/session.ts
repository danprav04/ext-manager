import type { ApprovalStatus, ClientKind, Role, User } from '@extmanager/shared';
import type { MiddlewareHandler } from 'hono';
import {
  type AppEnv,
  type AuthMethod,
  EXTENSION_SESSION_TTL_SECONDS,
  nowEpochSeconds,
  SESSION_COOKIE_NAME,
  SESSION_SLIDE_INTERVAL_SECONDS,
  WEB_SESSION_TTL_SECONDS,
} from '../env';
import { AppError } from '../lib/errors';
import { hmacSha256Hex } from '../lib/tokens';
import { enforceCookieCsrf } from './csrf';

interface SessionJoinRow {
  token_hash: string;
  session_id: string;
  email: string;
  client: ClientKind;
  s_created_at: number;
  last_seen_at: number;
  expires_at: number;
  auth_time: number;
  id: string;
  u_email: string;
  name: string | null;
  avatar_url: string | null;
  role: Role;
  approval_status: ApprovalStatus;
  approved_by: string | null;
  approved_at: number | null;
  created_at: number;
  last_login_at: number | null;
}

function parseSessionCookie(cookieHeader: string | undefined): string | null {
  if (!cookieHeader) return null;
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key === SESSION_COOKIE_NAME) {
      const value = part.slice(eqIdx + 1).trim();
      return value.length > 0 ? value : null;
    }
  }
  return null;
}

function extractToken(authorization: string | undefined, cookieHeader: string | undefined): {
  token: string;
  authMethod: AuthMethod;
} | null {
  if (authorization !== undefined) {
    const match = /^Bearer\s+(\S+)$/i.exec(authorization.trim());
    if (!match || !match[1]) {
      return null;
    }
    return { token: match[1], authMethod: 'bearer' };
  }

  const cookieToken = parseSessionCookie(cookieHeader);
  if (cookieToken) {
    return { token: cookieToken, authMethod: 'cookie' };
  }
  return null;
}

export const requireSession: MiddlewareHandler<AppEnv> = async (c, next) => {
  const extracted = extractToken(c.req.header('Authorization'), c.req.header('Cookie'));
  if (!extracted) {
    throw new AppError(401, 'UNAUTHENTICATED', 'Authentication required');
  }

  const tokenHash = await hmacSha256Hex(c.env.JWT_SECRET, extracted.token);
  const now = nowEpochSeconds();

  const row = await c.env.DB.prepare(
    `SELECT s.token_hash, s.id AS session_id, s.email, s.client,
            s.created_at AS s_created_at, s.last_seen_at, s.expires_at, s.auth_time,
            u.id, u.email AS u_email, u.name, u.avatar_url, u.role,
            u.approval_status, u.approved_by, u.approved_at,
            u.created_at, u.last_login_at
     FROM sessions s
     JOIN users u ON u.email = s.email
     WHERE s.token_hash = ?
       AND s.expires_at > ?
       AND (u.sessions_revoked_at IS NULL OR s.created_at >= u.sessions_revoked_at)`,
  )
    .bind(tokenHash, now)
    .first<SessionJoinRow>();

  if (!row) {
    throw new AppError(401, 'UNAUTHENTICATED', 'Session is invalid or expired');
  }

  if (extracted.authMethod === 'cookie') {
    enforceCookieCsrf(c);
  }

  let effectiveExpiresAt = row.expires_at;
  if (now - row.last_seen_at > SESSION_SLIDE_INTERVAL_SECONDS) {
    const ttl =
      row.client === 'web' || row.approval_status !== 'approved'
        ? WEB_SESSION_TTL_SECONDS
        : EXTENSION_SESSION_TTL_SECONDS;
    effectiveExpiresAt = now + ttl;
    const slidePromise = c.env.DB.prepare(
      `UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ?`,
    )
      .bind(now, effectiveExpiresAt, tokenHash)
      .run()
      .catch((err) => {
        console.error(
          JSON.stringify({
            event: 'session_slide_error',
            error_message: err instanceof Error ? err.message : String(err),
          }),
        );
      });

    // Never destructure executionCtx — calling waitUntil unbound throws Illegal invocation.
    try {
      c.executionCtx.waitUntil(slidePromise);
    } catch {
      await slidePromise;
    }
  }

  const user: User = {
    id: row.id,
    email: row.u_email,
    name: row.name,
    avatar_url: row.avatar_url,
    role: row.role,
    approval_status: row.approval_status,
    approved_by: row.approved_by,
    approved_at: row.approved_at,
    created_at: row.created_at,
    last_login_at: row.last_login_at,
  };

  c.set('user', user);
  c.set('session', {
    id: row.session_id,
    tokenHash: row.token_hash,
    client: row.client,
    expiresAt: effectiveExpiresAt,
    authTime: row.auth_time,
    authMethod: extracted.authMethod,
  });

  await next();
};
