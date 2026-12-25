import type { ApprovalStatus, Role, ToolSecretsResponse } from '@extmanager/shared';
import { Hono } from 'hono';
import { type AppEnv, nowEpochSeconds, TOOL_TOKEN_MAX_USES } from '../env';
import { getClientIp, writeAudit } from '../lib/audit';
import { decryptSecret } from '../lib/crypto';
import { AppError } from '../lib/errors';
import { hmacSha256Hex } from '../lib/tokens';

interface ToolTokenRow {
  email: string;
  item_id: string;
  uses: number;
}

interface SecretRow {
  id: string;
  name: string;
  scope: string;
  ciphertext_b64: string;
  iv_b64: string;
}

export const toolSecretsRoutes = new Hono<AppEnv>();

toolSecretsRoutes.get('/', async (c) => {
  // Strictly Bearer tt_... only — never accept session cookies on tool endpoints.
  const authHeader = c.req.header('Authorization');
  if (!authHeader) {
    throw new AppError(401, 'UNAUTHENTICATED', 'Tool bearer token required');
  }
  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  const rawToken = match?.[1];
  if (!rawToken || !rawToken.startsWith('tt_')) {
    throw new AppError(401, 'UNAUTHENTICATED', 'Invalid tool bearer token');
  }

  const now = nowEpochSeconds();
  const tokenHash = await hmacSha256Hex(c.env.JWT_SECRET, rawToken);

  const tokenRow = await c.env.DB.prepare(
    `UPDATE tool_tokens
     SET uses = uses + 1
     WHERE token_hash = ? AND expires_at > ? AND uses < ?
     RETURNING email, item_id, uses`,
  )
    .bind(tokenHash, now, TOOL_TOKEN_MAX_USES)
    .first<ToolTokenRow>();

  if (!tokenRow) {
    const existing = await c.env.DB.prepare(
      `SELECT uses, expires_at FROM tool_tokens WHERE token_hash = ?`,
    )
      .bind(tokenHash)
      .first<{ uses: number; expires_at: number }>();

    if (existing && existing.expires_at > now && existing.uses >= TOOL_TOKEN_MAX_USES) {
      throw new AppError(429, 'RATE_LIMITED', 'Tool token rate limit exceeded');
    }
    throw new AppError(401, 'UNAUTHENTICATED', 'Tool token is invalid or expired');
  }

  // Re-verify live user existence, approval status, active item state, and current authorization.
  const accessCheck = await c.env.DB.prepare(
    `SELECT u.role,
            u.approval_status,
            ci.is_active,
            ci.is_public_to_team,
            EXISTS(SELECT 1 FROM item_access ia WHERE ia.item_id = ci.id AND ia.email = u.email) AS has_grant
     FROM users u
     JOIN catalog_items ci ON ci.id = ?
     WHERE u.email = ?`,
  )
    .bind(tokenRow.item_id, tokenRow.email)
    .first<{
      role: Role;
      approval_status: ApprovalStatus;
      is_active: number;
      is_public_to_team: number;
      has_grant: number;
    }>();

  if (
    !accessCheck ||
    accessCheck.approval_status !== 'approved' ||
    accessCheck.is_active !== 1 ||
    (accessCheck.role !== 'admin' && accessCheck.is_public_to_team !== 1 && accessCheck.has_grant !== 1)
  ) {
    throw new AppError(403, 'FORBIDDEN', 'Access to this item has been revoked');
  }

  const { results } = await c.env.DB.prepare(
    `SELECT id, name, scope, ciphertext_b64, iv_b64
     FROM secrets
     WHERE tool_readable = 1 AND (scope = ? OR scope = 'global')
     ORDER BY scope ASC, name ASC`,
  )
    .bind(tokenRow.item_id)
    .all<SecretRow>();

  const decryptedSecrets = await Promise.all(
    results.map(async (row) => ({
      name: row.name,
      scope: row.scope,
      value: await decryptSecret(c.env.MASTER_ENCRYPTION_KEY, row.ciphertext_b64, row.iv_b64, {
        scope: row.scope,
        name: row.name,
        id: row.id,
      }),
    })),
  );

  await writeAudit(c.env.DB, {
    actorEmail: tokenRow.email,
    action: 'secret.tool_fetch',
    targetType: 'secret',
    targetId: tokenRow.item_id,
    metadata: {
      item_id: tokenRow.item_id,
      secret_names: decryptedSecrets.map((s) => `${s.scope}:${s.name}`),
      uses: tokenRow.uses,
    },
    ip: getClientIp(c),
    createdAt: now,
  });

  const body: ToolSecretsResponse = {
    item_id: tokenRow.item_id,
    secrets: decryptedSecrets,
  };

  return c.json(body, 200, { 'Cache-Control': 'no-store' });
});
