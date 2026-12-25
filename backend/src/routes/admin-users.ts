import type {
  ApprovalStatus,
  ClientKind,
  Role,
  SessionSummary,
  User,
  UserSummary,
} from '@extmanager/shared';
import { isValidEmail, normalizeEmail } from '@extmanager/shared';
import { Hono } from 'hono';
import { z } from 'zod';
import { type AppEnv, nowEpochSeconds } from '../env';
import { getClientIp, writeAudit } from '../lib/audit';
import { AppError } from '../lib/errors';
import { validate } from '../lib/validate';
import { assertFreshAuth, requireFreshAuth } from '../middleware/reauth';

interface UserRow {
  id: string;
  email: string;
  name: string | null;
  avatar_url: string | null;
  role: Role;
  approval_status: ApprovalStatus;
  approved_by: string | null;
  approved_at: number | null;
  created_at: number;
  last_login_at: number | null;
}

interface UserSummaryRow {
  email: string;
  name: string | null;
  avatar_url: string | null;
  role: Role;
  approval_status: ApprovalStatus;
  approved_by: string | null;
  approved_at: number | null;
  last_login_at: number | null;
  has_logged_in: number;
}

interface SessionRow {
  id: string;
  email: string;
  client: ClientKind;
  created_at: number;
  last_seen_at: number;
  expires_at: number;
  auth_time: number;
  user_agent: string | null;
  ip: string | null;
}

const emailParamSchema = z.object({
  email: z.string().refine(isValidEmail, 'Invalid email address').transform(normalizeEmail),
});

const sessionIdParamSchema = z.object({
  id: z.string().min(1).max(128),
});

const roleChangeSchema = z.object({
  role: z.enum(['admin', 'user']),
});

const approvalChangeSchema = z.object({
  approval_status: z.enum(['approved', 'pending']),
});

function toUser(row: UserRow): User {
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    avatar_url: row.avatar_url,
    role: row.role,
    approval_status: row.approval_status,
    approved_by: row.approved_by,
    approved_at: row.approved_at,
    created_at: row.created_at,
    last_login_at: row.last_login_at,
  };
}

export const adminUserRoutes = new Hono<AppEnv>();

adminUserRoutes.get('/', async (c) => {
  const now = nowEpochSeconds();
  const [{ results: userRows }, { results: accessRows }, { results: sessionCounts }] =
    await Promise.all([
      c.env.DB.prepare(
        `SELECT email, name, avatar_url, role, approval_status, approved_by, approved_at, last_login_at,
                CASE WHEN last_login_at IS NOT NULL THEN 1 ELSE 0 END AS has_logged_in
         FROM users
         UNION
         SELECT ia.email, NULL AS name, NULL AS avatar_url, 'user' AS role,
                'pending' AS approval_status, NULL AS approved_by, NULL AS approved_at,
                NULL AS last_login_at, 0 AS has_logged_in
         FROM item_access ia
         WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.email = ia.email)
         ORDER BY email ASC`,
      ).all<UserSummaryRow>(),
      c.env.DB.prepare(
        `SELECT email, item_id FROM item_access ORDER BY email ASC, item_id ASC`,
      ).all<{ email: string; item_id: string }>(),
      c.env.DB.prepare(
        `SELECT email, COUNT(*) AS cnt FROM sessions WHERE expires_at > ? GROUP BY email`,
      )
        .bind(now)
        .all<{ email: string; cnt: number }>(),
    ]);

  const grantsByEmail = new Map<string, string[]>();
  for (const grant of accessRows) {
    const existing = grantsByEmail.get(grant.email);
    if (existing) existing.push(grant.item_id);
    else grantsByEmail.set(grant.email, [grant.item_id]);
  }

  const sessionsByEmail = new Map<string, number>();
  for (const row of sessionCounts) {
    sessionsByEmail.set(row.email, row.cnt);
  }

  const summaries: UserSummary[] = userRows.map((row) => ({
    email: row.email,
    name: row.name,
    avatar_url: row.avatar_url,
    role: row.role,
    approval_status: row.approval_status,
    approved_by: row.approved_by,
    approved_at: row.approved_at,
    has_logged_in: row.has_logged_in === 1,
    last_login_at: row.last_login_at,
    active_session_count: sessionsByEmail.get(row.email) ?? 0,
    granted_item_ids: grantsByEmail.get(row.email) ?? [],
  }));

  return c.json(summaries, 200);
});

adminUserRoutes.get('/:email/sessions', validate('param', emailParamSchema), async (c) => {
  const { email } = c.req.valid('param');
  const currentSessionId = c.get('session').id;
  const now = nowEpochSeconds();

  // Never select token_hash.
  const { results } = await c.env.DB.prepare(
    `SELECT id, email, client, created_at, last_seen_at, expires_at, auth_time, user_agent, ip
     FROM sessions
     WHERE email = ? AND expires_at > ?
     ORDER BY last_seen_at DESC`,
  )
    .bind(email, now)
    .all<SessionRow>();

  const body: SessionSummary[] = results.map((row) => ({
    id: row.id,
    email: row.email,
    client: row.client,
    created_at: row.created_at,
    last_seen_at: row.last_seen_at,
    expires_at: row.expires_at,
    auth_time: row.auth_time,
    user_agent: row.user_agent,
    ip: row.ip,
    is_current: row.id === currentSessionId,
  }));

  return c.json(body, 200);
});

adminUserRoutes.delete('/:email/sessions', validate('param', emailParamSchema), async (c) => {
  const { email } = c.req.valid('param');
  const actor = c.get('user');
  const now = nowEpochSeconds();

  const [sessionsRes, toolTokensRes, handoffsRes] = await c.env.DB.batch([
    c.env.DB.prepare(`DELETE FROM sessions WHERE email = ?`).bind(email),
    c.env.DB.prepare(`DELETE FROM tool_tokens WHERE email = ?`).bind(email),
    c.env.DB.prepare(`DELETE FROM auth_handoffs WHERE email = ?`).bind(email),
    c.env.DB.prepare(`UPDATE users SET sessions_revoked_at = ? WHERE email = ?`).bind(now, email),
  ]);

  const revoked = sessionsRes?.meta.changes ?? 0;

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'session.revoke_all',
    targetType: 'session',
    targetId: email,
    metadata: {
      revoked_sessions: revoked,
      revoked_tool_tokens: toolTokensRes?.meta.changes ?? 0,
      revoked_handoffs: handoffsRes?.meta.changes ?? 0,
    },
    ip: getClientIp(c),
    createdAt: now,
  });

  return c.json({ revoked }, 200);
});

adminUserRoutes.patch(
  '/:email/approval',
  validate('param', emailParamSchema),
  validate('json', approvalChangeSchema),
  async (c) => {
    const { email } = c.req.valid('param');
    const { approval_status } = c.req.valid('json');
    const actor = c.get('user');
    const now = nowEpochSeconds();
    const ip = getClientIp(c);

    if (approval_status === 'approved') {
      // Granting access to a new user requires a recent step-up Google sign-in.
      assertFreshAuth(c);

      let existing = await c.env.DB.prepare(
        `SELECT id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at
         FROM users
         WHERE email = ?`,
      )
        .bind(email)
        .first<UserRow>();

      if (!existing) {
        const created = await c.env.DB.prepare(
          `INSERT INTO users (
             id, email, name, avatar_url, role,
             approval_status, approved_by, approved_at,
             created_at, last_login_at
           )
           VALUES (?, ?, NULL, NULL, 'user', 'approved', ?, ?, ?, NULL)
           ON CONFLICT(email) DO NOTHING
           RETURNING id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at`,
        )
          .bind(crypto.randomUUID(), email, actor.email, now, now)
          .first<UserRow>();

        if (created) {
          await writeAudit(c.env.DB, {
            actorEmail: actor.email,
            action: 'user.approve',
            targetType: 'user',
            targetId: email,
            metadata: { previous_status: null, new_status: 'approved', pre_provisioned: true },
            ip,
            createdAt: now,
          });
          return c.json(toUser(created), 200);
        }

        existing = await c.env.DB.prepare(
          `SELECT id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at
           FROM users
           WHERE email = ?`,
        )
          .bind(email)
          .first<UserRow>();
        if (!existing) {
          throw new AppError(404, 'NOT_FOUND', `User ${email} not found`);
        }
      }

      if (existing.approval_status === 'approved') {
        return c.json(toUser(existing), 200);
      }

      const approved = await c.env.DB.prepare(
        `UPDATE users
         SET approval_status = 'approved',
             approved_by = ?,
             approved_at = ?
         WHERE email = ?
         RETURNING id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at`,
      )
        .bind(actor.email, now, email)
        .first<UserRow>();

      if (!approved) {
        throw new AppError(404, 'NOT_FOUND', `User ${email} not found`);
      }

      await writeAudit(c.env.DB, {
        actorEmail: actor.email,
        action: 'user.approve',
        targetType: 'user',
        targetId: email,
        metadata: { previous_status: existing.approval_status, new_status: 'approved' },
        ip,
        createdAt: now,
      });

      return c.json(toUser(approved), 200);
    }

    // Revoking approval -> move back to 'pending' and immediately revoke all sessions, tool tokens, and handoffs.
    const existing = await c.env.DB.prepare(
      `SELECT id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at
       FROM users
       WHERE email = ?`,
    )
      .bind(email)
      .first<UserRow>();

    if (!existing) {
      throw new AppError(404, 'NOT_FOUND', `User ${email} not found`);
    }

    if (existing.role === 'admin') {
      throw new AppError(409, 'CONFLICT', 'Demote admin to user before revoking approval');
    }

    if (existing.approval_status === 'pending') {
      return c.json(toUser(existing), 200);
    }

    const [updateRes, revokeRes, toolTokenRes, handoffRes] = await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE users
         SET approval_status = 'pending',
             approved_by = NULL,
             approved_at = NULL,
             sessions_revoked_at = ?
         WHERE email = ? AND role != 'admin'`,
      ).bind(now, email),
      c.env.DB.prepare(
        `DELETE FROM sessions
         WHERE email = ?
           AND EXISTS (SELECT 1 FROM users WHERE email = ? AND approval_status = 'pending')`,
      ).bind(email, email),
      c.env.DB.prepare(
        `DELETE FROM tool_tokens
         WHERE email = ?
           AND EXISTS (SELECT 1 FROM users WHERE email = ? AND approval_status = 'pending')`,
      ).bind(email, email),
      c.env.DB.prepare(
        `DELETE FROM auth_handoffs
         WHERE email = ?
           AND EXISTS (SELECT 1 FROM users WHERE email = ? AND approval_status = 'pending')`,
      ).bind(email, email),
    ]);

    if ((updateRes?.meta.changes ?? 0) === 0) {
      const stillExists = await c.env.DB.prepare(`SELECT role FROM users WHERE email = ?`)
        .bind(email)
        .first<{ role: Role }>();
      if (!stillExists) {
        throw new AppError(404, 'NOT_FOUND', `User ${email} not found`);
      }
      if (stillExists.role === 'admin') {
        throw new AppError(409, 'CONFLICT', 'Demote admin to user before revoking approval');
      }
    }

    const updated = await c.env.DB.prepare(
      `SELECT id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at
       FROM users
       WHERE email = ?`,
    )
      .bind(email)
      .first<UserRow>();

    if (!updated) {
      throw new AppError(404, 'NOT_FOUND', `User ${email} not found`);
    }

    await writeAudit(c.env.DB, {
      actorEmail: actor.email,
      action: 'user.revoke_approval',
      targetType: 'user',
      targetId: email,
      metadata: {
        previous_status: existing.approval_status,
        new_status: 'pending',
        sessions_revoked: revokeRes?.meta.changes ?? 0,
        tool_tokens_revoked: toolTokenRes?.meta.changes ?? 0,
        handoffs_revoked: handoffRes?.meta.changes ?? 0,
      },
      ip,
      createdAt: now,
    });

    return c.json(toUser(updated), 200);
  },
);

adminUserRoutes.patch(
  '/:email/role',
  requireFreshAuth,
  validate('param', emailParamSchema),
  validate('json', roleChangeSchema),
  async (c) => {
    const { email } = c.req.valid('param');
    const { role } = c.req.valid('json');
    const actor = c.get('user');
    const now = nowEpochSeconds();
    const ip = getClientIp(c);

    let existing = await c.env.DB.prepare(
      `SELECT id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at
       FROM users
       WHERE email = ?`,
    )
      .bind(email)
      .first<UserRow>();

    if (!existing) {
      const created = await c.env.DB.prepare(
        `INSERT INTO users (
           id, email, name, avatar_url, role,
           approval_status, approved_by, approved_at,
           created_at, last_login_at
         )
         VALUES (?, ?, NULL, NULL, ?, 'approved', ?, ?, ?, NULL)
         ON CONFLICT(email) DO NOTHING
         RETURNING id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at`,
      )
        .bind(crypto.randomUUID(), email, role, actor.email, now, now)
        .first<UserRow>();

      if (created) {
        await writeAudit(c.env.DB, {
          actorEmail: actor.email,
          action: 'user.role_change',
          targetType: 'user',
          targetId: email,
          metadata: { previous_role: null, new_role: role, pre_provisioned: true },
          ip,
          createdAt: now,
        });
        return c.json(toUser(created), 200);
      }

      existing = await c.env.DB.prepare(
        `SELECT id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at
         FROM users
         WHERE email = ?`,
      )
        .bind(email)
        .first<UserRow>();
      if (!existing) {
        throw new AppError(404, 'NOT_FOUND', `User ${email} not found`);
      }
    }

    if (existing.role === role) {
      return c.json(toUser(existing), 200);
    }

    if (role === 'admin') {
      const promoted = await c.env.DB.prepare(
        `UPDATE users
         SET role = 'admin',
             approval_status = 'approved',
             approved_by = COALESCE(approved_by, ?),
             approved_at = COALESCE(approved_at, ?)
         WHERE email = ?
         RETURNING id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at`,
      )
        .bind(actor.email, now, email)
        .first<UserRow>();

      if (!promoted) {
        throw new AppError(404, 'NOT_FOUND', `User ${email} not found`);
      }

      await writeAudit(c.env.DB, {
        actorEmail: actor.email,
        action: 'user.role_change',
        targetType: 'user',
        targetId: email,
        metadata: {
          previous_role: existing.role,
          new_role: 'admin',
          auto_approved: existing.approval_status !== 'approved',
        },
        ip,
        createdAt: now,
      });

      return c.json(toUser(promoted), 200);
    }

    // Demoting admin -> user: atomic last-admin guard + session, tool-token, handoff & policy-oauth revocation.
    const [updateRes, revokeRes, toolTokenRes, handoffRes] = await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE users SET role = 'user', sessions_revoked_at = ?
         WHERE email = ? AND role = 'admin'
           AND (SELECT COUNT(*) FROM users WHERE role = 'admin' AND approval_status = 'approved') > 1`,
      ).bind(now, email),
      c.env.DB.prepare(
        `DELETE FROM sessions
         WHERE email = ?
           AND EXISTS (SELECT 1 FROM users WHERE email = ? AND role = 'user')`,
      ).bind(email, email),
      c.env.DB.prepare(
        `DELETE FROM tool_tokens
         WHERE email = ?
           AND EXISTS (SELECT 1 FROM users WHERE email = ? AND role = 'user')`,
      ).bind(email, email),
      c.env.DB.prepare(
        `DELETE FROM auth_handoffs
         WHERE email = ?
           AND EXISTS (SELECT 1 FROM users WHERE email = ? AND role = 'user')`,
      ).bind(email, email),
      c.env.DB.prepare(
        `DELETE FROM chrome_policy_oauth_states
         WHERE actor_email = ?
           AND EXISTS (SELECT 1 FROM users WHERE email = ? AND role = 'user')`,
      ).bind(email, email),
    ]);

    if ((updateRes?.meta.changes ?? 0) === 0) {
      const stillExists = await c.env.DB.prepare(`SELECT role FROM users WHERE email = ?`)
        .bind(email)
        .first<{ role: Role }>();
      if (!stillExists) {
        throw new AppError(404, 'NOT_FOUND', `User ${email} not found`);
      }
      if (stillExists.role === 'admin') {
        throw new AppError(409, 'LAST_ADMIN', 'Cannot demote the last admin user');
      }
    }

    const updated = await c.env.DB.prepare(
      `SELECT id, email, name, avatar_url, role, approval_status, approved_by, approved_at, created_at, last_login_at
       FROM users
       WHERE email = ?`,
    )
      .bind(email)
      .first<UserRow>();

    if (!updated) {
      throw new AppError(404, 'NOT_FOUND', `User ${email} not found`);
    }

    await writeAudit(c.env.DB, {
      actorEmail: actor.email,
      action: 'user.role_change',
      targetType: 'user',
      targetId: email,
      metadata: {
        previous_role: existing.role,
        new_role: 'user',
        sessions_revoked: revokeRes?.meta.changes ?? 0,
        tool_tokens_revoked: toolTokenRes?.meta.changes ?? 0,
        handoffs_revoked: handoffRes?.meta.changes ?? 0,
      },
      ip,
      createdAt: now,
    });

    return c.json(toUser(updated), 200);
  },
);

adminUserRoutes.delete('/:email', validate('param', emailParamSchema), async (c) => {
  const { email } = c.req.valid('param');
  const actor = c.get('user');

  const existing = await c.env.DB.prepare(`SELECT role FROM users WHERE email = ?`)
    .bind(email)
    .first<{ role: Role }>();

  if (!existing) {
    // Also allow deleting item_access-only pre-provisioned emails that have no users row yet.
    const existingGrant = await c.env.DB.prepare(
      `SELECT 1 AS ok FROM item_access WHERE email = ? LIMIT 1`,
    )
      .bind(email)
      .first<{ ok: number }>();

    if (!existingGrant) {
      throw new AppError(404, 'NOT_FOUND', `User ${email} not found`);
    }

    const [accessRes, sessionRes, toolTokenRes, handoffRes] = await c.env.DB.batch([
      c.env.DB.prepare(`DELETE FROM item_access WHERE email = ?`).bind(email),
      c.env.DB.prepare(`DELETE FROM sessions WHERE email = ?`).bind(email),
      c.env.DB.prepare(`DELETE FROM tool_tokens WHERE email = ?`).bind(email),
      c.env.DB.prepare(`DELETE FROM auth_handoffs WHERE email = ?`).bind(email),
    ]);

    await writeAudit(c.env.DB, {
      actorEmail: actor.email,
      action: 'user.delete',
      targetType: 'user',
      targetId: email,
      metadata: {
        previous_role: null,
        access_removed: accessRes?.meta.changes ?? 0,
        sessions_revoked: sessionRes?.meta.changes ?? 0,
        tool_tokens_revoked: toolTokenRes?.meta.changes ?? 0,
        handoffs_revoked: handoffRes?.meta.changes ?? 0,
      },
      ip: getClientIp(c),
    });

    return c.body(null, 204);
  }

  const [deleteRes, accessRes, sessionRes, toolTokenRes, handoffRes] = await c.env.DB.batch([
    c.env.DB.prepare(
      `DELETE FROM users
       WHERE email = ?
         AND (
           role != 'admin'
           OR (SELECT COUNT(*) FROM users WHERE role = 'admin' AND approval_status = 'approved') > 1
         )`,
    ).bind(email),
    c.env.DB.prepare(
      `DELETE FROM item_access
       WHERE email = ?
         AND NOT EXISTS (SELECT 1 FROM users WHERE email = ?)`,
    ).bind(email, email),
    c.env.DB.prepare(
      `DELETE FROM sessions
       WHERE email = ?
         AND NOT EXISTS (SELECT 1 FROM users WHERE email = ?)`,
    ).bind(email, email),
    c.env.DB.prepare(
      `DELETE FROM tool_tokens
       WHERE email = ?
         AND NOT EXISTS (SELECT 1 FROM users WHERE email = ?)`,
    ).bind(email, email),
    c.env.DB.prepare(
      `DELETE FROM auth_handoffs
       WHERE email = ?
         AND NOT EXISTS (SELECT 1 FROM users WHERE email = ?)`,
    ).bind(email, email),
    c.env.DB.prepare(
      `DELETE FROM chrome_policy_oauth_states
       WHERE actor_email = ?
         AND NOT EXISTS (SELECT 1 FROM users WHERE email = ?)`,
    ).bind(email, email),
  ]);

  if ((deleteRes?.meta.changes ?? 0) === 0) {
    const stillExists = await c.env.DB.prepare(`SELECT role FROM users WHERE email = ?`)
      .bind(email)
      .first<{ role: Role }>();
    if (!stillExists) {
      throw new AppError(404, 'NOT_FOUND', `User ${email} not found`);
    }
    throw new AppError(409, 'LAST_ADMIN', 'Cannot delete the last admin user');
  }

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'user.delete',
    targetType: 'user',
    targetId: email,
    metadata: {
      previous_role: existing.role,
      access_removed: accessRes?.meta.changes ?? 0,
      sessions_revoked: sessionRes?.meta.changes ?? 0,
      tool_tokens_revoked: toolTokenRes?.meta.changes ?? 0,
      handoffs_revoked: handoffRes?.meta.changes ?? 0,
    },
    ip: getClientIp(c),
  });

  return c.body(null, 204);
});

export const adminSessionRoutes = new Hono<AppEnv>();

adminSessionRoutes.delete('/:id', validate('param', sessionIdParamSchema), async (c) => {
  const { id } = c.req.valid('param');
  const actor = c.get('user');

  const deleted = await c.env.DB.prepare(
    `DELETE FROM sessions WHERE id = ? RETURNING id, email, client`,
  )
    .bind(id)
    .first<{ id: string; email: string; client: ClientKind }>();

  if (!deleted) {
    throw new AppError(404, 'NOT_FOUND', 'Session not found');
  }

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'session.revoke',
    targetType: 'session',
    targetId: deleted.id,
    metadata: { email: deleted.email, client: deleted.client },
    ip: getClientIp(c),
  });

  return c.body(null, 204);
});
