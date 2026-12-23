import type { AccessChangeResponse, AccessGrant } from '@extmanager/shared';
import { isValidAnyItemId, isValidEmail, normalizeEmail } from '@extmanager/shared';
import { Hono } from 'hono';
import { z } from 'zod';
import { type AppEnv, nowEpochSeconds } from '../env';
import { getClientIp, writeAudit } from '../lib/audit';
import { AppError } from '../lib/errors';
import { validate } from '../lib/validate';

const D1_MAX_IN_PARAMS = 90; // stay safely below D1's 100 bound-parameter limit per query

const accessQuerySchema = z.object({
  email: z
    .string()
    .transform(normalizeEmail)
    .refine((v) => v === '' || isValidEmail(v), 'Invalid email filter')
    .optional(),
  item_id: z
    .string()
    .refine((v) => v === '' || isValidAnyItemId(v), 'Invalid item_id filter')
    .optional(),
});

const accessChangeSchema = z.object({
  email: z.string().refine(isValidEmail, 'Invalid email').transform(normalizeEmail),
  item_ids: z
    .array(z.string().refine(isValidAnyItemId, 'Invalid item ID'))
    .min(1)
    .max(200),
});

export const adminAccessRoutes = new Hono<AppEnv>();

adminAccessRoutes.get('/', validate('query', accessQuerySchema), async (c) => {
  const { email, item_id } = c.req.valid('query');
  const conditions: string[] = [];
  const params: string[] = [];

  if (email) {
    conditions.push('email = ?');
    params.push(email);
  }
  if (item_id) {
    conditions.push('item_id = ?');
    params.push(item_id);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const sql = `SELECT email, item_id, granted_by, created_at
               FROM item_access
               ${whereClause}
               ORDER BY email ASC, item_id ASC`;

  const { results } = await c.env.DB.prepare(sql).bind(...params).all<AccessGrant>();
  return c.json(results, 200);
});

adminAccessRoutes.post('/grant', validate('json', accessChangeSchema), async (c) => {
  const { email, item_ids } = c.req.valid('json');
  const uniqueIds = Array.from(new Set(item_ids));
  const actor = c.get('user');
  const now = nowEpochSeconds();

  const found = new Set<string>();
  for (let i = 0; i < uniqueIds.length; i += D1_MAX_IN_PARAMS) {
    const chunk = uniqueIds.slice(i, i + D1_MAX_IN_PARAMS);
    const placeholders = chunk.map(() => '?').join(', ');
    const { results } = await c.env.DB.prepare(
      `SELECT id FROM catalog_items WHERE id IN (${placeholders})`,
    )
      .bind(...chunk)
      .all<{ id: string }>();
    for (const row of results) {
      found.add(row.id);
    }
  }

  const missing = uniqueIds.filter((id) => !found.has(id));
  if (missing.length > 0) {
    throw new AppError(404, 'NOT_FOUND', `Unknown item IDs: ${missing.join(', ')}`);
  }

  const statements = uniqueIds.map((itemId) =>
    c.env.DB.prepare(
      `INSERT OR IGNORE INTO item_access (email, item_id, granted_by, created_at)
       VALUES (?, ?, ?, ?)`,
    ).bind(email, itemId, actor.email, now),
  );
  const results = await c.env.DB.batch(statements);
  const changed = results.reduce((sum, r) => sum + (r.meta.changes ?? 0), 0);

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'access.grant',
    targetType: 'access',
    targetId: email,
    metadata: { email, item_ids: uniqueIds, changed },
    ip: getClientIp(c),
    createdAt: now,
  });

  const body: AccessChangeResponse = { changed };
  return c.json(body, 200);
});

adminAccessRoutes.post('/revoke', validate('json', accessChangeSchema), async (c) => {
  const { email, item_ids } = c.req.valid('json');
  const uniqueIds = Array.from(new Set(item_ids));
  const actor = c.get('user');

  const statements = uniqueIds.map((itemId) =>
    c.env.DB.prepare(
      `DELETE FROM item_access WHERE email = ? AND item_id = ?`,
    ).bind(email, itemId),
  );
  const results = await c.env.DB.batch(statements);
  const changed = results.reduce((sum, r) => sum + (r.meta.changes ?? 0), 0);

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'access.revoke',
    targetType: 'access',
    targetId: email,
    metadata: { email, item_ids: uniqueIds, changed },
    ip: getClientIp(c),
  });

  const body: AccessChangeResponse = { changed };
  return c.json(body, 200);
});
