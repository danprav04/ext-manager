import {
  AUDIT_ACTIONS,
  AUDIT_TARGET_TYPES,
  type AuditAction,
  type AuditLog,
  type AuditLogPage,
  type AuditTargetType,
  normalizeEmail,
} from '@extmanager/shared';
import { Hono } from 'hono';
import { z } from 'zod';
import type { AppEnv } from '../env';
import { validate } from '../lib/validate';

interface AuditLogRow {
  id: number;
  actor_email: string;
  action: AuditAction;
  target_type: AuditTargetType;
  target_id: string | null;
  metadata_json: string;
  ip: string | null;
  created_at: number;
}

const emptyToUndefined = (val: unknown) => (val === '' ? undefined : val);

const optionalNonNegInt = z.preprocess(
  emptyToUndefined,
  z
    .string()
    .regex(/^\d+$/, 'Must be a non-negative integer')
    .transform((v) => Number(v))
    .refine((n) => Number.isSafeInteger(n), 'Integer out of range')
    .optional(),
);

const auditQuerySchema = z.object({
  actor: z.string().max(254).transform(normalizeEmail).optional(),
  action: z.preprocess(emptyToUndefined, z.enum(AUDIT_ACTIONS).optional()),
  target_type: z.preprocess(emptyToUndefined, z.enum(AUDIT_TARGET_TYPES).optional()),
  since: optionalNonNegInt,
  until: optionalNonNegInt,
  cursor: z.preprocess(
    emptyToUndefined,
    z
      .string()
      .regex(/^\d+$/, 'Invalid cursor')
      .transform((v) => Number(v))
      .refine((n) => Number.isSafeInteger(n) && n > 0, 'Invalid cursor')
      .optional(),
  ),
  limit: z.preprocess(
    emptyToUndefined,
    z
      .string()
      .regex(/^\d+$/, 'limit must be an integer')
      .transform((v) => Number(v))
      .refine((n) => Number.isInteger(n) && n >= 1 && n <= 200, 'limit must be between 1 and 200')
      .optional(),
  ),
});

function parseMetadata(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return {};
  } catch {
    return {};
  }
}

export const adminAuditRoutes = new Hono<AppEnv>();

adminAuditRoutes.get('/', validate('query', auditQuerySchema), async (c) => {
  const query = c.req.valid('query');
  const limit = query.limit ?? 50;

  const conditions: string[] = [];
  const params: (string | number)[] = [];

  if (query.actor) {
    conditions.push('actor_email = ?');
    params.push(query.actor);
  }
  if (query.action) {
    conditions.push('action = ?');
    params.push(query.action);
  }
  if (query.target_type) {
    conditions.push('target_type = ?');
    params.push(query.target_type);
  }
  if (query.since !== undefined) {
    conditions.push('created_at >= ?');
    params.push(query.since);
  }
  if (query.until !== undefined) {
    conditions.push('created_at <= ?');
    params.push(query.until);
  }
  if (query.cursor !== undefined) {
    conditions.push('id < ?');
    params.push(query.cursor);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const sql = `SELECT id, actor_email, action, target_type, target_id, metadata_json, ip, created_at
               FROM audit_logs
               ${whereClause}
               ORDER BY id DESC
               LIMIT ?`;

  const { results } = await c.env.DB.prepare(sql)
    .bind(...params, limit + 1)
    .all<AuditLogRow>();

  const hasMore = results.length > limit;
  const pageRows = hasMore ? results.slice(0, limit) : results;

  const items: AuditLog[] = pageRows.map((row) => ({
    id: row.id,
    actor_email: row.actor_email,
    action: row.action,
    target_type: row.target_type,
    target_id: row.target_id,
    metadata: parseMetadata(row.metadata_json),
    ip: row.ip,
    created_at: row.created_at,
  }));

  const nextCursor = hasMore && items.length > 0 ? String(items[items.length - 1]!.id) : null;
  const body: AuditLogPage = { items, next_cursor: nextCursor };
  return c.json(body, 200);
});
