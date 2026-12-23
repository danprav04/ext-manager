import type { AuditAction, AuditTargetType } from '@extmanager/shared';
import type { Context } from 'hono';
import { type AppEnv, nowEpochSeconds } from '../env';

export function getClientIp(c: Context<AppEnv>): string | null {
  const cfIp = c.req.header('CF-Connecting-IP');
  if (cfIp && cfIp.trim().length > 0) {
    return cfIp.trim().slice(0, 128);
  }
  return null;
}

export interface AuditEntry {
  actorEmail: string;
  action: AuditAction;
  targetType: AuditTargetType;
  targetId?: string | null;
  /** MUST NEVER contain plaintext secrets, tokens, ciphertexts, or IVs. */
  metadata?: Record<string, unknown>;
  ip?: string | null;
  createdAt?: number;
}

export async function writeAudit(db: D1Database, entry: AuditEntry): Promise<void> {
  const metadataJson = JSON.stringify(entry.metadata ?? {});
  await db
    .prepare(
      `INSERT INTO audit_logs (actor_email, action, target_type, target_id, metadata_json, ip, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      entry.actorEmail.trim().toLowerCase(),
      entry.action,
      entry.targetType,
      entry.targetId ?? null,
      metadataJson,
      entry.ip ?? null,
      entry.createdAt ?? nowEpochSeconds(),
    )
    .run();
}
