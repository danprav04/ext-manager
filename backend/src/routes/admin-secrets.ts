import type { SecretMetadata, SecretRevealResponse } from '@extmanager/shared';
import {
  isValidSecretScope,
  SECRET_MAX_VALUE_LEN,
  SECRET_NAME_RE,
} from '@extmanager/shared';
import { Hono } from 'hono';
import { z } from 'zod';
import { type AppEnv, nowEpochSeconds } from '../env';
import { getClientIp, writeAudit } from '../lib/audit';
import { decryptSecret, encryptSecret } from '../lib/crypto';
import { AppError, isUniqueConstraintError } from '../lib/errors';
import { validate } from '../lib/validate';

const SECRET_MASK = '••••••••' as const;

interface SecretMetadataRow {
  id: string;
  name: string;
  scope: string;
  description: string;
  tool_readable: number;
  key_version: number;
  updated_by: string;
  created_at: number;
  updated_at: number;
}

interface SecretFullRow extends SecretMetadataRow {
  ciphertext_b64: string;
  iv_b64: string;
}

const secretIdParamSchema = z.object({
  id: z.string().min(1).max(128),
});

const secretScopeSchema = z.string().refine(isValidSecretScope, 'Invalid secret scope');

const secretListQuerySchema = z.object({
  scope: z
    .string()
    .refine((v) => v === '' || isValidSecretScope(v), 'Invalid scope filter')
    .optional(),
});

const secretCreateSchema = z.object({
  name: z.string().regex(SECRET_NAME_RE, 'Invalid secret name'),
  scope: secretScopeSchema,
  value: z.string().min(1).max(SECRET_MAX_VALUE_LEN),
  description: z.string().max(1000).optional().default(''),
  tool_readable: z.boolean().optional().default(false),
});

const secretUpdateSchema = z.object({
  name: z.string().regex(SECRET_NAME_RE, 'Invalid secret name').optional(),
  scope: secretScopeSchema.optional(),
  value: z.string().min(1).max(SECRET_MAX_VALUE_LEN).optional(),
  description: z.string().max(1000).optional(),
  tool_readable: z.boolean().optional(),
});

function toSecretMetadata(row: SecretMetadataRow): SecretMetadata {
  return {
    id: row.id,
    name: row.name,
    scope: row.scope,
    description: row.description,
    tool_readable: row.tool_readable === 1,
    key_version: row.key_version,
    updated_by: row.updated_by,
    created_at: row.created_at,
    updated_at: row.updated_at,
    masked: SECRET_MASK,
  };
}

async function assertScopeExists(db: D1Database, scope: string): Promise<void> {
  if (scope === 'global') return;
  const row = await db
    .prepare(`SELECT id FROM catalog_items WHERE id = ?`)
    .bind(scope)
    .first<{ id: string }>();
  if (!row) {
    throw new AppError(404, 'NOT_FOUND', `Catalog item scope ${scope} does not exist`);
  }
}

export const adminSecretRoutes = new Hono<AppEnv>();

adminSecretRoutes.get('/', validate('query', secretListQuerySchema), async (c) => {
  const { scope } = c.req.valid('query');

  // Never select ciphertext_b64 or iv_b64 on list endpoints.
  const query = scope
    ? c.env.DB.prepare(
        `SELECT id, name, scope, description, tool_readable, key_version, updated_by, created_at, updated_at
         FROM secrets
         WHERE scope = ?
         ORDER BY scope ASC, name ASC`,
      ).bind(scope)
    : c.env.DB.prepare(
        `SELECT id, name, scope, description, tool_readable, key_version, updated_by, created_at, updated_at
         FROM secrets
         ORDER BY scope ASC, name ASC`,
      );

  const { results } = await query.all<SecretMetadataRow>();
  return c.json(results.map(toSecretMetadata), 200);
});

adminSecretRoutes.post('/', validate('json', secretCreateSchema), async (c) => {
  const input = c.req.valid('json');
  const actor = c.get('user');
  await assertScopeExists(c.env.DB, input.scope);

  const id = crypto.randomUUID();
  const now = nowEpochSeconds();
  const encrypted = await encryptSecret(c.env.MASTER_ENCRYPTION_KEY, input.value, {
    scope: input.scope,
    name: input.name,
    id,
  });

  let created: SecretMetadataRow | null;
  try {
    created = await c.env.DB.prepare(
      `INSERT INTO secrets (id, name, scope, ciphertext_b64, iv_b64, key_version,
                            description, tool_readable, updated_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       RETURNING id, name, scope, description, tool_readable, key_version, updated_by, created_at, updated_at`,
    )
      .bind(
        id,
        input.name,
        input.scope,
        encrypted.ciphertext_b64,
        encrypted.iv_b64,
        encrypted.key_version,
        input.description,
        input.tool_readable ? 1 : 0,
        actor.email,
        now,
        now,
      )
      .first<SecretMetadataRow>();
  } catch (err) {
    if (isUniqueConstraintError(err)) {
      throw new AppError(409, 'CONFLICT', `Secret ${input.name} already exists in scope ${input.scope}`);
    }
    throw err;
  }

  if (!created) {
    throw new AppError(500, 'INTERNAL', 'Failed to create secret');
  }

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'secret.create',
    targetType: 'secret',
    targetId: id,
    metadata: {
      name: created.name,
      scope: created.scope,
      tool_readable: input.tool_readable,
      key_version: created.key_version,
    },
    ip: getClientIp(c),
    createdAt: now,
  });

  return c.json(toSecretMetadata(created), 201);
});

adminSecretRoutes.post('/:id/reveal', validate('param', secretIdParamSchema), async (c) => {
  const { id } = c.req.valid('param');
  const actor = c.get('user');

  const row = await c.env.DB.prepare(
    `SELECT id, name, scope, ciphertext_b64, iv_b64, key_version, description, tool_readable, updated_by, created_at, updated_at
     FROM secrets
     WHERE id = ?`,
  )
    .bind(id)
    .first<SecretFullRow>();

  if (!row) {
    throw new AppError(404, 'NOT_FOUND', 'Secret not found');
  }

  const plaintext = await decryptSecret(c.env.MASTER_ENCRYPTION_KEY, row.ciphertext_b64, row.iv_b64, {
    scope: row.scope,
    name: row.name,
    id: row.id,
  });

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'secret.reveal',
    targetType: 'secret',
    targetId: row.id,
    metadata: { name: row.name, scope: row.scope },
    ip: getClientIp(c),
  });

  const body: SecretRevealResponse = {
    id: row.id,
    name: row.name,
    scope: row.scope,
    value: plaintext,
  };

  return c.json(body, 200, { 'Cache-Control': 'no-store' });
});

adminSecretRoutes.put(
  '/:id',
  validate('param', secretIdParamSchema),
  validate('json', secretUpdateSchema),
  async (c) => {
    const { id } = c.req.valid('param');
    const patch = c.req.valid('json');
    const actor = c.get('user');
    const now = nowEpochSeconds();

    const existing = await c.env.DB.prepare(
      `SELECT id, name, scope, ciphertext_b64, iv_b64, key_version, description, tool_readable, updated_by, created_at, updated_at
       FROM secrets
       WHERE id = ?`,
    )
      .bind(id)
      .first<SecretFullRow>();

    if (!existing) {
      throw new AppError(404, 'NOT_FOUND', 'Secret not found');
    }

    const nextName = patch.name ?? existing.name;
    const nextScope = patch.scope ?? existing.scope;
    const nextDescription = patch.description ?? existing.description;
    const nextToolReadable =
      patch.tool_readable !== undefined ? (patch.tool_readable ? 1 : 0) : existing.tool_readable;

    if (nextScope !== existing.scope) {
      await assertScopeExists(c.env.DB, nextScope);
    }

    const aadChanged = nextName !== existing.name || nextScope !== existing.scope;
    let nextCiphertext = existing.ciphertext_b64;
    let nextIv = existing.iv_b64;
    let nextKeyVersion = existing.key_version;
    let rotated = false;
    let reencrypted = false;

    if (patch.value !== undefined) {
      const encrypted = await encryptSecret(c.env.MASTER_ENCRYPTION_KEY, patch.value, {
        scope: nextScope,
        name: nextName,
        id: existing.id,
      });
      nextCiphertext = encrypted.ciphertext_b64;
      nextIv = encrypted.iv_b64;
      nextKeyVersion = encrypted.key_version;
      rotated = true;
    } else if (aadChanged) {
      const plaintext = await decryptSecret(
        c.env.MASTER_ENCRYPTION_KEY,
        existing.ciphertext_b64,
        existing.iv_b64,
        { scope: existing.scope, name: existing.name, id: existing.id },
      );
      const encrypted = await encryptSecret(c.env.MASTER_ENCRYPTION_KEY, plaintext, {
        scope: nextScope,
        name: nextName,
        id: existing.id,
      });
      nextCiphertext = encrypted.ciphertext_b64;
      nextIv = encrypted.iv_b64;
      nextKeyVersion = encrypted.key_version;
      reencrypted = true;
    }

    let updated: SecretMetadataRow | null;
    try {
      updated = await c.env.DB.prepare(
        `UPDATE secrets
         SET name = ?, scope = ?, ciphertext_b64 = ?, iv_b64 = ?, key_version = ?,
             description = ?, tool_readable = ?, updated_by = ?, updated_at = ?
         WHERE id = ?
         RETURNING id, name, scope, description, tool_readable, key_version, updated_by, created_at, updated_at`,
      )
        .bind(
          nextName,
          nextScope,
          nextCiphertext,
          nextIv,
          nextKeyVersion,
          nextDescription,
          nextToolReadable,
          actor.email,
          now,
          id,
        )
        .first<SecretMetadataRow>();
    } catch (err) {
      if (isUniqueConstraintError(err)) {
        throw new AppError(409, 'CONFLICT', `Secret ${nextName} already exists in scope ${nextScope}`);
      }
      throw err;
    }

    if (!updated) {
      throw new AppError(404, 'NOT_FOUND', 'Secret not found');
    }

    await writeAudit(c.env.DB, {
      actorEmail: actor.email,
      action: rotated ? 'secret.rotate' : 'secret.update',
      targetType: 'secret',
      targetId: id,
      metadata: {
        name: nextName,
        scope: nextScope,
        tool_readable: nextToolReadable === 1,
        rotated,
        reencrypted,
      },
      ip: getClientIp(c),
      createdAt: now,
    });

    return c.json(toSecretMetadata(updated), 200);
  },
);

adminSecretRoutes.delete('/:id', validate('param', secretIdParamSchema), async (c) => {
  const { id } = c.req.valid('param');
  const actor = c.get('user');

  const deleted = await c.env.DB.prepare(
    `DELETE FROM secrets WHERE id = ? RETURNING id, name, scope`,
  )
    .bind(id)
    .first<{ id: string; name: string; scope: string }>();

  if (!deleted) {
    throw new AppError(404, 'NOT_FOUND', 'Secret not found');
  }

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'secret.delete',
    targetType: 'secret',
    targetId: deleted.id,
    metadata: { name: deleted.name, scope: deleted.scope },
    ip: getClientIp(c),
  });

  return c.body(null, 204);
});
