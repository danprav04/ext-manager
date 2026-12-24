import type { CatalogItem, ItemArtifact, ItemArtifactInput } from '@extmanager/shared';
import {
  isAllowedDownloadUrl,
  isAllowedUpdateUrl,
  isSafeHttpsUrl,
  isValidAnyItemId,
  isValidItemId,
  isValidSemver,
  ITEM_TYPES,
  PLATFORMS,
} from '@extmanager/shared';
import { Hono } from 'hono';
import { z } from 'zod';
import {
  type AppEnv,
  getAllowedGithubOwners,
  getR2PublicHost,
  nowEpochSeconds,
} from '../env';
import {
  hasRawPathTraversal,
  type ItemArtifactRow,
  platformSchema,
  toItemArtifact,
  type ValidatedArtifact,
  validateArtifactInput,
} from '../lib/artifacts';
import { getClientIp, writeAudit } from '../lib/audit';
import { tryAutoSyncChromePolicy } from '../lib/chrome-policy';
import { AppError, isUniqueConstraintError } from '../lib/errors';
import { validate } from '../lib/validate';
import { assertFreshAuth, requireFreshAuth } from '../middleware/reauth';

interface CatalogItemJoinRow {
  id: string;
  type: 'chrome_extension' | 'utility_app';
  name: string;
  description: string;
  version: string;
  icon_url: string | null;
  homepage_url: string | null;
  update_xml_url: string | null;
  crx_url: string | null;
  is_active: number;
  is_public_to_team: number;
  allow_downgrade: number;
  created_at: number;
  updated_at: number;
}

const itemIdParamSchema = z.object({
  id: z.string().refine(isValidAnyItemId, 'Invalid item ID'),
});

const itemPlatformParamSchema = z.object({
  id: z.string().refine(isValidAnyItemId, 'Invalid item ID'),
  platform: platformSchema,
});

const safeHttpsUrlSchema = z
  .string()
  .refine(isSafeHttpsUrl, 'Must be a valid https URL without credentials')
  .nullable();

const catalogItemCreateSchema = z.object({
  id: z.string().min(1).max(64),
  type: z.enum(ITEM_TYPES),
  name: z.string().trim().min(1).max(200),
  description: z.string().max(2000).optional().default(''),
  version: z.string().trim().refine(isValidSemver, 'version must be valid semver').optional().default('0.0.0'),
  icon_url: safeHttpsUrlSchema.optional().default(null),
  homepage_url: safeHttpsUrlSchema.optional().default(null),
  update_xml_url: z.string().max(2048).nullable().optional(),
  crx_url: z.string().max(2048).nullable().optional(),
  is_active: z.boolean().optional().default(true),
  is_public_to_team: z.boolean().optional().default(false),
  allow_downgrade: z.boolean().optional().default(false),
  artifacts: z.array(z.unknown()).max(PLATFORMS.length).optional(),
});

const catalogItemUpdateSchema = z.object({
  name: z.string().trim().min(1).max(200).optional(),
  description: z.string().max(2000).optional(),
  version: z.string().trim().refine(isValidSemver, 'version must be valid semver').optional(),
  icon_url: safeHttpsUrlSchema.optional(),
  homepage_url: safeHttpsUrlSchema.optional(),
  update_xml_url: z.string().max(2048).nullable().optional(),
  crx_url: z.string().max(2048).nullable().optional(),
  is_active: z.boolean().optional(),
  is_public_to_team: z.boolean().optional(),
  allow_downgrade: z.boolean().optional(),
  artifacts: z.array(z.unknown()).max(PLATFORMS.length).optional(),
});

function toCatalogItem(row: CatalogItemJoinRow, artifacts: ItemArtifact[]): CatalogItem {
  return {
    id: row.id,
    type: row.type,
    name: row.name,
    description: row.description,
    version: row.version,
    icon_url: row.icon_url,
    homepage_url: row.homepage_url,
    update_xml_url: row.type === 'chrome_extension' ? (row.update_xml_url ?? null) : null,
    crx_url: row.type === 'chrome_extension' ? (row.crx_url ?? null) : null,
    is_active: row.is_active === 1,
    is_public_to_team: row.is_public_to_team === 1,
    allow_downgrade: row.allow_downgrade === 1,
    artifacts: row.type === 'utility_app' ? artifacts : [],
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function artifactUpsertStatement(
  db: D1Database,
  itemId: string,
  a: ValidatedArtifact,
  updatedBy: string,
  now: number,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO item_artifacts (
         id, item_id, platform, strategy, version, url, sha256, size_bytes, filename,
         archive_format, entrypoint, launch_args_json, installer_kind, deb_package,
         pm_kind, pm_package_id, pm_version, create_shortcut, cli_shim_name,
         updated_by, updated_at
       )
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(item_id, platform) DO UPDATE SET
         strategy = excluded.strategy,
         version = excluded.version,
         url = excluded.url,
         sha256 = excluded.sha256,
         size_bytes = excluded.size_bytes,
         filename = excluded.filename,
         archive_format = excluded.archive_format,
         entrypoint = excluded.entrypoint,
         launch_args_json = excluded.launch_args_json,
         installer_kind = excluded.installer_kind,
         deb_package = excluded.deb_package,
         pm_kind = excluded.pm_kind,
         pm_package_id = excluded.pm_package_id,
         pm_version = excluded.pm_version,
         create_shortcut = excluded.create_shortcut,
         cli_shim_name = excluded.cli_shim_name,
         updated_by = excluded.updated_by,
         updated_at = excluded.updated_at`,
    )
    .bind(
      crypto.randomUUID(),
      itemId,
      a.platform,
      a.strategy,
      a.version,
      a.url,
      a.sha256,
      a.size_bytes,
      a.filename,
      a.archive_format,
      a.entrypoint,
      JSON.stringify(a.launch_args),
      a.installer_kind,
      a.deb_package,
      a.pm_kind,
      a.pm_package_id,
      a.pm_version,
      a.create_shortcut ? 1 : 0,
      a.cli_shim_name,
      updatedBy,
      now,
    );
}

function validateArtifactsArray(
  rawArtifacts: unknown[],
  env: AppEnv['Bindings'],
): ValidatedArtifact[] {
  const seenPlatforms = new Set<string>();
  const validated: ValidatedArtifact[] = [];
  for (const raw of rawArtifacts) {
    const res = validateArtifactInput(raw as ItemArtifactInput, env);
    if (!res.ok) {
      throw new AppError(400, 'VALIDATION_FAILED', res.message);
    }
    if (seenPlatforms.has(res.value.platform)) {
      throw new AppError(400, 'VALIDATION_FAILED', `Duplicate artifact platform: ${res.value.platform}`);
    }
    seenPlatforms.add(res.value.platform);
    validated.push(res.value);
  }
  return validated;
}

export const adminItemRoutes = new Hono<AppEnv>();

adminItemRoutes.get('/', async (c) => {
  const [{ results: itemRows }, { results: artifactRows }] = await Promise.all([
    c.env.DB.prepare(
      `SELECT ci.id, ci.type, ci.name, ci.description, ci.version, ci.icon_url, ci.homepage_url,
              cm.update_xml_url, cm.crx_url, ci.is_active, ci.is_public_to_team, ci.allow_downgrade,
              ci.created_at, ci.updated_at
       FROM catalog_items ci
       LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id
       ORDER BY ci.name COLLATE NOCASE ASC, ci.id ASC`,
    ).all<CatalogItemJoinRow>(),
    c.env.DB.prepare(
      `SELECT id, item_id, platform, strategy, version, url, sha256, size_bytes, filename,
              archive_format, entrypoint, launch_args_json, installer_kind, deb_package,
              pm_kind, pm_package_id, pm_version, create_shortcut, cli_shim_name,
              updated_by, updated_at
       FROM item_artifacts
       ORDER BY platform ASC`,
    ).all<ItemArtifactRow>(),
  ]);

  const artifactsByItem = new Map<string, ItemArtifact[]>();
  for (const row of artifactRows) {
    const mapped = toItemArtifact(row);
    const list = artifactsByItem.get(row.item_id);
    if (list) list.push(mapped);
    else artifactsByItem.set(row.item_id, [mapped]);
  }

  return c.json(
    itemRows.map((row) => toCatalogItem(row, artifactsByItem.get(row.id) ?? [])),
    200,
  );
});

adminItemRoutes.post('/', validate('json', catalogItemCreateSchema), async (c) => {
  const input = c.req.valid('json');
  const actor = c.get('user');
  const now = nowEpochSeconds();

  if (!isValidItemId(input.id, input.type)) {
    throw new AppError(
      400,
      'VALIDATION_FAILED',
      input.type === 'chrome_extension'
        ? 'Chrome extension id must match ^[a-p]{32}$'
        : 'Utility app id must match ^[a-z0-9][a-z0-9-]{1,62}$ and not be reserved',
    );
  }

  const allowedGithubOwners = getAllowedGithubOwners(c.env.ALLOWED_GITHUB_OWNERS);
  const r2PublicHost = getR2PublicHost(c.env.R2_PUBLIC_HOST);

  let validatedArtifacts: ValidatedArtifact[] = [];
  let updateXmlUrl: string | null = null;
  let crxUrl: string | null = null;

  if (input.type === 'chrome_extension') {
    if (input.artifacts && input.artifacts.length > 0) {
      throw new AppError(400, 'VALIDATION_FAILED', 'artifacts are not allowed for chrome_extension items');
    }
    if (
      !input.update_xml_url ||
      hasRawPathTraversal(input.update_xml_url) ||
      !isAllowedUpdateUrl(input.update_xml_url, allowedGithubOwners, r2PublicHost)
    ) {
      throw new AppError(400, 'VALIDATION_FAILED', 'Valid allowlisted update_xml_url is required for chrome_extension');
    }
    updateXmlUrl = input.update_xml_url;
    if (input.crx_url !== undefined && input.crx_url !== null) {
      if (
        hasRawPathTraversal(input.crx_url) ||
        !isAllowedDownloadUrl(input.crx_url, {
          allowedGithubOwners,
          r2PublicHost,
          allowCwsUpdateUrl: false,
        })
      ) {
        throw new AppError(400, 'VALIDATION_FAILED', 'Valid allowlisted crx_url is required');
      }
      crxUrl = input.crx_url;
    }
  } else {
    if (input.update_xml_url !== undefined && input.update_xml_url !== null) {
      throw new AppError(400, 'VALIDATION_FAILED', 'update_xml_url must be omitted for utility_app items');
    }
    if (input.crx_url !== undefined && input.crx_url !== null) {
      throw new AppError(400, 'VALIDATION_FAILED', 'crx_url must be omitted for utility_app items');
    }
    if (input.artifacts && input.artifacts.length > 0) {
      assertFreshAuth(c);
      validatedArtifacts = validateArtifactsArray(input.artifacts, c.env);
    }
  }

  const statements: D1PreparedStatement[] = [
    c.env.DB.prepare(
      `INSERT INTO catalog_items (id, type, name, description, version, icon_url, homepage_url,
                                  is_active, is_public_to_team, allow_downgrade, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      input.id,
      input.type,
      input.name,
      input.description,
      input.version,
      input.icon_url,
      input.homepage_url,
      input.is_active ? 1 : 0,
      input.is_public_to_team ? 1 : 0,
      input.allow_downgrade ? 1 : 0,
      now,
      now,
    ),
  ];

  if (input.type === 'chrome_extension' && updateXmlUrl) {
    statements.push(
      c.env.DB.prepare(
        `INSERT INTO chrome_extension_meta (item_id, update_xml_url, crx_url) VALUES (?, ?, ?)`,
      ).bind(input.id, updateXmlUrl, crxUrl),
    );
  }
  for (const artifact of validatedArtifacts) {
    statements.push(artifactUpsertStatement(c.env.DB, input.id, artifact, actor.email, now));
  }

  try {
    await c.env.DB.batch(statements);
  } catch (err) {
    if (isUniqueConstraintError(err)) {
      throw new AppError(409, 'CONFLICT', `Catalog item ${input.id} already exists`);
    }
    throw err;
  }

  const [{ results: artifactRows }, createdRow] = await Promise.all([
    c.env.DB.prepare(
      `SELECT id, item_id, platform, strategy, version, url, sha256, size_bytes, filename,
              archive_format, entrypoint, launch_args_json, installer_kind, deb_package,
              pm_kind, pm_package_id, pm_version, create_shortcut, cli_shim_name,
              updated_by, updated_at
       FROM item_artifacts WHERE item_id = ? ORDER BY platform ASC`,
    )
      .bind(input.id)
      .all<ItemArtifactRow>(),
    c.env.DB.prepare(
      `SELECT ci.id, ci.type, ci.name, ci.description, ci.version, ci.icon_url, ci.homepage_url,
              cm.update_xml_url, cm.crx_url, ci.is_active, ci.is_public_to_team, ci.allow_downgrade,
              ci.created_at, ci.updated_at
       FROM catalog_items ci
       LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id
       WHERE ci.id = ?`,
    )
      .bind(input.id)
      .first<CatalogItemJoinRow>(),
  ]);

  if (!createdRow) {
    throw new AppError(500, 'INTERNAL', 'Failed to create catalog item');
  }

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'item.create',
    targetType: 'item',
    targetId: input.id,
    metadata: {
      type: input.type,
      name: createdRow.name,
      version: createdRow.version,
      artifact_platforms: validatedArtifacts.map((a) => a.platform),
      is_active: input.is_active,
      is_public_to_team: input.is_public_to_team,
      allow_downgrade: input.allow_downgrade,
    },
    ip: getClientIp(c),
    createdAt: now,
  });

  const item = toCatalogItem(createdRow, artifactRows.map(toItemArtifact));
  if (input.type === 'chrome_extension') {
    const policySync = await tryAutoSyncChromePolicy(c.env);
    if (policySync.attempted) {
      item.policy_sync = policySync;
    }
  }

  return c.json(item, 201);
});

adminItemRoutes.put(
  '/:id',
  validate('param', itemIdParamSchema),
  validate('json', catalogItemUpdateSchema),
  async (c) => {
    const { id } = c.req.valid('param');
    const patch = c.req.valid('json');
    const actor = c.get('user');
    const now = nowEpochSeconds();

    if (
      patch.update_xml_url !== undefined ||
      patch.crx_url !== undefined ||
      patch.allow_downgrade !== undefined ||
      (patch.artifacts && patch.artifacts.length > 0)
    ) {
      assertFreshAuth(c);
    }

    const existing = await c.env.DB.prepare(
      `SELECT ci.id, ci.type, ci.name, ci.description, ci.version, ci.icon_url, ci.homepage_url,
              cm.update_xml_url, cm.crx_url, ci.is_active, ci.is_public_to_team, ci.allow_downgrade,
              ci.created_at, ci.updated_at
       FROM catalog_items ci
       LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id
       WHERE ci.id = ?`,
    )
      .bind(id)
      .first<CatalogItemJoinRow>();

    if (!existing) {
      throw new AppError(404, 'NOT_FOUND', `Catalog item ${id} not found`);
    }

    const allowedGithubOwners = getAllowedGithubOwners(c.env.ALLOWED_GITHUB_OWNERS);
    const r2PublicHost = getR2PublicHost(c.env.R2_PUBLIC_HOST);

    let nextUpdateXmlUrl = existing.update_xml_url;
    let nextCrxUrl = existing.crx_url;
    let validatedArtifacts: ValidatedArtifact[] = [];

    if (existing.type === 'chrome_extension') {
      if (patch.artifacts && patch.artifacts.length > 0) {
        throw new AppError(400, 'VALIDATION_FAILED', 'artifacts are not allowed for chrome_extension items');
      }
      if (patch.update_xml_url !== undefined) {
        if (
          !patch.update_xml_url ||
          hasRawPathTraversal(patch.update_xml_url) ||
          !isAllowedUpdateUrl(patch.update_xml_url, allowedGithubOwners, r2PublicHost)
        ) {
          throw new AppError(400, 'VALIDATION_FAILED', 'Valid allowlisted update_xml_url is required');
        }
        nextUpdateXmlUrl = patch.update_xml_url;
      }
      if (patch.crx_url !== undefined) {
        if (patch.crx_url === null) {
          nextCrxUrl = null;
        } else {
          if (
            hasRawPathTraversal(patch.crx_url) ||
            !isAllowedDownloadUrl(patch.crx_url, {
              allowedGithubOwners,
              r2PublicHost,
              allowCwsUpdateUrl: false,
            })
          ) {
            throw new AppError(400, 'VALIDATION_FAILED', 'Valid allowlisted crx_url is required');
          }
          nextCrxUrl = patch.crx_url;
        }
      }
    } else {
      if (patch.update_xml_url !== undefined && patch.update_xml_url !== null) {
        throw new AppError(400, 'VALIDATION_FAILED', 'update_xml_url must be omitted for utility_app items');
      }
      if (patch.crx_url !== undefined && patch.crx_url !== null) {
        throw new AppError(400, 'VALIDATION_FAILED', 'crx_url must be omitted for utility_app items');
      }
      if (patch.artifacts && patch.artifacts.length > 0) {
        validatedArtifacts = validateArtifactsArray(patch.artifacts, c.env);
      }
    }

    const statements: D1PreparedStatement[] = [
      c.env.DB.prepare(
        `UPDATE catalog_items
         SET name = ?, description = ?, version = ?, icon_url = ?, homepage_url = ?,
             is_active = ?, is_public_to_team = ?, allow_downgrade = ?, updated_at = ?
         WHERE id = ?`,
      ).bind(
        patch.name ?? existing.name,
        patch.description ?? existing.description,
        patch.version ?? existing.version,
        patch.icon_url !== undefined ? patch.icon_url : existing.icon_url,
        patch.homepage_url !== undefined ? patch.homepage_url : existing.homepage_url,
        patch.is_active !== undefined ? (patch.is_active ? 1 : 0) : existing.is_active,
        patch.is_public_to_team !== undefined ? (patch.is_public_to_team ? 1 : 0) : existing.is_public_to_team,
        patch.allow_downgrade !== undefined ? (patch.allow_downgrade ? 1 : 0) : existing.allow_downgrade,
        now,
        id,
      ),
    ];

    if (
      existing.type === 'chrome_extension' &&
      (patch.update_xml_url !== undefined || patch.crx_url !== undefined) &&
      nextUpdateXmlUrl
    ) {
      statements.push(
        c.env.DB.prepare(
          `INSERT INTO chrome_extension_meta (item_id, update_xml_url, crx_url)
           VALUES (?, ?, ?)
           ON CONFLICT(item_id) DO UPDATE SET
             update_xml_url = excluded.update_xml_url,
             crx_url = excluded.crx_url`,
        ).bind(id, nextUpdateXmlUrl, nextCrxUrl),
      );
    }
    for (const artifact of validatedArtifacts) {
      statements.push(artifactUpsertStatement(c.env.DB, id, artifact, actor.email, now));
    }

    await c.env.DB.batch(statements);

    const [{ results: artifactRows }, updatedRow] = await Promise.all([
      c.env.DB.prepare(
        `SELECT id, item_id, platform, strategy, version, url, sha256, size_bytes, filename,
                archive_format, entrypoint, launch_args_json, installer_kind, deb_package,
                pm_kind, pm_package_id, pm_version, create_shortcut, cli_shim_name,
                updated_by, updated_at
         FROM item_artifacts WHERE item_id = ? ORDER BY platform ASC`,
      )
        .bind(id)
        .all<ItemArtifactRow>(),
      c.env.DB.prepare(
        `SELECT ci.id, ci.type, ci.name, ci.description, ci.version, ci.icon_url, ci.homepage_url,
                cm.update_xml_url, cm.crx_url, ci.is_active, ci.is_public_to_team, ci.allow_downgrade,
                ci.created_at, ci.updated_at
         FROM catalog_items ci
         LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id
         WHERE ci.id = ?`,
      )
        .bind(id)
        .first<CatalogItemJoinRow>(),
    ]);

    if (!updatedRow) {
      throw new AppError(404, 'NOT_FOUND', `Catalog item ${id} not found`);
    }

    const changedFields = Object.entries(patch)
      .filter(([, v]) => v !== undefined)
      .map(([k]) => k);

    await writeAudit(c.env.DB, {
      actorEmail: actor.email,
      action: 'item.update',
      targetType: 'item',
      targetId: id,
      metadata: { changed_fields: changedFields },
      ip: getClientIp(c),
      createdAt: now,
    });

    const item = toCatalogItem(updatedRow, artifactRows.map(toItemArtifact));
    if (existing.type === 'chrome_extension') {
      const deactivated = existing.is_active === 1 && patch.is_active === false;
      const policySync = await tryAutoSyncChromePolicy(
        c.env,
        deactivated ? { removedExtensionIds: [id] } : undefined,
      );
      if (policySync.attempted) {
        item.policy_sync = policySync;
      }
    }

    return c.json(item, 200);
  },
);

adminItemRoutes.delete('/:id', validate('param', itemIdParamSchema), async (c) => {
  const { id } = c.req.valid('param');
  const actor = c.get('user');

  const existing = await c.env.DB.prepare(`SELECT type FROM catalog_items WHERE id = ?`)
    .bind(id)
    .first<{ type: 'chrome_extension' | 'utility_app' }>();

  // Atomic batch: delete scoped secrets & tool_tokens if item exists, then delete catalog_item
  // (FK ON DELETE CASCADE removes chrome_extension_meta, item_artifacts, and item_access).
  const [secretsRes, tokensRes, itemRes] = await c.env.DB.batch([
    c.env.DB.prepare(
      `DELETE FROM secrets WHERE scope = ? AND EXISTS (SELECT 1 FROM catalog_items WHERE id = ?)`,
    ).bind(id, id),
    c.env.DB.prepare(
      `DELETE FROM tool_tokens WHERE item_id = ? AND EXISTS (SELECT 1 FROM catalog_items WHERE id = ?)`,
    ).bind(id, id),
    c.env.DB.prepare(`DELETE FROM catalog_items WHERE id = ?`).bind(id),
  ]);

  if ((itemRes?.meta.changes ?? 0) === 0) {
    throw new AppError(404, 'NOT_FOUND', `Catalog item ${id} not found`);
  }

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'item.delete',
    targetType: 'item',
    targetId: id,
    metadata: {
      deleted_secrets: secretsRes?.meta.changes ?? 0,
      deleted_tool_tokens: tokensRes?.meta.changes ?? 0,
    },
    ip: getClientIp(c),
  });

  if (existing?.type === 'chrome_extension') {
    await tryAutoSyncChromePolicy(c.env, { removedExtensionIds: [id] });
  }

  return c.body(null, 204);
});

adminItemRoutes.put(
  '/:id/artifacts/:platform',
  requireFreshAuth,
  validate('param', itemPlatformParamSchema),
  async (c) => {
    const { id, platform } = c.req.valid('param');
    const actor = c.get('user');
    const now = nowEpochSeconds();

    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      throw new AppError(400, 'BAD_REQUEST', 'Invalid JSON body');
    }

    const item = await c.env.DB.prepare(
      `SELECT id, type FROM catalog_items WHERE id = ?`,
    )
      .bind(id)
      .first<{ id: string; type: 'chrome_extension' | 'utility_app' }>();

    if (!item) {
      throw new AppError(404, 'NOT_FOUND', `Catalog item ${id} not found`);
    }
    if (item.type !== 'utility_app') {
      throw new AppError(400, 'BAD_REQUEST', 'Artifacts can only be configured for utility_app items');
    }

    const validation = validateArtifactInput(rawBody as ItemArtifactInput, c.env, platform);
    if (!validation.ok) {
      throw new AppError(400, 'VALIDATION_FAILED', validation.message);
    }

    await c.env.DB.batch([
      artifactUpsertStatement(c.env.DB, id, validation.value, actor.email, now),
      c.env.DB.prepare(`UPDATE catalog_items SET updated_at = ? WHERE id = ?`).bind(now, id),
    ]);

    const row = await c.env.DB.prepare(
      `SELECT id, item_id, platform, strategy, version, url, sha256, size_bytes, filename,
              archive_format, entrypoint, launch_args_json, installer_kind, deb_package,
              pm_kind, pm_package_id, pm_version, create_shortcut, cli_shim_name,
              updated_by, updated_at
       FROM item_artifacts
       WHERE item_id = ? AND platform = ?`,
    )
      .bind(id, platform)
      .first<ItemArtifactRow>();

    if (!row) {
      throw new AppError(500, 'INTERNAL', 'Failed to upsert artifact');
    }

    await writeAudit(c.env.DB, {
      actorEmail: actor.email,
      action: 'artifact.upsert',
      targetType: 'artifact',
      targetId: `${id}:${platform}`,
      metadata: {
        item_id: id,
        platform,
        strategy: validation.value.strategy,
        version: validation.value.version,
        sha256: validation.value.sha256,
      },
      ip: getClientIp(c),
      createdAt: now,
    });

    return c.json(toItemArtifact(row), 200);
  },
);

adminItemRoutes.delete(
  '/:id/artifacts/:platform',
  validate('param', itemPlatformParamSchema),
  async (c) => {
    const { id, platform } = c.req.valid('param');
    const actor = c.get('user');

    const res = await c.env.DB.prepare(
      `DELETE FROM item_artifacts WHERE item_id = ? AND platform = ?`,
    )
      .bind(id, platform)
      .run();

    if ((res.meta.changes ?? 0) === 0) {
      throw new AppError(404, 'NOT_FOUND', `Artifact for ${id} (${platform}) not found`);
    }

    await writeAudit(c.env.DB, {
      actorEmail: actor.email,
      action: 'artifact.delete',
      targetType: 'artifact',
      targetId: `${id}:${platform}`,
      metadata: { item_id: id, platform },
      ip: getClientIp(c),
    });

    return c.body(null, 204);
  },
);
