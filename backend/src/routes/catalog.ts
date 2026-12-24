import type {
  InstallTicketPayload,
  Role,
  ToolTokenResponse,
  UserCatalogItem,
} from '@extmanager/shared';
import { isValidAnyItemId } from '@extmanager/shared';
import { Hono } from 'hono';
import { z } from 'zod';
import {
  type AppEnv,
  getSigningKeyId,
  nowEpochSeconds,
  TICKET_TTL_SECONDS,
  TOOL_TOKEN_TTL_SECONDS,
} from '../env';
import {
  type ItemArtifactRow,
  platformSchema,
  toItemArtifact,
  toTicketArtifactDescriptor,
} from '../lib/artifacts';
import { getClientIp, writeAudit } from '../lib/audit';
import { AppError } from '../lib/errors';
import { signTicket } from '../lib/signing';
import { hmacSha256Hex, randomBytesBase64Url } from '../lib/tokens';
import { validate } from '../lib/validate';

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
  has_grant?: number;
}

const itemIdParamSchema = z.object({
  id: z.string().refine(isValidAnyItemId, 'Invalid item ID'),
});

const installTicketBodySchema = z.object({
  platform: platformSchema,
  op: z.enum(['install', 'update', 'uninstall']),
});

async function loadItemWithAuthz(
  db: D1Database,
  itemId: string,
  userEmail: string,
  userRole: Role,
): Promise<CatalogItemJoinRow> {
  const row = await db
    .prepare(
      `SELECT ci.id, ci.type, ci.name, ci.description, ci.version, ci.icon_url, ci.homepage_url,
              cm.update_xml_url, cm.crx_url, ci.is_active, ci.is_public_to_team, ci.allow_downgrade,
              EXISTS(SELECT 1 FROM item_access ia WHERE ia.item_id = ci.id AND ia.email = ?) AS has_grant
       FROM catalog_items ci
       LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id
       WHERE ci.id = ? AND ci.is_active = 1`,
    )
    .bind(userEmail, itemId)
    .first<CatalogItemJoinRow>();

  if (!row) {
    throw new AppError(404, 'NOT_FOUND', 'Catalog item not found or inactive');
  }

  const authorized = userRole === 'admin' || row.is_public_to_team === 1 || row.has_grant === 1;
  if (!authorized) {
    throw new AppError(403, 'FORBIDDEN', 'You do not have access to this item');
  }

  return row;
}

export const catalogRoutes = new Hono<AppEnv>();

catalogRoutes.get('/', async (c) => {
  const user = c.get('user');

  const itemQuery =
    user.role === 'admin'
      ? c.env.DB.prepare(
          `SELECT ci.id, ci.type, ci.name, ci.description, ci.version, ci.icon_url, ci.homepage_url,
                  cm.update_xml_url, cm.crx_url, ci.is_active, ci.is_public_to_team, ci.allow_downgrade
           FROM catalog_items ci
           LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id
           WHERE ci.is_active = 1
           ORDER BY ci.name COLLATE NOCASE ASC, ci.id ASC`,
        )
      : c.env.DB.prepare(
          `SELECT ci.id, ci.type, ci.name, ci.description, ci.version, ci.icon_url, ci.homepage_url,
                  cm.update_xml_url, cm.crx_url, ci.is_active, ci.is_public_to_team, ci.allow_downgrade
           FROM catalog_items ci
           LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id
           WHERE ci.is_active = 1
             AND (
               ci.is_public_to_team = 1
               OR ci.id IN (SELECT item_id FROM item_access WHERE email = ?)
             )
           ORDER BY ci.name COLLATE NOCASE ASC, ci.id ASC`,
        ).bind(user.email);

  const [{ results: itemRows }, { results: artifactRows }, { results: secretScopes }] =
    await Promise.all([
      itemQuery.all<CatalogItemJoinRow>(),
      c.env.DB.prepare(
        `SELECT id, item_id, platform, strategy, version, url, sha256, size_bytes, filename,
                archive_format, entrypoint, launch_args_json, installer_kind, deb_package,
                pm_kind, pm_package_id, pm_version, create_shortcut, cli_shim_name,
                updated_by, updated_at
         FROM item_artifacts
         ORDER BY platform ASC`,
      ).all<ItemArtifactRow>(),
      c.env.DB.prepare(
        `SELECT DISTINCT scope FROM secrets WHERE tool_readable = 1`,
      ).all<{ scope: string }>(),
    ]);

  const artifactsByItem = new Map<string, ReturnType<typeof toItemArtifact>[]>();
  for (const row of artifactRows) {
    const mapped = toItemArtifact(row);
    const list = artifactsByItem.get(row.item_id);
    if (list) list.push(mapped);
    else artifactsByItem.set(row.item_id, [mapped]);
  }

  const toolSecretScopes = new Set(secretScopes.map((s) => s.scope));
  const hasGlobalToolSecret = toolSecretScopes.has('global');

  const items: UserCatalogItem[] = itemRows.map((row) => ({
    id: row.id,
    type: row.type,
    name: row.name,
    description: row.description,
    version: row.version,
    icon_url: row.icon_url,
    homepage_url: row.homepage_url,
    update_xml_url: row.type === 'chrome_extension' ? (row.update_xml_url ?? null) : null,
    crx_url: row.type === 'chrome_extension' ? (row.crx_url ?? null) : null,
    allow_downgrade: row.allow_downgrade === 1,
    artifacts: row.type === 'utility_app' ? (artifactsByItem.get(row.id) ?? []) : [],
    access:
      user.role === 'admin'
        ? 'admin'
        : row.is_public_to_team === 1
          ? 'team'
          : 'granted',
    has_tool_secrets: hasGlobalToolSecret || toolSecretScopes.has(row.id),
  }));

  return c.json(items, 200);
});

catalogRoutes.post(
  '/:id/install-ticket',
  validate('param', itemIdParamSchema),
  validate('json', installTicketBodySchema),
  async (c) => {
    const { id } = c.req.valid('param');
    const { platform, op } = c.req.valid('json');
    const user = c.get('user');

    const item = await loadItemWithAuthz(c.env.DB, id, user.email, user.role);
    const now = nowEpochSeconds();
    const kid = getSigningKeyId(c.env.SIGNING_KEY_ID);
    const jti = crypto.randomUUID();

    let payload: InstallTicketPayload;

    if (item.type === 'chrome_extension') {
      if (!item.update_xml_url) {
        throw new AppError(404, 'NOT_FOUND', 'Extension update URL is missing');
      }
      payload = {
        v: 1,
        kind: 'item',
        kid,
        jti,
        iat: now,
        exp: now + TICKET_TTL_SECONDS,
        sub: user.email,
        op,
        platform,
        allow_downgrade: item.allow_downgrade === 1,
        item: {
          id: item.id,
          type: item.type,
          name: item.name,
          version: item.version,
        },
        chrome: {
          update_xml_url: item.update_xml_url,
        },
      };
    } else {
      const artifactRow = await c.env.DB.prepare(
        `SELECT id, item_id, platform, strategy, version, url, sha256, size_bytes, filename,
                archive_format, entrypoint, launch_args_json, installer_kind, deb_package,
                pm_kind, pm_package_id, pm_version, create_shortcut, cli_shim_name,
                updated_by, updated_at
         FROM item_artifacts
         WHERE item_id = ? AND platform = ?`,
      )
        .bind(item.id, platform)
        .first<ItemArtifactRow>();

      if (!artifactRow && op !== 'uninstall') {
        throw new AppError(404, 'NOT_FOUND', `No artifact configured for platform ${platform}`);
      }

      const artifact = artifactRow ? toItemArtifact(artifactRow) : undefined;
      payload = {
        v: 1,
        kind: 'item',
        kid,
        jti,
        iat: now,
        exp: now + TICKET_TTL_SECONDS,
        sub: user.email,
        op,
        platform,
        allow_downgrade: item.allow_downgrade === 1,
        item: {
          id: item.id,
          type: item.type,
          name: item.name,
          version: artifact?.version ?? item.version,
        },
        ...(artifact ? { artifact: toTicketArtifactDescriptor(artifact) } : {}),
      };
    }

    const envelope = await signTicket(payload, c.env.SIGNING_PRIVATE_KEY, kid);

    await writeAudit(c.env.DB, {
      actorEmail: user.email,
      action: 'ticket.issue',
      targetType: 'item',
      targetId: item.id,
      metadata: {
        item_type: item.type,
        platform,
        op,
        jti,
        kid,
        version: payload.item.version,
      },
      ip: getClientIp(c),
      createdAt: now,
    });

    return c.json(envelope, 200, { 'Cache-Control': 'no-store' });
  },
);

catalogRoutes.post(
  '/:id/tool-token',
  validate('param', itemIdParamSchema),
  async (c) => {
    const { id } = c.req.valid('param');
    const user = c.get('user');

    await loadItemWithAuthz(c.env.DB, id, user.email, user.role);

    const now = nowEpochSeconds();
    const expiresAt = now + TOOL_TOKEN_TTL_SECONDS;
    const rawToken = `tt_${randomBytesBase64Url(32)}`;
    const tokenHash = await hmacSha256Hex(c.env.JWT_SECRET, rawToken);

    await c.env.DB.prepare(
      `INSERT INTO tool_tokens (token_hash, email, item_id, uses, created_at, expires_at)
       VALUES (?, ?, ?, 0, ?, ?)`,
    )
      .bind(tokenHash, user.email, id, now, expiresAt)
      .run();

    await writeAudit(c.env.DB, {
      actorEmail: user.email,
      action: 'secret.tool_token',
      targetType: 'item',
      targetId: id,
      metadata: { expires_at: expiresAt },
      ip: getClientIp(c),
      createdAt: now,
    });

    const body: ToolTokenResponse = {
      token: rawToken,
      token_type: 'Bearer',
      item_id: id,
      expires_at: expiresAt,
    };

    return c.json(body, 200, { 'Cache-Control': 'no-store' });
  },
);
