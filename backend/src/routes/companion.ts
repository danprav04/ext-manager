import type { CompanionRelease, CompanionUpdateTicketPayload } from '@extmanager/shared';
import {
  isAllowedDownloadUrl,
  isValidSemver,
  isValidSha256,
  MAX_ARTIFACT_SIZE_BYTES,
} from '@extmanager/shared';
import { Hono } from 'hono';
import { z } from 'zod';
import {
  type AppEnv,
  getAllowedGithubOwners,
  getR2PublicHost,
  getSigningKeyId,
  nowEpochSeconds,
  TICKET_TTL_SECONDS,
} from '../env';
import { hasRawPathTraversal, platformSchema } from '../lib/artifacts';
import { getClientIp, writeAudit } from '../lib/audit';
import { AppError } from '../lib/errors';
import { signTicket } from '../lib/signing';
import { validate } from '../lib/validate';
import { requireFreshAuth } from '../middleware/reauth';

const latestQuerySchema = z.object({
  platform: platformSchema,
});

const platformParamSchema = z.object({
  platform: platformSchema,
});

const updateTicketBodySchema = z.object({
  platform: platformSchema,
});

const companionReleaseInputSchema = z.object({
  version: z.string().refine(isValidSemver, 'version must be valid semver'),
  url: z.string().max(2048),
  sha256: z.string().refine(isValidSha256, 'sha256 must be a 64-character lowercase hex digest'),
  size_bytes: z.number().int().min(1).max(MAX_ARTIFACT_SIZE_BYTES).nullable().optional().default(null),
  release_notes: z.string().max(4000).optional().default(''),
});

export const companionRoutes = new Hono<AppEnv>();

companionRoutes.get('/latest', validate('query', latestQuerySchema), async (c) => {
  const { platform } = c.req.valid('query');
  const user = c.get('user');
  const release = await c.env.DB.prepare(
    `SELECT platform, version, url, sha256, size_bytes, release_notes, updated_by, updated_at
     FROM companion_releases
     WHERE platform = ?`,
  )
    .bind(platform)
    .first<CompanionRelease>();

  if (!release) {
    return c.json({ release: null }, 200);
  }

  return c.json(
    {
      release:
        user.role === 'admin'
          ? release
          : {
              ...release,
              updated_by: '',
            },
    },
    200,
  );
});

companionRoutes.post('/update-ticket', validate('json', updateTicketBodySchema), async (c) => {
  const { platform } = c.req.valid('json');
  const user = c.get('user');

  const release = await c.env.DB.prepare(
    `SELECT platform, version, url, sha256, size_bytes, release_notes, updated_by, updated_at
     FROM companion_releases
     WHERE platform = ?`,
  )
    .bind(platform)
    .first<CompanionRelease>();

  if (!release) {
    throw new AppError(404, 'NOT_FOUND', `No companion release found for platform ${platform}`);
  }

  const now = nowEpochSeconds();
  const kid = getSigningKeyId(c.env.SIGNING_KEY_ID);
  const jti = crypto.randomUUID();

  const payload: CompanionUpdateTicketPayload = {
    v: 1,
    kind: 'companion_update',
    kid,
    jti,
    iat: now,
    exp: now + TICKET_TTL_SECONDS,
    sub: user.email,
    platform: release.platform,
    version: release.version,
    url: release.url,
    sha256: release.sha256,
    size_bytes: release.size_bytes,
  };

  const envelope = await signTicket(payload, c.env.SIGNING_PRIVATE_KEY, kid);

  await writeAudit(c.env.DB, {
    actorEmail: user.email,
    action: 'companion.update_ticket',
    targetType: 'companion_release',
    targetId: platform,
    metadata: { platform, version: release.version, jti, kid },
    ip: getClientIp(c),
    createdAt: now,
  });

  return c.json(envelope, 200, { 'Cache-Control': 'no-store' });
});

export const adminCompanionReleaseRoutes = new Hono<AppEnv>();

adminCompanionReleaseRoutes.get('/', async (c) => {
  const { results } = await c.env.DB.prepare(
    `SELECT platform, version, url, sha256, size_bytes, release_notes, updated_by, updated_at
     FROM companion_releases
     ORDER BY platform ASC`,
  ).all<CompanionRelease>();

  return c.json(results, 200);
});

adminCompanionReleaseRoutes.put(
  '/:platform',
  requireFreshAuth,
  validate('param', platformParamSchema),
  validate('json', companionReleaseInputSchema),
  async (c) => {
    const { platform } = c.req.valid('param');
    const input = c.req.valid('json');
    const actor = c.get('user');
    const now = nowEpochSeconds();

    const allowedGithubOwners = getAllowedGithubOwners(c.env.ALLOWED_GITHUB_OWNERS);
    const r2PublicHost = getR2PublicHost(c.env.R2_PUBLIC_HOST);
    if (
      hasRawPathTraversal(input.url) ||
      !isAllowedDownloadUrl(input.url, { allowedGithubOwners, r2PublicHost, allowCwsUpdateUrl: false })
    ) {
      throw new AppError(400, 'VALIDATION_FAILED', 'url must be an allowlisted HTTPS download URL');
    }

    const updated = await c.env.DB.prepare(
      `INSERT INTO companion_releases (platform, version, url, sha256, size_bytes, release_notes, updated_by, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(platform) DO UPDATE SET
         version = excluded.version,
         url = excluded.url,
         sha256 = excluded.sha256,
         size_bytes = excluded.size_bytes,
         release_notes = excluded.release_notes,
         updated_by = excluded.updated_by,
         updated_at = excluded.updated_at
       RETURNING platform, version, url, sha256, size_bytes, release_notes, updated_by, updated_at`,
    )
      .bind(
        platform,
        input.version,
        input.url,
        input.sha256,
        input.size_bytes,
        input.release_notes,
        actor.email,
        now,
      )
      .first<CompanionRelease>();

    if (!updated) {
      throw new AppError(500, 'INTERNAL', 'Failed to save companion release');
    }

    await writeAudit(c.env.DB, {
      actorEmail: actor.email,
      action: 'companion_release.upsert',
      targetType: 'companion_release',
      targetId: platform,
      metadata: { version: input.version, sha256: input.sha256 },
      ip: getClientIp(c),
      createdAt: now,
    });

    return c.json(updated, 200);
  },
);

adminCompanionReleaseRoutes.delete(
  '/:platform',
  validate('param', platformParamSchema),
  async (c) => {
    const { platform } = c.req.valid('param');
    const actor = c.get('user');

    const res = await c.env.DB.prepare(`DELETE FROM companion_releases WHERE platform = ?`)
      .bind(platform)
      .run();

    if ((res.meta.changes ?? 0) === 0) {
      throw new AppError(404, 'NOT_FOUND', `Companion release for ${platform} not found`);
    }

    await writeAudit(c.env.DB, {
      actorEmail: actor.email,
      action: 'companion_release.delete',
      targetType: 'companion_release',
      targetId: platform,
      metadata: { platform },
      ip: getClientIp(c),
    });

    return c.body(null, 204);
  },
);
