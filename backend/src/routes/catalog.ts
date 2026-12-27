import type {
  CatalogItemType,
  ExtensionManualPackage,
  InstallTicketPayload,
  Role,
  ToolTokenResponse,
  UserCatalogItem,
} from '@extmanager/shared';
import {
  CWS_UPDATE_HOST,
  CWS_UPDATE_PATH,
  GITHUB_REPO_RE,
  isAllowedDownloadUrl,
  isSafeFilename,
  isSafeHttpsUrl,
  isValidAnyItemId,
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
  TOOL_TOKEN_TTL_SECONDS,
} from '../env';
import {
  hasRawPathTraversal,
  type ItemArtifactRow,
  platformSchema,
  toItemArtifact,
  toTicketArtifactDescriptor,
} from '../lib/artifacts';
import { getClientIp, writeAudit } from '../lib/audit';
import { AppError } from '../lib/errors';
import {
  fetchAllowlistedWithRedirects,
  readBoundedText,
  validateDownloadHopUrl,
} from '../lib/fetch-safe';
import { signTicket } from '../lib/signing';
import { hmacSha256Hex, randomBytesBase64Url } from '../lib/tokens';
import { validate } from '../lib/validate';
import {
  isChecksumsFilename,
  isPerAssetSha256Filename,
  MAX_CHECKSUM_FILE_BYTES,
  parseChecksumsText,
  parseGitHubRepo,
  parseSingleSha256Text,
} from './admin-github';

interface CatalogItemJoinRow {
  id: string;
  type: CatalogItemType;
  name: string;
  description: string;
  version: string;
  icon_url: string | null;
  homepage_url: string | null;
  update_xml_url: string | null;
  crx_url: string | null;
  package_name: string | null;
  apk_url: string | null;
  apk_sha256: string | null;
  apk_size_bytes: number | null;
  apk_filename: string | null;
  play_store_url: string | null;
  min_android_version: string | null;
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
              cm.update_xml_url, cm.crx_url,
              am.package_name, am.apk_url, am.apk_sha256, am.apk_size_bytes, am.apk_filename,
              am.play_store_url, am.min_android_version,
              ci.is_active, ci.is_public_to_team, ci.allow_downgrade,
              EXISTS(SELECT 1 FROM item_access ia WHERE ia.item_id = ci.id AND ia.email = ?) AS has_grant
       FROM catalog_items ci
       LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id
       LEFT JOIN android_app_meta am ON am.item_id = ci.id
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
  const session = c.get('session');
  // Android apps are web-portal only; existing and new Chrome extension sessions omit them
  // so legacy extension validators (which only know chrome_extension & utility_app) stay compatible.
  const extensionFilter = session.client === 'extension' ? `AND ci.type != 'android_app'` : '';

  const itemQuery =
    user.role === 'admin'
      ? c.env.DB.prepare(
          `SELECT ci.id, ci.type, ci.name, ci.description, ci.version, ci.icon_url, ci.homepage_url,
                  cm.update_xml_url, cm.crx_url,
                  am.package_name, am.apk_url, am.apk_sha256, am.apk_size_bytes, am.apk_filename,
                  am.play_store_url, am.min_android_version,
                  ci.is_active, ci.is_public_to_team, ci.allow_downgrade
           FROM catalog_items ci
           LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id
           LEFT JOIN android_app_meta am ON am.item_id = ci.id
           WHERE ci.is_active = 1
             ${extensionFilter}
           ORDER BY ci.name COLLATE NOCASE ASC, ci.id ASC`,
        )
      : c.env.DB.prepare(
          `SELECT ci.id, ci.type, ci.name, ci.description, ci.version, ci.icon_url, ci.homepage_url,
                  cm.update_xml_url, cm.crx_url,
                  am.package_name, am.apk_url, am.apk_sha256, am.apk_size_bytes, am.apk_filename,
                  am.play_store_url, am.min_android_version,
                  ci.is_active, ci.is_public_to_team, ci.allow_downgrade
           FROM catalog_items ci
           LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id
           LEFT JOIN android_app_meta am ON am.item_id = ci.id
           WHERE ci.is_active = 1
             ${extensionFilter}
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
    ...(row.type === 'android_app'
      ? {
          package_name: row.package_name ?? null,
          apk_url: row.apk_url ?? null,
          apk_sha256: row.apk_sha256 ?? null,
          apk_size_bytes: row.apk_size_bytes ?? null,
          apk_filename: row.apk_filename ?? null,
          play_store_url: row.play_store_url ?? null,
          min_android_version: row.min_android_version ?? null,
        }
      : {}),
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
    if (item.type === 'android_app') {
      throw new AppError(
        400,
        'BAD_REQUEST',
        'Install tickets are not supported for android_app items',
      );
    }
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

const MAX_UPDATE_XML_BYTES = 256 * 1024; // 256 KiB
const MANUAL_UPSTREAM_TIMEOUT_MS = 8000;
const MANUAL_UA = 'ToolManager-Worker/2.0';
const SAFE_EXT_VERSION_RE = /^[0-9A-Za-z._+-]{1,64}$/;
const GITHUB_TAG_RE = /^[A-Za-z0-9._+/~-]{1,128}$/;

interface GitHubReleaseRef {
  repo: string;
  owner: string;
  name: string;
  tag?: string;
  releaseUrl: string;
}

interface GitHubReleaseAssetLite {
  name: string;
  browser_download_url: string;
  size: number;
}

interface GitHubReleasePayloadLite {
  tag_name?: string;
  html_url?: string;
  assets?: GitHubReleaseAssetLite[];
}

function isCwsUpdateXmlUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    return (
      u.protocol === 'https:' &&
      u.hostname.toLowerCase() === CWS_UPDATE_HOST &&
      u.pathname === CWS_UPDATE_PATH
    );
  } catch {
    return false;
  }
}

function decodeXmlEntities(value: string): string {
  return value
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function readXmlAttr(attrs: string, name: string): string | null {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i');
  const match = re.exec(attrs);
  const raw = match?.[1] ?? match?.[2];
  return raw !== undefined ? decodeXmlEntities(raw.trim()) : null;
}

export function extractUpdateCheckInfo(
  xmlText: string,
  expectedAppId: string,
): { codebase: string | null; version: string | null } {
  let searchRegion: string | null = null;
  let sawAppTag = false;
  const appRe = /<app\b([^>]*)>([\s\S]*?)<\/app>/gi;
  let appMatch: RegExpExecArray | null;
  while ((appMatch = appRe.exec(xmlText)) !== null) {
    sawAppTag = true;
    const appId = readXmlAttr(appMatch[1] ?? '', 'appid');
    if (appId && appId.toLowerCase() === expectedAppId.toLowerCase()) {
      searchRegion = appMatch[2] ?? '';
      break;
    }
  }
  if (sawAppTag && searchRegion === null) {
    return { codebase: null, version: null };
  }
  const region = searchRegion ?? xmlText;
  const updateMatch = /<updatecheck\b([^>]*?)\/?>/i.exec(region);
  if (!updateMatch) {
    return { codebase: null, version: null };
  }
  const attrs = updateMatch[1] ?? '';
  const codebase = readXmlAttr(attrs, 'codebase');
  const rawVersion = readXmlAttr(attrs, 'version');
  const version = rawVersion && SAFE_EXT_VERSION_RE.test(rawVersion) ? rawVersion : null;
  return { codebase: codebase || null, version };
}

function parseGitHubReleaseDownloadUrl(rawUrl: string): GitHubReleaseRef | null {
  if (hasRawPathTraversal(rawUrl)) return null;
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' || u.hostname.toLowerCase() !== 'github.com') return null;
  if (u.username || u.password || (u.port && u.port !== '443')) return null;
  const segs = u.pathname.split('/').filter(Boolean);
  if (segs.length < 5 || segs[2] !== 'releases') return null;
  const owner = segs[0]!;
  const name = segs[1]!.replace(/\.git$/i, '');
  const repo = `${owner}/${name}`;
  if (!GITHUB_REPO_RE.test(repo)) return null;

  if (segs[3] === 'latest' && segs[4] === 'download' && segs.length >= 6) {
    return {
      repo,
      owner,
      name,
      releaseUrl: `https://github.com/${owner}/${name}/releases/latest`,
    };
  }
  if (segs[3] === 'download' && segs.length >= 6) {
    let tag: string;
    try {
      tag = decodeURIComponent(segs[4]!);
    } catch {
      return null;
    }
    if (!GITHUB_TAG_RE.test(tag) || tag.includes('..')) return null;
    return {
      repo,
      owner,
      name,
      tag,
      releaseUrl: `https://github.com/${owner}/${name}/releases/tag/${encodeURIComponent(tag)}`,
    };
  }
  return null;
}

function parseGitHubHomepageRef(rawUrl: string | null): GitHubReleaseRef | null {
  if (!rawUrl || !rawUrl.startsWith('https://github.com/')) return null;
  try {
    const parsed = parseGitHubRepo(rawUrl);
    return {
      repo: parsed.repo,
      owner: parsed.owner,
      name: parsed.name,
      tag: parsed.tag,
      releaseUrl: parsed.tag
        ? `https://github.com/${parsed.owner}/${parsed.name}/releases/tag/${encodeURIComponent(parsed.tag)}`
        : `https://github.com/${parsed.owner}/${parsed.name}/releases/latest`,
    };
  } catch {
    return null;
  }
}

function parsePositiveSize(res: Response): number | null {
  const cl = res.headers.get('Content-Length');
  if (!cl) return null;
  const parsed = Number.parseInt(cl, 10);
  if (!Number.isFinite(parsed) || parsed < 1 || parsed > MAX_ARTIFACT_SIZE_BYTES) return null;
  return parsed;
}

function zipFilenameFromUrl(rawUrl: string): string | null {
  try {
    const segs = new URL(rawUrl).pathname.split('/').filter(Boolean);
    const last = segs[segs.length - 1];
    if (!last) return null;
    const decoded = decodeURIComponent(last);
    if (!isSafeFilename(decoded) || !decoded.toLowerCase().endsWith('.zip')) return null;
    return decoded;
  } catch {
    return null;
  }
}

function deriveZipCandidateUrl(
  codebase: string,
  allowedGithubOwners: readonly string[],
  r2PublicHost: string | null,
): string | null {
  if (
    hasRawPathTraversal(codebase) ||
    !isAllowedDownloadUrl(codebase, {
      allowedGithubOwners,
      r2PublicHost,
      allowCwsUpdateUrl: false,
    })
  ) {
    return null;
  }
  let u: URL;
  try {
    u = new URL(codebase);
  } catch {
    return null;
  }
  if (u.search || u.hash) return null;
  const lowerPath = u.pathname.toLowerCase();
  let candidate: string;
  if (lowerPath.endsWith('.zip')) {
    candidate = codebase;
  } else if (lowerPath.endsWith('.crx')) {
    u.pathname = `${u.pathname.slice(0, -4)}.zip`;
    candidate = u.toString();
  } else {
    return null;
  }
  return validateDownloadHopUrl(candidate, 0, allowedGithubOwners, r2PublicHost)
    ? candidate
    : null;
}

function crxStemFromUrl(codebase: string | null): string | null {
  if (!codebase) return null;
  try {
    const segs = new URL(codebase).pathname.split('/').filter(Boolean);
    const last = segs[segs.length - 1];
    if (!last) return null;
    const decoded = decodeURIComponent(last);
    if (decoded.toLowerCase().endsWith('.crx')) {
      return decoded.slice(0, -4).toLowerCase();
    }
  } catch {
    // ignore
  }
  return null;
}

async function lookupSiblingSha256(
  zipUrl: string,
  filename: string,
  allowedGithubOwners: readonly string[],
  r2PublicHost: string | null,
): Promise<string | null> {
  try {
    const sumsUrl = new URL('SHA256SUMS.txt', zipUrl).toString();
    if (!validateDownloadHopUrl(sumsUrl, 0, allowedGithubOwners, r2PublicHost)) return null;
    const { response } = await fetchAllowlistedWithRedirects(
      sumsUrl,
      allowedGithubOwners,
      r2PublicHost,
      { 'User-Agent': MANUAL_UA },
      { signal: AbortSignal.timeout(MANUAL_UPSTREAM_TIMEOUT_MS) },
    );
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      return null;
    }
    const text = await readBoundedText(response, MAX_CHECKSUM_FILE_BYTES);
    return parseChecksumsText(text).get(filename) ?? null;
  } catch {
    return null;
  }
}

function scoreZipAsset(name: string, preferredStem: string | null): number {
  const lower = name.toLowerCase();
  if (preferredStem && lower === `${preferredStem}.zip`) return 100;
  let score = 10;
  if (/(?:companion|win-x64|win-arm64|linux-x64|linux-arm64|source)/.test(lower)) score -= 20;
  if (lower.includes('extension') || lower.includes('-ext-')) score += 5;
  if (preferredStem && lower.startsWith(preferredStem.split('-')[0] ?? '')) score += 2;
  return score;
}

async function lookupZipViaGitHubApi(
  ref: GitHubReleaseRef,
  preferredStem: string | null,
  allowedGithubOwners: readonly string[],
  r2PublicHost: string | null,
  githubToken: string | undefined,
): Promise<{
  downloadUrl: string;
  filename: string;
  sizeBytes: number | null;
  sha256: string | null;
  version: string | null;
  releaseUrl: string;
} | null> {
  if (allowedGithubOwners.length > 0 && !allowedGithubOwners.includes(ref.owner.toLowerCase())) {
    return null;
  }
  const apiUrl = ref.tag
    ? `https://api.github.com/repos/${ref.owner}/${ref.name}/releases/tags/${encodeURIComponent(ref.tag)}`
    : `https://api.github.com/repos/${ref.owner}/${ref.name}/releases/latest`;
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': MANUAL_UA,
  };
  if (githubToken && githubToken.trim().length > 0) {
    headers['Authorization'] = `Bearer ${githubToken.trim()}`;
  }

  let apiRes: Response;
  try {
    apiRes = await fetch(apiUrl, {
      headers,
      signal: AbortSignal.timeout(MANUAL_UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    return null;
  }
  if (!apiRes.ok) {
    await apiRes.body?.cancel().catch(() => {});
    return null;
  }

  let release: GitHubReleasePayloadLite;
  try {
    release = (await apiRes.json()) as GitHubReleasePayloadLite;
  } catch {
    return null;
  }
  const assets = Array.isArray(release.assets) ? release.assets : [];

  const zipAssets = assets
    .filter((a) => {
      if (!a || typeof a.name !== 'string' || typeof a.browser_download_url !== 'string') {
        return false;
      }
      if (!isSafeFilename(a.name) || !a.name.toLowerCase().endsWith('.zip')) return false;
      return (
        !hasRawPathTraversal(a.browser_download_url) &&
        isAllowedDownloadUrl(a.browser_download_url, {
          allowedGithubOwners,
          r2PublicHost,
          allowCwsUpdateUrl: false,
        })
      );
    })
    .sort((a, b) => scoreZipAsset(b.name, preferredStem) - scoreZipAsset(a.name, preferredStem));

  const chosen = zipAssets[0];
  if (!chosen) return null;

  let sha256: string | null = null;
  const aggregateAsset = assets.find((a) => a && typeof a.name === 'string' && isChecksumsFilename(a.name));
  if (aggregateAsset && typeof aggregateAsset.browser_download_url === 'string') {
    try {
      const { response } = await fetchAllowlistedWithRedirects(
        aggregateAsset.browser_download_url,
        allowedGithubOwners,
        r2PublicHost,
        { 'User-Agent': MANUAL_UA },
        { signal: AbortSignal.timeout(MANUAL_UPSTREAM_TIMEOUT_MS) },
      );
      if (response.ok) {
        const text = await readBoundedText(response, MAX_CHECKSUM_FILE_BYTES);
        sha256 = parseChecksumsText(text).get(chosen.name) ?? null;
      } else {
        await response.body?.cancel().catch(() => {});
      }
    } catch {
      sha256 = null;
    }
  }
  if (!sha256) {
    const perAsset = assets.find(
      (a) => a && typeof a.name === 'string' && isPerAssetSha256Filename(a.name) === chosen.name,
    );
    if (perAsset && typeof perAsset.browser_download_url === 'string') {
      try {
        const { response } = await fetchAllowlistedWithRedirects(
          perAsset.browser_download_url,
          allowedGithubOwners,
          r2PublicHost,
          { 'User-Agent': MANUAL_UA },
          { signal: AbortSignal.timeout(MANUAL_UPSTREAM_TIMEOUT_MS) },
        );
        if (response.ok) {
          const text = await readBoundedText(response, MAX_CHECKSUM_FILE_BYTES);
          sha256 = parseSingleSha256Text(text, chosen.name);
        } else {
          await response.body?.cancel().catch(() => {});
        }
      } catch {
        sha256 = null;
      }
    }
  }

  const rawTag = typeof release.tag_name === 'string' ? release.tag_name.replace(/^v/i, '') : '';
  const version = rawTag && SAFE_EXT_VERSION_RE.test(rawTag) ? rawTag : null;
  const releaseUrl =
    typeof release.html_url === 'string' && isSafeHttpsUrl(release.html_url)
      ? release.html_url
      : ref.releaseUrl;
  const sizeBytes =
    typeof chosen.size === 'number' &&
    Number.isFinite(chosen.size) &&
    chosen.size >= 1 &&
    chosen.size <= MAX_ARTIFACT_SIZE_BYTES
      ? Math.floor(chosen.size)
      : null;

  return {
    downloadUrl: chosen.browser_download_url,
    filename: chosen.name,
    sizeBytes,
    sha256,
    version,
    releaseUrl,
  };
}

catalogRoutes.get(
  '/:id/manual-package',
  validate('param', itemIdParamSchema),
  async (c) => {
    const { id } = c.req.valid('param');
    const user = c.get('user');

    const item = await loadItemWithAuthz(c.env.DB, id, user.email, user.role);
    if (item.type !== 'chrome_extension') {
      throw new AppError(
        400,
        'BAD_REQUEST',
        'Manual extension package is only available for chrome_extension items',
      );
    }

    const updateXmlUrl = item.update_xml_url;
    const directCrxUrl = item.crx_url?.trim() || null;
    const safeHomepageUrl = item.homepage_url && isSafeHttpsUrl(item.homepage_url) ? item.homepage_url : null;
    if (!updateXmlUrl && !directCrxUrl) {
      throw new AppError(404, 'NOT_FOUND', 'Extension update URL is missing');
    }

    // Chrome Web Store extensions need no organization enrollment or manual unpacking.
    if (!directCrxUrl && updateXmlUrl && isCwsUpdateXmlUrl(updateXmlUrl)) {
      const body: ExtensionManualPackage = {
        item_id: item.id,
        version: item.version || null,
        source: 'cws',
        download_url: null,
        filename: null,
        size_bytes: null,
        sha256: null,
        release_url: safeHomepageUrl,
        cws_url: `https://chromewebstore.google.com/detail/${item.id}`,
      };
      return c.json(body, 200, { 'Cache-Control': 'no-store' });
    }

    const allowedGithubOwners = getAllowedGithubOwners(c.env.ALLOWED_GITHUB_OWNERS);
    const r2PublicHost = getR2PublicHost(c.env.R2_PUBLIC_HOST);
    const updateXmlGhRef = updateXmlUrl ? parseGitHubReleaseDownloadUrl(updateXmlUrl) : null;

    let codebase: string | null = directCrxUrl;
    let xmlVersion: string | null = null;

    if (!codebase && updateXmlUrl && validateDownloadHopUrl(updateXmlUrl, 0, allowedGithubOwners, r2PublicHost)) {
      try {
        const { response } = await fetchAllowlistedWithRedirects(
          updateXmlUrl,
          allowedGithubOwners,
          r2PublicHost,
          { 'User-Agent': MANUAL_UA },
          { signal: AbortSignal.timeout(MANUAL_UPSTREAM_TIMEOUT_MS) },
        );
        if (response.ok) {
          const xmlText = await readBoundedText(response, MAX_UPDATE_XML_BYTES);
          const info = extractUpdateCheckInfo(xmlText, item.id);
          codebase = info.codebase;
          xmlVersion = info.version;
        } else {
          await response.body?.cancel().catch(() => {});
        }
      } catch {
        // Fall back to GitHub Release API or release page link below.
      }
    }

    const codebaseGhRef = codebase ? parseGitHubReleaseDownloadUrl(codebase) : null;
    const effectiveReleaseUrl =
      codebaseGhRef?.releaseUrl ?? updateXmlGhRef?.releaseUrl ?? safeHomepageUrl;

    // Fast path (no GitHub API rate limit): derive sibling .zip next to codebase .crx and confirm via HEAD.
    const candidateZipUrl = codebase
      ? deriveZipCandidateUrl(codebase, allowedGithubOwners, r2PublicHost)
      : null;
    if (candidateZipUrl) {
      const filename = zipFilenameFromUrl(candidateZipUrl);
      if (filename) {
        try {
          const { response } = await fetchAllowlistedWithRedirects(
            candidateZipUrl,
            allowedGithubOwners,
            r2PublicHost,
            { 'User-Agent': MANUAL_UA },
            { method: 'HEAD', signal: AbortSignal.timeout(MANUAL_UPSTREAM_TIMEOUT_MS) },
          );
          const contentType = (response.headers.get('Content-Type') ?? '').toLowerCase();
          if (response.ok && !contentType.includes('text/html')) {
            const sizeBytes = parsePositiveSize(response);
            const sha256 = await lookupSiblingSha256(
              candidateZipUrl,
              filename,
              allowedGithubOwners,
              r2PublicHost,
            );
            const body: ExtensionManualPackage = {
              item_id: item.id,
              version: xmlVersion ?? (item.version || null),
              source: 'zip',
              download_url: candidateZipUrl,
              filename,
              size_bytes: sizeBytes,
              sha256,
              release_url: effectiveReleaseUrl,
              cws_url: null,
            };
            return c.json(body, 200, { 'Cache-Control': 'no-store' });
          }
          await response.body?.cancel().catch(() => {});
        } catch {
          // Fall through to GitHub API fallback.
        }
      }
    }

    // Fallback: inspect GitHub Release assets (handles zips named differently from the .crx).
    const ghFallbackRef =
      codebaseGhRef ?? updateXmlGhRef ?? parseGitHubHomepageRef(safeHomepageUrl);
    if (ghFallbackRef) {
      const fromApi = await lookupZipViaGitHubApi(
        ghFallbackRef,
        crxStemFromUrl(codebase),
        allowedGithubOwners,
        r2PublicHost,
        c.env.GITHUB_TOKEN,
      );
      if (fromApi) {
        const body: ExtensionManualPackage = {
          item_id: item.id,
          version: xmlVersion ?? fromApi.version ?? (item.version || null),
          source: 'zip',
          download_url: fromApi.downloadUrl,
          filename: fromApi.filename,
          size_bytes: fromApi.sizeBytes,
          sha256: fromApi.sha256,
          release_url: fromApi.releaseUrl,
          cws_url: null,
        };
        return c.json(body, 200, { 'Cache-Control': 'no-store' });
      }
    }

    const body: ExtensionManualPackage = {
      item_id: item.id,
      version: xmlVersion ?? (item.version || null),
      source: codebaseGhRef || updateXmlGhRef ? 'release' : 'update_xml',
      download_url: null,
      filename: null,
      size_bytes: null,
      sha256: null,
      release_url: effectiveReleaseUrl,
      cws_url: null,
    };
    return c.json(body, 200, { 'Cache-Control': 'no-store' });
  },
);
