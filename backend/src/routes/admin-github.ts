import type {
  ArchiveFormat,
  CatalogItemType,
  ComputeSha256Response,
  GitHubImportResult,
  ImportedGitHubAsset,
  InstallerKind,
  InstallStrategy,
  Platform,
} from '@extmanager/shared';
import {
  GITHUB_REPO_RE,
  isValidSemver,
} from '@extmanager/shared';
import { Hono } from 'hono';
import { z } from 'zod';
import {
  type AppEnv,
  getAllowedGithubOwners,
  getR2PublicHost,
} from '../env';
import { getClientIp, writeAudit } from '../lib/audit';
import { AppError } from '../lib/errors';
import {
  fetchAllowlistedWithRedirects,
  hasRedirectLocationTraversal,
  readBoundedText,
  validateDownloadHopUrl,
} from '../lib/fetch-safe';
import { bytesToHex } from '../lib/tokens';
import { validate } from '../lib/validate';

export { fetchAllowlistedWithRedirects, hasRedirectLocationTraversal, validateDownloadHopUrl };

export const MAX_CHECKSUM_FILE_BYTES = 1024 * 1024; // 1 MiB
const MAX_HASH_ASSET_BYTES = 512 * 1024 * 1024; // 512 MiB
const GITHUB_TAG_RE = /^[A-Za-z0-9._+/~-]{1,128}$/;

interface GitHubReleaseAsset {
  name: string;
  browser_download_url: string;
  size: number;
  digest?: string | null;
}

interface GitHubReleasePayload {
  tag_name: string;
  html_url: string;
  name: string | null;
  body: string | null;
  published_at: string | null;
  assets: GitHubReleaseAsset[];
}

const githubImportSchema = z.object({
  repo: z.string().trim().min(1).max(300),
  tag: z.string().trim().min(1).max(128).optional(),
});

const computeSha256Schema = z.object({
  url: z.string().trim().min(1).max(2048),
});

function basename(pathLike: string): string {
  const parts = pathLike.split(/[\\/]/);
  return (parts[parts.length - 1] ?? pathLike).trim();
}

export function parseGitHubRepo(
  rawRepo: string,
  explicitTag?: string,
): { repo: string; owner: string; name: string; tag?: string } {
  let repoStr = rawRepo.trim();
  let tag = explicitTag?.trim() || undefined;

  if (repoStr.startsWith('https://')) {
    let u: URL;
    try {
      u = new URL(repoStr);
    } catch {
      throw new AppError(400, 'VALIDATION_FAILED', 'Invalid GitHub repository URL');
    }
    if (u.hostname.toLowerCase() !== 'github.com' || u.username || u.password || u.port) {
      throw new AppError(400, 'VALIDATION_FAILED', 'Repository URL must point to https://github.com/owner/repo');
    }
    const segs = u.pathname.split('/').filter(Boolean);
    if (segs.length < 2) {
      throw new AppError(400, 'VALIDATION_FAILED', 'Repository URL must include owner and repo name');
    }
    const owner = segs[0]!;
    const name = segs[1]!.replace(/\.git$/i, '');
    repoStr = `${owner}/${name}`;
    if (!tag && segs[2] === 'releases' && segs[3] === 'tag' && segs[4]) {
      try {
        tag = decodeURIComponent(segs.slice(4).join('/'));
      } catch {
        throw new AppError(400, 'VALIDATION_FAILED', 'Invalid release tag encoding in URL');
      }
    }
  } else {
    repoStr = repoStr.replace(/^\/+|\/+$/g, '').replace(/\.git$/i, '');
  }

  if (!GITHUB_REPO_RE.test(repoStr)) {
    throw new AppError(400, 'VALIDATION_FAILED', 'Repository must match owner/name');
  }
  if (tag !== undefined && (!GITHUB_TAG_RE.test(tag) || tag.includes('..'))) {
    throw new AppError(400, 'VALIDATION_FAILED', 'Invalid release tag');
  }

  const [owner, name] = repoStr.split('/');
  return { repo: repoStr, owner: owner!, name: name!, tag };
}

export function isChecksumsFilename(filename: string): boolean {
  const lower = filename.toLowerCase();
  return (
    lower === 'sha256sums' ||
    lower === 'sha256sums.txt' ||
    lower === 'checksums.txt' ||
    lower === 'checksums.sha256' ||
    lower === 'sha256.txt' ||
    lower === 'shasums256.txt'
  );
}

export function isPerAssetSha256Filename(filename: string): string | null {
  const lower = filename.toLowerCase();
  if (lower.endsWith('.sha256sum')) return filename.slice(0, -'.sha256sum'.length);
  if (lower.endsWith('.sha256')) return filename.slice(0, -'.sha256'.length);
  return null;
}

export function parseChecksumsText(text: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (!match || !match[1] || !match[2]) continue;
    const hash = match[1].toLowerCase();
    const fname = basename(match[2].trim());
    if (fname.length > 0) {
      map.set(fname, hash);
    }
  }
  return map;
}

export function parseSingleSha256Text(text: string, expectedFilename: string): string | null {
  const multi = parseChecksumsText(text);
  const direct = multi.get(expectedFilename) ?? multi.get(basename(expectedFilename));
  if (direct) return direct;
  const firstMatch = /^([0-9a-fA-F]{64})(?:\s|$)/.exec(text.trim());
  return firstMatch?.[1] ? firstMatch[1].toLowerCase() : null;
}

export function classifyGitHubAsset(filename: string): {
  detected_platform: Platform | null;
  detected_strategy: InstallStrategy | null;
  detected_archive_format: ArchiveFormat | null;
  detected_installer_kind: InstallerKind | null;
} {
  const lower = filename.toLowerCase();

  let os: 'win' | 'linux' | null = null;
  if (/(?:^|[^a-z])(?:win|windows|win32|win64)(?:[^a-z]|$)/.test(lower) || lower.endsWith('.msi') || lower.endsWith('.exe')) {
    os = 'win';
  } else if (/(?:^|[^a-z])(?:linux|appimage|deb)(?:[^a-z]|$)/.test(lower) || lower.endsWith('.deb') || lower.endsWith('.appimage')) {
    os = 'linux';
  }

  let arch: 'x64' | 'arm64' | null = null;
  if (/(?:^|[^a-z0-9])(?:arm64|aarch64)(?:[^a-z0-9]|$)/.test(lower)) {
    arch = 'arm64';
  } else if (/(?:^|[^a-z0-9])(?:x64|x86_64|amd64|win64)(?:[^a-z0-9]|$)/.test(lower)) {
    arch = 'x64';
  }

  const detected_platform: Platform | null = os && arch ? (`${os}-${arch}` as Platform) : null;

  let detected_strategy: InstallStrategy | null = null;
  let detected_archive_format: ArchiveFormat | null = null;
  let detected_installer_kind: InstallerKind | null = null;

  if (lower.endsWith('.zip')) {
    detected_strategy = 'portable_archive';
    detected_archive_format = 'zip';
  } else if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) {
    detected_strategy = 'portable_archive';
    detected_archive_format = 'tar.gz';
  } else if (lower.endsWith('.appimage')) {
    detected_strategy = 'single_binary';
  } else if (lower.endsWith('.msi')) {
    detected_strategy = 'installer';
    detected_installer_kind = 'msi';
  } else if (lower.endsWith('.deb')) {
    detected_strategy = 'installer';
    detected_installer_kind = 'deb';
  } else if (lower.endsWith('.exe')) {
    if (/(?:setup|install|installer)/.test(lower)) {
      detected_strategy = 'installer';
      detected_installer_kind = 'exe';
    } else {
      detected_strategy = 'single_binary';
    }
  }

  return {
    detected_platform,
    detected_strategy,
    detected_archive_format,
    detected_installer_kind,
  };
}

export async function computeStreamedSha256(
  res: Response,
  maxBytes: number,
): Promise<{ sha256: string; size_bytes: number }> {
  const cl = res.headers.get('Content-Length');
  if (cl) {
    const parsed = Number.parseInt(cl, 10);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      throw new AppError(413, 'PAYLOAD_TOO_LARGE', 'Asset exceeds 512 MiB server hashing limit');
    }
  }
  if (!res.body) {
    const empty = await crypto.subtle.digest('SHA-256', new Uint8Array(0));
    return { sha256: bytesToHex(new Uint8Array(empty)), size_bytes: 0 };
  }

  let totalBytes = 0;
  const counterStream = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      totalBytes += chunk.byteLength;
      if (totalBytes > maxBytes) {
        controller.error(new AppError(413, 'PAYLOAD_TOO_LARGE', 'Asset exceeds 512 MiB server hashing limit'));
        return;
      }
      controller.enqueue(chunk);
    },
  });

  const digestStream = new crypto.DigestStream('SHA-256');
  await res.body.pipeThrough(counterStream).pipeTo(digestStream);
  const digest = await digestStream.digest;
  return {
    sha256: bytesToHex(new Uint8Array(digest)),
    size_bytes: totalBytes,
  };
}

export const adminGithubRoutes = new Hono<AppEnv>();

adminGithubRoutes.post('/import', validate('json', githubImportSchema), async (c) => {
  const { repo: rawRepo, tag: rawTag } = c.req.valid('json');
  const parsed = parseGitHubRepo(rawRepo, rawTag);
  const actor = c.get('user');

  const allowedGithubOwners = getAllowedGithubOwners(c.env.ALLOWED_GITHUB_OWNERS);
  const r2PublicHost = getR2PublicHost(c.env.R2_PUBLIC_HOST);

  if (allowedGithubOwners.length > 0 && !allowedGithubOwners.includes(parsed.owner.toLowerCase())) {
    throw new AppError(403, 'FORBIDDEN', `GitHub owner '${parsed.owner}' is not in ALLOWED_GITHUB_OWNERS`);
  }

  const apiUrl = parsed.tag
    ? `https://api.github.com/repos/${parsed.owner}/${parsed.name}/releases/tags/${encodeURIComponent(parsed.tag)}`
    : `https://api.github.com/repos/${parsed.owner}/${parsed.name}/releases/latest`;

  const ghHeaders: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'ToolManager-Worker/2.0',
  };
  if (c.env.GITHUB_TOKEN && c.env.GITHUB_TOKEN.trim().length > 0) {
    ghHeaders['Authorization'] = `Bearer ${c.env.GITHUB_TOKEN.trim()}`;
  }

  let apiRes: Response;
  try {
    apiRes = await fetch(apiUrl, { headers: ghHeaders });
  } catch (err) {
    throw new AppError(502, 'UPSTREAM_ERROR', `Failed to reach GitHub API: ${err instanceof Error ? err.message : String(err)}`);
  }

  if (apiRes.status === 404) {
    throw new AppError(404, 'NOT_FOUND', `GitHub release not found for ${parsed.repo}${parsed.tag ? `@${parsed.tag}` : ''}`);
  }
  if (!apiRes.ok) {
    throw new AppError(502, 'UPSTREAM_ERROR', `GitHub API returned HTTP ${apiRes.status}`);
  }

  const release = (await apiRes.json()) as GitHubReleasePayload;
  const assets = Array.isArray(release.assets) ? release.assets : [];

  const checksumMap = new Map<string, string>();
  let checksumsFile: string | null = null;

  const aggregateAsset = assets.find((a) => isChecksumsFilename(a.name));
  if (aggregateAsset) {
    checksumsFile = aggregateAsset.name;
    try {
      const { response } = await fetchAllowlistedWithRedirects(
        aggregateAsset.browser_download_url,
        allowedGithubOwners,
        r2PublicHost,
        { 'User-Agent': 'ToolManager-Worker/2.0' },
      );
      if (response.ok) {
        const text = await readBoundedText(response, MAX_CHECKSUM_FILE_BYTES);
        for (const [k, v] of parseChecksumsText(text)) {
          checksumMap.set(k, v);
        }
      }
    } catch {
      checksumsFile = null;
    }
  }

  for (const a of assets) {
    const targetName = isPerAssetSha256Filename(a.name);
    if (!targetName || checksumMap.has(targetName)) continue;
    try {
      const { response } = await fetchAllowlistedWithRedirects(
        a.browser_download_url,
        allowedGithubOwners,
        r2PublicHost,
        { 'User-Agent': 'ToolManager-Worker/2.0' },
      );
      if (response.ok) {
        const text = await readBoundedText(response, MAX_CHECKSUM_FILE_BYTES);
        const hash = parseSingleSha256Text(text, targetName);
        if (hash) {
          checksumMap.set(targetName, hash);
          if (!checksumsFile) checksumsFile = a.name;
        }
      }
    } catch {
      // Ignore unreadable individual checksum file; admin can compute TOFU hash explicitly.
    }
  }

  let updateXmlUrl: string | null = null;
  let crxUrl: string | null = null;
  let hasExtensionSignal = false;
  const apkCandidates: Array<{
    filename: string;
    url: string;
    size_bytes: number;
    sha256: string | null;
    sha256_source: 'checksums_file' | 'github_digest' | 'none';
    score: number;
  }> = [];
  const classifiedAssets: ImportedGitHubAsset[] = [];

  for (const a of assets) {
    const lower = a.name.toLowerCase();
    if (isChecksumsFilename(a.name) || isPerAssetSha256Filename(a.name) || lower.endsWith('.asc') || lower.endsWith('.sig')) {
      continue;
    }
    if (lower === 'update.xml') {
      updateXmlUrl = a.browser_download_url;
      hasExtensionSignal = true;
    }
    if (lower.endsWith('.crx')) {
      hasExtensionSignal = true;
      if (!crxUrl) {
        crxUrl = a.browser_download_url;
      }
    }

    const detected = classifyGitHubAsset(a.name);
    const checksumSha = checksumMap.get(a.name) ?? null;
    const digestMatch =
      typeof a.digest === 'string' ? /^sha256:([0-9a-fA-F]{64})$/i.exec(a.digest.trim()) : null;
    const githubDigestSha = digestMatch?.[1] ? digestMatch[1].toLowerCase() : null;
    const sha256 = checksumSha ?? githubDigestSha;
    const sha256_source: ImportedGitHubAsset['sha256_source'] = checksumSha
      ? 'checksums_file'
      : githubDigestSha
        ? 'github_digest'
        : 'none';

    if (lower.endsWith('.apk')) {
      let score = 10;
      if (/(?:^|[._-])(?:older|old|legacy|archive|prev|previous|debug|unsigned|test)(?:[._-]|$)/i.test(lower)) {
        score -= 50;
      }
      if (/universal/i.test(lower)) score += 15;
      if (/release/i.test(lower)) score += 10;
      if (/arm64/i.test(lower)) score += 8;
      apkCandidates.push({
        filename: a.name,
        url: a.browser_download_url,
        size_bytes: a.size,
        sha256,
        sha256_source,
        score,
      });
    }

    classifiedAssets.push({
      filename: a.name,
      url: a.browser_download_url,
      size_bytes: a.size,
      ...detected,
      sha256,
      sha256_source,
    });
  }

  apkCandidates.sort((a, b) => b.score - a.score);
  const bestApk = apkCandidates[0] ?? null;

  const suggestedType: CatalogItemType = hasExtensionSignal
    ? 'chrome_extension'
    : bestApk
      ? 'android_app'
      : 'utility_app';
  const cleanedTag = (release.tag_name ?? '').replace(/^v/i, '');
  const suggestedVersion = isValidSemver(cleanedTag) ? cleanedTag : '0.0.0';

  const result: GitHubImportResult = {
    repo: parsed.repo,
    tag: release.tag_name,
    release_url: release.html_url,
    release_name: release.name ?? release.tag_name,
    published_at: release.published_at ?? null,
    suggested_type: suggestedType,
    suggested_version: suggestedVersion,
    suggested_description: (release.body ?? '').slice(0, 2000),
    update_xml_url: updateXmlUrl,
    crx_url: crxUrl,
    apk_url: bestApk?.url ?? null,
    apk_filename: bestApk?.filename ?? null,
    apk_size_bytes: bestApk?.size_bytes ?? null,
    apk_sha256: bestApk?.sha256 ?? null,
    apk_sha256_source: bestApk?.sha256_source ?? 'none',
    checksums_file: checksumsFile,
    assets: classifiedAssets,
  };

  await writeAudit(c.env.DB, {
    actorEmail: actor.email,
    action: 'github.import',
    targetType: 'github',
    targetId: `${parsed.repo}@${release.tag_name}`,
    metadata: {
      repo: parsed.repo,
      tag: release.tag_name,
      asset_count: classifiedAssets.length,
      checksums_file: checksumsFile,
    },
    ip: getClientIp(c),
  });

  return c.json(result, 200);
});

adminGithubRoutes.post('/compute-sha256', validate('json', computeSha256Schema), async (c) => {
  const { url } = c.req.valid('json');
  const allowedGithubOwners = getAllowedGithubOwners(c.env.ALLOWED_GITHUB_OWNERS);
  const r2PublicHost = getR2PublicHost(c.env.R2_PUBLIC_HOST);

  const { response } = await fetchAllowlistedWithRedirects(
    url,
    allowedGithubOwners,
    r2PublicHost,
    { 'User-Agent': 'ToolManager-Worker/2.0' },
  );

  if (!response.ok) {
    throw new AppError(502, 'UPSTREAM_ERROR', `Asset fetch failed with HTTP ${response.status}`);
  }

  const { sha256, size_bytes } = await computeStreamedSha256(response, MAX_HASH_ASSET_BYTES);

  const body: ComputeSha256Response = {
    url,
    sha256,
    size_bytes,
    source: 'server_tofu',
  };

  return c.json(body, 200);
});
