import {
  ARCHIVE_FORMATS,
  type ItemArtifact,
  type ItemArtifactInput,
  INSTALL_STRATEGIES,
  INSTALLER_KINDS,
  type ArchiveFormat,
  type InstallStrategy,
  type InstallerKind,
  PACKAGE_MANAGER_KINDS,
  type PackageManagerKind,
  type Platform,
  PLATFORMS,
  type TicketArtifactDescriptor,
} from '@extmanager/shared';
import {
  isAllowedDownloadUrl,
  isPlatformWindows,
  isSafeCliShimName,
  isSafeFilename,
  isSafeLaunchArg,
  isSafeRelativePath,
  isValidDebPackageName,
  isValidPackageId,
  isValidSemver,
  isValidSha256,
  MAX_ARTIFACT_SIZE_BYTES,
  MAX_LAUNCH_ARGS,
  PM_VERSION_RE,
} from '@extmanager/shared';
import { z } from 'zod';
import { getAllowedGithubOwners, getR2PublicHost, type WorkerEnv } from '../env';

/** Reject raw or percent-encoded `.`, `..`, or `\` segments BEFORE WHATWG `new URL()` collapses them. */
export function hasRawPathTraversal(rawUrl: string): boolean {
  if (!rawUrl.startsWith('https://')) return false;
  const afterScheme = rawUrl.slice('https://'.length);
  const pathStart = afterScheme.indexOf('/');
  if (pathStart === -1) return false;
  const pathAndRest = afterScheme.slice(pathStart);
  const pathEnd = pathAndRest.search(/[?#]/);
  const rawPath = pathEnd === -1 ? pathAndRest : pathAndRest.slice(0, pathEnd);
  const check = (p: string) =>
    p.split('/').some((seg) => seg === '.' || seg === '..' || seg.includes('\\'));
  if (check(rawPath)) return true;
  try {
    if (check(decodeURIComponent(rawPath))) return true;
  } catch {
    return true;
  }
  return false;
}

export interface ItemArtifactRow {
  id: string;
  item_id: string;
  platform: Platform;
  strategy: InstallStrategy;
  version: string;
  url: string | null;
  sha256: string | null;
  size_bytes: number | null;
  filename: string | null;
  archive_format: ArchiveFormat | null;
  entrypoint: string | null;
  launch_args_json: string;
  installer_kind: InstallerKind | null;
  deb_package: string | null;
  pm_kind: PackageManagerKind | null;
  pm_package_id: string | null;
  pm_version: string | null;
  create_shortcut: number;
  cli_shim_name: string | null;
  updated_by: string;
  updated_at: number;
}

export function parseLaunchArgs(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed) && parsed.every((item) => typeof item === 'string')) {
      return parsed;
    }
    return [];
  } catch {
    return [];
  }
}

export function toItemArtifact(row: ItemArtifactRow): ItemArtifact {
  return {
    id: row.id,
    item_id: row.item_id,
    platform: row.platform,
    strategy: row.strategy,
    version: row.version,
    url: row.url,
    sha256: row.sha256,
    size_bytes: row.size_bytes,
    filename: row.filename,
    archive_format: row.archive_format,
    entrypoint: row.entrypoint,
    launch_args: parseLaunchArgs(row.launch_args_json),
    installer_kind: row.installer_kind,
    deb_package: row.deb_package,
    pm_kind: row.pm_kind,
    pm_package_id: row.pm_package_id,
    pm_version: row.pm_version,
    create_shortcut: row.create_shortcut === 1,
    cli_shim_name: row.cli_shim_name,
    updated_by: row.updated_by,
    updated_at: row.updated_at,
  };
}

export function toTicketArtifactDescriptor(artifact: ItemArtifact): TicketArtifactDescriptor {
  return {
    strategy: artifact.strategy,
    version: artifact.version,
    url: artifact.url,
    sha256: artifact.sha256,
    size_bytes: artifact.size_bytes,
    filename: artifact.filename,
    archive_format: artifact.archive_format,
    entrypoint: artifact.entrypoint,
    launch_args: artifact.launch_args,
    installer_kind: artifact.installer_kind,
    deb_package: artifact.deb_package,
    pm_kind: artifact.pm_kind,
    pm_package_id: artifact.pm_package_id,
    pm_version: artifact.pm_version,
    create_shortcut: artifact.create_shortcut,
    cli_shim_name: artifact.cli_shim_name,
  };
}

export const platformSchema = z.enum(PLATFORMS);

const rawArtifactSchema = z.object({
  platform: platformSchema,
  strategy: z.enum(INSTALL_STRATEGIES),
  version: z.string().refine(isValidSemver, 'version must be valid semver (e.g. 1.2.3)'),
  url: z.string().max(2048).nullable().optional(),
  sha256: z.string().max(64).nullable().optional(),
  size_bytes: z.number().int().min(1).max(MAX_ARTIFACT_SIZE_BYTES).nullable().optional(),
  filename: z.string().max(200).nullable().optional(),
  archive_format: z.enum(ARCHIVE_FORMATS).nullable().optional(),
  entrypoint: z.string().max(256).nullable().optional(),
  launch_args: z.array(z.string().refine(isSafeLaunchArg, 'Invalid launch_arg')).max(MAX_LAUNCH_ARGS).optional(),
  installer_kind: z.enum(INSTALLER_KINDS).nullable().optional(),
  deb_package: z.string().max(128).nullable().optional(),
  pm_kind: z.enum(PACKAGE_MANAGER_KINDS).nullable().optional(),
  pm_package_id: z.string().max(255).nullable().optional(),
  pm_version: z.string().max(64).nullable().optional(),
  create_shortcut: z.boolean().optional(),
  cli_shim_name: z.string().max(64).nullable().optional(),
});

export interface ValidatedArtifact {
  platform: Platform;
  strategy: InstallStrategy;
  version: string;
  url: string | null;
  sha256: string | null;
  size_bytes: number | null;
  filename: string | null;
  archive_format: ArchiveFormat | null;
  entrypoint: string | null;
  launch_args: string[];
  installer_kind: InstallerKind | null;
  deb_package: string | null;
  pm_kind: PackageManagerKind | null;
  pm_package_id: string | null;
  pm_version: string | null;
  create_shortcut: boolean;
  cli_shim_name: string | null;
}

/**
 * Validate a single artifact against platform, strategy, URL allowlist, hash, and path safety rules.
 * Returns either { ok: true, value } or { ok: false, message }.
 */
export function validateArtifactInput(
  raw: ItemArtifactInput,
  env: WorkerEnv,
  expectedPlatform?: Platform,
): { ok: true; value: ValidatedArtifact } | { ok: false; message: string } {
  const parsed = rawArtifactSchema.safeParse(raw);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    const path = first && first.path.length > 0 ? `${first.path.join('.')}: ` : '';
    return { ok: false, message: `${path}${first?.message ?? 'Invalid artifact'}` };
  }

  const a = parsed.data;
  if (expectedPlatform && a.platform !== expectedPlatform) {
    return { ok: false, message: `Artifact platform (${a.platform}) must match URL platform (${expectedPlatform})` };
  }

  const allowedGithubOwners = getAllowedGithubOwners(env.ALLOWED_GITHUB_OWNERS);
  const r2PublicHost = getR2PublicHost(env.R2_PUBLIC_HOST);
  const isWin = isPlatformWindows(a.platform);

  const url = a.url ?? null;
  const sha256 = a.sha256 ?? null;
  let filename = a.filename ?? null;
  const entrypoint = a.entrypoint ?? null;
  const archive_format = a.archive_format ?? null;
  const installer_kind = a.installer_kind ?? null;
  const deb_package = a.deb_package ?? null;
  const pm_kind = a.pm_kind ?? null;
  const pm_package_id = a.pm_package_id ?? null;
  const pm_version = a.pm_version ?? null;
  const cli_shim_name = a.cli_shim_name ?? null;
  const launch_args = a.launch_args ?? [];
  const size_bytes = a.size_bytes ?? null;
  const create_shortcut = a.create_shortcut ?? false;

  if (filename !== null && !isSafeFilename(filename)) {
    return { ok: false, message: 'filename contains forbidden characters or path separators' };
  }
  if (entrypoint !== null && !isSafeRelativePath(entrypoint)) {
    return { ok: false, message: 'entrypoint must be a safe relative path without .. or backslashes' };
  }
  if (cli_shim_name !== null && !isSafeCliShimName(cli_shim_name)) {
    return { ok: false, message: 'cli_shim_name is invalid' };
  }

  const requireDownloadUrlAndHash = (): string | null => {
    if (
      !url ||
      hasRawPathTraversal(url) ||
      !isAllowedDownloadUrl(url, { allowedGithubOwners, r2PublicHost, allowCwsUpdateUrl: false })
    ) {
      return 'url must be an allowlisted HTTPS download URL';
    }
    if (!sha256 || !isValidSha256(sha256)) {
      return 'sha256 must be a 64-character lowercase hex digest';
    }
    return null;
  };

  if (a.strategy === 'portable_archive') {
    const err = requireDownloadUrlAndHash();
    if (err) return { ok: false, message: err };
    if (!archive_format) {
      return { ok: false, message: 'archive_format (zip or tar.gz) is required for portable_archive' };
    }
    if (!entrypoint) {
      return { ok: false, message: 'entrypoint is required for portable_archive' };
    }
    if (installer_kind || deb_package || pm_kind || pm_package_id || pm_version) {
      return { ok: false, message: 'installer and package_manager fields must be omitted for portable_archive' };
    }
  } else if (a.strategy === 'single_binary') {
    const err = requireDownloadUrlAndHash();
    if (err) return { ok: false, message: err };
    if (!filename) {
      if (entrypoint && isSafeFilename(entrypoint)) {
        filename = entrypoint;
      } else {
        return {
          ok: false,
          message: 'filename is required for single_binary (or entrypoint must be a single safe filename)',
        };
      }
    }
    if (archive_format || installer_kind || deb_package || pm_kind || pm_package_id || pm_version) {
      return { ok: false, message: 'archive, installer, and package_manager fields must be omitted for single_binary' };
    }
  } else if (a.strategy === 'installer') {
    const err = requireDownloadUrlAndHash();
    if (err) return { ok: false, message: err };
    if (!filename) {
      return { ok: false, message: 'filename is required for installer strategy' };
    }
    if (!installer_kind) {
      return { ok: false, message: 'installer_kind is required for installer strategy' };
    }
    if (isWin && installer_kind !== 'msi' && installer_kind !== 'exe') {
      return { ok: false, message: `installer_kind '${installer_kind}' is not valid for ${a.platform} (use msi or exe)` };
    }
    if (!isWin && installer_kind !== 'deb') {
      return { ok: false, message: `installer_kind '${installer_kind}' is not valid for ${a.platform} (use deb)` };
    }
    if (installer_kind === 'deb') {
      if (!deb_package || !isValidDebPackageName(deb_package)) {
        return { ok: false, message: 'Valid deb_package name is required when installer_kind is deb' };
      }
    } else if (deb_package) {
      return { ok: false, message: 'deb_package is only valid when installer_kind is deb' };
    }
    if (archive_format || pm_kind || pm_package_id || pm_version) {
      return { ok: false, message: 'archive and package_manager fields must be omitted for installer strategy' };
    }
  } else if (a.strategy === 'package_manager') {
    if (url !== null || sha256 !== null) {
      return { ok: false, message: 'url and sha256 must be omitted for package_manager strategy' };
    }
    if (!pm_kind) {
      return { ok: false, message: 'pm_kind is required for package_manager strategy' };
    }
    if (isWin && pm_kind !== 'winget') {
      return { ok: false, message: `pm_kind '${pm_kind}' is not valid for ${a.platform} (use winget)` };
    }
    if (!isWin && pm_kind !== 'flatpak' && pm_kind !== 'apt') {
      return { ok: false, message: `pm_kind '${pm_kind}' is not valid for ${a.platform} (use flatpak or apt)` };
    }
    if (!pm_package_id || !isValidPackageId(pm_kind, pm_package_id)) {
      return { ok: false, message: `Invalid pm_package_id for ${pm_kind}` };
    }
    if (pm_version !== null && !PM_VERSION_RE.test(pm_version)) {
      return { ok: false, message: 'Invalid pm_version format' };
    }
    if (archive_format || installer_kind || deb_package || entrypoint || filename) {
      return { ok: false, message: 'archive, installer, filename, and entrypoint fields must be omitted for package_manager strategy' };
    }
  }

  return {
    ok: true,
    value: {
      platform: a.platform,
      strategy: a.strategy,
      version: a.version,
      url,
      sha256,
      size_bytes,
      filename,
      archive_format,
      entrypoint,
      launch_args,
      installer_kind,
      deb_package,
      pm_kind,
      pm_package_id,
      pm_version,
      create_shortcut,
      cli_shim_name,
    },
  };
}
