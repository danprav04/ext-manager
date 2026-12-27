/**
 * Pure validators shared by backend (authoritative) and UIs (UX only).
 * Companion re-implements the exact same rules in Python — keep strictly in sync.
 */

import type { CatalogItemType, PackageManagerKind, Platform } from './types';

export const EXTENSION_ID_RE = /^[a-p]{32}$/;
export const UTILITY_APP_ID_RE = /^[a-z0-9][a-z0-9-]{1,62}$/;
export const RESERVED_ITEM_IDS: readonly string[] = ['global', 'companion', 'system', 'admin'];

export const SECRET_NAME_RE = /^[A-Za-z0-9_.-]{1,128}$/;
export const SECRET_MAX_VALUE_LEN = 32768;
export const EMAIL_MAX_LEN = 254;
export const SHA256_RE = /^[0-9a-f]{64}$/;
export const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
export const CLI_SHIM_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,62}$/;
export const LAUNCH_ARG_RE = /^[A-Za-z0-9_./:=@+-]{1,128}$/;
export const MAX_LAUNCH_ARGS = 16;
export const MAX_ARTIFACT_SIZE_BYTES = 2 * 1024 * 1024 * 1024; // 2 GiB

export const WINGET_ID_RE = /^[A-Za-z0-9][A-Za-z0-9.+_-]{1,127}$/;
export const FLATPAK_ID_RE = /^[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*){2,}$/;
export const APT_PKG_RE = /^[a-z0-9][a-z0-9+.-]{1,127}$/;
export const PM_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,63}$/;
export const ANDROID_PACKAGE_NAME_RE = /^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/;
export const MIN_ANDROID_VERSION_RE = /^[A-Za-z0-9.+ -]{1,32}$/;
export const GITHUB_OWNER_RE = /^[a-z0-9](?:[a-z0-9-]{0,38})$/i;
export const GITHUB_REPO_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9._-]{1,100}$/;

export const ALLOWED_DOWNLOAD_HOSTS: readonly string[] = [
  'github.com',
  'raw.githubusercontent.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
];
/** Backwards-compatible alias */
export const ALLOWED_UPDATE_HOSTS = ALLOWED_DOWNLOAD_HOSTS;

export const CWS_UPDATE_HOST = 'clients2.google.com';
export const CWS_UPDATE_PATH = '/service/update2/crx';
export const GITHUB_PAGES_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,38})\.github\.io$/;
export const HOSTNAME_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// ASCII control, C1 control, whitespace, ';' (Chrome policy separator), '\\'
const FORBIDDEN_URL_CHARS_RE = /[\u0000-\u0020\u007f-\u009f;\\#]/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function isValidExtensionId(id: unknown): id is string {
  return typeof id === 'string' && EXTENSION_ID_RE.test(id);
}

export function isValidUtilityAppId(id: unknown): id is string {
  return (
    typeof id === 'string' &&
    UTILITY_APP_ID_RE.test(id) &&
    !RESERVED_ITEM_IDS.includes(id)
  );
}

export function isValidItemId(id: unknown, type: CatalogItemType): id is string {
  return type === 'chrome_extension' ? isValidExtensionId(id) : isValidUtilityAppId(id);
}

export function isValidAnyItemId(id: unknown): id is string {
  return isValidExtensionId(id) || isValidUtilityAppId(id);
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function isValidEmail(email: unknown): email is string {
  if (typeof email !== 'string') return false;
  const e = normalizeEmail(email);
  return e.length > 0 && e.length <= EMAIL_MAX_LEN && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
}

export function isValidSecretScope(scope: unknown): scope is string {
  return scope === 'global' || isValidAnyItemId(scope);
}

export function isValidSha256(val: unknown): val is string {
  return typeof val === 'string' && SHA256_RE.test(val);
}

export function isValidSemver(val: unknown): val is string {
  return typeof val === 'string' && val.length <= 64 && SEMVER_RE.test(val);
}

/**
 * Compare two numeric-prefix version strings (e.g. "1.2.3" vs "1.10.0").
 * Returns -1 if a < b, 0 if equal, 1 if a > b.
 * Prerelease suffix sorts lower than release with identical core numbers.
 */
export function compareVersions(a: string, b: string): -1 | 0 | 1 {
  const split = (v: string) => {
    const clean = v.trim().replace(/^v/i, '').split('+')[0] ?? '';
    const dash = clean.indexOf('-');
    const core = dash === -1 ? clean : clean.slice(0, dash);
    const pre = dash === -1 ? '' : clean.slice(dash + 1);
    const nums = core.split('.').map((p) => {
      const n = Number.parseInt(p, 10);
      return Number.isFinite(n) && n >= 0 ? n : 0;
    });
    return { nums, pre };
  };
  const va = split(a);
  const vb = split(b);
  const len = Math.max(va.nums.length, vb.nums.length);
  for (let i = 0; i < len; i++) {
    const na = va.nums[i] ?? 0;
    const nb = vb.nums[i] ?? 0;
    if (na < nb) return -1;
    if (na > nb) return 1;
  }
  if (va.pre === vb.pre) return 0;
  if (va.pre === '') return 1;
  if (vb.pre === '') return -1;
  return va.pre < vb.pre ? -1 : 1;
}

export function isValidR2PublicHost(host: unknown): host is string {
  if (typeof host !== 'string') return false;
  const lower = host.trim().toLowerCase();
  if (!HOSTNAME_RE.test(lower)) return false;
  if (IPV4_RE.test(lower) || lower === 'localhost' || lower.endsWith('.local')) return false;
  return true;
}

function hasPathTraversal(pathname: string): boolean {
  const check = (p: string) =>
    p.split('/').some((seg) => seg === '.' || seg === '..' || seg.includes('\\'));
  if (check(pathname)) return true;
  try {
    const decoded = decodeURIComponent(pathname);
    if (check(decoded)) return true;
  } catch {
    return true;
  }
  return false;
}

function hasExplicitInvalidPortOrUserinfo(raw: string): boolean {
  // Reject bare '@' in authority and explicit non-empty port (like :0443 or empty ':')
  const afterScheme = raw.slice('https://'.length);
  const authEnd = afterScheme.search(/[/?#]/);
  const authority = authEnd === -1 ? afterScheme : afterScheme.slice(0, authEnd);
  if (authority.includes('@')) return true;
  if (authority.includes('[')) return true; // IPv6 literal
  const colonIdx = authority.indexOf(':');
  if (colonIdx !== -1) {
    const portPart = authority.slice(colonIdx + 1);
    if (portPart !== '443') return true;
  }
  return false;
}

export interface AllowedUrlOptions {
  allowedGithubOwners?: readonly string[];
  r2PublicHost?: string | null;
  allowCwsUpdateUrl?: boolean;
}

function hasRawPathTraversal(raw: string): boolean {
  const afterScheme = raw.slice('https://'.length);
  const pathStart = afterScheme.indexOf('/');
  if (pathStart === -1) return false;
  const pathAndRest = afterScheme.slice(pathStart);
  const pathEnd = pathAndRest.search(/[?#]/);
  const rawPath = pathEnd === -1 ? pathAndRest : pathAndRest.slice(0, pathEnd);
  return hasPathTraversal(rawPath);
}

/**
 * Strict HTTPS allowlisted URL validator for extension update URLs and utility app downloads.
 * Rejects control chars, whitespace, ';', '\\', '#', userinfo, non-443 ports, IP literals,
 * and raw or percent-encoded path traversal segments.
 */
export function isAllowedDownloadUrl(raw: unknown, opts: AllowedUrlOptions = {}): raw is string {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048) return false;
  if (FORBIDDEN_URL_CHARS_RE.test(raw)) return false;
  if (!raw.startsWith('https://')) return false;
  if (hasExplicitInvalidPortOrUserinfo(raw)) return false;
  if (hasRawPathTraversal(raw)) return false;

  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  if (u.protocol !== 'https:') return false;
  if (u.username || u.password) return false;
  if (u.port && u.port !== '443') return false;
  if (u.hash) return false;
  if (hasPathTraversal(u.pathname)) return false;

  const host = u.hostname.toLowerCase();
  if (IPV4_RE.test(host) || host.includes(':')) return false;

  // Optional Chrome Web Store update endpoint (allows off-domain Windows force-install of unlisted CWS extensions)
  if (opts.allowCwsUpdateUrl && host === CWS_UPDATE_HOST && u.pathname === CWS_UPDATE_PATH) {
    return true;
  }

  // Optional configured Cloudflare R2 public host
  const r2Host = opts.r2PublicHost ? opts.r2PublicHost.trim().toLowerCase() : null;
  if (r2Host && isValidR2PublicHost(r2Host) && host === r2Host) {
    return true;
  }

  const isPages = GITHUB_PAGES_HOST_RE.test(host);
  if (!ALLOWED_DOWNLOAD_HOSTS.includes(host) && !isPages) return false;

  const owners = opts.allowedGithubOwners?.map((o) => o.trim().toLowerCase()).filter(Boolean);
  if (owners && owners.length > 0) {
    let owner: string | undefined;
    if (isPages) {
      owner = host.slice(0, -'.github.io'.length);
    } else if (host === 'github.com' || host === 'raw.githubusercontent.com') {
      owner = u.pathname.split('/')[1]?.toLowerCase();
    } else {
      // objects./release-assets. hosts carry no owner in the path; disallow when owners are pinned.
      return false;
    }
    if (!owner || !owners.includes(owner)) return false;
  }

  return true;
}

export function isAllowedUpdateUrl(
  raw: unknown,
  allowedGithubOwners?: readonly string[],
  r2PublicHost?: string | null,
): raw is string {
  return isAllowedDownloadUrl(raw, {
    allowedGithubOwners,
    r2PublicHost,
    allowCwsUpdateUrl: true,
  });
}

/** General HTTPS URL validator for non-executable metadata (icons, homepages). */
export function isSafeHttpsUrl(raw: unknown): raw is string {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048) return false;
  if (/[\u0000-\u0020\u007f-\u009f]/.test(raw)) return false;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  return u.protocol === 'https:' && !u.username && !u.password;
}

export function isSafeRelativePath(p: unknown): p is string {
  if (typeof p !== 'string' || p.length === 0 || p.length > 256) return false;
  if (p.startsWith('/') || p.endsWith('/') || p.includes('\\') || p.includes(':')) return false;
  if (/[\u0000-\u001f\u007f-\u009f;]/.test(p)) return false;
  const parts = p.split('/');
  return parts.every((seg) => seg.length > 0 && seg !== '.' && seg !== '..');
}

export function isSafeFilename(name: unknown): name is string {
  if (typeof name !== 'string' || name.length === 0 || name.length > 200) return false;
  if (name === '.' || name === '..') return false;
  if (/[\/\\:;]/.test(name) || /[\u0000-\u001f\u007f-\u009f]/.test(name)) return false;
  return true;
}

export function isSafeCliShimName(name: unknown): name is string {
  return typeof name === 'string' && CLI_SHIM_NAME_RE.test(name);
}

export function isSafeLaunchArg(arg: unknown): arg is string {
  return typeof arg === 'string' && LAUNCH_ARG_RE.test(arg) && !arg.includes('..');
}

export function isValidPackageId(kind: PackageManagerKind, id: unknown): id is string {
  if (typeof id !== 'string' || id.length === 0 || id.length > 255) return false;
  if (kind === 'winget') return WINGET_ID_RE.test(id) && id.includes('.');
  if (kind === 'flatpak') return FLATPAK_ID_RE.test(id);
  return APT_PKG_RE.test(id);
}

export function isValidDebPackageName(name: unknown): name is string {
  return typeof name === 'string' && APT_PKG_RE.test(name);
}

export function isValidAndroidPackageName(name: unknown): name is string {
  return typeof name === 'string' && name.length <= 150 && ANDROID_PACKAGE_NAME_RE.test(name);
}

export function isValidMinAndroidVersion(val: unknown): val is string {
  return typeof val === 'string' && val.trim().length > 0 && MIN_ANDROID_VERSION_RE.test(val.trim());
}

export function isPlatformWindows(p: Platform): boolean {
  return p === 'win-x64' || p === 'win-arm64';
}
