import {
  ALLOWED_DOWNLOAD_HOSTS,
  AUDIT_ACTIONS,
  AUDIT_TARGET_TYPES,
  CWS_UPDATE_HOST,
  CWS_UPDATE_PATH,
  isPlatformWindows,
  isSafeHttpsUrl,
  isValidExtensionId,
  type AuditAction,
  type AuditTargetType,
  type InstallStrategy,
  type ItemArtifact,
  type Platform,
} from '@extmanager/shared';

export { AUDIT_ACTIONS, AUDIT_TARGET_TYPES };

/**
 * Validates that a user-controlled URL is safe to use as an <a href> or <img src>.
 * Delegates to @extmanager/shared's isSafeHttpsUrl and returns the canonical URL string.
 */
export function safeHttpsUrl(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!isSafeHttpsUrl(trimmed)) return null;
  try {
    return new URL(trimmed).toString();
  } catch {
    return null;
  }
}

export const PLATFORM_LABELS: Record<Platform, string> = {
  'win-x64': 'Windows (x64)',
  'win-arm64': 'Windows (ARM64)',
  'linux-x64': 'Linux (x64)',
  'linux-arm64': 'Linux (ARM64)',
};

export const STRATEGY_LABELS: Record<InstallStrategy, string> = {
  portable_archive: 'Portable archive',
  single_binary: 'Single binary',
  installer: 'Installer',
  package_manager: 'Package manager',
};

export function detectClientPlatform(): Platform {
  if (typeof navigator === 'undefined') return 'linux-x64';
  const ua = navigator.userAgent.toLowerCase();
  const navWithUAData = navigator as Navigator & {
    userAgentData?: { platform?: string; architecture?: string };
  };
  const platformHint = (navWithUAData.userAgentData?.platform ?? '').toLowerCase();
  const archHint = (navWithUAData.userAgentData?.architecture ?? '').toLowerCase();
  const isWin = platformHint.includes('win') || ua.includes('windows');
  const isArm =
    archHint.includes('arm') || ua.includes('arm64') || ua.includes('aarch64') || ua.includes('wow64; arm');
  if (isWin) return isArm ? 'win-arm64' : 'win-x64';
  return isArm ? 'linux-arm64' : 'linux-x64';
}

export function formatDownloadHostsHint(
  allowedGithubOwners: readonly string[] = [],
  r2PublicHost?: string | null,
  includeCws = false,
): string {
  const parts: string[] = [...ALLOWED_DOWNLOAD_HOSTS, '*.github.io'];
  if (r2PublicHost) {
    parts.push(r2PublicHost);
  }
  if (includeCws) {
    parts.push(`${CWS_UPDATE_HOST}${CWS_UPDATE_PATH}`);
  }
  const base = parts.join(', ');
  if (allowedGithubOwners.length > 0) {
    return `${base} (GitHub owners pinned to: ${allowedGithubOwners.join(', ')})`;
  }
  return base;
}

export function buildVerifyCommand(platform: Platform, filename: string): string {
  const sanitized = filename.trim().replace(/[^A-Za-z0-9._-]/g, '');
  const safe = sanitized && sanitized !== '.' && sanitized !== '..' ? sanitized : 'download.bin';
  if (isPlatformWindows(platform)) {
    return `Get-FileHash -Algorithm SHA256 '${safe}'`;
  }
  return `sha256sum '${safe}'`;
}

export function buildPackageManagerCommand(artifact: ItemArtifact): string | null {
  if (artifact.strategy !== 'package_manager' || !artifact.pm_kind || !artifact.pm_package_id) {
    return null;
  }
  if (artifact.pm_kind === 'winget') {
    const versionPart = artifact.pm_version ? ` --version ${artifact.pm_version}` : '';
    return `winget install --id ${artifact.pm_package_id} --exact${versionPart} --source winget`;
  }
  if (artifact.pm_kind === 'flatpak') {
    return `flatpak install ${artifact.pm_package_id}`;
  }
  const versionPart = artifact.pm_version ? `=${artifact.pm_version}` : '';
  return `sudo apt-get install ${artifact.pm_package_id}${versionPart}`;
}

export function isCwsUpdateUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  try {
    const u = new URL(url);
    return (
      u.protocol === 'https:' &&
      u.hostname.toLowerCase() === CWS_UPDATE_HOST &&
      u.pathname === CWS_UPDATE_PATH
    );
  } catch {
    return false;
  }
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return '—';
  }
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(2)} GB`;
}

export const AUDIT_ACTION_LABELS: Record<AuditAction, string> = {
  'auth.login': 'Sign in',
  'auth.reauth': 'Step-up re-auth',
  'auth.logout': 'Sign out',
  'session.revoke': 'Revoke session',
  'session.revoke_all': 'Revoke all sessions',
  'user.auto_promote': 'Auto-promote admin',
  'user.role_change': 'Role change',
  'user.delete': 'Delete user',
  'item.create': 'Create item',
  'item.update': 'Update item',
  'item.delete': 'Delete item',
  'artifact.upsert': 'Save artifact',
  'artifact.delete': 'Delete artifact',
  'ticket.issue': 'Issue install ticket',
  'companion_release.upsert': 'Publish companion release',
  'companion_release.delete': 'Delete companion release',
  'companion.update_ticket': 'Companion update ticket',
  'access.grant': 'Grant access',
  'access.revoke': 'Revoke access',
  'secret.create': 'Create secret',
  'secret.update': 'Update secret',
  'secret.rotate': 'Rotate secret',
  'secret.reveal': 'Reveal secret',
  'secret.tool_token': 'Issue tool token',
  'secret.tool_fetch': 'Tool secret fetch',
  'secret.delete': 'Delete secret',
  'github.import': 'GitHub import',
  'chrome_policy.connect': 'Connect Chrome Policy',
  'chrome_policy.disconnect': 'Disconnect Chrome Policy',
  'chrome_policy.update': 'Update Chrome Policy',
  'chrome_policy.sync': 'Sync Chrome Policy',
};

export const AUDIT_TARGET_LABELS: Record<AuditTargetType, string> = {
  user: 'User',
  item: 'Item',
  artifact: 'Artifact',
  access: 'Access',
  secret: 'Secret',
  session: 'Session',
  companion_release: 'Companion release',
  github: 'GitHub',
  chrome_policy: 'Chrome Policy',
};

const dateTimeFormatter = new Intl.DateTimeFormat(undefined, {
  year: 'numeric',
  month: 'short',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
});

export function formatTimestamp(epochSeconds: number | null | undefined): string {
  if (epochSeconds === null || epochSeconds === undefined || !Number.isFinite(epochSeconds)) {
    return '—';
  }
  return dateTimeFormatter.format(new Date(epochSeconds * 1000));
}

export function formatIsoUtc(epochSeconds: number | null | undefined): string {
  if (epochSeconds === null || epochSeconds === undefined || !Number.isFinite(epochSeconds)) {
    return '';
  }
  return new Date(epochSeconds * 1000).toISOString();
}

export function formatRemainingDuration(targetEpochSeconds: number, nowEpochSeconds: number): string {
  const diff = Math.max(0, Math.floor(targetEpochSeconds - nowEpochSeconds));
  const mins = Math.floor(diff / 60);
  const secs = diff % 60;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export function dateTimeLocalToEpoch(value: string): number | undefined {
  if (!value) return undefined;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return undefined;
  return Math.floor(ms / 1000);
}

export function getInitials(name: string | null | undefined, email: string): string {
  const source = name?.trim() || email.split('@')[0] || '?';
  const parts = source.split(/[\s._-]+/).filter(Boolean);
  const first = parts[0]?.[0] ?? '?';
  const second = parts[1]?.[0] ?? '';
  return (first + second).toUpperCase().slice(0, 2);
}

export function friendlyAuthError(rawCode: string): string {
  const code = rawCode.slice(0, 64).replace(/[^A-Za-z0-9_.-]/g, '');
  switch (code) {
    case 'access_denied':
    case 'oauth_denied':
      return 'Google sign-in was cancelled. Try again when you are ready.';
    case 'reauth_stale':
      return 'Your Google re-authentication was not recent enough. Please complete sign-in again.';
    case 'missing_code':
      return 'Google did not return an authorization code. Please try signing in again.';
    case 'invalid_token':
      return 'The authentication token from Google could not be verified. Please try signing in again.';
    case 'server_misconfigured':
      return 'Authentication is temporarily misconfigured on the server. Please contact an administrator.';
    case 'user_upsert_failed':
      return 'Your account record could not be updated after sign-in. Please try again.';
    case 'invalid_state':
    case 'expired_state':
      return 'Your sign-in session expired or could not be verified. Please try signing in again.';
    case 'email_not_verified':
      return 'Your Google account email address is not verified.';
    case 'domain_not_allowed':
    case 'forbidden_domain':
      return 'Your email domain is not allowed to access this console.';
    case 'oauth_failed':
    case 'token_exchange_failed':
      return 'Could not complete authentication with Google. Please try again.';
    case 'session_error':
      return 'A session could not be created. Please try signing in again.';
    default:
      return code
        ? `Sign-in could not be completed (code: ${code}). Please try again.`
        : 'Sign-in could not be completed. Please try again.';
  }
}

export function shortenMiddle(value: string, head = 8, tail = 6): string {
  if (value.length <= head + tail + 3) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

/**
 * Strict fixed-target URI that invokes the local Companion App to install the pinned
 * Manager Chrome Extension. Never append query parameters or dynamic strings.
 */
export const MANAGER_EXTENSION_LAUNCH_URI = 'extmanager://install-manager' as const;

const DEFAULT_MANAGER_EXTENSION_ID = 'afodnennijlgmgbbjfmcbhhgcpcdjmlk';
const DEFAULT_MANAGER_EXTENSION_VERSION = '0.1.0';
const DEFAULT_MANAGER_EXTENSION_UPDATE_URL =
  'https://github.com/danprav04/ext-manager/releases/latest/download/update.xml';
const DEFAULT_MANAGER_EXTENSION_ZIP_URL =
  'https://github.com/danprav04/ext-manager/releases/latest/download/extmanager-extension-0.1.0.zip';
const DEFAULT_MANAGER_EXTENSION_RELEASES_URL =
  'https://github.com/danprav04/ext-manager/releases/latest';
const DEFAULT_COMPANION_RELEASES_URL =
  'https://github.com/danprav04/ext-manager/releases/latest';
const DEFAULT_SIGNING_PUBKEY =
  'k20261223:1jS56j1O07Fd7JUxXbBWnrt75o2uSRnUHBr+9KrlccI=';

const SIGNING_PUBKEY_RE = /^[A-Za-z0-9_.-]+:[A-Za-z0-9+/=_-]+$/;
const SAFE_VERSION_RE = /^[0-9A-Za-z._-]+$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;

export interface ManagerExtensionConfig {
  extensionId: string;
  version: string;
  updateXmlUrl: string;
  zipUrl: string;
  releasesUrl: string;
  companionReleasesUrl: string;
  signingPubkey: string;
}

export function getManagerExtensionConfig(overrideId?: string | null): ManagerExtensionConfig {
  const env = import.meta.env;
  const trimmedOverride = overrideId?.trim();
  const envId = env.VITE_MANAGER_EXTENSION_ID?.trim();
  const extensionId =
    trimmedOverride && isValidExtensionId(trimmedOverride)
      ? trimmedOverride
      : envId && isValidExtensionId(envId)
        ? envId
        : DEFAULT_MANAGER_EXTENSION_ID;

  const envVersion = env.VITE_MANAGER_EXTENSION_VERSION?.trim();
  const version =
    envVersion &&
    envVersion !== '.' &&
    envVersion !== '..' &&
    envVersion.length <= 64 &&
    SAFE_VERSION_RE.test(envVersion)
      ? envVersion
      : DEFAULT_MANAGER_EXTENSION_VERSION;

  const envPubkey = env.VITE_SIGNING_PUBKEY?.trim();
  const signingPubkey =
    envPubkey && envPubkey.length <= 256 && SIGNING_PUBKEY_RE.test(envPubkey)
      ? envPubkey
      : DEFAULT_SIGNING_PUBKEY;

  return {
    extensionId,
    version,
    updateXmlUrl:
      safeHttpsUrl(env.VITE_MANAGER_EXTENSION_UPDATE_URL) ||
      DEFAULT_MANAGER_EXTENSION_UPDATE_URL,
    zipUrl:
      safeHttpsUrl(env.VITE_MANAGER_EXTENSION_ZIP_URL) ||
      DEFAULT_MANAGER_EXTENSION_ZIP_URL,
    releasesUrl:
      safeHttpsUrl(env.VITE_MANAGER_EXTENSION_RELEASES_URL) ||
      DEFAULT_MANAGER_EXTENSION_RELEASES_URL,
    companionReleasesUrl:
      safeHttpsUrl(env.VITE_COMPANION_RELEASES_URL) ||
      DEFAULT_COMPANION_RELEASES_URL,
    signingPubkey,
  };
}

function normalizeOriginOrUrl(raw: string): string | null {
  const safe = safeHttpsUrl(raw);
  if (!safe || CONTROL_CHAR_RE.test(safe)) return null;
  try {
    const parsed = new URL(safe);
    if (parsed.pathname === '/' && !parsed.search && !parsed.hash) {
      return parsed.origin;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function quotePosixSingle(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function quotePowerShellSingle(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

export interface CompanionInstallCommandOptions {
  extensionId: string;
  updateXmlUrl: string;
  signingPubkey: string;
  apiBaseUrl: string;
  companionVersion?: string | null;
}

export function buildCompanionInstallCommand(
  platform: Platform,
  opts: CompanionInstallCommandOptions,
): string | null {
  const extensionId = opts.extensionId.trim();
  if (!isValidExtensionId(extensionId)) return null;

  const updateXmlUrl = safeHttpsUrl(opts.updateXmlUrl);
  if (!updateXmlUrl || CONTROL_CHAR_RE.test(updateXmlUrl)) return null;

  const signingPubkey = opts.signingPubkey.trim();
  if (signingPubkey.length > 256 || !SIGNING_PUBKEY_RE.test(signingPubkey)) return null;

  const apiBaseUrl = normalizeOriginOrUrl(opts.apiBaseUrl);
  if (!apiBaseUrl) return null;

  let versionHeader = '';
  if (
    opts.companionVersion !== undefined &&
    opts.companionVersion !== null &&
    opts.companionVersion !== ''
  ) {
    const ver = opts.companionVersion.trim();
    if (ver === '.' || ver === '..' || ver.length > 64 || !SAFE_VERSION_RE.test(ver)) {
      return null;
    }
    versionHeader = `# Companion v${ver}\n`;
  }

  if (isPlatformWindows(platform)) {
    return (
      `${versionHeader}.\\install_windows.ps1 ` +
      `-ExtensionId ${quotePowerShellSingle(extensionId)} ` +
      `-ManagerUpdateUrl ${quotePowerShellSingle(updateXmlUrl)} ` +
      `-SigningPubkey ${quotePowerShellSingle(signingPubkey)} ` +
      `-ApiBaseUrl ${quotePowerShellSingle(apiBaseUrl)}`
    );
  }

  return (
    `${versionHeader}./install_linux.sh ` +
    `--extension-id ${quotePosixSingle(extensionId)} ` +
    `--manager-update-url ${quotePosixSingle(updateXmlUrl)} ` +
    `--signing-pubkey ${quotePosixSingle(signingPubkey)} ` +
    `--api-base-url ${quotePosixSingle(apiBaseUrl)}`
  );
}

export function buildCompanionSelfInstallCommand(platform: Platform): string {
  if (isPlatformWindows(platform)) {
    return '& "$env:ProgramFiles\\ExtManager\\ext_manager_host.bat" --install-manager';
  }
  return '/opt/extmanager/ext_manager_host.sh --install-manager';
}

export interface CompanionInstallerLink {
  label: string;
  filename: string;
  url: string;
  note: string;
  primary: boolean;
}

/**
 * Derive predictable single-file installer download URLs from the GitHub Releases base URL
 * (keeps `companion_releases` rows pointing at `.zip`/`.tar.gz` for in-app self-updates).
 */
export function getCompanionInstallerLinks(
  platform: Platform,
  version: string | null | undefined,
  archiveUrl?: string | null,
  fallbackReleasesUrl = DEFAULT_COMPANION_RELEASES_URL,
): CompanionInstallerLink[] {
  const cleanVer = version?.trim() ?? '';
  if (!cleanVer || cleanVer === '.' || cleanVer === '..' || !SAFE_VERSION_RE.test(cleanVer)) {
    return [];
  }

  let baseDownloadUrl: string | null = null;
  const safeArchive = safeHttpsUrl(archiveUrl);
  if (safeArchive) {
    try {
      const parsed = new URL(safeArchive);
      const marker = '/releases/download/';
      const idx = parsed.pathname.indexOf(marker);
      if (parsed.hostname === 'github.com' && idx !== -1) {
        const after = parsed.pathname.slice(idx + marker.length);
        const tag = after.split('/')[0];
        if (tag) {
          baseDownloadUrl = `${parsed.origin}${parsed.pathname.slice(0, idx + marker.length)}${tag}`;
        }
      }
    } catch {
      baseDownloadUrl = null;
    }
  }

  if (!baseDownloadUrl) {
    const safeReleases = safeHttpsUrl(fallbackReleasesUrl);
    if (safeReleases) {
      const trimmed = safeReleases.replace(/\/+$/, '');
      if (trimmed.endsWith('/releases/latest')) {
        baseDownloadUrl = `${trimmed}/download`;
      }
    }
  }

  if (!baseDownloadUrl) return [];

  if (isPlatformWindows(platform)) {
    const filename = `ExtManager-Companion-Setup-${cleanVer}-${platform}.exe`;
    const url = safeHttpsUrl(`${baseDownloadUrl}/${filename}`);
    if (!url) return [];
    return [
      {
        label: 'Download Installer (.exe)',
        filename,
        url,
        note: 'One-file setup wizard — Python is bundled inside. Just double-click to install.',
        primary: true,
      },
    ];
  }

  const debArch = platform === 'linux-arm64' ? 'arm64' : 'amd64';
  const debFile = `extmanager-companion_${cleanVer}_${debArch}.deb`;
  const runFile = `ExtManager-Companion-Setup-${cleanVer}-${platform}.run`;
  const links: CompanionInstallerLink[] = [];
  const debUrl = safeHttpsUrl(`${baseDownloadUrl}/${debFile}`);
  if (debUrl) {
    links.push({
      label: 'Ubuntu / Debian (.deb)',
      filename: debFile,
      url: debUrl,
      note: 'Double-click to install in Software Center — no terminal needed.',
      primary: true,
    });
  }
  const runUrl = safeHttpsUrl(`${baseDownloadUrl}/${runFile}`);
  if (runUrl) {
    links.push({
      label: 'Other Linux (.run)',
      filename: runFile,
      url: runUrl,
      note: 'Self-extracting single file for Fedora, Arch, and other distros.',
      primary: false,
    });
  }
  return links;
}
