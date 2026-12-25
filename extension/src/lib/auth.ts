import {
  APPROVAL_STATUSES,
  ARCHIVE_FORMATS,
  INSTALLER_KINDS,
  INSTALL_STRATEGIES,
  ITEM_TYPES,
  PACKAGE_MANAGER_KINDS,
  PLATFORMS,
  isValidAnyItemId,
  isValidItemId,
  isValidSha256,
  type ApprovalStatus,
  type AuthTokenResponse,
  type CatalogItemType,
  type CompanionRelease,
  type ItemArtifact,
  type MeResponse,
  type Role,
  type SignedTicketEnvelope,
  type ToolTokenResponse,
  type User,
  type UserCatalogItem,
} from '@extmanager/shared';

export const AUTH_STORAGE_KEY = 'em_auth' as const;
export const CATALOG_CACHE_STORAGE_KEY = 'em_catalog_cache' as const;
export const ACTIVE_OP_STORAGE_KEY = 'em_active_op' as const;

export interface StoredAuth {
  token: string;
  expires_at: number; // unix epoch seconds
  user: User;
}

export interface CachedCatalogEntry {
  id: string;
  type: CatalogItemType;
  name: string;
  version: string;
  update_xml_url: string | null;
}

export type ParsedRedirectResult =
  | { ok: true; code: string }
  | { ok: false; kind: 'oauth_error'; error: string; errorDescription?: string }
  | { ok: false; kind: 'invalid_redirect'; message: string };

const MAX_AUTH_CODE_LEN = 512;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export function isSessionExpired(expiresAtSeconds: number, nowMs: number = Date.now()): boolean {
  if (!Number.isFinite(expiresAtSeconds) || expiresAtSeconds <= 0) return true;
  const nowSeconds = Math.floor(nowMs / 1000);
  // 5-second safety skew to avoid sending tokens right at expiry edge.
  return expiresAtSeconds <= nowSeconds + 5;
}

/**
 * Parses and strictly validates the final redirect URL returned by
 * chrome.identity.launchWebAuthFlow against expectedRedirectUrl
 * (typically chrome.identity.getRedirectURL('cb') = https://<id>.chromiumapp.org/cb).
 */
export function parseAuthRedirectUrl(
  responseUrl: string | undefined,
  expectedRedirectUrl: string,
): ParsedRedirectResult {
  if (typeof responseUrl !== 'string' || !responseUrl.trim()) {
    return {
      ok: false,
      kind: 'invalid_redirect',
      message: 'Sign-in did not return a redirect URL.',
    };
  }

  let expected: URL;
  try {
    expected = new URL(expectedRedirectUrl);
  } catch {
    return { ok: false, kind: 'invalid_redirect', message: 'Invalid expected redirect URL.' };
  }

  if (
    expected.protocol !== 'https:' ||
    !expected.hostname.toLowerCase().endsWith('.chromiumapp.org') ||
    expected.username ||
    expected.password ||
    expected.search ||
    expected.hash
  ) {
    return {
      ok: false,
      kind: 'invalid_redirect',
      message: 'Unexpected extension redirect URL configuration.',
    };
  }

  let actual: URL;
  try {
    actual = new URL(responseUrl);
  } catch {
    return { ok: false, kind: 'invalid_redirect', message: 'Received malformed redirect URL.' };
  }

  if (actual.protocol !== 'https:') {
    return { ok: false, kind: 'invalid_redirect', message: 'Redirect URL must use HTTPS.' };
  }
  if (actual.username || actual.password) {
    return {
      ok: false,
      kind: 'invalid_redirect',
      message: 'Redirect URL must not contain credentials.',
    };
  }
  if (actual.origin.toLowerCase() !== expected.origin.toLowerCase()) {
    return { ok: false, kind: 'invalid_redirect', message: 'Redirect URL origin mismatch.' };
  }
  if (actual.pathname !== expected.pathname) {
    return { ok: false, kind: 'invalid_redirect', message: 'Redirect URL path mismatch.' };
  }
  if (actual.hash) {
    return {
      ok: false,
      kind: 'invalid_redirect',
      message: 'Unexpected fragment in redirect URL.',
    };
  }
  const expectedBase = `${expected.origin}${expected.pathname}`;
  const actualBase = `${actual.origin}${actual.pathname}`;
  if (!actualBase.startsWith(expectedBase) || actualBase !== expectedBase) {
    return { ok: false, kind: 'invalid_redirect', message: 'Redirect URL mismatch.' };
  }

  const code = actual.searchParams.get('code');
  const error = actual.searchParams.get('error');
  const errorDescription = actual.searchParams.get('error_description') ?? undefined;

  if (code !== null && error !== null) {
    return {
      ok: false,
      kind: 'invalid_redirect',
      message: 'Redirect URL contained both code and error parameters.',
    };
  }

  if (error !== null) {
    const cleanError = error.trim();
    if (!cleanError) {
      return {
        ok: false,
        kind: 'invalid_redirect',
        message: 'Redirect URL contained an empty error.',
      };
    }
    return {
      ok: false,
      kind: 'oauth_error',
      error: cleanError,
      ...(errorDescription ? { errorDescription: errorDescription.slice(0, 200) } : {}),
    };
  }

  if (code === null) {
    return {
      ok: false,
      kind: 'invalid_redirect',
      message: 'Redirect URL did not contain an authorization code or error.',
    };
  }

  if (code.length === 0 || code.length > MAX_AUTH_CODE_LEN || /\s/.test(code)) {
    return {
      ok: false,
      kind: 'invalid_redirect',
      message: 'Authorization code in redirect URL is invalid.',
    };
  }

  return { ok: true, code };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidRole(value: unknown): value is Role {
  return value === 'admin' || value === 'user';
}

function isOneOf<T extends string>(list: readonly T[], value: unknown): value is T {
  return typeof value === 'string' && list.includes(value as T);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string';
}

function isNullableNumber(value: unknown): value is number | null {
  return value === null || (typeof value === 'number' && Number.isFinite(value));
}

function isValidApprovalStatus(value: unknown): value is ApprovalStatus {
  return isOneOf(APPROVAL_STATUSES, value);
}

export function isValidUser(raw: unknown): raw is User {
  if (!isRecord(raw)) return false;
  return (
    typeof raw.id === 'string' &&
    raw.id.length > 0 &&
    typeof raw.email === 'string' &&
    raw.email.length > 0 &&
    isNullableString(raw.name) &&
    isNullableString(raw.avatar_url) &&
    isValidRole(raw.role) &&
    (raw.approval_status === undefined || isValidApprovalStatus(raw.approval_status)) &&
    (raw.approved_by === undefined || isNullableString(raw.approved_by)) &&
    (raw.approved_at === undefined || isNullableNumber(raw.approved_at)) &&
    typeof raw.created_at === 'number' &&
    Number.isFinite(raw.created_at) &&
    isNullableNumber(raw.last_login_at)
  );
}

export function isValidAuthTokenResponse(raw: unknown): raw is AuthTokenResponse {
  if (!isRecord(raw)) return false;
  return (
    typeof raw.token === 'string' &&
    raw.token.length >= 16 &&
    raw.token_type === 'Bearer' &&
    typeof raw.expires_at === 'number' &&
    Number.isFinite(raw.expires_at) &&
    raw.expires_at > 0 &&
    isValidUser(raw.user)
  );
}

export function isValidStoredAuth(raw: unknown): raw is StoredAuth {
  if (!isRecord(raw)) return false;
  return (
    typeof raw.token === 'string' &&
    raw.token.length >= 16 &&
    typeof raw.expires_at === 'number' &&
    Number.isFinite(raw.expires_at) &&
    raw.expires_at > 0 &&
    isValidUser(raw.user)
  );
}

export function isValidMeResponse(raw: unknown): raw is MeResponse {
  if (!isRecord(raw)) return false;
  if (!isValidUser(raw.user) || !isRecord(raw.session) || !isRecord(raw.config)) return false;
  return (
    typeof raw.session.id === 'string' &&
    raw.session.id.length > 0 &&
    (raw.session.client === 'extension' || raw.session.client === 'web') &&
    typeof raw.session.expires_at === 'number' &&
    Number.isFinite(raw.session.expires_at) &&
    typeof raw.session.auth_time === 'number' &&
    Number.isFinite(raw.session.auth_time) &&
    typeof raw.session.reauth_valid_until === 'number' &&
    Number.isFinite(raw.session.reauth_valid_until) &&
    isNullableString(raw.config.r2_public_host) &&
    Array.isArray(raw.config.allowed_github_owners) &&
    raw.config.allowed_github_owners.every((o) => typeof o === 'string')
  );
}

export function isValidItemArtifact(raw: unknown): raw is ItemArtifact {
  if (!isRecord(raw)) return false;
  return (
    typeof raw.id === 'string' &&
    raw.id.length > 0 &&
    isValidAnyItemId(raw.item_id) &&
    isOneOf(PLATFORMS, raw.platform) &&
    isOneOf(INSTALL_STRATEGIES, raw.strategy) &&
    typeof raw.version === 'string' &&
    raw.version.length > 0 &&
    isNullableString(raw.url) &&
    isNullableString(raw.sha256) &&
    isNullableNumber(raw.size_bytes) &&
    isNullableString(raw.filename) &&
    (raw.archive_format === null || isOneOf(ARCHIVE_FORMATS, raw.archive_format)) &&
    isNullableString(raw.entrypoint) &&
    Array.isArray(raw.launch_args) &&
    raw.launch_args.every((a) => typeof a === 'string') &&
    (raw.installer_kind === null || isOneOf(INSTALLER_KINDS, raw.installer_kind)) &&
    isNullableString(raw.deb_package) &&
    (raw.pm_kind === null || isOneOf(PACKAGE_MANAGER_KINDS, raw.pm_kind)) &&
    isNullableString(raw.pm_package_id) &&
    isNullableString(raw.pm_version) &&
    typeof raw.create_shortcut === 'boolean' &&
    isNullableString(raw.cli_shim_name) &&
    typeof raw.updated_by === 'string' &&
    typeof raw.updated_at === 'number' &&
    Number.isFinite(raw.updated_at)
  );
}

export function isValidUserCatalogItem(raw: unknown): raw is UserCatalogItem {
  if (!isRecord(raw)) return false;
  if (!isOneOf(ITEM_TYPES, raw.type)) return false;
  if (!isValidItemId(raw.id, raw.type)) return false;
  return (
    typeof raw.name === 'string' &&
    typeof raw.description === 'string' &&
    typeof raw.version === 'string' &&
    isNullableString(raw.icon_url) &&
    isNullableString(raw.homepage_url) &&
    isNullableString(raw.update_xml_url) &&
    typeof raw.allow_downgrade === 'boolean' &&
    Array.isArray(raw.artifacts) &&
    raw.artifacts.every(isValidItemArtifact) &&
    (raw.access === 'team' || raw.access === 'granted' || raw.access === 'admin') &&
    typeof raw.has_tool_secrets === 'boolean'
  );
}

export function isValidUserCatalogList(raw: unknown): raw is UserCatalogItem[] {
  return Array.isArray(raw) && raw.every(isValidUserCatalogItem);
}

export function isValidSignedTicketEnvelope(raw: unknown): raw is SignedTicketEnvelope {
  if (!isRecord(raw)) return false;
  return (
    typeof raw.payload_b64 === 'string' &&
    raw.payload_b64.length > 0 &&
    B64URL_RE.test(raw.payload_b64) &&
    typeof raw.sig_b64 === 'string' &&
    raw.sig_b64.length > 0 &&
    B64URL_RE.test(raw.sig_b64) &&
    typeof raw.kid === 'string' &&
    raw.kid.length > 0 &&
    raw.kid.length <= 128
  );
}

export function isValidToolTokenResponse(raw: unknown): raw is ToolTokenResponse {
  if (!isRecord(raw)) return false;
  return (
    typeof raw.token === 'string' &&
    raw.token.length >= 16 &&
    raw.token_type === 'Bearer' &&
    isValidAnyItemId(raw.item_id) &&
    typeof raw.expires_at === 'number' &&
    Number.isFinite(raw.expires_at)
  );
}

export function isValidCompanionRelease(raw: unknown): raw is CompanionRelease {
  if (!isRecord(raw)) return false;
  return (
    isOneOf(PLATFORMS, raw.platform) &&
    typeof raw.version === 'string' &&
    raw.version.length > 0 &&
    typeof raw.url === 'string' &&
    raw.url.length > 0 &&
    isValidSha256(raw.sha256) &&
    isNullableNumber(raw.size_bytes) &&
    typeof raw.release_notes === 'string' &&
    typeof raw.updated_by === 'string' &&
    typeof raw.updated_at === 'number' &&
    Number.isFinite(raw.updated_at)
  );
}

export function isValidLatestCompanionResponse(
  raw: unknown,
): raw is { release: CompanionRelease | null } {
  if (!isRecord(raw)) return false;
  return raw.release === null || isValidCompanionRelease(raw.release);
}

export function isValidCachedCatalogList(raw: unknown): raw is CachedCatalogEntry[] {
  if (!Array.isArray(raw)) return false;
  return raw.every(
    (entry) =>
      isRecord(entry) &&
      isOneOf(ITEM_TYPES, entry.type) &&
      isValidItemId(entry.id, entry.type) &&
      typeof entry.name === 'string' &&
      typeof entry.version === 'string' &&
      isNullableString(entry.update_xml_url),
  );
}
