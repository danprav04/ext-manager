import {
  normalizeEmail,
  type AccessChangeRequest,
  type AccessChangeResponse,
  type AccessGrant,
  type ApiError,
  type ApiErrorCode,
  type ApprovalChangeRequest,
  type ApprovalStatus,
  type AuditLogPage,
  type AuditLogQuery,
  type CatalogItem,
  type CatalogItemInput,
  type CatalogItemUpdate,
  type ChromePolicyConfigUpdate,
  type ChromePolicyOrgUnitsResponse,
  type ChromePolicyStatus,
  type ChromePolicySyncResult,
  type CompanionRelease,
  type CompanionReleaseInput,
  type ComputeSha256Request,
  type ComputeSha256Response,
  type ExtensionManualPackage,
  type GitHubImportRequest,
  type GitHubImportResult,
  type ItemArtifact,
  type ItemArtifactInput,
  type MeResponse,
  type Platform,
  type Role,
  type RoleChangeRequest,
  type SecretCreate,
  type SecretMetadata,
  type SecretRevealResponse,
  type SecretScope,
  type SecretUpdate,
  type SessionSummary,
  type User,
  type UserCatalogItem,
  type UserSummary,
} from '@extmanager/shared';

export type ClientErrorCode = ApiErrorCode | 'NETWORK_ERROR' | 'INVALID_RESPONSE';

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: ClientErrorCode;

  constructor(status: number, code: ClientErrorCode, message: string) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

let onUnauthorized: (() => void) | null = null;
let onReauthRequired: ((message: string) => void) | null = null;
let onAccountPending: (() => void) | null = null;

/**
 * Registers a global callback fired whenever an API request returns 401.
 */
export function setUnauthorizedHandler(handler: (() => void) | null): void {
  onUnauthorized = handler;
}

/**
 * Registers a global callback fired whenever an API request returns 403 REAUTH_REQUIRED.
 */
export function setReauthRequiredHandler(handler: ((message: string) => void) | null): void {
  onReauthRequired = handler;
}

/**
 * Registers a global callback fired whenever an API request returns 403 ACCOUNT_PENDING.
 */
export function setAccountPendingHandler(handler: (() => void) | null): void {
  onAccountPending = handler;
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  cache?: RequestCache;
  signal?: AbortSignal;
  suppressUnauthorized?: boolean;
  suppressReauth?: boolean;
  suppressAccountPending?: boolean;
}

function isApiErrorShape(value: unknown): value is ApiError {
  if (!value || typeof value !== 'object') return false;
  const err = (value as { error?: unknown }).error;
  if (!err || typeof err !== 'object') return false;
  const code = (err as { code?: unknown }).code;
  const message = (err as { message?: unknown }).message;
  return typeof code === 'string' && typeof message === 'string';
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? 'GET';
  const headers = new Headers();
  headers.set('Accept', 'application/json');

  // Every non-GET request must include X-EM-CSRF and Content-Type: application/json
  // for the backend's cookie-authenticated CSRF check.
  if (method !== 'GET') {
    headers.set('X-EM-CSRF', '1');
    headers.set('Content-Type', 'application/json');
  }

  let res: Response;
  try {
    res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      cache: options.cache,
      signal: options.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    throw new ApiClientError(
      0,
      'NETWORK_ERROR',
      'Unable to reach the server. Check your connection and try again.',
    );
  }

  if (res.status === 401 && !options.suppressUnauthorized) {
    onUnauthorized?.();
  }

  if (!res.ok) {
    let parsed: unknown = null;
    try {
      const text = await res.text();
      if (text) parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
    if (isApiErrorShape(parsed)) {
      if (
        res.status === 403 &&
        parsed.error.code === 'REAUTH_REQUIRED' &&
        !options.suppressReauth
      ) {
        onReauthRequired?.(parsed.error.message);
      }
      if (
        res.status === 403 &&
        parsed.error.code === 'ACCOUNT_PENDING' &&
        !options.suppressAccountPending
      ) {
        onAccountPending?.();
      }
      throw new ApiClientError(res.status, parsed.error.code, parsed.error.message);
    }
    const fallbackMessage =
      res.status === 401
        ? 'Your session has expired. Please sign in again.'
        : res.status === 403
          ? 'You do not have permission to perform this action.'
          : `Request failed with status ${res.status}.`;
    throw new ApiClientError(res.status, 'INTERNAL', fallbackMessage);
  }

  if (res.status === 204) {
    return undefined as T;
  }

  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiClientError(
      res.status,
      'INVALID_RESPONSE',
      'Received an invalid response from the server.',
    );
  }
}

export function formatApiError(err: unknown): string {
  if (err instanceof ApiClientError) {
    if (err.code === 'LAST_ADMIN') {
      return 'Cannot complete this action: at least one admin account must remain (LAST_ADMIN).';
    }
    if (err.code === 'REAUTH_REQUIRED') {
      return 'Recent Google sign-in required for this security-sensitive change (REAUTH_REQUIRED).';
    }
    if (err.code === 'ACCOUNT_PENDING') {
      return 'Your account is waiting for administrator approval.';
    }
    return err.message;
  }
  if (err instanceof Error) return err.message;
  return 'An unexpected error occurred.';
}

export const api = {
  // Auth
  me(options?: { signal?: AbortSignal; suppressUnauthorized?: boolean }): Promise<MeResponse> {
    return apiRequest<MeResponse>('/api/me', {
      cache: 'no-store',
      signal: options?.signal,
      suppressUnauthorized: options?.suppressUnauthorized,
    });
  },

  logout(): Promise<void> {
    return apiRequest<void>('/auth/logout', {
      method: 'POST',
      suppressUnauthorized: true,
    });
  },

  // User Portal Catalog (any signed-in user)
  listUserItems(signal?: AbortSignal): Promise<UserCatalogItem[]> {
    return apiRequest<UserCatalogItem[]>('/api/items', { signal, cache: 'no-store' });
  },

  getExtensionManualPackage(
    itemId: string,
    signal?: AbortSignal,
  ): Promise<ExtensionManualPackage> {
    return apiRequest<ExtensionManualPackage>(
      `/api/items/${encodeURIComponent(itemId)}/manual-package`,
      { signal, cache: 'no-store' },
    );
  },

  getLatestCompanionRelease(
    platform: Platform,
    signal?: AbortSignal,
  ): Promise<{ release: CompanionRelease | null }> {
    const qs = new URLSearchParams({ platform }).toString();
    return apiRequest<{ release: CompanionRelease | null }>(`/api/companion/latest?${qs}`, {
      signal,
      cache: 'no-store',
    });
  },

  // Admin: Unified Catalog Items & Artifacts
  listItems(signal?: AbortSignal): Promise<CatalogItem[]> {
    return apiRequest<CatalogItem[]>('/api/admin/items', { signal, cache: 'no-store' });
  },

  createItem(input: CatalogItemInput): Promise<CatalogItem> {
    return apiRequest<CatalogItem>('/api/admin/items', {
      method: 'POST',
      body: input,
    });
  },

  updateItem(id: string, update: CatalogItemUpdate): Promise<CatalogItem> {
    return apiRequest<CatalogItem>(`/api/admin/items/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: update,
    });
  },

  deleteItem(id: string): Promise<void> {
    return apiRequest<void>(`/api/admin/items/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  upsertArtifact(itemId: string, artifact: ItemArtifactInput): Promise<ItemArtifact> {
    return apiRequest<ItemArtifact>(
      `/api/admin/items/${encodeURIComponent(itemId)}/artifacts/${encodeURIComponent(artifact.platform)}`,
      {
        method: 'PUT',
        body: artifact,
      },
    );
  },

  deleteArtifact(itemId: string, platform: Platform): Promise<void> {
    return apiRequest<void>(
      `/api/admin/items/${encodeURIComponent(itemId)}/artifacts/${encodeURIComponent(platform)}`,
      {
        method: 'DELETE',
      },
    );
  },

  // Admin: Companion Releases
  listCompanionReleases(signal?: AbortSignal): Promise<CompanionRelease[]> {
    return apiRequest<CompanionRelease[]>('/api/admin/companion-releases', {
      signal,
      cache: 'no-store',
    });
  },

  upsertCompanionRelease(
    platform: Platform,
    input: CompanionReleaseInput,
  ): Promise<CompanionRelease> {
    return apiRequest<CompanionRelease>(
      `/api/admin/companion-releases/${encodeURIComponent(platform)}`,
      {
        method: 'PUT',
        body: input,
      },
    );
  },

  deleteCompanionRelease(platform: Platform): Promise<void> {
    return apiRequest<void>(
      `/api/admin/companion-releases/${encodeURIComponent(platform)}`,
      {
        method: 'DELETE',
      },
    );
  },

  // Admin: GitHub Release Auto-Importer
  importGitHubRelease(req: GitHubImportRequest): Promise<GitHubImportResult> {
    return apiRequest<GitHubImportResult>('/api/admin/github/import', {
      method: 'POST',
      body: req,
    });
  },

  computeSha256(req: ComputeSha256Request): Promise<ComputeSha256Response> {
    return apiRequest<ComputeSha256Response>('/api/admin/github/compute-sha256', {
      method: 'POST',
      body: req,
    });
  },

  // Admin: Access Control, Users, & Sessions
  listAccess(
    params?: { email?: string; item_id?: string },
    signal?: AbortSignal,
  ): Promise<AccessGrant[]> {
    const qs = new URLSearchParams();
    if (params?.email) qs.set('email', normalizeEmail(params.email));
    if (params?.item_id) qs.set('item_id', params.item_id);
    const suffix = qs.size > 0 ? `?${qs.toString()}` : '';
    return apiRequest<AccessGrant[]>(`/api/admin/access${suffix}`, {
      signal,
      cache: 'no-store',
    });
  },

  grantAccess(email: string, itemIds: string[]): Promise<AccessChangeResponse> {
    const body: AccessChangeRequest = {
      email: normalizeEmail(email),
      item_ids: itemIds,
    };
    return apiRequest<AccessChangeResponse>('/api/admin/access/grant', {
      method: 'POST',
      body,
    });
  },

  revokeAccess(email: string, itemIds: string[]): Promise<AccessChangeResponse> {
    const body: AccessChangeRequest = {
      email: normalizeEmail(email),
      item_ids: itemIds,
    };
    return apiRequest<AccessChangeResponse>('/api/admin/access/revoke', {
      method: 'POST',
      body,
    });
  },

  listUsers(signal?: AbortSignal): Promise<UserSummary[]> {
    return apiRequest<UserSummary[]>('/api/admin/users', { signal, cache: 'no-store' });
  },

  changeUserRole(email: string, role: Role): Promise<User> {
    const body: RoleChangeRequest = { role };
    return apiRequest<User>(
      `/api/admin/users/${encodeURIComponent(normalizeEmail(email))}/role`,
      {
        method: 'PATCH',
        body,
      },
    );
  },

  setUserApproval(email: string, approvalStatus: ApprovalStatus): Promise<User> {
    const body: ApprovalChangeRequest = { approval_status: approvalStatus };
    return apiRequest<User>(
      `/api/admin/users/${encodeURIComponent(normalizeEmail(email))}/approval`,
      {
        method: 'PATCH',
        body,
      },
    );
  },

  deleteUser(email: string): Promise<void> {
    return apiRequest<void>(`/api/admin/users/${encodeURIComponent(normalizeEmail(email))}`, {
      method: 'DELETE',
    });
  },

  listUserSessions(email: string, signal?: AbortSignal): Promise<SessionSummary[]> {
    return apiRequest<SessionSummary[]>(
      `/api/admin/users/${encodeURIComponent(normalizeEmail(email))}/sessions`,
      {
        signal,
        cache: 'no-store',
      },
    );
  },

  revokeAllUserSessions(email: string): Promise<{ revoked?: number } | void> {
    return apiRequest<{ revoked?: number } | void>(
      `/api/admin/users/${encodeURIComponent(normalizeEmail(email))}/sessions`,
      {
        method: 'DELETE',
      },
    );
  },

  revokeSession(sessionId: string): Promise<void> {
    return apiRequest<void>(`/api/admin/sessions/${encodeURIComponent(sessionId)}`, {
      method: 'DELETE',
    });
  },

  // Admin: Secrets
  listSecrets(scope?: SecretScope, signal?: AbortSignal): Promise<SecretMetadata[]> {
    const qs = scope ? `?${new URLSearchParams({ scope }).toString()}` : '';
    return apiRequest<SecretMetadata[]>(`/api/admin/secrets${qs}`, {
      signal,
      cache: 'no-store',
    });
  },

  createSecret(input: SecretCreate): Promise<SecretMetadata> {
    return apiRequest<SecretMetadata>('/api/admin/secrets', {
      method: 'POST',
      body: input,
    });
  },

  updateSecret(id: string, update: SecretUpdate): Promise<SecretMetadata> {
    return apiRequest<SecretMetadata>(`/api/admin/secrets/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: update,
    });
  },

  revealSecret(id: string, signal?: AbortSignal): Promise<SecretRevealResponse> {
    return apiRequest<SecretRevealResponse>(
      `/api/admin/secrets/${encodeURIComponent(id)}/reveal`,
      {
        method: 'POST',
        cache: 'no-store',
        signal,
      },
    );
  },

  deleteSecret(id: string): Promise<void> {
    return apiRequest<void>(`/api/admin/secrets/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  },

  // Admin: Audit Logs
  listAuditLogs(query: AuditLogQuery = {}, signal?: AbortSignal): Promise<AuditLogPage> {
    const qs = new URLSearchParams();
    if (query.actor) qs.set('actor', query.actor.trim());
    if (query.action) qs.set('action', query.action);
    if (query.target_type) qs.set('target_type', query.target_type);
    if (query.since !== undefined) qs.set('since', String(query.since));
    if (query.until !== undefined) qs.set('until', String(query.until));
    if (query.cursor) qs.set('cursor', query.cursor);
    if (query.limit !== undefined) qs.set('limit', String(query.limit));
    const suffix = qs.size > 0 ? `?${qs.toString()}` : '';
    return apiRequest<AuditLogPage>(`/api/admin/audit-logs${suffix}`, {
      signal,
      cache: 'no-store',
    });
  },

  // Admin: Chrome Enterprise Core (CBCM) Cloud Policy Sync
  getChromePolicyStatus(signal?: AbortSignal): Promise<ChromePolicyStatus> {
    return apiRequest<ChromePolicyStatus>('/api/admin/chrome-policy/status', {
      signal,
      cache: 'no-store',
    });
  },

  updateChromePolicyConfig(update: ChromePolicyConfigUpdate): Promise<ChromePolicyStatus> {
    return apiRequest<ChromePolicyStatus>('/api/admin/chrome-policy/config', {
      method: 'PUT',
      body: update,
    });
  },

  listChromePolicyOrgUnits(signal?: AbortSignal): Promise<ChromePolicyOrgUnitsResponse> {
    return apiRequest<ChromePolicyOrgUnitsResponse>('/api/admin/chrome-policy/orgunits', {
      signal,
      cache: 'no-store',
    });
  },

  syncChromePolicy(): Promise<ChromePolicySyncResult> {
    return apiRequest<ChromePolicySyncResult>('/api/admin/chrome-policy/sync', {
      method: 'POST',
    });
  },

  disconnectChromePolicy(): Promise<ChromePolicyStatus> {
    return apiRequest<ChromePolicyStatus>('/api/admin/chrome-policy/disconnect', {
      method: 'POST',
    });
  },
};
