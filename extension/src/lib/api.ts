import type {
  ApiErrorCode,
  AuthTokenResponse,
  CompanionRelease,
  MeResponse,
  Platform,
  SignedTicketEnvelope,
  TicketOp,
  ToolTokenResponse,
  UserCatalogItem,
} from '@extmanager/shared';
import {
  isValidAuthTokenResponse,
  isValidLatestCompanionResponse,
  isValidMeResponse,
  isValidSignedTicketEnvelope,
  isValidToolTokenResponse,
  isValidUserCatalogList,
} from './auth';

export type ApiResult<T> =
  | { ok: true; data: T }
  | {
      ok: false;
      status: number;
      code: ApiErrorCode | 'NETWORK_ERROR' | 'INVALID_RESPONSE';
      message: string;
    };

const REQUEST_TIMEOUT_MS = 15_000;

interface ApiRequestOptions {
  apiBaseUrl: string;
  token: string;
  onUnauthorized?: () => Promise<void> | void;
  fetchFn?: typeof fetch;
}

function parseErrorEnvelope(body: unknown, status: number): { code: ApiErrorCode; message: string } {
  if (typeof body === 'object' && body !== null && 'error' in body) {
    const err = (body as { error?: unknown }).error;
    if (typeof err === 'object' && err !== null) {
      const code = (err as { code?: unknown }).code;
      const message = (err as { message?: unknown }).message;
      if (typeof code === 'string' && typeof message === 'string' && message.trim()) {
        return { code: code as ApiErrorCode, message: message.slice(0, 240) };
      }
    }
  }
  if (status === 401) {
    return { code: 'UNAUTHENTICATED', message: 'Your session expired. Please sign in again.' };
  }
  if (status === 403) {
    return { code: 'FORBIDDEN', message: 'You do not have permission to access this resource.' };
  }
  return { code: 'INTERNAL', message: `Request failed (HTTP ${status}).` };
}

function normalizeApiBase(apiBaseUrl: string): string {
  return apiBaseUrl.trim().replace(/\/+$/, '');
}

async function readJsonSafe(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

export async function exchangeAuthCode(
  apiBaseUrl: string,
  code: string,
  codeVerifier: string,
  fetchFn: typeof fetch = globalThis.fetch,
): Promise<ApiResult<AuthTokenResponse>> {
  const base = normalizeApiBase(apiBaseUrl);
  let response: Response;
  try {
    response = await fetchFn(`${base}/auth/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ code, code_verifier: codeVerifier }),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      cache: 'no-store',
    });
  } catch {
    return {
      ok: false,
      status: 0,
      code: 'NETWORK_ERROR',
      message: 'Could not reach the server. Check your connection and try again.',
    };
  }

  const body = await readJsonSafe(response);
  if (!response.ok) {
    return { ok: false, status: response.status, ...parseErrorEnvelope(body, response.status) };
  }

  if (!isValidAuthTokenResponse(body)) {
    return {
      ok: false,
      status: response.status,
      code: 'INVALID_RESPONSE',
      message: 'Server returned an unexpected sign-in response.',
    };
  }
  return { ok: true, data: body };
}

async function authenticatedRequest<T>(
  method: 'GET' | 'POST',
  path: string,
  validate: (raw: unknown) => raw is T,
  opts: ApiRequestOptions,
  payload?: unknown,
): Promise<ApiResult<T>> {
  const fetchFn = opts.fetchFn ?? globalThis.fetch;
  const base = normalizeApiBase(opts.apiBaseUrl);
  const headers: Record<string, string> = {
    Authorization: `Bearer ${opts.token}`,
    Accept: 'application/json',
  };
  const init: RequestInit = {
    method,
    headers,
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    cache: 'no-store',
  };
  if (payload !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(payload);
  }

  let response: Response;
  try {
    response = await fetchFn(`${base}${path}`, init);
  } catch {
    return {
      ok: false,
      status: 0,
      code: 'NETWORK_ERROR',
      message: 'Could not reach the server. Check your connection and try again.',
    };
  }

  if (response.status === 401) {
    if (opts.onUnauthorized) await opts.onUnauthorized();
    return {
      ok: false,
      status: 401,
      code: 'UNAUTHENTICATED',
      message: 'Your session expired. Please sign in again.',
    };
  }

  const body = await readJsonSafe(response);
  if (!response.ok) {
    return { ok: false, status: response.status, ...parseErrorEnvelope(body, response.status) };
  }

  if (!validate(body)) {
    return {
      ok: false,
      status: response.status,
      code: 'INVALID_RESPONSE',
      message: 'Server returned an unexpected response format.',
    };
  }
  return { ok: true, data: body };
}

export function fetchMe(opts: ApiRequestOptions): Promise<ApiResult<MeResponse>> {
  return authenticatedRequest('GET', '/api/me', isValidMeResponse, opts);
}

export function fetchCatalogItems(opts: ApiRequestOptions): Promise<ApiResult<UserCatalogItem[]>> {
  return authenticatedRequest('GET', '/api/items', isValidUserCatalogList, opts);
}

export function requestInstallTicket(
  itemId: string,
  platform: Platform,
  op: TicketOp,
  opts: ApiRequestOptions,
): Promise<ApiResult<SignedTicketEnvelope>> {
  return authenticatedRequest(
    'POST',
    `/api/items/${encodeURIComponent(itemId)}/install-ticket`,
    isValidSignedTicketEnvelope,
    opts,
    { platform, op },
  );
}

export function requestToolToken(
  itemId: string,
  opts: ApiRequestOptions,
): Promise<ApiResult<ToolTokenResponse>> {
  return authenticatedRequest(
    'POST',
    `/api/items/${encodeURIComponent(itemId)}/tool-token`,
    isValidToolTokenResponse,
    opts,
    {},
  );
}

export function fetchLatestCompanionRelease(
  platform: Platform,
  opts: ApiRequestOptions,
): Promise<ApiResult<{ release: CompanionRelease | null }>> {
  return authenticatedRequest(
    'GET',
    `/api/companion/latest?platform=${encodeURIComponent(platform)}`,
    isValidLatestCompanionResponse,
    opts,
  );
}

export function requestCompanionUpdateTicket(
  platform: Platform,
  opts: ApiRequestOptions,
): Promise<ApiResult<SignedTicketEnvelope>> {
  return authenticatedRequest(
    'POST',
    '/api/companion/update-ticket',
    isValidSignedTicketEnvelope,
    opts,
    { platform },
  );
}

/**
 * Best-effort server-side session revocation. Never throws; caller must still
 * clear local auth storage unconditionally.
 */
export async function postLogout(
  apiBaseUrl: string,
  token: string,
  fetchFn: typeof fetch = globalThis.fetch,
): Promise<void> {
  const base = normalizeApiBase(apiBaseUrl);
  try {
    await fetchFn(`${base}/auth/logout`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
      },
      signal: AbortSignal.timeout(8_000),
      cache: 'no-store',
    });
  } catch {
    // Ignore network failures on logout; local session will still be cleared.
  }
}
