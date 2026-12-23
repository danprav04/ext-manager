import type { ApiError, ApiErrorCode } from '@extmanager/shared';
import type { Context } from 'hono';
import { HTTPException } from 'hono/http-exception';
import type { ContentfulStatusCode } from 'hono/utils/http-status';
import type { AppEnv } from '../env';

export class AppError extends Error {
  readonly status: ContentfulStatusCode;
  readonly code: ApiErrorCode;

  constructor(status: ContentfulStatusCode, code: ApiErrorCode, message: string) {
    super(message);
    this.name = 'AppError';
    this.status = status;
    this.code = code;
  }
}

export function apiError(
  c: Context<AppEnv>,
  status: ContentfulStatusCode,
  code: ApiErrorCode,
  message: string,
): Response {
  const body: ApiError = { error: { code, message } };
  return c.json(body, status);
}

export function isUniqueConstraintError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return message.includes('UNIQUE constraint failed') || message.includes('SQLITE_CONSTRAINT_UNIQUE');
}

function statusToErrorCode(status: number): ApiErrorCode {
  switch (status) {
    case 400:
      return 'BAD_REQUEST';
    case 401:
      return 'UNAUTHENTICATED';
    case 403:
      return 'FORBIDDEN';
    case 404:
      return 'NOT_FOUND';
    case 409:
      return 'CONFLICT';
    case 413:
      return 'PAYLOAD_TOO_LARGE';
    case 429:
      return 'RATE_LIMITED';
    case 502:
      return 'UPSTREAM_ERROR';
    default:
      return status >= 500 ? 'INTERNAL' : 'BAD_REQUEST';
  }
}

export function handleAppError(err: Error, c: Context<AppEnv>): Response {
  if (err instanceof AppError) {
    return apiError(c, err.status, err.code, err.message);
  }

  if (err instanceof HTTPException) {
    const status = err.status as ContentfulStatusCode;
    const code = statusToErrorCode(status);
    const message =
      status === 413
        ? 'Request body exceeds maximum allowed size (64 KB)'
        : status >= 500
          ? 'Internal server error'
          : err.message || 'Request failed';
    return apiError(c, status, code, message);
  }

  // Log structured diagnostic info without stack traces or sensitive values in responses.
  console.error(
    JSON.stringify({
      event: 'unhandled_error',
      request_id: c.get('requestId') ?? null,
      method: c.req.method,
      path: c.req.path,
      error_name: err.name,
      error_message: err.message,
    }),
  );

  return apiError(c, 500, 'INTERNAL', 'Internal server error');
}
