import type { Context } from 'hono';
import { type AppEnv, CSRF_HEADER_NAME, CSRF_HEADER_VALUE, normalizeOrigin } from '../env';
import { AppError } from '../lib/errors';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * CSRF defense-in-depth for cookie-authenticated state-changing requests:
 * requires exact Origin === ADMIN_WEB_ORIGIN AND header `X-EM-CSRF: 1`.
 */
export function enforceCookieCsrf(c: Context<AppEnv>): void {
  if (SAFE_METHODS.has(c.req.method.toUpperCase())) {
    return;
  }

  const expectedOrigin = normalizeOrigin(c.env.ADMIN_WEB_ORIGIN);
  const origin = c.req.header('Origin');
  if (!expectedOrigin || !origin || origin !== expectedOrigin) {
    throw new AppError(403, 'FORBIDDEN', 'Invalid or missing Origin header');
  }

  const csrfHeader = c.req.header(CSRF_HEADER_NAME);
  if (csrfHeader !== CSRF_HEADER_VALUE) {
    throw new AppError(403, 'FORBIDDEN', `Missing or invalid ${CSRF_HEADER_NAME} header`);
  }
}
