import type { Context, MiddlewareHandler } from 'hono';
import { type AppEnv, nowEpochSeconds, REAUTH_WINDOW_SECONDS } from '../env';
import { AppError } from '../lib/errors';

/**
 * Ensures the caller's session has a recent authentication timestamp (<= 10 minutes).
 * Used for step-up sensitive actions (artifact URL/hash changes, allow_downgrade, roles, companion releases).
 */
export function assertFreshAuth(c: Context<AppEnv>): void {
  const session = c.get('session');
  if (!session) {
    throw new AppError(401, 'UNAUTHENTICATED', 'Authentication required');
  }
  const age = nowEpochSeconds() - session.authTime;
  if (age > REAUTH_WINDOW_SECONDS) {
    throw new AppError(
      403,
      'REAUTH_REQUIRED',
      'Recent re-authentication required for this sensitive action',
    );
  }
}

export const requireFreshAuth: MiddlewareHandler<AppEnv> = async (c, next) => {
  assertFreshAuth(c);
  await next();
};
