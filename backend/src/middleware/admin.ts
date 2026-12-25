import type { MiddlewareHandler } from 'hono';
import type { AppEnv } from '../env';
import { AppError } from '../lib/errors';

/**
 * Requires an authenticated, approved user whose live role in D1 (loaded by requireSession) is 'admin'.
 */
export const requireAdmin: MiddlewareHandler<AppEnv> = async (c, next) => {
  const user = c.get('user');
  if (!user) {
    throw new AppError(401, 'UNAUTHENTICATED', 'Authentication required');
  }
  if (user.role !== 'admin' || user.approval_status !== 'approved') {
    throw new AppError(403, 'FORBIDDEN', 'Admin role required');
  }
  await next();
};
