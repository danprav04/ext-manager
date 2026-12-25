import type { MiddlewareHandler } from 'hono';
import type { AppEnv } from '../env';
import { AppError } from '../lib/errors';

/**
 * Requires an authenticated user whose live approval status in D1 (loaded by requireSession)
 * is 'approved'. Fails closed with 403 ACCOUNT_PENDING for any unapproved account.
 */
export const requireApproved: MiddlewareHandler<AppEnv> = async (c, next) => {
  const user = c.get('user');
  if (!user) {
    throw new AppError(401, 'UNAUTHENTICATED', 'Authentication required');
  }
  if (user.approval_status !== 'approved') {
    throw new AppError(
      403,
      'ACCOUNT_PENDING',
      'Your account is waiting for administrator approval.',
    );
  }
  await next();
};
