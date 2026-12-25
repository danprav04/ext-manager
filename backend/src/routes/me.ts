import { isValidExtensionId, type MeResponse } from '@extmanager/shared';
import { Hono } from 'hono';
import {
  type AppEnv,
  getAllowedGithubOwners,
  getR2PublicHost,
  REAUTH_WINDOW_SECONDS,
} from '../env';

export const meRoutes = new Hono<AppEnv>();

meRoutes.get('/', (c) => {
  const user = c.get('user');
  const session = c.get('session');
  const isApproved = user.approval_status === 'approved';
  const safeUser =
    isApproved && user.role === 'admin'
      ? user
      : {
          ...user,
          approved_by: null,
        };

  const body: MeResponse = {
    user: safeUser,
    session: {
      id: session.id,
      client: session.client,
      expires_at: session.expiresAt,
      auth_time: session.authTime,
      reauth_valid_until: session.authTime + REAUTH_WINDOW_SECONDS,
    },
    config: isApproved
      ? {
          r2_public_host: getR2PublicHost(c.env.R2_PUBLIC_HOST),
          allowed_github_owners: getAllowedGithubOwners(c.env.ALLOWED_GITHUB_OWNERS),
          manager_extension_id: isValidExtensionId(c.env.MANAGER_EXTENSION_ID)
            ? c.env.MANAGER_EXTENSION_ID
            : null,
        }
      : {
          r2_public_host: null,
          allowed_github_owners: [],
          manager_extension_id: null,
        },
  };
  return c.json(body, 200);
});
