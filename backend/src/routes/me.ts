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
  const body: MeResponse = {
    user,
    session: {
      id: session.id,
      client: session.client,
      expires_at: session.expiresAt,
      auth_time: session.authTime,
      reauth_valid_until: session.authTime + REAUTH_WINDOW_SECONDS,
    },
    config: {
      r2_public_host: getR2PublicHost(c.env.R2_PUBLIC_HOST),
      allowed_github_owners: getAllowedGithubOwners(c.env.ALLOWED_GITHUB_OWNERS),
      manager_extension_id: isValidExtensionId(c.env.MANAGER_EXTENSION_ID)
        ? c.env.MANAGER_EXTENSION_ID
        : null,
    },
  };
  return c.json(body, 200);
});
