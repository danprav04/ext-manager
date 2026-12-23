import type { MiddlewareHandler } from 'hono';
import { type AppEnv, CSRF_HEADER_NAME, normalizeOrigin } from '../env';

const ALLOWED_METHODS = 'GET, POST, PUT, PATCH, DELETE, OPTIONS';
const ALLOWED_HEADERS = `Authorization, Content-Type, ${CSRF_HEADER_NAME}`;

interface CorsDecision {
  allowOrigin: string;
  allowCredentials: boolean;
}

function evaluateOrigin(originHeader: string | undefined, env: AppEnv['Bindings']): CorsDecision | null {
  if (!originHeader) return null;

  const adminOrigin = normalizeOrigin(env.ADMIN_WEB_ORIGIN);
  if (adminOrigin && originHeader === adminOrigin) {
    return { allowOrigin: adminOrigin, allowCredentials: true };
  }

  const extId = env.MANAGER_EXTENSION_ID?.trim();
  if (extId) {
    const extOrigin = `chrome-extension://${extId}`;
    if (originHeader === extOrigin) {
      return { allowOrigin: extOrigin, allowCredentials: false };
    }
  }

  return null;
}

function appendVaryOrigin(headers: Headers): void {
  const existing = headers.get('Vary');
  if (!existing) {
    headers.set('Vary', 'Origin');
    return;
  }
  const values = existing.split(',').map((v) => v.trim().toLowerCase());
  if (!values.includes('origin')) {
    headers.set('Vary', `${existing}, Origin`);
  }
}

export const corsMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  const origin = c.req.header('Origin');
  const decision = evaluateOrigin(origin, c.env);

  if (c.req.method === 'OPTIONS') {
    const headers = new Headers();
    appendVaryOrigin(headers);
    if (decision) {
      headers.set('Access-Control-Allow-Origin', decision.allowOrigin);
      if (decision.allowCredentials) {
        headers.set('Access-Control-Allow-Credentials', 'true');
      }
      headers.set('Access-Control-Allow-Methods', ALLOWED_METHODS);
      headers.set('Access-Control-Allow-Headers', ALLOWED_HEADERS);
      headers.set('Access-Control-Max-Age', '600');
    }
    return new Response(null, { status: 204, headers });
  }

  await next();

  const headers = new Headers(c.res.headers);
  appendVaryOrigin(headers);
  if (decision) {
    headers.set('Access-Control-Allow-Origin', decision.allowOrigin);
    if (decision.allowCredentials) {
      headers.set('Access-Control-Allow-Credentials', 'true');
    }
    headers.set('Access-Control-Allow-Methods', ALLOWED_METHODS);
    headers.set('Access-Control-Allow-Headers', ALLOWED_HEADERS);
  } else {
    headers.delete('Access-Control-Allow-Origin');
    headers.delete('Access-Control-Allow-Credentials');
  }
  c.res = new Response(c.res.body, {
    status: c.res.status,
    statusText: c.res.statusText,
    headers,
  });
};
