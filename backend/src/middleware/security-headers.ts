import type { MiddlewareHandler } from 'hono';
import type { AppEnv } from '../env';

export const SECURITY_CSP =
  "default-src 'self'; img-src 'self' https: data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

export function isApiOrAuthPath(pathname: string): boolean {
  return (
    pathname === '/api' ||
    pathname.startsWith('/api/') ||
    pathname === '/auth' ||
    pathname.startsWith('/auth/')
  );
}

/**
 * Apply security headers to a Response, cloning headers if the original Response is immutable
 * (for example, responses returned by `env.ASSETS.fetch`).
 */
export function applySecurityHeaders(response: Response, noStore: boolean): Response {
  const headers = new Headers(response.headers);
  headers.set('Content-Security-Policy', SECURITY_CSP);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'same-origin');
  headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  headers.set('X-Frame-Options', 'DENY');
  if (noStore) {
    headers.set('Cache-Control', 'no-store');
    headers.set('Pragma', 'no-cache');
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export const securityHeadersMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  await next();
  const noStore = isApiOrAuthPath(c.req.path);
  c.res = applySecurityHeaders(c.res, noStore);
};
