import { Hono, type MiddlewareHandler } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { type AppEnv, MAX_JSON_BODY_BYTES, type WorkerEnv } from './env';
import { apiError, handleAppError } from './lib/errors';
import { requireAdmin } from './middleware/admin';
import { requireApproved } from './middleware/approved';
import { corsMiddleware } from './middleware/cors';
import { applySecurityHeaders, isApiOrAuthPath, securityHeadersMiddleware } from './middleware/security-headers';
import { requireSession } from './middleware/session';
import { adminAccessRoutes } from './routes/admin-access';
import { adminAuditRoutes } from './routes/admin-audit';
import { adminGithubRoutes } from './routes/admin-github';
import { adminItemRoutes } from './routes/admin-items';
import { adminSecretRoutes } from './routes/admin-secrets';
import { adminSessionRoutes, adminUserRoutes } from './routes/admin-users';
import { authRoutes } from './routes/auth';
import { catalogRoutes } from './routes/catalog';
import { adminChromePolicyRoutes, chromePolicyAuthCallbackRoutes } from './routes/chrome-policy';
import { adminCompanionReleaseRoutes, companionRoutes } from './routes/companion';
import { extensionsPublicRoutes } from './routes/extensions-public';
import { meRoutes } from './routes/me';
import { toolSecretsRoutes } from './routes/tool-secrets';
import { runScheduledCleanup } from './scheduled';

export const app = new Hono<AppEnv>();

// Apply security headers to every Worker response (and Cache-Control: no-store on /api/* and /auth/*).
app.use('*', securityHeadersMiddleware);

// Structured request logging for API and auth routes (never logs query strings, headers, or bodies).
const requestLogger: MiddlewareHandler<AppEnv> = async (c, next) => {
  const requestId = crypto.randomUUID();
  c.set('requestId', requestId);
  const start = Date.now();
  await next();
  console.log(
    JSON.stringify({
      event: 'http_request',
      request_id: requestId,
      method: c.req.method,
      path: c.req.path,
      status: c.res.status,
      duration_ms: Date.now() - start,
    }),
  );
};
app.use('/api/*', requestLogger);
app.use('/auth/*', requestLogger);

// Strict allow-list CORS on API and auth endpoints.
app.use('/api/*', corsMiddleware);
app.use('/auth/*', corsMiddleware);

// Reject oversized request bodies (> 64 KB) on API and auth routes (handles streamed/chunked bodies too).
const jsonBodyLimit = bodyLimit({
  maxSize: MAX_JSON_BODY_BYTES,
  onError: (c) => apiError(c, 413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds 64 KB limit'),
});
app.use('/api/*', jsonBodyLimit);
app.use('/auth/*', jsonBodyLimit);

// Global error handler never leaks stack traces or internals.
app.onError(handleAppError);

// --- Public / Auth routes ---
app.route('/auth', authRoutes);
app.route('/auth/chrome-policy', chromePolicyAuthCallbackRoutes);

// Public Omaha update.xml, streaming CRX proxy, and click-to-install pages for Chrome Policy.
app.route('/api/extensions', extensionsPublicRoutes);

// Tool secrets endpoint strictly uses short-lived tt_ bearer tokens (no session cookie auth).
app.route('/api/tool/secrets', toolSecretsRoutes);

// --- Authenticated user routes ---
// /api/me is accessible to pending users (with config redacted) so the portal can render
// the waiting-for-approval screen and allow sign-out.
app.use('/api/me', requireSession);
app.route('/api/me', meRoutes);

// All catalog and companion endpoints strictly require an approved account.
app.use('/api/items', requireSession, requireApproved);
app.use('/api/items/*', requireSession, requireApproved);
app.route('/api/items', catalogRoutes);

app.use('/api/companion', requireSession, requireApproved);
app.use('/api/companion/*', requireSession, requireApproved);
app.route('/api/companion', companionRoutes);

// --- Admin routes (live session + approved + admin role from D1) ---
app.use('/api/admin/*', requireSession, requireApproved, requireAdmin);
app.route('/api/admin/items', adminItemRoutes);
app.route('/api/admin/companion-releases', adminCompanionReleaseRoutes);
app.route('/api/admin/access', adminAccessRoutes);
app.route('/api/admin/users', adminUserRoutes);
app.route('/api/admin/sessions', adminSessionRoutes);
app.route('/api/admin/secrets', adminSecretRoutes);
app.route('/api/admin/audit-logs', adminAuditRoutes);
app.route('/api/admin/github', adminGithubRoutes);
app.route('/api/admin/chrome-policy', adminChromePolicyRoutes);

// Unmatched /api/* and /auth/* return JSON 404; everything else falls through to Static Assets SPA.
app.notFound(async (c) => {
  if (isApiOrAuthPath(c.req.path)) {
    return apiError(c, 404, 'NOT_FOUND', 'Route not found');
  }
  const assetRes = await c.env.ASSETS.fetch(c.req.raw);
  return applySecurityHeaders(assetRes, false);
});

const workerHandler: ExportedHandler<WorkerEnv> = {
  fetch(request, env, ctx) {
    return app.fetch(request, env, ctx);
  },
  scheduled(_controller, env, ctx) {
    ctx.waitUntil(runScheduledCleanup(env));
  },
};

export default workerHandler;
