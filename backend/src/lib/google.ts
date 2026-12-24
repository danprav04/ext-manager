import { isValidEmail, normalizeEmail } from '@extmanager/shared';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { computePkceChallenge, constantTimeEqual } from './tokens';

const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const GOOGLE_JWKS_URL = new URL('https://www.googleapis.com/oauth2/v3/certs');
const GOOGLE_ISSUERS = ['https://accounts.google.com', 'accounts.google.com'];

// Safe module-level public JWKS cache (no request state or secrets).
const googleJwks = createRemoteJWKSet(GOOGLE_JWKS_URL);

export interface GoogleAuthUrlParams {
  clientId: string;
  redirectUri: string;
  state: string;
  nonce: string;
  codeVerifier: string;
  maxAge?: number;
}

export async function buildGoogleAuthUrl(params: GoogleAuthUrlParams): Promise<string> {
  const codeChallenge = await computePkceChallenge(params.codeVerifier);
  const url = new URL(GOOGLE_AUTH_URL);
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', 'openid email profile');
  url.searchParams.set('state', params.state);
  url.searchParams.set('nonce', params.nonce);
  url.searchParams.set('code_challenge', codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  url.searchParams.set('prompt', 'select_account');
  if (params.maxAge !== undefined) {
    url.searchParams.set('max_age', String(params.maxAge));
  }
  return url.toString();
}

export interface ExchangeCodeParams {
  code: string;
  codeVerifier: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

export async function exchangeGoogleCode(params: ExchangeCodeParams): Promise<string> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: params.code,
    code_verifier: params.codeVerifier,
    client_id: params.clientId,
    client_secret: params.clientSecret,
    redirect_uri: params.redirectUri,
  });

  const res = await fetch(GOOGLE_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });

  if (!res.ok) {
    throw new Error(`Google token exchange failed with status ${res.status}`);
  }

  const data = (await res.json()) as { id_token?: unknown };
  if (typeof data.id_token !== 'string' || data.id_token.length === 0) {
    throw new Error('Google token response missing id_token');
  }
  return data.id_token;
}

export interface VerifiedGoogleProfile {
  email: string;
  name: string | null;
  avatar_url: string | null;
  auth_time: number | null;
}

export async function verifyGoogleIdToken(
  idToken: string,
  opts: { clientId: string; expectedNonce: string },
): Promise<VerifiedGoogleProfile> {
  const { payload } = await jwtVerify(idToken, googleJwks, {
    issuer: GOOGLE_ISSUERS,
    audience: opts.clientId,
    algorithms: ['RS256'],
  });

  if (typeof payload.nonce !== 'string' || !(await constantTimeEqual(payload.nonce, opts.expectedNonce))) {
    throw new Error('Invalid id_token nonce');
  }

  if (payload.email_verified !== true) {
    throw new Error('Google account email is not verified');
  }

  if (typeof payload.email !== 'string' || !isValidEmail(payload.email)) {
    throw new Error('Google id_token missing valid email');
  }

  const email = normalizeEmail(payload.email);
  const name = typeof payload.name === 'string' && payload.name.trim().length > 0
    ? payload.name.trim().slice(0, 200)
    : null;

  let avatarUrl: string | null = null;
  if (typeof payload.picture === 'string' && payload.picture.length <= 2048) {
    try {
      const picUrl = new URL(payload.picture);
      if (picUrl.protocol === 'https:') {
        avatarUrl = picUrl.toString();
      }
    } catch {
      avatarUrl = null;
    }
  }

  const authTime =
    typeof payload.auth_time === 'number' && Number.isFinite(payload.auth_time)
      ? Math.floor(payload.auth_time)
      : null;

  return { email, name, avatar_url: avatarUrl, auth_time: authTime };
}

export const CHROME_POLICY_SCOPES = [
  'openid',
  'email',
  'https://www.googleapis.com/auth/chrome.management.policy',
  'https://www.googleapis.com/auth/admin.directory.orgunit.readonly',
] as const;

export async function buildGoogleAdminAuthUrl(
  params: GoogleAuthUrlParams & { scopes?: readonly string[] },
): Promise<string> {
  const codeChallenge = await computePkceChallenge(params.codeVerifier);
  const url = new URL(GOOGLE_AUTH_URL);
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', (params.scopes ?? CHROME_POLICY_SCOPES).join(' '));
  url.searchParams.set('access_type', 'offline');
  url.searchParams.set('prompt', 'consent select_account');
  url.searchParams.set('include_granted_scopes', 'true');
  url.searchParams.set('state', params.state);
  url.searchParams.set('nonce', params.nonce);
  url.searchParams.set('code_challenge', codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  if (params.maxAge !== undefined) {
    url.searchParams.set('max_age', String(params.maxAge));
  }
  return url.toString();
}

export async function exchangeGoogleAdminCode(params: ExchangeCodeParams): Promise<{
  idToken: string;
  accessToken: string;
  refreshToken: string | null;
  expiresIn: number;
}> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: params.code,
    code_verifier: params.codeVerifier,
    client_id: params.clientId,
    client_secret: params.clientSecret,
    redirect_uri: params.redirectUri,
  });

  const res = await fetch(GOOGLE_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });

  if (!res.ok) {
    throw new Error(`Google admin token exchange failed with status ${res.status}`);
  }

  const data = (await res.json()) as {
    id_token?: unknown;
    access_token?: unknown;
    refresh_token?: unknown;
    expires_in?: unknown;
  };
  if (typeof data.id_token !== 'string' || data.id_token.length === 0) {
    throw new Error('Google admin token response missing id_token');
  }
  if (typeof data.access_token !== 'string' || data.access_token.length === 0) {
    throw new Error('Google admin token response missing access_token');
  }

  const refreshToken =
    typeof data.refresh_token === 'string' && data.refresh_token.length > 0
      ? data.refresh_token
      : null;
  const expiresIn =
    typeof data.expires_in === 'number' && Number.isFinite(data.expires_in) && data.expires_in > 0
      ? Math.floor(data.expires_in)
      : 3600;

  return {
    idToken: data.id_token,
    accessToken: data.access_token,
    refreshToken,
    expiresIn,
  };
}

export async function refreshGoogleAccessToken(params: {
  refreshToken: string;
  clientId: string;
  clientSecret: string;
}): Promise<{ accessToken: string; expiresIn: number }> {
  const body = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: params.refreshToken,
    client_id: params.clientId,
    client_secret: params.clientSecret,
  });

  const res = await fetch(GOOGLE_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });

  if (!res.ok) {
    throw new Error(`Google access token refresh failed with status ${res.status}`);
  }

  const data = (await res.json()) as {
    access_token?: unknown;
    expires_in?: unknown;
  };
  if (typeof data.access_token !== 'string' || data.access_token.length === 0) {
    throw new Error('Google refresh token response missing access_token');
  }

  const expiresIn =
    typeof data.expires_in === 'number' && Number.isFinite(data.expires_in) && data.expires_in > 0
      ? Math.floor(data.expires_in)
      : 3600;

  return {
    accessToken: data.access_token,
    expiresIn,
  };
}
