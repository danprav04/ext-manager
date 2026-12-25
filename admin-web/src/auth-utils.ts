import { isSafeHttpsUrl } from '@extmanager/shared';

/**
 * Validates that a user-controlled URL is safe to use as an <a href> or <img src>.
 * Delegates to @extmanager/shared's isSafeHttpsUrl and returns the canonical URL string.
 */
export function safeHttpsUrl(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!isSafeHttpsUrl(trimmed)) return null;
  try {
    return new URL(trimmed).toString();
  } catch {
    return null;
  }
}

export function formatRemainingDuration(targetEpochSeconds: number, nowEpochSeconds: number): string {
  const diff = Math.max(0, Math.floor(targetEpochSeconds - nowEpochSeconds));
  const mins = Math.floor(diff / 60);
  const secs = diff % 60;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export function getInitials(name: string | null | undefined, email: string): string {
  const source = name?.trim() || email.split('@')[0] || '?';
  const parts = source.split(/[\s._-]+/).filter(Boolean);
  const first = parts[0]?.[0] ?? '?';
  const second = parts[1]?.[0] ?? '';
  return (first + second).toUpperCase().slice(0, 2);
}

export function friendlyAuthError(rawCode: string): string {
  const code = rawCode.slice(0, 64).replace(/[^A-Za-z0-9_.-]/g, '');
  switch (code) {
    case 'access_denied':
    case 'oauth_denied':
      return 'Google sign-in was cancelled. Try again when you are ready.';
    case 'reauth_stale':
      return 'Your Google re-authentication was not recent enough. Please complete sign-in again.';
    case 'missing_code':
      return 'Google did not return an authorization code. Please try signing in again.';
    case 'invalid_token':
      return 'The authentication token from Google could not be verified. Please try signing in again.';
    case 'server_misconfigured':
      return 'Authentication is temporarily misconfigured on the server. Please contact an administrator.';
    case 'user_upsert_failed':
      return 'Your account record could not be updated after sign-in. Please try again.';
    case 'invalid_state':
    case 'expired_state':
      return 'Your sign-in session expired or could not be verified. Please try signing in again.';
    case 'email_not_verified':
      return 'Your Google account email address is not verified.';
    case 'domain_not_allowed':
    case 'forbidden_domain':
      return 'Your email domain is not allowed to access this console.';
    case 'oauth_failed':
    case 'token_exchange_failed':
      return 'Could not complete authentication with Google. Please try again.';
    case 'session_error':
      return 'A session could not be created. Please try signing in again.';
    default:
      return code
        ? `Sign-in could not be completed (code: ${code}). Please try again.`
        : 'Sign-in could not be completed. Please try again.';
  }
}

export function friendlyChromePolicyError(rawCode: string): string {
  const code = rawCode.slice(0, 64).replace(/[^A-Za-z0-9_.-]/g, '');
  switch (code) {
    case 'invalid_state':
      return 'Google Admin connection state expired or could not be verified.';
    case 'forbidden':
      return 'Your account is no longer authorized to connect Google Admin.';
    case 'oauth_denied':
      return 'Google Admin consent was cancelled.';
    case 'missing_code':
      return 'Google did not return an authorization code.';
    case 'server_misconfigured':
      return 'Google Admin OAuth is not configured on the server.';
    case 'token_exchange_failed':
      return 'Could not exchange Google Admin authorization code.';
    case 'invalid_token':
      return 'Could not verify the Google Admin identity token.';
    case 'missing_refresh_token':
      return 'Google did not return a refresh token. Revoke prior app access and reconnect.';
    default:
      return 'Google Admin connection failed. Please try again.';
  }
}
