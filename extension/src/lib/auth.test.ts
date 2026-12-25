import { describe, expect, it } from 'vitest';
import {
  isSessionExpired,
  isValidAuthTokenResponse,
  isValidLatestCompanionResponse,
  isValidMeResponse,
  isValidSignedTicketEnvelope,
  isValidToolTokenResponse,
  isValidUserCatalogList,
  parseAuthRedirectUrl,
} from './auth';
import { DEMO_CATALOG_ITEMS, DEMO_COMPANION_APPS } from './demoData';
import { isValidInstalledAppRecord } from './native';

const EXT_ID = 'abcdefghijklmnopabcdefghijklmnop';
const EXPECTED = `https://${EXT_ID}.chromiumapp.org/cb`;

describe('parseAuthRedirectUrl', () => {
  it('extracts authorization code from valid redirect URL', () => {
    const result = parseAuthRedirectUrl(`${EXPECTED}?code=handoff_abc-123_XYZ`, EXPECTED);
    expect(result).toEqual({ ok: true, code: 'handoff_abc-123_XYZ' });
  });

  it('extracts OAuth error and description', () => {
    const result = parseAuthRedirectUrl(
      `${EXPECTED}?error=access_denied&error_description=User+cancelled`,
      EXPECTED,
    );
    expect(result).toEqual({
      ok: false,
      kind: 'oauth_error',
      error: 'access_denied',
      errorDescription: 'User cancelled',
    });
  });

  it('rejects wrong origin', () => {
    const result = parseAuthRedirectUrl('https://evil.example/cb?code=abc', EXPECTED);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.kind).toBe('invalid_redirect');
  });

  it('rejects different extension subdomain', () => {
    const other = 'https://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.chromiumapp.org/cb?code=abc';
    const result = parseAuthRedirectUrl(other, EXPECTED);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.kind).toBe('invalid_redirect');
  });

  it('rejects wrong path and prefix-collision paths', () => {
    for (const url of [
      `https://${EXT_ID}.chromiumapp.org/other?code=abc`,
      `https://${EXT_ID}.chromiumapp.org/cb2?code=abc`,
      `https://${EXT_ID}.chromiumapp.org/cb/extra?code=abc`,
    ]) {
      const result = parseAuthRedirectUrl(url, EXPECTED);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.kind).toBe('invalid_redirect');
    }
  });

  it('rejects http scheme, userinfo, and URL fragments', () => {
    for (const url of [
      `http://${EXT_ID}.chromiumapp.org/cb?code=abc`,
      `https://user:pass@${EXT_ID}.chromiumapp.org/cb?code=abc`,
      `${EXPECTED}?code=abc#access_token=leaked`,
    ]) {
      const result = parseAuthRedirectUrl(url, EXPECTED);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.kind).toBe('invalid_redirect');
    }
  });

  it('rejects missing, empty, whitespace, or conflicting parameters', () => {
    for (const url of [
      EXPECTED,
      `${EXPECTED}?foo=bar`,
      `${EXPECTED}?code=`,
      `${EXPECTED}?code=bad%20code`,
      `${EXPECTED}?code=abc&error=access_denied`,
      `${EXPECTED}?error=`,
      'not a url',
      undefined,
    ]) {
      const result = parseAuthRedirectUrl(url, EXPECTED);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.kind).toBe('invalid_redirect');
    }
  });
});

describe('v2 session, catalog, ticket, and release guards', () => {
  it('checks session expiry with clock skew buffer', () => {
    const nowMs = 1_700_000_000_000;
    const nowSec = 1_700_000_000;
    expect(isSessionExpired(nowSec - 1, nowMs)).toBe(true);
    expect(isSessionExpired(nowSec + 5, nowMs)).toBe(true);
    expect(isSessionExpired(nowSec + 6, nowMs)).toBe(false);
    expect(isSessionExpired(Number.NaN, nowMs)).toBe(true);
  });

  it('validates Demo Mode sample catalog and installed app records against shared rules', () => {
    expect(isValidUserCatalogList(DEMO_CATALOG_ITEMS)).toBe(true);
    expect(DEMO_COMPANION_APPS.every(isValidInstalledAppRecord)).toBe(true);
    expect(DEMO_CATALOG_ITEMS.filter((i) => i.type === 'chrome_extension')).toHaveLength(2);
    expect(DEMO_CATALOG_ITEMS.filter((i) => i.type === 'utility_app')).toHaveLength(3);
  });

  it('validates AuthTokenResponse and MeResponse shapes', () => {
    const user = {
      id: 'u-1',
      email: 'user@example.com',
      name: 'Test User',
      avatar_url: 'https://lh3.googleusercontent.com/a/photo',
      role: 'user',
      approval_status: 'approved',
      approved_by: null,
      approved_at: 1_700_000_050,
      created_at: 1_700_000_000,
      last_login_at: 1_700_000_100,
    };

    expect(
      isValidAuthTokenResponse({
        token: 'a'.repeat(32),
        token_type: 'Bearer',
        expires_at: 1_800_000_000,
        user,
      }),
    ).toBe(true);

    expect(
      isValidAuthTokenResponse({
        token: 'a'.repeat(32),
        token_type: 'Bearer',
        expires_at: 1_800_000_000,
        user: { ...user, approval_status: 'pending', approved_at: null },
      }),
    ).toBe(true);

    expect(
      isValidAuthTokenResponse({
        token: 'a'.repeat(32),
        token_type: 'Bearer',
        expires_at: 1_800_000_000,
        user: { ...user, approval_status: 'invalid_state' },
      }),
    ).toBe(false);

    expect(
      isValidMeResponse({
        user,
        session: {
          id: 'sess-1',
          client: 'extension',
          expires_at: 1_800_000_000,
          auth_time: 1_799_999_000,
          reauth_valid_until: 1_799_999_600,
        },
        config: {
          r2_public_host: null,
          allowed_github_owners: ['example-org'],
        },
      }),
    ).toBe(true);

    expect(isValidMeResponse({ user, session: { client: 'extension' } })).toBe(false);
  });

  it('validates SignedTicketEnvelope, ToolTokenResponse, and LatestCompanionResponse', () => {
    expect(
      isValidSignedTicketEnvelope({
        payload_b64: 'eyJ2IjoxfQ',
        sig_b64: 'abcDEF_123-456',
        kid: 'key-2026-01',
      }),
    ).toBe(true);
    expect(
      isValidSignedTicketEnvelope({
        payload_b64: 'bad+chars=',
        sig_b64: 'abc',
        kid: 'k1',
      }),
    ).toBe(false);

    expect(
      isValidToolTokenResponse({
        token: 'tt_' + 'x'.repeat(24),
        token_type: 'Bearer',
        item_id: 'log-triage-cli',
        expires_at: 1_800_000_600,
      }),
    ).toBe(true);

    expect(isValidLatestCompanionResponse({ release: null })).toBe(true);
    expect(
      isValidLatestCompanionResponse({
        release: {
          platform: 'linux-x64',
          version: '2.1.0',
          url: 'https://github.com/org/repo/releases/download/v2.1.0/companion.tar.gz',
          sha256: 'a'.repeat(64),
          size_bytes: 123456,
          release_notes: 'Bug fixes',
          updated_by: 'admin@example.com',
          updated_at: 1_700_000_000,
        },
      }),
    ).toBe(true);
    expect(
      isValidLatestCompanionResponse({
        release: {
          platform: 'linux-x64',
          version: '2.1.0',
          url: 'https://github.com/org/repo/releases/download/v2.1.0/companion.tar.gz',
          sha256: 'not-a-sha256',
        },
      }),
    ).toBe(false);
  });
});
