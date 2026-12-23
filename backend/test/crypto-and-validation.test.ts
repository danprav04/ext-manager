import {
  isAllowedDownloadUrl,
  isAllowedUpdateUrl,
  isSafeLaunchArg,
  isSafeRelativePath,
  isValidExtensionId,
  isValidItemId,
  SECRET_MAX_VALUE_LEN,
} from '@extmanager/shared';
import { describe, expect, it } from 'vitest';
import { decryptSecret, encodeBase64, encryptSecret } from '../src/lib/crypto';
import { signTicket, verifyTicket } from '../src/lib/signing';
import {
  computePkceChallenge,
  constantTimeEqual,
  hmacSha256Hex,
  sha256Hex,
} from '../src/lib/tokens';
import {
  classifyGitHubAsset,
  hasRedirectLocationTraversal,
  parseChecksumsText,
  parseGitHubRepo,
  parseSingleSha256Text,
  validateDownloadHopUrl,
} from '../src/routes/admin-github';

const VALID_KEY_B64 = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8='; // 32 bytes
const OTHER_KEY_B64 = 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8='; // 32 bytes

// Generated test-only Ed25519 keypairs (from scripts/gen-signing-key.mjs + RFC 8032 vector 1).
const TEST_ED25519_PRIV_1 = 'MC4CAQAwBQYDK2VwBCIEIIYVZjTbHy5Ked5h2fkg2CkOVTxW7zTsav2cnAFa7S2A';
const TEST_ED25519_PUB_1 = 'FYYIvXYsBkaOVNWXYSkRPoToWrwn0BA/+9ol+iNkSxA=';
const RFC8032_PRIV_B64 = 'MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g';
const RFC8032_PUB_B64 = '11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=';

describe('AES-256-GCM secrets vault', () => {
  it('round-trips short, unicode, and max-length (32 KB) plaintexts', async () => {
    const aad = {
      scope: 'global',
      name: 'API_KEY',
      id: '11111111-1111-4111-8111-111111111111',
    };
    const samples = ['s3cr3t!', 'שלום-🔐-日本語', 'x'.repeat(SECRET_MAX_VALUE_LEN)];
    for (const plaintext of samples) {
      const enc = await encryptSecret(VALID_KEY_B64, plaintext, aad);
      expect(enc.key_version).toBe(1);
      expect(enc.ciphertext_b64).not.toContain(plaintext);
      const dec = await decryptSecret(VALID_KEY_B64, enc.ciphertext_b64, enc.iv_b64, aad);
      expect(dec).toBe(plaintext);
    }
  });

  it('uses a fresh unique 12-byte IV on every encryption', async () => {
    const aad = {
      scope: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      name: 'TOKEN',
      id: '22222222-2222-4222-8222-222222222222',
    };
    const a = await encryptSecret(VALID_KEY_B64, 'same-value', aad);
    const b = await encryptSecret(VALID_KEY_B64, 'same-value', aad);
    expect(a.iv_b64).not.toBe(b.iv_b64);
    expect(a.ciphertext_b64).not.toBe(b.ciphertext_b64);
    expect(atob(a.iv_b64).length).toBe(12);
    expect(atob(b.iv_b64).length).toBe(12);
  });

  it('fails decryption on any AAD mismatch or wrong key', async () => {
    const aad = {
      scope: 'global',
      name: 'DB_PASSWORD',
      id: '33333333-3333-4333-8333-333333333333',
    };
    const enc = await encryptSecret(VALID_KEY_B64, 'top-secret', aad);

    await expect(
      decryptSecret(VALID_KEY_B64, enc.ciphertext_b64, enc.iv_b64, {
        ...aad,
        scope: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      }),
    ).rejects.toThrow();
    await expect(
      decryptSecret(VALID_KEY_B64, enc.ciphertext_b64, enc.iv_b64, {
        ...aad,
        name: 'OTHER_NAME',
      }),
    ).rejects.toThrow();
    await expect(
      decryptSecret(VALID_KEY_B64, enc.ciphertext_b64, enc.iv_b64, {
        ...aad,
        id: '44444444-4444-4444-8444-444444444444',
      }),
    ).rejects.toThrow();
    await expect(decryptSecret(OTHER_KEY_B64, enc.ciphertext_b64, enc.iv_b64, aad)).rejects.toThrow();
  });

  it('rejects wrong master key lengths and invalid base64', async () => {
    const aad = { scope: 'global', name: 'K', id: 'id-1' };
    for (const badKey of [
      '',
      'not-base64!!!',
      encodeBase64(new Uint8Array(16)),
      encodeBase64(new Uint8Array(31)),
      encodeBase64(new Uint8Array(33)),
    ]) {
      await expect(encryptSecret(badKey, 'value', aad)).rejects.toThrow();
    }
  });
});

describe('Ed25519 ticket signing in workerd', () => {
  it('signs and verifies tickets with generated keypair and rejects tampering or wrong key', async () => {
    const payload = { v: 1, kind: 'item', jti: 'jti-123', sub: 'alice@example.com' };
    const env = await signTicket(payload, TEST_ED25519_PRIV_1, 'k1');
    expect(env.kid).toBe('k1');

    const verified = await verifyTicket<typeof payload>(env, TEST_ED25519_PUB_1);
    expect(verified).toEqual(payload);

    // Tampered payload fails
    const tamperedPayload = btoa(JSON.stringify({ ...payload, sub: 'evil@example.com' }))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/g, '');
    expect(await verifyTicket({ ...env, payload_b64: tamperedPayload }, TEST_ED25519_PUB_1)).toBeNull();

    // Wrong public key fails
    expect(await verifyTicket(env, RFC8032_PUB_B64)).toBeNull();
  });

  it('imports RFC 8032 §7.1 Vector 1 PKCS#8 key in workerd and verifies against its raw pubkey', async () => {
    const env = await signTicket({ hello: 'world' }, RFC8032_PRIV_B64, 'k-rfc');
    expect(env.sig_b64.length).toBeGreaterThan(80);
    expect(await verifyTicket(env, RFC8032_PUB_B64)).toEqual({ hello: 'world' });
  });
});

describe('tokens and PKCE', () => {
  it('matches RFC 7636 Appendix B S256 test vector', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const expectedChallenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
    expect(await computePkceChallenge(verifier)).toBe(expectedChallenge);
  });

  it('hashes session tokens deterministically with HMAC-SHA256', async () => {
    const h1 = await hmacSha256Hex('secret-key-at-least-16-bytes', 'opaque-token-1');
    const h2 = await hmacSha256Hex('secret-key-at-least-16-bytes', 'opaque-token-1');
    const h3 = await hmacSha256Hex('secret-key-at-least-16-bytes', 'opaque-token-2');
    const h4 = await hmacSha256Hex('other-key-at-least-16-bytes!!', 'opaque-token-1');

    expect(h1).toMatch(/^[0-9a-f]{64}$/);
    expect(h1).toBe(h2);
    expect(h1).not.toBe(h3);
    expect(h1).not.toBe(h4);
  });

  it('compares strings in constant time', async () => {
    expect(await constantTimeEqual('abc123', 'abc123')).toBe(true);
    expect(await constantTimeEqual('abc123', 'abc124')).toBe(false);
    expect(await constantTimeEqual('abc', 'abc123')).toBe(false);
    expect(await sha256Hex('hello')).toBe(
      '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
    );
  });
});

describe('shared v2 validators', () => {
  it('validates item IDs and rejects reserved IDs', () => {
    expect(isValidExtensionId('a'.repeat(32))).toBe(true);
    expect(isValidItemId('my-cool-cli-2', 'utility_app')).toBe(true);
    expect(isValidItemId('global', 'utility_app')).toBe(false);
    expect(isValidItemId('companion', 'utility_app')).toBe(false);
    expect(isValidItemId('admin', 'utility_app')).toBe(false);
    expect(isValidItemId('BadCaps', 'utility_app')).toBe(false);
    expect(isSafeRelativePath('bin/tool.exe')).toBe(true);
    expect(isSafeRelativePath('../escape.exe')).toBe(false);
    expect(isSafeRelativePath('/abs/path')).toBe(false);
    expect(isSafeLaunchArg('--port=8080')).toBe(true);
    expect(isSafeLaunchArg('foo;rm')).toBe(false);
  });

  it('validates update URLs (incl. CWS) and download URLs (incl. R2)', () => {
    expect(isAllowedUpdateUrl('https://clients2.google.com/service/update2/crx')).toBe(true);
    expect(
      isAllowedDownloadUrl('https://clients2.google.com/service/update2/crx', {
        allowCwsUpdateUrl: false,
      }),
    ).toBe(false);
    expect(
      isAllowedDownloadUrl('https://downloads.example.com/tools/app.zip', {
        r2PublicHost: 'downloads.example.com',
        allowCwsUpdateUrl: false,
      }),
    ).toBe(true);
    expect(isAllowedUpdateUrl('https://github.com/org/repo/releases/download/v1/update.xml;bad')).toBe(false);
    expect(isAllowedDownloadUrl('https://github.com/org/repo/%2e%2e/secret')).toBe(false);
    expect(isAllowedUpdateUrl('https://github.com/org/repo/%2e%2e/secret')).toBe(false);
    expect(validateDownloadHopUrl('https://github.com/org/repo/%2e%2e/secret', 0, [], null)).toBe(false);

    expect(hasRedirectLocationTraversal('/../secret')).toBe(true);
    expect(hasRedirectLocationTraversal('/%2e%2e/secret')).toBe(true);
    expect(hasRedirectLocationTraversal('/./secret')).toBe(true);
    expect(hasRedirectLocationTraversal('/foo\\bar')).toBe(true);
    expect(hasRedirectLocationTraversal('https://github.com/org/repo/%2E%2E/secret')).toBe(true);
    expect(hasRedirectLocationTraversal('/org/repo/releases/download/v1.0.0/app-1.0.0.zip')).toBe(false);
    expect(hasRedirectLocationTraversal('https://objects.githubusercontent.com/bucket/app-1.2.3.zip?sig=abc%2e')).toBe(false);
  });
});

describe('GitHub importer helpers and SSRF redirect validation', () => {
  it('parses owner/repo and full GitHub release URLs', () => {
    expect(parseGitHubRepo('my-org/my-tool')).toEqual({
      repo: 'my-org/my-tool',
      owner: 'my-org',
      name: 'my-tool',
      tag: undefined,
    });
    expect(parseGitHubRepo('https://github.com/my-org/my-tool/releases/tag/v1.2.3')).toEqual({
      repo: 'my-org/my-tool',
      owner: 'my-org',
      name: 'my-tool',
      tag: 'v1.2.3',
    });
    expect(() => parseGitHubRepo('https://evil.example.com/my-org/my-tool')).toThrow();
    expect(() => parseGitHubRepo('not-a-repo')).toThrow();
  });

  it('parses multi-file and single-asset SHA-256 checksums', () => {
    const hashA = 'a'.repeat(64);
    const hashB = 'B'.repeat(64);
    const map = parseChecksumsText(`
      # comment
      ${hashA}  tool-win-x64.zip
      ${hashB} *dist/tool-linux-x64.tar.gz
    `);
    expect(map.get('tool-win-x64.zip')).toBe(hashA);
    expect(map.get('tool-linux-x64.tar.gz')).toBe('b'.repeat(64));
    expect(parseSingleSha256Text(`${hashA}  foo.AppImage`, 'foo.AppImage')).toBe(hashA);
  });

  it('classifies release assets by OS, arch, and strategy', () => {
    expect(classifyGitHubAsset('mytool-windows-x64.zip')).toEqual({
      detected_platform: 'win-x64',
      detected_strategy: 'portable_archive',
      detected_archive_format: 'zip',
      detected_installer_kind: null,
    });
    expect(classifyGitHubAsset('mytool-linux-arm64.tar.gz')).toEqual({
      detected_platform: 'linux-arm64',
      detected_strategy: 'portable_archive',
      detected_archive_format: 'tar.gz',
      detected_installer_kind: null,
    });
    expect(classifyGitHubAsset('MyTool-Setup-win64.exe')).toEqual({
      detected_platform: 'win-x64',
      detected_strategy: 'installer',
      detected_archive_format: null,
      detected_installer_kind: 'exe',
    });
    expect(classifyGitHubAsset('mytool_1.0.0_amd64.deb')).toEqual({
      detected_platform: 'linux-x64',
      detected_strategy: 'installer',
      detected_archive_format: null,
      detected_installer_kind: 'deb',
    });
    expect(classifyGitHubAsset('mytool-x86_64.AppImage')).toEqual({
      detected_platform: 'linux-x64',
      detected_strategy: 'single_binary',
      detected_archive_format: null,
      detected_installer_kind: null,
    });
  });

  it('enforces owner pinning on hop 0 and allows GitHub CDN only on redirect hops', () => {
    const owners = ['trusted-org'];
    expect(
      validateDownloadHopUrl('https://github.com/trusted-org/app/releases/download/v1/a.zip', 0, owners, null),
    ).toBe(true);
    expect(
      validateDownloadHopUrl('https://github.com/evil-org/app/releases/download/v1/a.zip', 0, owners, null),
    ).toBe(false);
    // Ownerless CDN blocked on hop 0 when owners pinned, allowed on hop > 0
    expect(
      validateDownloadHopUrl('https://objects.githubusercontent.com/bucket/a.zip', 0, owners, null),
    ).toBe(false);
    expect(
      validateDownloadHopUrl('https://objects.githubusercontent.com/bucket/a.zip', 1, owners, null),
    ).toBe(true);
    // Evil host or other owner always blocked even on hop > 0
    expect(
      validateDownloadHopUrl('https://github.com/evil-org/app/releases/download/v1/a.zip', 1, owners, null),
    ).toBe(false);
    expect(
      validateDownloadHopUrl('https://169.254.169.254/latest/meta-data/', 1, owners, null),
    ).toBe(false);
  });
});
