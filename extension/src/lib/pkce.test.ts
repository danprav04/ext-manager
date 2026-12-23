import { describe, expect, it } from 'vitest';
import {
  base64UrlEncode,
  deriveCodeChallenge,
  generateCodeVerifier,
  generatePkcePair,
} from './pkce';

describe('PKCE (RFC 7636 S256)', () => {
  it('matches RFC 7636 Appendix B S256 test vector', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const expectedChallenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

    await expect(deriveCodeChallenge(verifier)).resolves.toBe(expectedChallenge);
  });

  it('base64url encodes without padding, +, or /', () => {
    const bytes = new Uint8Array([0xfb, 0xff, 0xfe, 0x3e, 0x3f]);
    const encoded = base64UrlEncode(bytes);
    expect(encoded).toBe('-__-Pj8');
    expect(encoded).not.toMatch(/[+/=]/);
  });

  it('generates a valid 64-byte (86-char) URL-safe verifier', () => {
    const v1 = generateCodeVerifier();
    const v2 = generateCodeVerifier();
    expect(v1).toHaveLength(86);
    expect(v1).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
    expect(v1).not.toBe(v2);
  });

  it('rejects out-of-range byte lengths and verifier lengths', async () => {
    expect(() => generateCodeVerifier(16)).toThrow(RangeError);
    expect(() => generateCodeVerifier(120)).toThrow(RangeError);
    await expect(deriveCodeChallenge('short')).rejects.toThrow(RangeError);
    await expect(deriveCodeChallenge('a'.repeat(129))).rejects.toThrow(RangeError);
  });

  it('generatePkcePair produces a consistent verifier/challenge pair', async () => {
    const { codeVerifier, codeChallenge } = await generatePkcePair();
    expect(codeVerifier.length).toBeGreaterThanOrEqual(43);
    expect(codeVerifier.length).toBeLessThanOrEqual(128);
    expect(codeChallenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    await expect(deriveCodeChallenge(codeVerifier)).resolves.toBe(codeChallenge);
  });
});
