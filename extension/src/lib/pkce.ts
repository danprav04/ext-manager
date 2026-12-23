/**
 * RFC 7636 PKCE (S256) helpers using Web Crypto APIs (works in MV3 service workers and Node 22).
 */

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Generates a cryptographically random PKCE code_verifier.
 * Default 64 random bytes encodes to 86 base64url chars (RFC 7636 allows 43..128).
 */
export function generateCodeVerifier(byteLength = 64): string {
  if (!Number.isInteger(byteLength) || byteLength < 32 || byteLength > 96) {
    throw new RangeError('PKCE byteLength must be an integer between 32 and 96.');
  }
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

/** Computes BASE64URL(SHA256(ASCII(codeVerifier))). */
export async function deriveCodeChallenge(codeVerifier: string): Promise<string> {
  if (codeVerifier.length < 43 || codeVerifier.length > 128) {
    throw new RangeError('PKCE code_verifier must be between 43 and 128 characters.');
  }
  const encoder = new TextEncoder();
  const data = encoder.encode(codeVerifier);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return base64UrlEncode(new Uint8Array(digest));
}

export async function generatePkcePair(): Promise<PkcePair> {
  const codeVerifier = generateCodeVerifier(64);
  const codeChallenge = await deriveCodeChallenge(codeVerifier);
  return { codeVerifier, codeChallenge };
}
