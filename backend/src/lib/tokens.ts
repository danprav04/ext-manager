const textEncoder = new TextEncoder();

export const CODE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43,128}$/;
export const CODE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;

export function base64UrlEncode(bytes: Uint8Array): string {
  // Chunk to avoid blowing the JS argument stack on large buffers.
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlDecode(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new Error('Invalid base64url string');
  }
  const padded = input.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(input.length / 4) * 4, '=');
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

export function randomBytesBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array> {
  const data = typeof input === 'string' ? textEncoder.encode(input) : input;
  const digest = await crypto.subtle.digest('SHA-256', data);
  return new Uint8Array(digest);
}

export async function sha256Hex(input: string): Promise<string> {
  return bytesToHex(await sha256Bytes(input));
}

export async function sha256Base64Url(input: string): Promise<string> {
  return base64UrlEncode(await sha256Bytes(input));
}

export async function computePkceChallenge(codeVerifier: string): Promise<string> {
  return sha256Base64Url(codeVerifier);
}

export function isValidCodeChallenge(value: unknown): value is string {
  return typeof value === 'string' && CODE_CHALLENGE_RE.test(value);
}

// Per-isolate HMAC key cache keyed by SHA-256 fingerprint (never stores raw secret as key).
let cachedHmacKey: { fingerprint: string; key: CryptoKey } | null = null;

async function importHmacKey(secret: string): Promise<CryptoKey> {
  if (!secret || secret.length < 16) {
    throw new Error('JWT_SECRET must be configured and non-empty');
  }
  const secretBytes = textEncoder.encode(secret);
  const fingerprint = bytesToHex(await sha256Bytes(secretBytes));
  if (cachedHmacKey && cachedHmacKey.fingerprint === fingerprint) {
    return cachedHmacKey.key;
  }
  const key = await crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  cachedHmacKey = { fingerprint, key };
  return key;
}

export async function hmacSha256Hex(secret: string, token: string): Promise<string> {
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, textEncoder.encode(token));
  return bytesToHex(new Uint8Array(sig));
}

/**
 * Constant-time string comparison.
 * Both operands are SHA-256 hashed to fixed 32-byte digests first to avoid leaking length via timing.
 */
export async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  return crypto.subtle.timingSafeEqual(hashA, hashB);
}
