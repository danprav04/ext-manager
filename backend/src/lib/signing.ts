import {
  type SignedTicketEnvelope,
  TICKET_DOMAIN_PREFIX,
} from '@extmanager/shared';
import { decodeBase64 } from './crypto';
import { base64UrlDecode, base64UrlEncode, bytesToHex, sha256Bytes } from './tokens';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

type Ed25519Algorithm =
  | { name: 'Ed25519' }
  | { name: 'NODE-ED25519'; namedCurve: 'NODE-ED25519' };

const ED25519_CANDIDATES: readonly Ed25519Algorithm[] = [
  { name: 'Ed25519' },
  { name: 'NODE-ED25519', namedCurve: 'NODE-ED25519' },
];

// Remember whichever algorithm name the current runtime accepted.
let detectedAlgo: Ed25519Algorithm | null = null;
// Cache imported private CryptoKey per isolate keyed by SHA-256 fingerprint (no raw key kept).
let cachedPrivateKey: { fingerprint: string; key: CryptoKey; algo: Ed25519Algorithm } | null = null;

async function importWithFallback(
  format: 'pkcs8' | 'raw',
  keyBytes: Uint8Array,
  usage: ('sign' | 'verify')[],
): Promise<{ key: CryptoKey; algo: Ed25519Algorithm }> {
  const candidates = detectedAlgo ? [detectedAlgo] : ED25519_CANDIDATES;
  let lastErr: unknown;
  for (const algo of candidates) {
    try {
      const key = await crypto.subtle.importKey(format, keyBytes, algo, false, usage);
      detectedAlgo = algo;
      return { key, algo };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error('Ed25519 is not supported by this runtime');
}

async function getSigningKey(privateKeyB64: string): Promise<{ key: CryptoKey; algo: Ed25519Algorithm }> {
  if (!privateKeyB64 || privateKeyB64.trim().length === 0) {
    throw new Error('SIGNING_PRIVATE_KEY is not configured');
  }
  const keyBytes = decodeBase64(privateKeyB64);
  const fingerprint = bytesToHex(await sha256Bytes(keyBytes));
  if (cachedPrivateKey && cachedPrivateKey.fingerprint === fingerprint) {
    return { key: cachedPrivateKey.key, algo: cachedPrivateKey.algo };
  }
  const imported = await importWithFallback('pkcs8', keyBytes, ['sign']);
  cachedPrivateKey = { fingerprint, key: imported.key, algo: imported.algo };
  return imported;
}

export async function signTicket(
  payload: object,
  privateKeyB64: string,
  kid: string,
): Promise<SignedTicketEnvelope> {
  const { key, algo } = await getSigningKey(privateKeyB64);
  const payloadBytes = textEncoder.encode(JSON.stringify(payload));
  const payload_b64 = base64UrlEncode(payloadBytes);
  const signingInput = textEncoder.encode(`${TICKET_DOMAIN_PREFIX}${payload_b64}`);
  const sigBuffer = await crypto.subtle.sign(algo, key, signingInput);
  const sig_b64 = base64UrlEncode(new Uint8Array(sigBuffer));
  return { payload_b64, sig_b64, kid };
}

/**
 * Verify a SignedTicketEnvelope against a base64-encoded raw 32-byte Ed25519 public key.
 * Returns the parsed payload on valid signature, or null if invalid.
 */
export async function verifyTicket<T = Record<string, unknown>>(
  envelope: SignedTicketEnvelope,
  rawPublicKeyB64: string,
): Promise<T | null> {
  try {
    const pubBytes = decodeBase64(rawPublicKeyB64);
    if (pubBytes.byteLength !== 32) return null;
    const { key, algo } = await importWithFallback('raw', pubBytes, ['verify']);
    const sigBytes = base64UrlDecode(envelope.sig_b64);
    if (sigBytes.byteLength !== 64) return null;
    const signingInput = textEncoder.encode(`${TICKET_DOMAIN_PREFIX}${envelope.payload_b64}`);
    const valid = await crypto.subtle.verify(algo, key, sigBytes, signingInput);
    if (!valid) return null;
    const payloadBytes = base64UrlDecode(envelope.payload_b64);
    return JSON.parse(textDecoder.decode(payloadBytes)) as T;
  } catch {
    return null;
  }
}
