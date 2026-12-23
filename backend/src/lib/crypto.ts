import { bytesToHex, sha256Bytes } from './tokens';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const CURRENT_KEY_VERSION = 1;
const MASTER_KEY_BYTES = 32; // AES-256
const GCM_IV_BYTES = 12; // 96-bit recommended nonce

export interface SecretAadContext {
  scope: string;
  name: string;
  id: string;
}

export interface EncryptedSecret {
  ciphertext_b64: string;
  iv_b64: string;
  key_version: number;
}

export function encodeBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function decodeBase64(input: string): Uint8Array {
  const trimmed = input.trim();
  if (trimmed.length === 0 || trimmed.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(trimmed)) {
    throw new Error('Invalid base64 encoding');
  }
  const binary = atob(trimmed);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function decodeMasterKey(masterKeyB64: string): Uint8Array {
  if (typeof masterKeyB64 !== 'string' || masterKeyB64.trim().length === 0) {
    throw new Error('MASTER_ENCRYPTION_KEY is not configured');
  }
  const raw = decodeBase64(masterKeyB64);
  if (raw.byteLength !== MASTER_KEY_BYTES) {
    throw new Error(`MASTER_ENCRYPTION_KEY must decode to exactly ${MASTER_KEY_BYTES} bytes`);
  }
  return raw;
}

// Per-isolate non-extractable CryptoKey cache, keyed by SHA-256 fingerprint (no raw key retained in JS).
let cachedAesKey: { fingerprint: string; key: CryptoKey } | null = null;

async function getAesKey(masterKeyB64: string): Promise<CryptoKey> {
  const keyBytes = decodeMasterKey(masterKeyB64);
  const fingerprint = bytesToHex(await sha256Bytes(keyBytes));
  if (cachedAesKey && cachedAesKey.fingerprint === fingerprint) {
    return cachedAesKey.key;
  }
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt'],
  );
  cachedAesKey = { fingerprint, key };
  return key;
}

export function buildSecretAad(ctx: SecretAadContext): Uint8Array {
  return textEncoder.encode(`extmgr:v1|${ctx.scope}|${ctx.name}|${ctx.id}`);
}

export async function encryptSecret(
  masterKeyB64: string,
  plaintext: string,
  aadContext: SecretAadContext,
): Promise<EncryptedSecret> {
  const key = await getAesKey(masterKeyB64);
  const iv = new Uint8Array(GCM_IV_BYTES);
  crypto.getRandomValues(iv);
  const additionalData = buildSecretAad(aadContext);

  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData },
    key,
    textEncoder.encode(plaintext),
  );

  return {
    ciphertext_b64: encodeBase64(new Uint8Array(ciphertext)),
    iv_b64: encodeBase64(iv),
    key_version: CURRENT_KEY_VERSION,
  };
}

export async function decryptSecret(
  masterKeyB64: string,
  ciphertextB64: string,
  ivB64: string,
  aadContext: SecretAadContext,
): Promise<string> {
  const key = await getAesKey(masterKeyB64);
  const iv = decodeBase64(ivB64);
  if (iv.byteLength !== GCM_IV_BYTES) {
    throw new Error('Invalid AES-GCM IV length');
  }
  const ciphertext = decodeBase64(ciphertextB64);
  const additionalData = buildSecretAad(aadContext);

  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData },
    key,
    ciphertext,
  );
  return textDecoder.decode(plaintext);
}
