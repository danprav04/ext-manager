#!/usr/bin/env node
/**
 * Generates an RSA-2048 key pair for pinning the Chrome MV3 extension ID.
 * - Writes the private PKCS#8 PEM to extension/keys/extension-key.pem (gitignored, mode 0600).
 * - Prints the base64 DER public key for EXTENSION_PUBLIC_KEY (manifest `key`).
 * - Prints the derived 32-char Chrome extension ID (SHA-256(DER)[:32 hex] mapped 0-f -> a-p).
 *
 * Pass --force to overwrite an existing key file.
 */
import { createHash, generateKeyPairSync } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = dirname(fileURLToPath(import.meta.url));
const extDir = resolve(scriptDir, '..');
const keysDir = resolve(extDir, 'keys');
const privateKeyPath = resolve(keysDir, 'extension-key.pem');
const force = process.argv.includes('--force');

if (existsSync(privateKeyPath) && !force) {
  console.error(
    `Refusing to overwrite existing key at ${privateKeyPath}.\n` +
      `Re-run with --force if you really want to rotate the pinned extension ID.`,
  );
  process.exit(1);
}

const { publicKey, privateKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'der' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

mkdirSync(keysDir, { recursive: true, mode: 0o700 });
writeFileSync(privateKeyPath, privateKey, { mode: 0o600 });
chmodSync(privateKeyPath, 0o600);

const publicKeyB64 = publicKey.toString('base64');
const digestHex = createHash('sha256').update(publicKey).digest('hex').slice(0, 32);
let extensionId = '';
for (const ch of digestHex) {
  extensionId += String.fromCharCode(97 + Number.parseInt(ch, 16));
}

console.log('Generated RSA-2048 key pair for Extension Manager.');
console.log(`Private key saved (gitignored, 0600): ${privateKeyPath}`);
console.log('Keep the private key safe and NEVER commit it.\n');
console.log(`EXTENSION_ID=${extensionId}`);
console.log(`EXTENSION_ORIGIN=chrome-extension://${extensionId}`);
console.log(`REDIRECT_URL=https://${extensionId}.chromiumapp.org/cb\n`);
console.log(`EXTENSION_PUBLIC_KEY=${publicKeyB64}`);
