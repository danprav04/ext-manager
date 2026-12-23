import { generateKeyPairSync } from 'node:crypto';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');

const pkcs8Der = privateKey.export({ type: 'pkcs8', format: 'der' });
const spkiDer = publicKey.export({ type: 'spki', format: 'der' });

// RFC 8410 Ed25519 SPKI DER is always 12-byte ASN.1 prefix + 32-byte raw public key.
if (spkiDer.length !== 44) {
  throw new Error(`Unexpected Ed25519 SPKI DER length: ${spkiDer.length}`);
}
const rawPublicKey = spkiDer.subarray(12);

const today = new Date().toISOString().slice(0, 10).replace(/-/g, '');
const suggestedKid = `k${today}`;

console.log(`# Generated Ed25519 ticket-signing keypair`);
console.log(`# Put the private key ONLY in Cloudflare Worker Secrets (never commit it):`);
console.log(`#   wrangler secret put SIGNING_PRIVATE_KEY`);
console.log(`# Put the public key into companion config.json under "signing_keys": { "${suggestedKid}": "..." }`);
console.log('');
console.log(`SIGNING_KEY_ID="${suggestedKid}"`);
console.log(`SIGNING_PRIVATE_KEY="${pkcs8Der.toString('base64')}"`);
console.log(`COMPANION_SIGNING_PUBKEY="${rawPublicKey.toString('base64')}"`);
console.log(`INSTALLER_FLAG=--signing-pubkey "${suggestedKid}:${rawPublicKey.toString('base64')}"`);
