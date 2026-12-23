import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  EXTENSION_CSP,
  EXTENSION_DESCRIPTION,
  EXTENSION_NAME,
  EXTENSION_PERMISSIONS,
  buildManifest,
  deriveExtensionIdFromPublicKey,
  resolveBuildEnv,
} from './manifest.config';

describe('build-time manifest config validation', () => {
  it('accepts HTTPS origin and localhost HTTP for dev', () => {
    const prod = resolveBuildEnv(
      { VITE_API_BASE_URL: 'https://ext-manager.example.workers.dev' },
      '0.1.0',
    );
    expect(prod.apiBaseUrl).toBe('https://ext-manager.example.workers.dev');
    expect(prod.adminWebUrl).toBe('https://ext-manager.example.workers.dev');

    const dev = resolveBuildEnv({ VITE_API_BASE_URL: 'http://127.0.0.1:8787' }, '0.1.0');
    expect(dev.apiBaseUrl).toBe('http://127.0.0.1:8787');
  });

  it('rejects missing, insecure non-local, or path/credential URLs', () => {
    expect(() => resolveBuildEnv({}, '0.1.0')).toThrow(/VITE_API_BASE_URL/);
    expect(() =>
      resolveBuildEnv({ VITE_API_BASE_URL: 'http://example.workers.dev' }, '0.1.0'),
    ).toThrow(/https/i);
    expect(() =>
      resolveBuildEnv({ VITE_API_BASE_URL: 'https://u:p@example.workers.dev' }, '0.1.0'),
    ).toThrow(/credentials/i);
    expect(() =>
      resolveBuildEnv({ VITE_API_BASE_URL: 'https://example.workers.dev/api' }, '0.1.0'),
    ).toThrow(/path/i);
  });

  it('produces CWS-compliant MV3 manifest with exact permissions and single host origin', () => {
    const { publicKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'der' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const pubB64 = publicKey.toString('base64');
    const id = deriveExtensionIdFromPublicKey(pubB64);
    expect(id).toMatch(/^[a-p]{32}$/);

    const config = resolveBuildEnv(
      {
        VITE_API_BASE_URL: 'https://ext-manager.example.workers.dev',
        EXTENSION_PUBLIC_KEY: pubB64,
      },
      '0.1.0',
    );
    const manifest = buildManifest(config);
    expect(manifest.name).toBe(EXTENSION_NAME);
    expect(manifest.description).toBe(EXTENSION_DESCRIPTION);
    expect(manifest.permissions).toEqual(['nativeMessaging', 'management', 'identity', 'storage']);
    expect(manifest.permissions).toEqual([...EXTENSION_PERMISSIONS]);
    expect(manifest.host_permissions).toEqual(['https://ext-manager.example.workers.dev/*']);
    expect(manifest.content_security_policy.extension_pages).toBe(EXTENSION_CSP);
    expect(manifest.background).toEqual({ service_worker: 'background.js', type: 'module' });
    expect(manifest.key).toBe(pubB64);
    expect(manifest.minimum_chrome_version).toBe('116');
    expect(manifest).not.toHaveProperty('externally_connectable');
    expect(manifest).not.toHaveProperty('content_scripts');
  });
});
