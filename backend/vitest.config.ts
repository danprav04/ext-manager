import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { cloudflareTest, readD1Migrations } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// Deterministic test-only keys (NEVER used in production).
const TEST_MASTER_KEY_B64 = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=';
// RFC 8032 §7.1 Vector 1 wrapped as PKCS#8 DER (test-only).
const TEST_SIGNING_PRIVATE_KEY_B64 =
  'MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g';

export default defineConfig({
  plugins: [
    cloudflareTest(async () => {
      const migrations = await readD1Migrations(path.join(__dirname, 'migrations'));
      return {
        wrangler: {
          configPath: './wrangler.toml',
        },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
            GOOGLE_CLIENT_ID: 'test-google-client-id.apps.googleusercontent.com',
            GOOGLE_CLIENT_SECRET: 'test-google-client-secret',
            PUBLIC_BASE_URL: 'https://ext-manager.test',
            ADMIN_WEB_ORIGIN: 'https://ext-manager.test',
            MANAGER_EXTENSION_ID: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
            ADMIN_EMAIL: 'admin@example.com',
            ALLOWED_EMAIL_DOMAINS: '',
            AUDIT_RETENTION_DAYS: '365',
            R2_PUBLIC_HOST: 'downloads.example.com',
            ALLOWED_GITHUB_OWNERS: '',
            SIGNING_KEY_ID: 'k1',
            JWT_SECRET: 'test-jwt-secret-value-at-least-32-bytes-long',
            MASTER_ENCRYPTION_KEY: TEST_MASTER_KEY_B64,
            SIGNING_PRIVATE_KEY: TEST_SIGNING_PRIVATE_KEY_B64,
          },
        },
      };
    }),
  ],
  test: {
    setupFiles: ['./test/apply-migrations.ts'],
  },
});
