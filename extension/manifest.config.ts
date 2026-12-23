import { createHash } from 'node:crypto';

export const EXTENSION_PERMISSIONS = [
  'nativeMessaging',
  'management',
  'identity',
  'storage',
] as const;

export const EXTENSION_CSP =
  "script-src 'self'; object-src 'none'; base-uri 'none'" as const;

export const MINIMUM_CHROME_VERSION = '116' as const;

export interface BuildEnvConfig {
  apiBaseUrl: string;
  adminWebUrl: string;
  companionReleasesUrl: string;
  extensionPublicKey?: string;
  extensionId?: string;
  version: string;
}

export interface ManifestV3 {
  manifest_version: 3;
  name: string;
  version: string;
  description: string;
  minimum_chrome_version: string;
  permissions: readonly string[];
  host_permissions: string[];
  background: {
    service_worker: string;
    type: 'module';
  };
  action: {
    default_title: string;
    default_popup: string;
    default_icon: Record<'16' | '32' | '48' | '128', string>;
  };
  icons: Record<'16' | '32' | '48' | '128', string>;
  content_security_policy: {
    extension_pages: string;
  };
  key?: string;
}

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1']);

/**
 * Validates a build-time base URL. Only https: is allowed, except http: on
 * localhost/127.0.0.1 for local development. Rejects credentials, query strings,
 * and fragments.
 */
export function validateOriginUrl(
  raw: string | undefined,
  varName: string,
  { required = false, allowPath = false }: { required?: boolean; allowPath?: boolean } = {},
): string {
  const trimmed = raw?.trim() ?? '';
  if (!trimmed) {
    if (required) {
      throw new Error(
        `Missing required env var ${varName}. Example: ${varName}=https://ext-manager.example.workers.dev`,
      );
    }
    return '';
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid URL in ${varName}: "${trimmed}"`);
  }

  const isHttps = parsed.protocol === 'https:';
  const isDevHttp = parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (!isHttps && !isDevHttp) {
    throw new Error(
      `${varName} must use https:// (or http://localhost / http://127.0.0.1 for dev). Got "${trimmed}"`,
    );
  }

  if (parsed.username || parsed.password) {
    throw new Error(`${varName} must not contain credentials.`);
  }
  if (parsed.hash) {
    throw new Error(`${varName} must not contain a URL fragment.`);
  }
  if (!allowPath) {
    if (parsed.search) {
      throw new Error(`${varName} must not contain a query string.`);
    }
    if (parsed.pathname !== '/' && parsed.pathname !== '') {
      throw new Error(
        `${varName} must be an origin without a path (got path "${parsed.pathname}").`,
      );
    }
    return parsed.origin;
  }

  return parsed.toString();
}

/**
 * Derives the Chrome extension ID from a base64-encoded DER SubjectPublicKeyInfo.
 * SHA-256 of DER bytes -> first 32 hex chars mapped 0-9a-f -> a-p.
 */
export function deriveExtensionIdFromPublicKey(publicKeyB64: string): string {
  const normalized = publicKeyB64.replace(/\s+/g, '');
  if (!normalized || !/^[A-Za-z0-9+/]+=*$/.test(normalized)) {
    throw new Error('EXTENSION_PUBLIC_KEY must be a base64-encoded DER public key (no PEM headers).');
  }
  const der = Buffer.from(normalized, 'base64');
  if (der.length < 128) {
    throw new Error(
      `EXTENSION_PUBLIC_KEY appears too short (${der.length} decoded bytes); expected an RSA-2048 DER SubjectPublicKeyInfo.`,
    );
  }
  // Verify canonical round-trip so garbage characters aren't silently ignored by Buffer.from.
  if (der.toString('base64') !== normalized) {
    throw new Error('EXTENSION_PUBLIC_KEY is not valid canonical base64.');
  }

  const hashHex = createHash('sha256').update(der).digest('hex').slice(0, 32);
  let id = '';
  for (const ch of hashHex) {
    const nibble = Number.parseInt(ch, 16);
    id += String.fromCharCode(97 + nibble); // 'a'..'p'
  }
  return id;
}

export function resolveBuildEnv(
  env: Record<string, string | undefined>,
  version: string,
): BuildEnvConfig {
  const apiBaseUrl = validateOriginUrl(env.VITE_API_BASE_URL, 'VITE_API_BASE_URL', {
    required: true,
  });
  const adminWebUrl = env.VITE_ADMIN_WEB_URL?.trim()
    ? validateOriginUrl(env.VITE_ADMIN_WEB_URL, 'VITE_ADMIN_WEB_URL', { allowPath: true })
    : apiBaseUrl;
  const companionReleasesUrl = validateOriginUrl(
    env.VITE_COMPANION_RELEASES_URL,
    'VITE_COMPANION_RELEASES_URL',
    { allowPath: true },
  );

  const rawKey = env.EXTENSION_PUBLIC_KEY?.trim();
  const extensionPublicKey = rawKey ? rawKey.replace(/\s+/g, '') : undefined;
  const extensionId = extensionPublicKey
    ? deriveExtensionIdFromPublicKey(extensionPublicKey)
    : undefined;

  return {
    apiBaseUrl,
    adminWebUrl,
    companionReleasesUrl,
    extensionPublicKey,
    extensionId,
    version,
  };
}

export const EXTENSION_NAME = 'Team Tool & Extension Catalog' as const;
export const EXTENSION_DESCRIPTION =
  'Browse approved team extensions and desktop tools, check local install status, and hand off verified installs to Companion.' as const;

export function buildManifest(config: BuildEnvConfig): ManifestV3 {
  const icons = {
    '16': 'icons/icon-16.png',
    '32': 'icons/icon-32.png',
    '48': 'icons/icon-48.png',
    '128': 'icons/icon-128.png',
  } as const;

  const manifest: ManifestV3 = {
    manifest_version: 3,
    name: EXTENSION_NAME,
    version: config.version,
    description: EXTENSION_DESCRIPTION,
    minimum_chrome_version: MINIMUM_CHROME_VERSION,
    permissions: [...EXTENSION_PERMISSIONS],
    host_permissions: [`${config.apiBaseUrl}/*`],
    background: {
      service_worker: 'background.js',
      type: 'module',
    },
    action: {
      default_title: EXTENSION_NAME,
      default_popup: 'popup.html',
      default_icon: { ...icons },
    },
    icons: { ...icons },
    content_security_policy: {
      extension_pages: EXTENSION_CSP,
    },
  };

  if (config.extensionPublicKey) {
    manifest.key = config.extensionPublicKey;
  }

  return manifest;
}
