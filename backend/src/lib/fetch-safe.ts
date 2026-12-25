import { isAllowedDownloadUrl } from '@extmanager/shared';
import { hasRawPathTraversal } from './artifacts';
import { AppError } from './errors';

export const MAX_REDIRECT_HOPS = 5;

/**
 * Validate a download URL (or redirect hop) against SSRF rules.
 * On hop 0, ALLOWED_GITHUB_OWNERS is strictly enforced on all GitHub hosts.
 * On redirect hops (>0), objects./release-assets.githubusercontent.com are permitted
 * because GitHub redirects verified repo release downloads to ownerless CDN URLs.
 */
export function validateDownloadHopUrl(
  url: string,
  hop: number,
  allowedGithubOwners: readonly string[],
  r2PublicHost: string | null,
): boolean {
  if (hasRawPathTraversal(url)) return false;
  if (hop === 0) {
    return isAllowedDownloadUrl(url, {
      allowedGithubOwners,
      r2PublicHost,
      allowCwsUpdateUrl: false,
    });
  }
  const baseValid = isAllowedDownloadUrl(url, {
    r2PublicHost,
    allowCwsUpdateUrl: false,
  });
  if (!baseValid) return false;

  if (allowedGithubOwners.length > 0) {
    const host = new URL(url).hostname.toLowerCase();
    if (
      host === 'objects.githubusercontent.com' ||
      host === 'release-assets.githubusercontent.com'
    ) {
      return true;
    }
    return isAllowedDownloadUrl(url, {
      allowedGithubOwners,
      r2PublicHost,
      allowCwsUpdateUrl: false,
    });
  }
  return true;
}

/** Reject raw redirect Location values with `.`, `..`, `%2e`, or `\` path segments before `new URL()` resolves them. */
export function hasRedirectLocationTraversal(rawLocation: string): boolean {
  let pathAndRest = rawLocation;
  const schemeIdx = rawLocation.indexOf('://');
  if (schemeIdx !== -1) {
    const pathStart = rawLocation.indexOf('/', schemeIdx + 3);
    pathAndRest = pathStart === -1 ? '' : rawLocation.slice(pathStart);
  } else if (rawLocation.startsWith('//')) {
    const pathStart = rawLocation.indexOf('/', 2);
    pathAndRest = pathStart === -1 ? '' : rawLocation.slice(pathStart);
  }
  const pathEnd = pathAndRest.search(/[?#]/);
  const rawPath = pathEnd === -1 ? pathAndRest : pathAndRest.slice(0, pathEnd);
  if (/%2e/i.test(rawPath) || rawPath.includes('\\')) return true;
  const check = (p: string) =>
    p.split('/').some((seg) => seg === '.' || seg === '..' || seg.includes('\\'));
  if (check(rawPath)) return true;
  try {
    if (check(decodeURIComponent(rawPath))) return true;
  } catch {
    return true;
  }
  return false;
}

export async function fetchAllowlistedWithRedirects(
  initialUrl: string,
  allowedGithubOwners: readonly string[],
  r2PublicHost: string | null,
  headers: Record<string, string>,
  options: { method?: 'GET' | 'HEAD'; signal?: AbortSignal } = {},
): Promise<{ response: Response; finalUrl: string }> {
  let currentUrl = initialUrl;
  const method = options.method ?? 'GET';

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    if (!validateDownloadHopUrl(currentUrl, hop, allowedGithubOwners, r2PublicHost)) {
      throw new AppError(400, 'VALIDATION_FAILED', `Blocked disallowed URL or redirect target at hop ${hop}`);
    }

    const res = await fetch(currentUrl, {
      method,
      redirect: 'manual',
      headers,
      signal: options.signal,
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('Location');
      if (!location) {
        throw new AppError(502, 'UPSTREAM_ERROR', 'Redirect response missing Location header');
      }
      if (hop === MAX_REDIRECT_HOPS) {
        throw new AppError(502, 'UPSTREAM_ERROR', 'Too many redirects');
      }
      if (hasRedirectLocationTraversal(location)) {
        throw new AppError(400, 'VALIDATION_FAILED', 'Blocked redirect Location containing path traversal');
      }
      try {
        currentUrl = new URL(location, currentUrl).toString();
      } catch {
        throw new AppError(502, 'UPSTREAM_ERROR', 'Invalid redirect Location URL');
      }
      continue;
    }

    return { response: res, finalUrl: currentUrl };
  }

  throw new AppError(502, 'UPSTREAM_ERROR', 'Too many redirects');
}

export async function readBoundedText(
  res: Response,
  maxBytes: number,
  label = 'Response body',
): Promise<string> {
  const cl = res.headers.get('Content-Length');
  if (cl) {
    const parsed = Number.parseInt(cl, 10);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      throw new AppError(413, 'PAYLOAD_TOO_LARGE', `${label} exceeds ${maxBytes} byte limit`);
    }
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new AppError(413, 'PAYLOAD_TOO_LARGE', `${label} exceeds ${maxBytes} byte limit`);
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}
