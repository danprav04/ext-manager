const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1']);

export const ALLOWED_EXTENSION_PAGES = ['/popup.html', '/catalog.html'] as const;

/**
 * Validates that an image URL (e.g. extension icon_url or user avatar_url) uses HTTPS
 * with no embedded credentials. Returns normalized URL string or null.
 */
export function safeHttpsUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:') return null;
  if (parsed.username || parsed.password) return null;
  return parsed.toString();
}

/**
 * Validates an external link target (Admin Web or Companion Releases page).
 * Allows https:, or http://localhost / http://127.0.0.1 for local development.
 */
export function safeExternalUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  const isHttps = parsed.protocol === 'https:';
  const isDevHttp =
    parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  if (!isHttps && !isDevHttp) return null;
  if (parsed.username || parsed.password) return null;
  return parsed.toString();
}

export function isValidExtensionPageUrl(
  rawUrl: string,
  extensionId: string,
  allowedPages: readonly string[] = ALLOWED_EXTENSION_PAGES,
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'chrome-extension:') return false;
  if (parsed.hostname !== extensionId) return false;
  if (parsed.username || parsed.password || parsed.port) return false;
  return allowedPages.includes(parsed.pathname);
}

/**
 * Verifies that a chrome.runtime.onMessage sender originates from one of our
 * own top-level extension pages (popup.html or catalog.html), never from a
 * content script, web page, iframe, or other extension.
 */
export function isTrustedExtensionSender(
  sender: Pick<chrome.runtime.MessageSender, 'id' | 'url' | 'tab' | 'frameId'>,
  expectedExtensionId: string,
  allowedPages: readonly string[] = ALLOWED_EXTENSION_PAGES,
): boolean {
  if (!expectedExtensionId || sender.id !== expectedExtensionId) {
    return false;
  }
  if (sender.frameId !== undefined && sender.frameId !== 0) {
    return false;
  }
  // If sender.tab is present (e.g. catalog.html opened in a browser tab, or a content script),
  // require sender.url to explicitly match one of our extension HTML pages.
  if (sender.tab !== undefined) {
    if (!sender.url) return false;
    return isValidExtensionPageUrl(sender.url, expectedExtensionId, allowedPages);
  }
  if (sender.url !== undefined) {
    return isValidExtensionPageUrl(sender.url, expectedExtensionId, allowedPages);
  }
  return false;
}
