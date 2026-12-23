import { describe, expect, it, vi } from 'vitest';
import { fetchCatalogItems } from './api';
import { isValidExtensionRequest } from './messages';
import { isTrustedExtensionSender, safeExternalUrl, safeHttpsUrl } from './security';

const EXT_ID = 'abcdefghijklmnopabcdefghijklmnop';

describe('security helpers', () => {
  it('safeHttpsUrl allows only credential-free HTTPS URLs', () => {
    expect(safeHttpsUrl('https://cdn.example.com/icon.png')).toBe(
      'https://cdn.example.com/icon.png',
    );
    expect(safeHttpsUrl('http://cdn.example.com/icon.png')).toBeNull();
    expect(safeHttpsUrl('javascript:alert(1)')).toBeNull();
    expect(safeHttpsUrl('data:image/svg+xml,<svg/>')).toBeNull();
    expect(safeHttpsUrl('https://user:pass@example.com/icon.png')).toBeNull();
    expect(safeHttpsUrl(null)).toBeNull();
  });

  it('safeExternalUrl allows HTTPS and loopback HTTP only', () => {
    expect(safeExternalUrl('https://ext-manager.example.workers.dev')).toBe(
      'https://ext-manager.example.workers.dev/',
    );
    expect(safeExternalUrl('http://localhost:8787')).toBe('http://localhost:8787/');
    expect(safeExternalUrl('http://127.0.0.1:8787')).toBe('http://127.0.0.1:8787/');
    expect(safeExternalUrl('http://example.com')).toBeNull();
    expect(safeExternalUrl('javascript:void(0)')).toBeNull();
  });

  it('isTrustedExtensionSender allows only own top-level popup/catalog pages', () => {
    expect(
      isTrustedExtensionSender(
        { id: EXT_ID, url: `chrome-extension://${EXT_ID}/popup.html` },
        EXT_ID,
      ),
    ).toBe(true);

    expect(
      isTrustedExtensionSender(
        {
          id: EXT_ID,
          url: `chrome-extension://${EXT_ID}/catalog.html`,
          tab: { id: 1 } as chrome.tabs.Tab,
          frameId: 0,
        },
        EXT_ID,
      ),
    ).toBe(true);

    expect(
      isTrustedExtensionSender(
        { id: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', url: `chrome-extension://${EXT_ID}/popup.html` },
        EXT_ID,
      ),
    ).toBe(false);

    expect(
      isTrustedExtensionSender(
        { id: EXT_ID, url: 'https://example.com/popup.html', tab: { id: 2 } as chrome.tabs.Tab },
        EXT_ID,
      ),
    ).toBe(false);

    expect(
      isTrustedExtensionSender(
        { id: EXT_ID, url: `chrome-extension://${EXT_ID}/catalog.html`, frameId: 3 },
        EXT_ID,
      ),
    ).toBe(false);

    expect(isTrustedExtensionSender({ id: EXT_ID }, EXT_ID)).toBe(false);
  });

  it('isValidExtensionRequest strictly validates v2 internal message payloads', () => {
    expect(
      isValidExtensionRequest({
        type: 'companion.execute',
        itemId: 'log-triage-cli',
        itemName: 'Log Triage CLI',
        itemType: 'utility_app',
        platform: 'linux-x64',
        op: 'install',
      }),
    ).toBe(true);

    expect(
      isValidExtensionRequest({
        type: 'companion.execute',
        itemId: '../escape',
        itemName: 'Bad',
        itemType: 'utility_app',
        platform: 'linux-x64',
        op: 'install',
      }),
    ).toBe(false);

    expect(
      isValidExtensionRequest({
        type: 'companion.launch',
        itemId: 'log-triage-cli',
        useToolSecrets: true,
      }),
    ).toBe(true);

    expect(
      isValidExtensionRequest({ type: 'companion.launch', itemId: 'global', useToolSecrets: false }),
    ).toBe(false);
    expect(
      isValidExtensionRequest({ type: 'companion.launch', itemId: 'INVALID_ID', useToolSecrets: false }),
    ).toBe(false);
    expect(isValidExtensionRequest({ type: 'companion.logs', limit: 50 })).toBe(true);
    expect(isValidExtensionRequest({ type: 'companion.logs', limit: 9999 })).toBe(false);
    expect(isValidExtensionRequest({ type: 'companion.install', extensionId: EXT_ID })).toBe(false);
  });
});

describe('API 401 handling', () => {
  it('invokes onUnauthorized on 401 responses from /api/items', async () => {
    const onUnauthorized = vi.fn();
    const fetchFn = vi.fn(
      async () =>
        new Response(
          JSON.stringify({ error: { code: 'UNAUTHENTICATED', message: 'Expired' } }),
          { status: 401 },
        ),
    );

    const result = await fetchCatalogItems({
      apiBaseUrl: 'https://ext-manager.example.workers.dev',
      token: 'tok_1234567890abcdef',
      onUnauthorized,
      fetchFn: fetchFn as unknown as typeof fetch,
    });

    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.status).toBe(401);
      expect(result.code).toBe('UNAUTHENTICATED');
    }
    expect(fetchFn).toHaveBeenCalledWith(
      'https://ext-manager.example.workers.dev/api/items',
      expect.objectContaining({
        headers: expect.objectContaining({ Authorization: 'Bearer tok_1234567890abcdef' }),
      }),
    );
  });
});
