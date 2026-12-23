import { describe, expect, it } from 'vitest';
import { NATIVE_ERROR_CODES } from '@extmanager/shared';
import {
  formatOsLabel,
  formatProgressStage,
  isValidActiveOperationState,
  isValidNativeResponse,
  mapNativeError,
} from './native';

const VALID_EXT_ID = 'abcdefghijklmnopabcdefghijklmnop';

describe('mapNativeError (Protocol v2)', () => {
  it('maps every NativeErrorCode to a non-empty user-friendly message', () => {
    for (const code of NATIVE_ERROR_CODES) {
      const msg = mapNativeError(code);
      expect(msg.length).toBeGreaterThan(15);
    }
  });

  it('provides clear security guidance for verification, consent, and elevation errors', () => {
    expect(mapNativeError('SIGNATURE_INVALID')).toMatch(/signature|signing key/i);
    expect(mapNativeError('HASH_MISMATCH')).toMatch(/SHA-256/i);
    expect(mapNativeError('TICKET_EXPIRED')).toMatch(/expired/i);
    expect(mapNativeError('TICKET_REPLAYED')).toMatch(/replay|already been used/i);
    expect(mapNativeError('ARCHIVE_UNSAFE')).toMatch(/traversal|symlink|safety/i);
    expect(mapNativeError('CONSENT_DENIED')).toMatch(/cancelled/i);
    expect(mapNativeError('CONSENT_UI_UNAVAILABLE')).toMatch(/zenity|kdialog|Web Portal/i);
    expect(mapNativeError('ELEVATION_DENIED')).toMatch(/UAC|polkit/i);
    expect(mapNativeError('BUSY')).toMatch(/already in progress/i);
  });

  it('handles client-side native error codes', () => {
    expect(mapNativeError('HOST_NOT_FOUND')).toMatch(/not detected/i);
    expect(mapNativeError('TIMEOUT')).toMatch(/respond in time/i);
    expect(mapNativeError('INVALID_RESPONSE')).toMatch(/unexpected response/i);
  });

  it('bounds raw detail messages for INTERNAL errors', () => {
    expect(mapNativeError('INTERNAL', 'disk full')).toBe('Companion app error: disk full');
    expect(mapNativeError('INTERNAL', 'x'.repeat(200))).toBe(
      'An unexpected error occurred in the Companion app.',
    );
  });
});

describe('isValidNativeResponse (Protocol v2)', () => {
  it('accepts valid responses for every v2 action and progress event', () => {
    expect(
      isValidNativeResponse({
        ok: true,
        action: 'ping',
        reqId: 'r1',
        version: '2.0.0',
        os: 'linux',
        arch: 'x64',
        platform: 'linux-x64',
        policyWritable: true,
        managedDir: '/home/u/.local/share/tool-manager',
        consentUi: 'zenity',
        polkitAgent: true,
        chromeVariant: 'chrome',
        keyIds: ['k1'],
      }),
    ).toBe(true);

    expect(
      isValidNativeResponse({
        ok: true,
        event: 'progress',
        reqId: 'r1',
        stage: 'downloading',
        percent: 42,
        message: 'Downloading artifact…',
      }),
    ).toBe(true);

    expect(
      isValidNativeResponse({
        ok: true,
        action: 'state',
        apps: [],
        managedExtensions: [VALID_EXT_ID],
      }),
    ).toBe(true);

    expect(
      isValidNativeResponse({
        ok: true,
        action: 'execute',
        itemId: 'log-cli',
        itemType: 'utility_app',
        op: 'install',
        changed: true,
        version: '2.4.0',
      }),
    ).toBe(true);

    expect(
      isValidNativeResponse({
        ok: true,
        action: 'uninstall_revoked',
        itemId: VALID_EXT_ID,
        itemType: 'chrome_extension',
        changed: true,
      }),
    ).toBe(true);

    expect(
      isValidNativeResponse({
        ok: true,
        action: 'launch',
        itemId: 'log-cli',
        pid: 1234,
      }),
    ).toBe(true);

    expect(isValidNativeResponse({ ok: true, action: 'open_folder', itemId: 'log-cli' })).toBe(
      true,
    );
    expect(isValidNativeResponse({ ok: true, action: 'logs', lines: ['line 1'] })).toBe(true);
    expect(
      isValidNativeResponse({ ok: true, action: 'self_update', version: '2.1.0', changed: true }),
    ).toBe(true);
    expect(
      isValidNativeResponse({ ok: false, error: 'HASH_MISMATCH', message: 'sha mismatch' }),
    ).toBe(true);
  });

  it('rejects malformed or unsafe native v2 responses', () => {
    expect(isValidNativeResponse(null)).toBe(false);
    expect(isValidNativeResponse({ ok: true, action: 'ping', version: '1', os: 'bsd' })).toBe(false);
    expect(isValidNativeResponse({ ok: true, event: 'progress', stage: 'shell', message: 'x' })).toBe(
      false,
    );
    expect(
      isValidNativeResponse({
        ok: true,
        action: 'list',
        entries: [
          {
            extensionId: VALID_EXT_ID,
            updateUrl: 'https://assets.example-r2.dev/extensions/update.xml',
          },
          {
            extensionId: VALID_EXT_ID,
            updateUrl: 'https://intranet.corp.internal/chrome/update.xml',
          },
        ],
      }),
    ).toBe(true);
    expect(
      isValidNativeResponse({
        ok: true,
        action: 'list',
        entries: [{ extensionId: 'not-a-valid-id', updateUrl: 'https://example.com/update.xml' }],
      }),
    ).toBe(false);
    expect(
      isValidNativeResponse({
        ok: true,
        action: 'list',
        entries: [{ extensionId: VALID_EXT_ID, updateUrl: 123 }],
      }),
    ).toBe(false);
    expect(isValidNativeResponse({ ok: false, error: 'UNKNOWN_CODE', message: 'nope' })).toBe(
      false,
    );
  });

  it('validates ActiveOperationState and formats stages/OS labels', () => {
    expect(
      isValidActiveOperationState({
        reqId: 'req-1',
        opKind: 'execute',
        itemName: 'Log CLI',
        stage: 'hashing',
        percent: 80,
        message: 'Checking SHA-256…',
        status: 'running',
        updatedAt: Date.now(),
      }),
    ).toBe(true);
    expect(isValidActiveOperationState({ reqId: 'req-1', status: 'weird' })).toBe(false);
    expect(formatProgressStage('consent')).toMatch(/confirmation/i);
    expect(formatOsLabel('windows')).toBe('Windows');
    expect(formatOsLabel('linux')).toBe('Linux');
    expect(formatOsLabel('other')).toBe('Other OS');
  });
});
