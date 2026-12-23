import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ItemArtifact } from '@extmanager/shared';
import {
  ApiClientError,
  api,
  formatApiError,
  setReauthRequiredHandler,
  setUnauthorizedHandler,
} from './api';
import {
  buildPackageManagerCommand,
  buildVerifyCommand,
  formatBytes,
  friendlyAuthError,
  safeHttpsUrl,
} from './utils';

afterEach(() => {
  vi.unstubAllGlobals();
  setUnauthorizedHandler(null);
  setReauthRequiredHandler(null);
});

function mockFetchResponse(status: number, body?: unknown) {
  const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => {
    const responseBody = status === 204 || body === undefined ? null : JSON.stringify(body);
    return new Response(responseBody, {
      status,
      headers: status === 204 ? undefined : { 'Content-Type': 'application/json' },
    });
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

describe('api client (v2)', () => {
  it('sends same-origin credentials and omits CSRF header on GET endpoints', async () => {
    const fetchMock = mockFetchResponse(200, []);
    await api.listUserItems();
    await api.listItems();
    await api.listCompanionReleases();
    await api.listUserSessions('Alice@Example.COM');

    expect(fetchMock).toHaveBeenCalledTimes(4);
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/items');
    expect(fetchMock.mock.calls[1]?.[0]).toBe('/api/admin/items');
    expect(fetchMock.mock.calls[2]?.[0]).toBe('/api/admin/companion-releases');
    expect(fetchMock.mock.calls[3]?.[0]).toBe('/api/admin/users/alice%40example.com/sessions');

    for (const [, init] of fetchMock.mock.calls) {
      expect(init?.method).toBe('GET');
      expect(init?.credentials).toBe('same-origin');
      const headers = new Headers(init?.headers);
      expect(headers.get('X-EM-CSRF')).toBeNull();
    }
  });

  it('includes platform query param on companion latest endpoint', async () => {
    const fetchMock = mockFetchResponse(200, { release: null });
    await api.getLatestCompanionRelease('win-x64');
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/companion/latest?platform=win-x64');
  });

  it('sends X-EM-CSRF: 1 and Content-Type: application/json on every v2 mutation', async () => {
    const fetchMock = mockFetchResponse(204);

    await api.logout();
    await api.deleteItem('my-tool');
    await api.upsertArtifact('my-tool', {
      platform: 'linux-x64',
      strategy: 'single_binary',
      version: '1.2.3',
      url: 'https://github.com/org/repo/releases/download/v1.2.3/my-tool',
      sha256: 'a'.repeat(64),
      filename: 'my-tool',
    });
    await api.deleteArtifact('my-tool', 'linux-x64');
    await api.upsertCompanionRelease('win-x64', {
      version: '2.0.0',
      url: 'https://github.com/org/repo/releases/download/v2.0.0/comp.zip',
      sha256: 'b'.repeat(64),
    });
    await api.deleteCompanionRelease('win-x64');
    await api.importGitHubRelease({ repo: 'org/repo', tag: 'v1.0.0' });
    await api.computeSha256({ url: 'https://github.com/org/repo/releases/download/v1.0.0/a.zip' });
    await api.grantAccess('Alice@Example.COM', ['my-tool']);
    await api.revokeAccess('Alice@Example.COM', ['my-tool']);
    await api.changeUserRole('Bob@Example.COM', 'admin');
    await api.revokeSession('sess-1');
    await api.revokeAllUserSessions('Bob@Example.COM');
    await api.createSecret({
      name: 'API_KEY',
      scope: 'my-tool',
      value: 'super-secret',
      tool_readable: true,
    });
    await api.revealSecret('sec-1');

    expect(fetchMock).toHaveBeenCalledTimes(15);
    for (const [, init] of fetchMock.mock.calls) {
      expect(init?.credentials).toBe('same-origin');
      const headers = new Headers(init?.headers);
      expect(headers.get('X-EM-CSRF')).toBe('1');
      expect(headers.get('Content-Type')).toBe('application/json');
    }

    expect(JSON.parse(String(fetchMock.mock.calls[8]?.[1]?.body))).toEqual({
      email: 'alice@example.com',
      item_ids: ['my-tool'],
    });
    expect(fetchMock.mock.calls[10]?.[0]).toBe('/api/admin/users/bob%40example.com/role');
    expect(fetchMock.mock.calls[11]?.[0]).toBe('/api/admin/sessions/sess-1');
    expect(fetchMock.mock.calls[12]?.[0]).toBe('/api/admin/users/bob%40example.com/sessions');
    expect(JSON.parse(String(fetchMock.mock.calls[13]?.[1]?.body))).toMatchObject({
      tool_readable: true,
      scope: 'my-tool',
    });
    expect(fetchMock.mock.calls[14]?.[1]?.cache).toBe('no-store');
  });

  it('triggers global 401 handler on UNAUTHENTICATED', async () => {
    const on401 = vi.fn();
    setUnauthorizedHandler(on401);
    mockFetchResponse(401, {
      error: { code: 'UNAUTHENTICATED', message: 'Session expired' },
    });

    await expect(api.listUsers()).rejects.toMatchObject({
      name: 'ApiClientError',
      status: 401,
      code: 'UNAUTHENTICATED',
    });
    expect(on401).toHaveBeenCalledTimes(1);
  });

  it('triggers global REAUTH_REQUIRED handler on 403 step-up failure', async () => {
    const onReauth = vi.fn();
    setReauthRequiredHandler(onReauth);
    mockFetchResponse(403, {
      error: { code: 'REAUTH_REQUIRED', message: 'Please re-authenticate with Google.' },
    });

    await expect(api.changeUserRole('alice@example.com', 'admin')).rejects.toMatchObject({
      status: 403,
      code: 'REAUTH_REQUIRED',
    });
    expect(onReauth).toHaveBeenCalledWith('Please re-authenticate with Google.');
  });

  it('formats LAST_ADMIN and REAUTH_REQUIRED errors clearly', () => {
    expect(formatApiError(new ApiClientError(409, 'LAST_ADMIN', 'last admin'))).toContain(
      'LAST_ADMIN',
    );
    expect(formatApiError(new ApiClientError(403, 'REAUTH_REQUIRED', 'reauth'))).toContain(
      'REAUTH_REQUIRED',
    );
  });

  it('suppresses global 401 handler when requested', async () => {
    const on401 = vi.fn();
    setUnauthorizedHandler(on401);
    mockFetchResponse(401, {
      error: { code: 'UNAUTHENTICATED', message: 'Not signed in' },
    });

    await expect(api.me({ suppressUnauthorized: true })).rejects.toBeInstanceOf(ApiClientError);
    expect(on401).not.toHaveBeenCalled();
  });

  it('builds audit log query string omitting undefined/empty params', async () => {
    const fetchMock = mockFetchResponse(200, { items: [], next_cursor: null });
    await api.listAuditLogs({
      actor: 'admin@example.com',
      action: 'secret.tool_fetch',
      target_type: 'secret',
      cursor: '42',
      limit: 50,
    });
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      '/api/admin/audit-logs?actor=admin%40example.com&action=secret.tool_fetch&target_type=secret&cursor=42&limit=50',
    );
  });
});

describe('utils', () => {
  it('validates safe https URLs', () => {
    expect(safeHttpsUrl('https://github.com/org/repo')).toBe('https://github.com/org/repo');
    expect(safeHttpsUrl('javascript:alert(1)')).toBeNull();
    expect(safeHttpsUrl('http://example.com/icon.png')).toBeNull();
    expect(safeHttpsUrl('https://user:pass@github.com/org/repo')).toBeNull();
    expect(safeHttpsUrl('')).toBeNull();
  });

  it('builds hardened OS verification commands and package manager commands', () => {
    expect(buildVerifyCommand('win-x64', 'app.zip')).toBe("Get-FileHash -Algorithm SHA256 'app.zip'");
    expect(buildVerifyCommand('linux-x64', 'app.tar.gz')).toBe("sha256sum 'app.tar.gz'");
    expect(buildVerifyCommand('linux-x64', "a'$(id)`b`;\n")).toBe("sha256sum 'aidb'");
    expect(buildVerifyCommand('win-x64', "app'$(calc).zip")).toBe("Get-FileHash -Algorithm SHA256 'appcalc.zip'");
    expect(buildVerifyCommand('linux-x64', '   ')).toBe("sha256sum 'download.bin'");
    expect(buildVerifyCommand('linux-x64', '..')).toBe("sha256sum 'download.bin'");
    expect(buildVerifyCommand('win-x64', '$;`"\n')).toBe("Get-FileHash -Algorithm SHA256 'download.bin'");

    const base: ItemArtifact = {
      id: 'a1',
      item_id: 'my-tool',
      platform: 'win-x64',
      strategy: 'package_manager',
      version: '1.0.0',
      url: null,
      sha256: null,
      size_bytes: null,
      filename: null,
      archive_format: null,
      entrypoint: null,
      launch_args: [],
      installer_kind: null,
      deb_package: null,
      pm_kind: 'winget',
      pm_package_id: 'Publisher.Tool',
      pm_version: '1.0.0',
      create_shortcut: false,
      cli_shim_name: null,
      updated_by: 'admin@example.com',
      updated_at: 0,
    };
    expect(buildPackageManagerCommand(base)).toBe(
      'winget install --id Publisher.Tool --exact --version 1.0.0 --source winget',
    );
    expect(
      buildPackageManagerCommand({ ...base, platform: 'linux-x64', pm_kind: 'flatpak', pm_package_id: 'org.example.Tool', pm_version: null }),
    ).toBe('flatpak install org.example.Tool');
    expect(
      buildPackageManagerCommand({ ...base, platform: 'linux-x64', pm_kind: 'apt', pm_package_id: 'ripgrep', pm_version: '14.0.0' }),
    ).toBe('sudo apt-get install ripgrep=14.0.0');
  });

  it('maps backend auth error codes to friendly messages', () => {
    expect(friendlyAuthError('oauth_denied')).toContain('cancelled');
    expect(friendlyAuthError('access_denied')).toContain('cancelled');
    expect(friendlyAuthError('reauth_stale')).toBe(
      'Your Google re-authentication was not recent enough. Please complete sign-in again.',
    );
    expect(friendlyAuthError('missing_code')).not.toContain('code:');
    expect(friendlyAuthError('invalid_token')).not.toContain('code:');
    expect(friendlyAuthError('server_misconfigured')).not.toContain('code:');
    expect(friendlyAuthError('user_upsert_failed')).not.toContain('code:');
  });

  it('formats byte sizes cleanly', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(formatBytes(5 * 1024 * 1024)).toBe('5.0 MB');
    expect(formatBytes(null)).toBe('—');
  });
});
