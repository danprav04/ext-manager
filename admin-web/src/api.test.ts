import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ItemArtifact } from '@extmanager/shared';
import {
  ApiClientError,
  api,
  apiRequest,
  formatApiError,
  setAccountPendingHandler,
  setReauthRequiredHandler,
  setUnauthorizedHandler,
} from './api';
import {
  ITEM_TYPE_BADGE_CLASSES,
  ITEM_TYPE_LABELS,
  ITEM_TYPE_SHORT_LABELS,
  MANAGER_EXTENSION_LAUNCH_URI,
  apkFilenameFromUrl,
  buildCompanionInstallCommand,
  buildCompanionSelfInstallCommand,
  buildPackageManagerCommand,
  buildVerifyCommand,
  formatBytes,
  friendlyAuthError,
  getCompanionInstallerLinks,
  getManagerExtensionConfig,
  safeHttpsUrl,
} from './utils';

afterEach(() => {
  vi.unstubAllGlobals();
  setUnauthorizedHandler(null);
  setReauthRequiredHandler(null);
  setAccountPendingHandler(null);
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

  it('fetches manual extension package metadata with no CSRF header', async () => {
    const fetchMock = mockFetchResponse(200, {
      item_id: 'abcdefghijklmnopabcdefghijklmnop',
      version: '1.0.0',
      source: 'zip',
      download_url: 'https://github.com/org/repo/releases/download/v1.0.0/ext.zip',
      filename: 'ext.zip',
      size_bytes: 1234,
      sha256: null,
      release_url: 'https://github.com/org/repo/releases/tag/v1.0.0',
      cws_url: null,
    });
    await api.getExtensionManualPackage('abcdefghijklmnopabcdefghijklmnop');
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      '/api/items/abcdefghijklmnopabcdefghijklmnop/manual-package',
    );
    expect(fetchMock.mock.calls[0]?.[1]?.method).toBe('GET');
    expect(fetchMock.mock.calls[0]?.[1]?.credentials).toBe('same-origin');
    expect(fetchMock.mock.calls[0]?.[1]?.cache).toBe('no-store');
    expect(new Headers(fetchMock.mock.calls[0]?.[1]?.headers).get('X-EM-CSRF')).toBeNull();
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

  it('calls Chrome Policy endpoints with expected HTTP methods and CSRF headers', async () => {
    const fetchMock = mockFetchResponse(200, {});

    await api.getChromePolicyStatus();
    await api.listChromePolicyOrgUnits();
    await api.updateChromePolicyConfig({
      org_unit_id: 'id:03ph8a2z',
      org_unit_name: 'Engineering',
      customer_id: 'my_customer',
      auto_sync: true,
    });
    await api.syncChromePolicy();
    await api.disconnectChromePolicy();

    expect(fetchMock).toHaveBeenCalledTimes(5);

    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/admin/chrome-policy/status');
    expect(fetchMock.mock.calls[0]?.[1]?.method).toBe('GET');
    expect(new Headers(fetchMock.mock.calls[0]?.[1]?.headers).get('X-EM-CSRF')).toBeNull();

    expect(fetchMock.mock.calls[1]?.[0]).toBe('/api/admin/chrome-policy/orgunits');
    expect(fetchMock.mock.calls[1]?.[1]?.method).toBe('GET');
    expect(new Headers(fetchMock.mock.calls[1]?.[1]?.headers).get('X-EM-CSRF')).toBeNull();

    expect(fetchMock.mock.calls[2]?.[0]).toBe('/api/admin/chrome-policy/config');
    expect(fetchMock.mock.calls[2]?.[1]?.method).toBe('PUT');
    expect(new Headers(fetchMock.mock.calls[2]?.[1]?.headers).get('X-EM-CSRF')).toBe('1');
    expect(new Headers(fetchMock.mock.calls[2]?.[1]?.headers).get('Content-Type')).toBe(
      'application/json',
    );
    expect(JSON.parse(String(fetchMock.mock.calls[2]?.[1]?.body))).toEqual({
      org_unit_id: 'id:03ph8a2z',
      org_unit_name: 'Engineering',
      customer_id: 'my_customer',
      auto_sync: true,
    });

    expect(fetchMock.mock.calls[3]?.[0]).toBe('/api/admin/chrome-policy/sync');
    expect(fetchMock.mock.calls[3]?.[1]?.method).toBe('POST');
    expect(new Headers(fetchMock.mock.calls[3]?.[1]?.headers).get('X-EM-CSRF')).toBe('1');

    expect(fetchMock.mock.calls[4]?.[0]).toBe('/api/admin/chrome-policy/disconnect');
    expect(fetchMock.mock.calls[4]?.[1]?.method).toBe('POST');
    expect(new Headers(fetchMock.mock.calls[4]?.[1]?.headers).get('X-EM-CSRF')).toBe('1');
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

  it('pins MANAGER_EXTENSION_LAUNCH_URI with no parameters', () => {
    expect(MANAGER_EXTENSION_LAUNCH_URI).toBe('extmanager://install-manager');
    expect(MANAGER_EXTENSION_LAUNCH_URI).not.toContain('?');
    expect(MANAGER_EXTENSION_LAUNCH_URI).not.toContain('#');
  });

  it('resolves manager extension config with validated override and safe defaults', () => {
    const def = getManagerExtensionConfig();
    expect(def.extensionId).toBe('afodnennijlgmgbbjfmcbhhgcpcdjmlk');
    expect(def.version).toBe('0.1.0');
    expect(def.updateXmlUrl).toBe(
      'https://github.com/danprav04/ext-manager/releases/latest/download/update.xml',
    );
    expect(def.zipUrl).toBe(
      'https://github.com/danprav04/ext-manager/releases/latest/download/extmanager-extension-0.1.0.zip',
    );
    expect(def.releasesUrl).toBe('https://github.com/danprav04/ext-manager/releases/latest');
    expect(def.companionReleasesUrl).toBe('https://github.com/danprav04/ext-manager/releases/latest');
    expect(def.signingPubkey).toBe('k20261223:1jS56j1O07Fd7JUxXbBWnrt75o2uSRnUHBr+9KrlccI=');

    const validOverride = 'abcdefghijklmnopabcdefghijklmnop';
    expect(getManagerExtensionConfig(validOverride).extensionId).toBe(validOverride);
    expect(getManagerExtensionConfig('INVALID_ID').extensionId).toBe(
      'afodnennijlgmgbbjfmcbhhgcpcdjmlk',
    );
    expect(getManagerExtensionConfig('a'.repeat(32)).extensionId).toBe('a'.repeat(32));
    expect(getManagerExtensionConfig('z'.repeat(32)).extensionId).toBe(
      'afodnennijlgmgbbjfmcbhhgcpcdjmlk',
    );
  });

  it('builds self-install CLI fallback commands for Windows and Linux', () => {
    expect(buildCompanionSelfInstallCommand('win-x64')).toBe(
      '& "$env:ProgramFiles\\ExtManager\\ext_manager_host.bat" --install-manager',
    );
    expect(buildCompanionSelfInstallCommand('win-arm64')).toBe(
      '& "$env:ProgramFiles\\ExtManager\\ext_manager_host.bat" --install-manager',
    );
    expect(buildCompanionSelfInstallCommand('linux-x64')).toBe(
      '/opt/extmanager/ext_manager_host.sh --install-manager',
    );
    expect(buildCompanionSelfInstallCommand('linux-arm64')).toBe(
      '/opt/extmanager/ext_manager_host.sh --install-manager',
    );
  });

  it('builds safely quoted companion install commands and rejects unsafe inputs', () => {
    const validOpts = {
      extensionId: 'afodnennijlgmgbbjfmcbhhgcpcdjmlk',
      updateXmlUrl: 'https://github.com/danprav04/ext-manager/releases/latest/download/update.xml',
      signingPubkey: 'k20261223:1jS56j1O07Fd7JUxXbBWnrt75o2uSRnUHBr+9KrlccI=',
      apiBaseUrl: 'https://portal.example.com',
      companionVersion: '2.1.0',
    };

    const winCmd = buildCompanionInstallCommand('win-x64', validOpts);
    expect(winCmd).toContain('# Companion v2.1.0\n');
    expect(winCmd).toContain("-ExtensionId 'afodnennijlgmgbbjfmcbhhgcpcdjmlk'");
    expect(winCmd).toContain(
      "-ManagerUpdateUrl 'https://github.com/danprav04/ext-manager/releases/latest/download/update.xml'",
    );
    expect(winCmd).toContain(
      "-SigningPubkey 'k20261223:1jS56j1O07Fd7JUxXbBWnrt75o2uSRnUHBr+9KrlccI='",
    );
    expect(winCmd).toContain("-ApiBaseUrl 'https://portal.example.com'");

    const linuxCmd = buildCompanionInstallCommand('linux-x64', validOpts);
    expect(linuxCmd).toContain('# Companion v2.1.0\n');
    expect(linuxCmd).toContain("--extension-id 'afodnennijlgmgbbjfmcbhhgcpcdjmlk'");
    expect(linuxCmd).toContain(
      "--manager-update-url 'https://github.com/danprav04/ext-manager/releases/latest/download/update.xml'",
    );
    expect(linuxCmd).toContain(
      "--signing-pubkey 'k20261223:1jS56j1O07Fd7JUxXbBWnrt75o2uSRnUHBr+9KrlccI='",
    );
    expect(linuxCmd).toContain("--api-base-url 'https://portal.example.com'");

    // Without companionVersion -> single-line command
    expect(
      buildCompanionInstallCommand('linux-arm64', { ...validOpts, companionVersion: null }),
    ).not.toContain('\n');

    // Escapes single quotes safely inside URLs
    const quoteUrl = "https://github.com/org/repo/releases/download/v1/a'b/update.xml";
    expect(
      buildCompanionInstallCommand('win-x64', { ...validOpts, updateXmlUrl: quoteUrl }),
    ).toContain("-ManagerUpdateUrl 'https://github.com/org/repo/releases/download/v1/a''b/update.xml'");
    expect(
      buildCompanionInstallCommand('linux-x64', { ...validOpts, updateXmlUrl: quoteUrl }),
    ).toContain(
      "--manager-update-url 'https://github.com/org/repo/releases/download/v1/a'\\''b/update.xml'",
    );

    // Rejects invalid / unsafe inputs
    expect(
      buildCompanionInstallCommand('linux-x64', { ...validOpts, extensionId: 'bad;id' }),
    ).toBeNull();
    expect(
      buildCompanionInstallCommand('linux-x64', { ...validOpts, updateXmlUrl: 'http://example.com/u.xml' }),
    ).toBeNull();
    expect(
      buildCompanionInstallCommand('win-x64', { ...validOpts, apiBaseUrl: 'javascript:alert(1)' }),
    ).toBeNull();
    expect(
      buildCompanionInstallCommand('win-x64', { ...validOpts, apiBaseUrl: 'http://localhost:5173' }),
    ).toBeNull();
    expect(
      buildCompanionInstallCommand('linux-x64', { ...validOpts, signingPubkey: 'k1:$(whoami)' }),
    ).toBeNull();
    expect(
      buildCompanionInstallCommand('linux-x64', { ...validOpts, companionVersion: '2.1.0;id' }),
    ).toBeNull();
    expect(
      buildCompanionInstallCommand('linux-x64', { ...validOpts, companionVersion: '..' }),
    ).toBeNull();
  });

  it('derives single-file installer download links for all platforms', () => {
    const winLinks = getCompanionInstallerLinks(
      'win-x64',
      '2.2.0',
      'https://github.com/danprav04/ext-manager/releases/download/v2.2.0/extmanager-companion-2.2.0-win-x64.zip',
    );
    expect(winLinks).toHaveLength(1);
    expect(winLinks[0]?.url).toBe(
      'https://github.com/danprav04/ext-manager/releases/download/v2.2.0/ExtManager-Companion-Setup-2.2.0-win-x64.exe',
    );

    const winArmLinks = getCompanionInstallerLinks(
      'win-arm64',
      '2.2.0',
      null,
      'https://github.com/danprav04/ext-manager/releases/latest',
    );
    expect(winArmLinks).toHaveLength(1);
    expect(winArmLinks[0]?.url).toBe(
      'https://github.com/danprav04/ext-manager/releases/latest/download/ExtManager-Companion-Setup-2.2.0-win-arm64.exe',
    );

    const linuxLinks = getCompanionInstallerLinks(
      'linux-x64',
      '2.2.0',
      'https://github.com/danprav04/ext-manager/releases/download/v2.2.0/extmanager-companion-2.2.0-linux-x64.tar.gz',
    );
    expect(linuxLinks).toHaveLength(2);
    expect(linuxLinks[0]?.url).toBe(
      'https://github.com/danprav04/ext-manager/releases/download/v2.2.0/extmanager-companion_2.2.0_amd64.deb',
    );
    expect(linuxLinks[1]?.url).toBe(
      'https://github.com/danprav04/ext-manager/releases/download/v2.2.0/ExtManager-Companion-Setup-2.2.0-linux-x64.run',
    );

    const linuxArmLinks = getCompanionInstallerLinks('linux-arm64', '2.2.0');
    expect(linuxArmLinks[0]?.filename).toBe('extmanager-companion_2.2.0_arm64.deb');
    expect(linuxArmLinks[1]?.filename).toBe('ExtManager-Companion-Setup-2.2.0-linux-arm64.run');

    expect(getCompanionInstallerLinks('win-x64', '../bad')).toEqual([]);
    expect(getCompanionInstallerLinks('linux-x64', '')).toEqual([]);
  });

  it('calls setUserApproval with CSRF header and handles 403 ACCOUNT_PENDING globally', async () => {
    const approveMock = mockFetchResponse(200, {
      id: 'u-1',
      email: 'alice@example.com',
      name: 'Alice',
      avatar_url: null,
      role: 'user',
      approval_status: 'approved',
      approved_by: 'admin@example.com',
      approved_at: 1_700_000_000,
      created_at: 1_700_000_000,
      last_login_at: 1_700_000_000,
    });

    const updated = await api.setUserApproval('Alice@Example.com', 'approved');
    expect(updated.approval_status).toBe('approved');
    expect(approveMock).toHaveBeenCalledTimes(1);
    const [reqUrl, reqInit] = approveMock.mock.calls[0]!;
    expect(reqUrl).toBe('/api/admin/users/alice%40example.com/approval');
    expect(reqInit?.method).toBe('PATCH');
    expect(new Headers(reqInit?.headers).get('X-EM-CSRF')).toBe('1');
    expect(reqInit?.body).toBe(JSON.stringify({ approval_status: 'approved' }));

    const pendingHandler = vi.fn();
    setAccountPendingHandler(pendingHandler);
    mockFetchResponse(403, {
      error: {
        code: 'ACCOUNT_PENDING',
        message: 'Your account is waiting for administrator approval.',
      },
    });
    await expect(apiRequest('/api/items')).rejects.toMatchObject({
      status: 403,
      code: 'ACCOUNT_PENDING',
    });
    expect(pendingHandler).toHaveBeenCalledTimes(1);

    expect(
      formatApiError(new ApiClientError(403, 'ACCOUNT_PENDING', 'raw message')),
    ).toContain('waiting for administrator approval');
  });

  it('derives safe APK filenames and exposes item type labels for android_app', () => {
    expect(ITEM_TYPE_LABELS.android_app).toBe('Android App');
    expect(ITEM_TYPE_SHORT_LABELS.android_app).toBe('apk');
    expect(ITEM_TYPE_BADGE_CLASSES.android_app).toBe('badge-info');

    expect(
      apkFilenameFromUrl('https://github.com/danprav04/smart-manga-reader/releases/download/Alpha-1.12/app-release.apk'),
    ).toBe('app-release.apk');
    expect(apkFilenameFromUrl('https://github.com/org/repo/releases/download/v1.0.0/tool.zip')).toBeNull();
    expect(apkFilenameFromUrl('http://github.com/org/repo/app.apk')).toBeNull();
    expect(apkFilenameFromUrl('https://github.com/org/repo/bad%2fname.apk')).toBeNull();
  });
});
