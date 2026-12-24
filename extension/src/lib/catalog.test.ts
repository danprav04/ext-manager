import { describe, expect, it } from 'vitest';
import type { InstalledAppRecord, UserCatalogItem } from '@extmanager/shared';
import {
  filterCatalogItems,
  formatAppStatusLabel,
  formatBytes,
  formatExtensionStatusLabel,
  isCompanionUpdateAvailable,
  mergeUnifiedCatalog,
  type InstalledExtensionInfo,
} from './catalog';

const EXT_CURRENT = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const EXT_UPDATE = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
const EXT_DISABLED = 'cccccccccccccccccccccccccccccccc';
const EXT_PENDING = 'dddddddddddddddddddddddddddddddd';
const EXT_REVOKED_COMPANION = 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee';
const EXT_REVOKED_CACHED = 'ffffffffffffffffffffffffffffffff';
const EXT_UNRELATED = 'gggggggggggggggggggggggggggggggg';

const CATALOG: UserCatalogItem[] = [
  {
    id: EXT_CURRENT,
    type: 'chrome_extension',
    name: 'Current Ext',
    description: 'Up to date extension',
    version: '1.2.0',
    icon_url: null,
    homepage_url: null,
    update_xml_url: 'https://clients2.google.com/service/update2/crx',
    allow_downgrade: false,
    artifacts: [],
    access: 'team',
    has_tool_secrets: false,
  },
  {
    id: EXT_UPDATE,
    type: 'chrome_extension',
    name: 'Outdated Ext',
    description: 'Needs update',
    version: '2.10.0',
    icon_url: null,
    homepage_url: null,
    update_xml_url: 'https://example.github.io/ext/update.xml',
    allow_downgrade: false,
    artifacts: [],
    access: 'granted',
    has_tool_secrets: false,
  },
  {
    id: EXT_DISABLED,
    type: 'chrome_extension',
    name: 'Disabled Ext',
    description: 'Disabled locally',
    version: '1.0.0',
    icon_url: null,
    homepage_url: null,
    update_xml_url: 'https://example.github.io/disabled/update.xml',
    allow_downgrade: false,
    artifacts: [],
    access: 'team',
    has_tool_secrets: false,
  },
  {
    id: EXT_PENDING,
    type: 'chrome_extension',
    name: 'Pending Policy Ext',
    description: 'In policy list but not loaded by Chrome yet',
    version: '1.0.0',
    icon_url: null,
    homepage_url: null,
    update_xml_url: 'https://example.github.io/pending/update.xml',
    allow_downgrade: false,
    artifacts: [],
    access: 'admin',
    has_tool_secrets: false,
  },
  {
    id: 'log-cli',
    type: 'utility_app',
    name: 'Log CLI',
    description: 'Log analyzer',
    version: '2.4.0',
    icon_url: null,
    homepage_url: null,
    update_xml_url: null,
    allow_downgrade: false,
    access: 'team',
    has_tool_secrets: true,
    artifacts: [
      {
        id: 'a1',
        item_id: 'log-cli',
        platform: 'linux-x64',
        strategy: 'portable_archive',
        version: '2.4.0',
        url: 'https://github.com/org/log-cli/releases/download/v2.4.0/log-cli.tar.gz',
        sha256: 'a'.repeat(64),
        size_bytes: 5_000_000,
        filename: 'log-cli.tar.gz',
        archive_format: 'tar.gz',
        entrypoint: 'bin/log-cli',
        launch_args: [],
        installer_kind: null,
        deb_package: null,
        pm_kind: null,
        pm_package_id: null,
        pm_version: null,
        create_shortcut: false,
        cli_shim_name: 'log-cli',
        updated_by: 'admin@example.com',
        updated_at: 1_700_000_000,
      },
    ],
  },
  {
    id: 'cert-tool',
    type: 'utility_app',
    name: 'Cert Tool',
    description: 'Inspect TLS certificates',
    version: '1.0.0',
    icon_url: null,
    homepage_url: null,
    update_xml_url: null,
    allow_downgrade: false,
    access: 'team',
    has_tool_secrets: false,
    artifacts: [],
  },
];

function makeInstalledApp(id: string, name: string, version: string): InstalledAppRecord {
  return {
    id,
    name,
    version,
    platform: 'linux-x64',
    strategy: 'portable_archive',
    installPath: `/home/u/.local/share/tool-manager/apps/${id}/${version}`,
    entrypoint: 'bin/app',
    launchArgs: [],
    sha256: 'b'.repeat(64),
    shortcuts: [],
    shims: [],
    pmKind: null,
    pmPackageId: null,
    installerKind: null,
    debPackage: null,
    installedAt: 1_700_000_000,
    updatedAt: 1_700_000_000,
  };
}

describe('unified catalog merge & status helpers', () => {
  it('formats extension and app statuses with semver comparison', () => {
    expect(formatExtensionStatusLabel(undefined, '1.0.0').statusLabel).toBe('Not installed');
    expect(
      formatExtensionStatusLabel(
        { id: EXT_CURRENT, version: '1.2.0', enabled: true, installType: 'admin' },
        '1.2.0',
      ),
    ).toEqual({ status: 'installed', statusLabel: 'Installed (v1.2.0)', hasUpdate: false });
    expect(
      formatExtensionStatusLabel(
        { id: EXT_UPDATE, version: '2.9.0', enabled: true, installType: 'admin' },
        '2.10.0',
      ),
    ).toEqual({
      status: 'update_available',
      statusLabel: 'Update Available (v2.9.0 → v2.10.0)',
      hasUpdate: true,
    });
    expect(
      formatExtensionStatusLabel(
        { id: EXT_DISABLED, version: '1.0.0', enabled: false, installType: 'normal' },
        '1.0.0',
      ).statusLabel,
    ).toBe('Installed (disabled)');

    expect(formatAppStatusLabel(makeInstalledApp('log-cli', 'Log CLI', '2.1.0'), '2.4.0')).toEqual({
      status: 'update_available',
      statusLabel: 'Update Available (v2.1.0 → v2.4.0)',
      hasUpdate: true,
    });
    expect(formatAppStatusLabel(makeInstalledApp('log-cli', 'Log CLI', '2.4.0'), '2.4.0')).toEqual({
      status: 'installed',
      statusLabel: 'Installed (v2.4.0)',
      hasUpdate: false,
    });
    expect(formatAppStatusLabel(undefined, '2.4.0').statusLabel).toBe('Not installed');
  });

  it('detects companion updates using semver compareVersions', () => {
    expect(isCompanionUpdateAvailable('2.1.0', '2.0.9')).toBe(true);
    expect(isCompanionUpdateAvailable('2.10.0', '2.2.0')).toBe(true);
    expect(isCompanionUpdateAvailable('2.0.0', '2.0.0')).toBe(false);
    expect(isCompanionUpdateAvailable('1.9.9', '2.0.0')).toBe(false);
    expect(isCompanionUpdateAvailable(null, '2.0.0')).toBe(false);
  });

  it('merges extensions, utility apps, policy entries, and detects revoked items cleanly', () => {
    const installedExtensions: InstalledExtensionInfo[] = [
      { id: EXT_CURRENT, name: 'Current Ext', version: '1.2.0', enabled: true, installType: 'admin' },
      { id: EXT_UPDATE, name: 'Outdated Ext', version: '2.9.0', enabled: true, installType: 'admin' },
      { id: EXT_DISABLED, name: 'Disabled Ext', version: '1.0.0', enabled: false, installType: 'development' },
      { id: EXT_REVOKED_CACHED, name: 'Cached Revoked Ext', version: '0.9.0', enabled: true, installType: 'admin' },
      { id: EXT_UNRELATED, name: 'User Personal Ext', version: '5.0.0', enabled: true, installType: 'normal' },
    ];

    const { items, revoked } = mergeUnifiedCatalog({
      catalog: CATALOG,
      installedExtensions,
      policyEntries: [
        { extensionId: EXT_PENDING, updateUrl: 'https://example.github.io/pending/update.xml' },
      ],
      companionApps: [
        makeInstalledApp('log-cli', 'Log CLI', '2.0.0'),
        makeInstalledApp('old-revoked-app', 'Old Revoked App', '1.3.0'),
      ],
      managedExtensionIds: [EXT_REVOKED_COMPANION],
      cachedCatalog: [
        {
          id: EXT_REVOKED_COMPANION,
          type: 'chrome_extension',
          name: 'Companion Revoked Ext',
          version: '1.0.0',
          update_xml_url: 'https://example.github.io/revoked/update.xml',
        },
        {
          id: EXT_REVOKED_CACHED,
          type: 'chrome_extension',
          name: 'Cached Revoked Ext',
          version: '0.9.0',
          update_xml_url: 'https://example.github.io/revoked2/update.xml',
        },
      ],
      platform: 'linux-x64',
    });

    expect(items.find((i) => i.id === EXT_CURRENT)).toMatchObject({
      status: 'installed',
      isPolicyInstalled: true,
      enabled: true,
      mayDisable: false,
    });
    expect(items.find((i) => i.id === EXT_UPDATE)).toMatchObject({
      status: 'update_available',
      hasUpdate: true,
      statusLabel: 'Update Available (v2.9.0 → v2.10.0)',
      enabled: true,
      mayDisable: false,
    });
    expect(items.find((i) => i.id === EXT_DISABLED)).toMatchObject({
      status: 'disabled',
      isPolicyInstalled: false,
      enabled: false,
      mayDisable: true,
    });
    expect(items.find((i) => i.id === EXT_PENDING)).toMatchObject({
      status: 'not_installed',
      isInPolicy: true,
      isPolicyInstalled: false,
      enabled: false,
      mayDisable: false,
    });
    expect(items.find((i) => i.id === 'log-cli')).toMatchObject({
      status: 'update_available',
      statusLabel: 'Update Available (v2.0.0 → v2.4.0)',
      hasUpdate: true,
      enabled: false,
      mayDisable: false,
      platformArtifact: expect.objectContaining({ platform: 'linux-x64' }),
    });
    expect(items.find((i) => i.id === 'cert-tool')).toMatchObject({
      status: 'not_installed',
      enabled: false,
      mayDisable: false,
      platformArtifact: null,
    });

    // Revoked must include the revoked utility app and both revoked managed extensions,
    // and must NOT include unrelated personal extensions.
    expect(revoked.map((r) => r.id).sort()).toEqual(
      ['old-revoked-app', EXT_REVOKED_COMPANION, EXT_REVOKED_CACHED].sort(),
    );
    expect(revoked.find((r) => r.id === 'old-revoked-app')?.type).toBe('utility_app');
    expect(revoked.find((r) => r.id === EXT_REVOKED_COMPANION)?.name).toBe('Companion Revoked Ext');
    expect(revoked.find((r) => r.id === EXT_REVOKED_CACHED)?.source).toBe('cached_policy');
  });

  it('filters by type pill and search query across name, strategy, platform, and ID', () => {
    const { items } = mergeUnifiedCatalog({
      catalog: CATALOG,
      installedExtensions: [],
      platform: 'linux-x64',
    });

    expect(filterCatalogItems(items, '', 'all')).toHaveLength(6);
    expect(filterCatalogItems(items, '', 'chrome_extension')).toHaveLength(4);
    expect(filterCatalogItems(items, '', 'utility_app')).toHaveLength(2);
    expect(filterCatalogItems(items, 'portable_archive', 'all')).toHaveLength(1);
    expect(filterCatalogItems(items, 'linux-x64', 'utility_app')).toHaveLength(1);
    expect(filterCatalogItems(items, 'portable_archive', 'chrome_extension')).toHaveLength(0);
  });

  it('maps mayDisable and enabled for installed, disabled, policy-installed, and not-installed extensions', () => {
    const installedExtensions: InstalledExtensionInfo[] = [
      // Normal user-installed extension (enabled, mayDisable explicitly true)
      { id: EXT_CURRENT, version: '1.2.0', enabled: true, installType: 'normal', mayDisable: true },
      // Policy-installed extension (enabled, mayDisable explicitly false)
      { id: EXT_UPDATE, version: '2.10.0', enabled: true, installType: 'admin', mayDisable: false },
      // Disabled user extension without explicit mayDisable -> falls back to installType !== 'admin'
      { id: EXT_DISABLED, version: '1.0.0', enabled: false, installType: 'normal' },
      // EXT_PENDING is omitted -> not installed
    ];

    const { items } = mergeUnifiedCatalog({
      catalog: CATALOG,
      installedExtensions,
    });

    expect(items.find((i) => i.id === EXT_CURRENT)).toMatchObject({
      status: 'installed',
      enabled: true,
      mayDisable: true,
      isPolicyInstalled: false,
    });
    expect(items.find((i) => i.id === EXT_UPDATE)).toMatchObject({
      status: 'installed',
      enabled: true,
      mayDisable: false,
      isPolicyInstalled: true,
    });
    expect(items.find((i) => i.id === EXT_DISABLED)).toMatchObject({
      status: 'disabled',
      enabled: false,
      mayDisable: true,
      isPolicyInstalled: false,
    });
    expect(items.find((i) => i.id === EXT_PENDING)).toMatchObject({
      status: 'not_installed',
      enabled: false,
      mayDisable: false,
      isPolicyInstalled: false,
    });
  });

  it('formats artifact byte sizes', () => {
    expect(formatBytes(null)).toBe('Unknown size');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(formatBytes(5 * 1024 * 1024)).toBe('5.0 MB');
  });
});
