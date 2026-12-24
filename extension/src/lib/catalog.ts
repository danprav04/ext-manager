import {
  compareVersions,
  type CatalogItemType,
  type InstalledAppRecord,
  type ItemArtifact,
  type Platform,
  type UserCatalogItem,
} from '@extmanager/shared';
import type { CachedCatalogEntry } from './auth';

export type ExtensionInstallType = chrome.management.ExtensionInfo['installType'];

export interface InstalledExtensionInfo {
  id: string;
  name?: string;
  version: string;
  enabled: boolean;
  installType: ExtensionInstallType;
  mayDisable?: boolean;
}

export interface PolicyEntry {
  extensionId: string;
  updateUrl: string;
}

export type InstallState = 'installed' | 'update_available' | 'disabled' | 'not_installed';
export type CatalogFilterType = 'all' | CatalogItemType;

export interface MergedCatalogItem extends UserCatalogItem {
  status: InstallState;
  statusLabel: string;
  installedVersion: string | null;
  targetVersion: string;
  installType: ExtensionInstallType | null;
  isPolicyInstalled: boolean;
  isInPolicy: boolean;
  enabled: boolean;
  mayDisable: boolean;
  hasUpdate: boolean;
  installedApp: InstalledAppRecord | null;
  /** Artifact matching current companion platform (null if unsupported or no companion). */
  platformArtifact: ItemArtifact | null;
  /** Artifact shown for read-only metadata/checksum preview when no companion platform matches. */
  previewArtifact: ItemArtifact | null;
}

export interface RevokedItem {
  id: string;
  type: CatalogItemType;
  name: string;
  installedVersion: string | null;
  platform: Platform | null;
  strategy: InstalledAppRecord['strategy'] | null;
  installPath: string | null;
  source: 'companion_app' | 'companion_extension' | 'cached_policy';
}

export interface UnifiedCatalogResult {
  items: MergedCatalogItem[];
  revoked: RevokedItem[];
}

export function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes) || bytes < 0) return 'Unknown size';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatExtensionStatusLabel(
  installed: InstalledExtensionInfo | undefined,
  catalogVersion: string,
): { status: InstallState; statusLabel: string; hasUpdate: boolean } {
  if (!installed) {
    return { status: 'not_installed', statusLabel: 'Not installed', hasUpdate: false };
  }
  const hasUpdate =
    catalogVersion.trim() !== '' && compareVersions(catalogVersion, installed.version) > 0;
  if (!installed.enabled) {
    return {
      status: 'disabled',
      statusLabel: `Installed (disabled)`,
      hasUpdate,
    };
  }
  if (hasUpdate) {
    return {
      status: 'update_available',
      statusLabel: `Update Available (v${installed.version} → v${catalogVersion.trim()})`,
      hasUpdate: true,
    };
  }
  return {
    status: 'installed',
    statusLabel: `Installed (v${installed.version})`,
    hasUpdate: false,
  };
}

export function formatAppStatusLabel(
  installedApp: InstalledAppRecord | undefined,
  targetVersion: string,
): { status: InstallState; statusLabel: string; hasUpdate: boolean } {
  if (!installedApp) {
    return { status: 'not_installed', statusLabel: 'Not installed', hasUpdate: false };
  }
  const hasUpdate =
    targetVersion.trim() !== '' && compareVersions(targetVersion, installedApp.version) > 0;
  if (hasUpdate) {
    return {
      status: 'update_available',
      statusLabel: `Update Available (v${installedApp.version} → v${targetVersion.trim()})`,
      hasUpdate: true,
    };
  }
  return {
    status: 'installed',
    statusLabel: `Installed (v${installedApp.version})`,
    hasUpdate: false,
  };
}

export function isCompanionUpdateAvailable(
  latestVersion: string | null | undefined,
  currentVersion: string | null | undefined,
): boolean {
  if (!latestVersion || !currentVersion) return false;
  return compareVersions(latestVersion, currentVersion) > 0;
}

export function mergeUnifiedCatalog(params: {
  catalog: readonly UserCatalogItem[];
  installedExtensions: readonly InstalledExtensionInfo[];
  policyEntries?: readonly PolicyEntry[];
  companionApps?: readonly InstalledAppRecord[];
  managedExtensionIds?: readonly string[];
  cachedCatalog?: readonly CachedCatalogEntry[];
  platform?: Platform | null;
}): UnifiedCatalogResult {
  const {
    catalog,
    installedExtensions,
    policyEntries = [],
    companionApps = [],
    managedExtensionIds = [],
    cachedCatalog = [],
    platform = null,
  } = params;

  const installedById = new Map<string, InstalledExtensionInfo>();
  for (const ext of installedExtensions) {
    installedById.set(ext.id, ext);
  }

  const policyIds = new Set<string>();
  for (const entry of policyEntries) {
    policyIds.add(entry.extensionId);
  }
  const managedExtSet = new Set<string>(managedExtensionIds);

  const appsById = new Map<string, InstalledAppRecord>();
  for (const app of companionApps) {
    appsById.set(app.id, app);
  }

  const cachedById = new Map<string, CachedCatalogEntry>();
  for (const entry of cachedCatalog) {
    cachedById.set(entry.id, entry);
  }

  const activeIds = new Set<string>();
  const items: MergedCatalogItem[] = catalog.map((item) => {
    activeIds.add(item.id);

    if (item.type === 'chrome_extension') {
      const installed = installedById.get(item.id);
      const { status, statusLabel, hasUpdate } = formatExtensionStatusLabel(
        installed,
        item.version,
      );
      const installType = installed ? installed.installType : null;
      return {
        ...item,
        status,
        statusLabel,
        installedVersion: installed ? installed.version : null,
        targetVersion: item.version,
        installType,
        isPolicyInstalled: installType === 'admin',
        isInPolicy: policyIds.has(item.id) || managedExtSet.has(item.id),
        enabled: installed?.enabled ?? false,
        mayDisable: installed ? (installed.mayDisable ?? installType !== 'admin') : false,
        hasUpdate,
        installedApp: null,
        platformArtifact: null,
        previewArtifact: null,
      };
    }

    const installedApp = appsById.get(item.id) ?? null;
    const platformArtifact = platform
      ? item.artifacts.find((a) => a.platform === platform) ?? null
      : null;
    const previewArtifact = platformArtifact ?? item.artifacts[0] ?? null;
    const targetVersion = (platformArtifact?.version ?? item.version).trim();
    const { status, statusLabel, hasUpdate } = formatAppStatusLabel(
      installedApp ?? undefined,
      platformArtifact ? targetVersion : '',
    );

    return {
      ...item,
      status,
      statusLabel,
      installedVersion: installedApp ? installedApp.version : null,
      targetVersion: platformArtifact?.version ?? previewArtifact?.version ?? item.version,
      installType: null,
      isPolicyInstalled: false,
      isInPolicy: false,
      enabled: false,
      mayDisable: false,
      hasUpdate,
      installedApp,
      platformArtifact,
      previewArtifact,
    };
  });

  // Revocation detection: locally managed items no longer present in active catalog.
  const revoked: RevokedItem[] = [];
  const seenRevokedIds = new Set<string>();

  for (const app of companionApps) {
    if (activeIds.has(app.id) || seenRevokedIds.has(app.id)) continue;
    seenRevokedIds.add(app.id);
    revoked.push({
      id: app.id,
      type: 'utility_app',
      name: app.name || cachedById.get(app.id)?.name || app.id,
      installedVersion: app.version,
      platform: app.platform,
      strategy: app.strategy,
      installPath: app.installPath,
      source: 'companion_app',
    });
  }

  for (const extId of managedExtSet) {
    if (activeIds.has(extId) || seenRevokedIds.has(extId)) continue;
    seenRevokedIds.add(extId);
    const installed = installedById.get(extId);
    const cached = cachedById.get(extId);
    revoked.push({
      id: extId,
      type: 'chrome_extension',
      name: cached?.name || installed?.name || extId,
      installedVersion: installed?.version ?? cached?.version ?? null,
      platform: null,
      strategy: null,
      installPath: null,
      source: 'companion_extension',
    });
  }

  // Fallback: cached catalog Chrome extensions still installed via policy / in policy list.
  for (const cached of cachedCatalog) {
    if (cached.type !== 'chrome_extension') continue;
    if (activeIds.has(cached.id) || seenRevokedIds.has(cached.id)) continue;
    const installed = installedById.get(cached.id);
    const inPolicy = policyIds.has(cached.id);
    if (installed?.installType === 'admin' || inPolicy) {
      seenRevokedIds.add(cached.id);
      revoked.push({
        id: cached.id,
        type: 'chrome_extension',
        name: cached.name || installed?.name || cached.id,
        installedVersion: installed?.version ?? cached.version ?? null,
        platform: null,
        strategy: null,
        installPath: null,
        source: 'cached_policy',
      });
    }
  }

  return { items, revoked };
}

export function filterCatalogItems(
  items: readonly MergedCatalogItem[],
  rawQuery: string,
  typeFilter: CatalogFilterType = 'all',
): MergedCatalogItem[] {
  const query = rawQuery.trim().toLowerCase();
  return items.filter((item) => {
    if (typeFilter !== 'all' && item.type !== typeFilter) return false;
    if (!query) return true;
    const strategyMatch = item.artifacts.some(
      (a) =>
        a.strategy.toLowerCase().includes(query) ||
        a.platform.toLowerCase().includes(query) ||
        (a.pm_package_id?.toLowerCase().includes(query) ?? false),
    );
    return (
      item.name.toLowerCase().includes(query) ||
      item.description.toLowerCase().includes(query) ||
      item.id.toLowerCase().includes(query) ||
      strategyMatch
    );
  });
}

export function toCachedCatalogEntries(items: readonly UserCatalogItem[]): CachedCatalogEntry[] {
  return items.map((item) => ({
    id: item.id,
    type: item.type,
    name: item.name,
    version: item.version,
    update_xml_url: item.update_xml_url,
  }));
}
