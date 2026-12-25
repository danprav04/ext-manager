import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  isValidExtensionId,
  type CompanionRelease,
  type InstalledAppRecord,
  type NativePingResponse,
  type User,
  type UserCatalogItem,
} from '@extmanager/shared';
import { ActiveOpBanner } from './components/ActiveOpBanner';
import { CatalogItem } from './components/CatalogItem';
import { CompanionBanner, type CompanionStatus } from './components/CompanionBanner';
import { ConsentDialog, type ConsentRequest } from './components/ConsentDialog';
import { DiagnosticsPanel } from './components/DiagnosticsPanel';
import { Header } from './components/Header';
import { LoginView } from './components/LoginView';
import { PolicyNotice, type PolicyNoticeData } from './components/PolicyNotice';
import { RevokedSection } from './components/RevokedSection';
import { SkeletonList } from './components/SkeletonList';
import { ACTIVE_OP_STORAGE_KEY, AUTH_STORAGE_KEY, type CachedCatalogEntry } from './lib/auth';
import {
  filterCatalogItems,
  isCompanionUpdateAvailable,
  mergeUnifiedCatalog,
  type CatalogFilterType,
  type InstalledExtensionInfo,
  type MergedCatalogItem,
  type PolicyEntry,
  type RevokedItem,
} from './lib/catalog';
import { getAppConfig } from './lib/config';
import { DEMO_CATALOG_ITEMS, DEMO_COMPANION_APPS, DEMO_PLATFORM } from './lib/demoData';
import { sendExtensionMessage, type ProgressBroadcast } from './lib/messages';
import { isValidActiveOperationState, type ActiveOperationState } from './lib/native';

interface AppProps {
  mode: 'popup' | 'tab';
}

const DEMO_PING: NativePingResponse = {
  ok: true,
  action: 'ping',
  version: '2.0.0',
  os: 'linux',
  arch: 'x64',
  platform: DEMO_PLATFORM,
  policyWritable: true,
  managedDir: '/home/user/.local/share/tool-manager',
  consentUi: 'zenity',
  polkitAgent: true,
  chromeVariant: 'chrome',
  keyIds: ['demo-ed25519-key-01'],
};

export function App({ mode }: AppProps) {
  const config = useMemo(() => getAppConfig(), []);
  const searchInputId = useId();
  const privacyUrl = config.adminWebUrl ? `${config.adminWebUrl.replace(/\/+$/, '')}/privacy` : '';

  const [authLoading, setAuthLoading] = useState(true);
  const [loginPending, setLoginPending] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [signingOut, setSigningOut] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [demoMode, setDemoMode] = useState(false);

  const [companion, setCompanion] = useState<CompanionStatus>({ state: 'checking' });
  const [companionUpdate, setCompanionUpdate] = useState<CompanionRelease | null>(null);
  const [policyEntries, setPolicyEntries] = useState<PolicyEntry[]>([]);
  const [companionApps, setCompanionApps] = useState<InstalledAppRecord[]>([]);
  const [managedExtensions, setManagedExtensions] = useState<string[]>([]);
  const [cachedCatalog, setCachedCatalog] = useState<CachedCatalogEntry[]>([]);

  const [catalog, setCatalog] = useState<UserCatalogItem[]>([]);
  const [catalogLoading, setCatalogLoading] = useState(false);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [installedExtensions, setInstalledExtensions] = useState<InstalledExtensionInfo[]>([]);

  const [typeFilter, setTypeFilter] = useState<CatalogFilterType>('all');
  const [query, setQuery] = useState('');
  const [diagnosticsOpen, setDiagnosticsOpen] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState<string | null>(null);

  const [activeOp, setActiveOp] = useState<ActiveOperationState | null>(null);
  const prevOpStatusRef = useRef<string | null>(null);
  const [consentReq, setConsentReq] = useState<ConsentRequest | null>(null);
  const [consentSubmitting, setConsentSubmitting] = useState(false);
  const [itemActionPending, setItemActionPending] = useState<{
    itemId: string;
    action: 'launch' | 'open_folder';
  } | null>(null);
  const [extTogglePendingId, setExtTogglePendingId] = useState<string | null>(null);
  const [notice, setNotice] = useState<PolicyNoticeData | null>(null);

  const refreshInstalledExtensions = useCallback(async () => {
    try {
      const all = await chrome.management.getAll();
      setInstalledExtensions(
        all.map((ext) => ({
          id: ext.id,
          name: ext.name,
          version: ext.version,
          enabled: ext.enabled,
          installType: ext.installType,
          mayDisable: ext.mayDisable,
        })),
      );
    } catch {
      // Keep prior snapshot if management query transiently fails.
    }
  }, []);

  const checkCompanion = useCallback(async () => {
    setCompanion({ state: 'checking' });
    const pingRes = await sendExtensionMessage({ type: 'companion.ping' });
    if (!pingRes.ok) {
      setPolicyEntries([]);
      setCompanionApps([]);
      setManagedExtensions([]);
      setCompanionUpdate(null);
      setCompanion({ state: 'missing', message: pingRes.message });
      return;
    }

    const ping = pingRes.data;
    setCompanion({ state: 'connected', ping });

    const [listRes, stateRes] = await Promise.all([
      sendExtensionMessage({ type: 'companion.list' }),
      sendExtensionMessage({ type: 'companion.state' }),
    ]);

    setPolicyEntries(listRes.ok ? listRes.data.entries : []);
    if (stateRes.ok) {
      setCompanionApps(stateRes.data.apps);
      setManagedExtensions(stateRes.data.managedExtensions);
    } else {
      setCompanionApps([]);
      setManagedExtensions([]);
    }

    if (ping.platform) {
      const latestRes = await sendExtensionMessage({
        type: 'api.companionLatest',
        platform: ping.platform,
      });
      if (
        latestRes.ok &&
        latestRes.data.release &&
        isCompanionUpdateAvailable(latestRes.data.release.version, ping.version)
      ) {
        setCompanionUpdate(latestRes.data.release);
      } else {
        setCompanionUpdate(null);
      }
    } else {
      setCompanionUpdate(null);
    }
  }, []);

  const loadAuthenticatedData = useCallback(async () => {
    setCatalogLoading(true);
    setCatalogError(null);

    const meRes = await sendExtensionMessage({ type: 'api.me' });
    if (!meRes.ok) {
      if (meRes.code === 'UNAUTHENTICATED') {
        setUser(null);
        setCatalog([]);
        setCachedCatalog([]);
        setCompanionApps([]);
        setPolicyEntries([]);
        setManagedExtensions([]);
        setCompanionUpdate(null);
      } else {
        setCatalogError(meRes.message);
      }
      setCatalogLoading(false);
      return;
    }

    setUser(meRes.data.user);
    if (meRes.data.user.approval_status !== 'approved') {
      setCatalog([]);
      setCachedCatalog([]);
      setCompanionApps([]);
      setPolicyEntries([]);
      setManagedExtensions([]);
      setCompanionUpdate(null);
      setDiagnosticsOpen(false);
      setCatalogLoading(false);
      return;
    }

    const [itemsRes, cacheRes] = await Promise.all([
      sendExtensionMessage({ type: 'api.listItems' }),
      sendExtensionMessage({ type: 'cache.getCatalog' }),
    ]);

    if (cacheRes.ok) {
      setCachedCatalog(cacheRes.data);
    }

    if (!itemsRes.ok && itemsRes.code === 'UNAUTHENTICATED') {
      setUser(null);
      setCatalog([]);
      setCatalogLoading(false);
      return;
    }

    if (!itemsRes.ok && itemsRes.code === 'ACCOUNT_PENDING') {
      setCatalog([]);
      setCachedCatalog([]);
      setCompanionApps([]);
      setPolicyEntries([]);
      setManagedExtensions([]);
      setCompanionUpdate(null);
      setDiagnosticsOpen(false);
      setUser((prev) =>
        prev
          ? { ...prev, approval_status: 'pending', approved_by: null, approved_at: null }
          : prev,
      );
      setCatalogLoading(false);
      return;
    }

    if (itemsRes.ok) {
      setCatalog(itemsRes.data);
    } else {
      setCatalogError(itemsRes.message);
    }
    setCatalogLoading(false);
  }, []);

  // Initial session + active operation hydration
  useEffect(() => {
    let active = true;
    (async () => {
      const [stateRes, opRes] = await Promise.all([
        sendExtensionMessage({ type: 'auth.getState' }),
        sendExtensionMessage({ type: 'op.getActive' }),
      ]);
      if (!active) return;
      if (stateRes.ok && stateRes.data.authenticated && stateRes.data.user) {
        setUser(stateRes.data.user);
      } else {
        setUser(null);
      }
      if (opRes.ok && opRes.data) {
        setActiveOp(opRes.data);
        prevOpStatusRef.current = opRes.data.status;
      }
      setAuthLoading(false);
    })();
    return () => {
      active = false;
    };
  }, []);

  // Sync auth storage (local) and active op progress (session) across popup/tab reopen
  useEffect(() => {
    const handleStorageChange = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string,
    ) => {
      if (areaName === 'local' && AUTH_STORAGE_KEY in changes) {
        const next = changes[AUTH_STORAGE_KEY]?.newValue as { user?: User } | undefined;
        if (!next || !next.user) {
          setUser(null);
          setCatalog([]);
          setNotice(null);
          setCompanionUpdate(null);
        } else {
          setUser(next.user);
        }
      }
      if (areaName === 'session' && ACTIVE_OP_STORAGE_KEY in changes) {
        const nextOp = changes[ACTIVE_OP_STORAGE_KEY]?.newValue;
        setActiveOp(isValidActiveOperationState(nextOp) ? nextOp : null);
      }
    };

    const handleRuntimeBroadcast = (message: unknown) => {
      if (
        typeof message === 'object' &&
        message !== null &&
        (message as ProgressBroadcast).event === 'op.progress' &&
        isValidActiveOperationState((message as ProgressBroadcast).state)
      ) {
        setActiveOp((message as ProgressBroadcast).state);
      }
    };

    chrome.storage.onChanged.addListener(handleStorageChange);
    chrome.runtime.onMessage.addListener(handleRuntimeBroadcast);
    return () => {
      chrome.storage.onChanged.removeListener(handleStorageChange);
      chrome.runtime.onMessage.removeListener(handleRuntimeBroadcast);
    };
  }, []);

  const isPendingApproval = Boolean(user && !demoMode && user.approval_status !== 'approved');

  // Refresh state when a long-running native port operation transitions to finished
  useEffect(() => {
    const prev = prevOpStatusRef.current;
    const curr = activeOp?.status ?? null;
    prevOpStatusRef.current = curr;

    if (
      prev === 'running' &&
      (curr === 'succeeded' || curr === 'failed') &&
      user &&
      !demoMode &&
      !isPendingApproval
    ) {
      void refreshInstalledExtensions();
      void checkCompanion();
    }
  }, [activeOp?.status, user, demoMode, isPendingApproval, refreshInstalledExtensions, checkCompanion]);

  // Fetch data when signed in (live mode)
  useEffect(() => {
    if (!user || demoMode) return;
    void loadAuthenticatedData();
    if (user.approval_status === 'approved') {
      void refreshInstalledExtensions();
      void checkCompanion();
    }
  }, [user?.id, user?.approval_status, demoMode, refreshInstalledExtensions, checkCompanion, loadAuthenticatedData]);

  // Subscribe to chrome.management events for live install/enable status updates
  useEffect(() => {
    const onChanged = () => {
      void refreshInstalledExtensions();
    };
    chrome.management.onInstalled.addListener(onChanged);
    chrome.management.onUninstalled.addListener(onChanged);
    chrome.management.onEnabled.addListener(onChanged);
    chrome.management.onDisabled.addListener(onChanged);
    return () => {
      chrome.management.onInstalled.removeListener(onChanged);
      chrome.management.onUninstalled.removeListener(onChanged);
      chrome.management.onEnabled.removeListener(onChanged);
      chrome.management.onDisabled.removeListener(onChanged);
    };
  }, [refreshInstalledExtensions]);

  const handleEnterDemo = () => {
    setLoginError(null);
    setDemoMode(true);
    setCatalog([...DEMO_CATALOG_ITEMS]);
    setCompanion({ state: 'connected', ping: DEMO_PING });
    setCompanionApps([...DEMO_COMPANION_APPS]);
    setManagedExtensions([]);
    setPolicyEntries([]);
    setCachedCatalog([]);
    setCompanionUpdate(null);
    setNotice(null);
    setCatalogError(null);
    void refreshInstalledExtensions();
  };

  const handleExitDemoToSignIn = () => {
    setDemoMode(false);
    setCatalog([]);
    setCompanionApps([]);
    setManagedExtensions([]);
    setPolicyEntries([]);
    setCompanion({ state: 'checking' });
    setDiagnosticsOpen(false);
    setNotice(null);
    setQuery('');
    setTypeFilter('all');
  };

  const handleSignIn = async () => {
    setLoginPending(true);
    setLoginError(null);
    const res = await sendExtensionMessage({ type: 'auth.login' });
    setLoginPending(false);
    if (!res.ok) {
      setLoginError(res.message);
      return;
    }
    if (res.data.authenticated && res.data.user) {
      setDemoMode(false);
      setUser(res.data.user);
    }
  };

  const handleSignOut = async () => {
    setSigningOut(true);
    await sendExtensionMessage({ type: 'auth.logout' });
    setSigningOut(false);
    setUser(null);
    setDemoMode(false);
    setCatalog([]);
    setCompanionApps([]);
    setManagedExtensions([]);
    setPolicyEntries([]);
    setCompanionUpdate(null);
    setDiagnosticsOpen(false);
    setNotice(null);
    setQuery('');
    setTypeFilter('all');
  };

  const handleOpenInTab = () => {
    void chrome.tabs.create({ url: chrome.runtime.getURL('catalog.html') });
  };

  const handleOpenWebPortal = () => {
    if (!config.adminWebUrl) return;
    void chrome.tabs.create({ url: config.adminWebUrl });
  };

  const handleOpenPrivacy = () => {
    if (!privacyUrl) return;
    void chrome.tabs.create({ url: privacyUrl });
  };

  const handleDownloadCompanion = () => {
    if (!config.companionReleasesUrl) return;
    void chrome.tabs.create({ url: config.companionReleasesUrl });
  };

  const handleOpenHomepage = (url: string) => {
    void chrome.tabs.create({ url });
  };

  const handleLoadLogs = async () => {
    if (demoMode) return;
    setLogsLoading(true);
    setLogsError(null);
    const res = await sendExtensionMessage({ type: 'companion.logs', limit: 50 });
    setLogsLoading(false);
    if (res.ok) {
      setLogs(res.data.lines);
    } else {
      setLogsError(res.message);
    }
  };

  const handleDismissOp = async () => {
    setActiveOp(null);
    await sendExtensionMessage({ type: 'op.dismiss' });
  };

  const companionPlatform = companion.state === 'connected' ? companion.ping.platform : null;
  const anyOpRunning = activeOp?.status === 'running';

  const handleRequestItemAction = (
    op: 'install' | 'update' | 'uninstall',
    item: MergedCatalogItem,
  ) => {
    setConsentReq({
      kind: 'item',
      op,
      item,
      platform: companionPlatform,
      isDemo: demoMode,
    });
  };

  const handleRequestRevokedUninstall = (revoked: RevokedItem) => {
    setConsentReq({
      kind: 'revoked',
      revoked,
      isDemo: demoMode,
    });
  };

  const handleRequestCompanionUpdate = (release: CompanionRelease) => {
    if (companion.state !== 'connected') return;
    setConsentReq({
      kind: 'companion_update',
      currentVersion: companion.ping.version,
      release,
      isDemo: demoMode,
    });
  };

  const handleConfirmConsent = async (req: ConsentRequest) => {
    if (req.isDemo) {
      setConsentReq(null);
      return;
    }

    setConsentSubmitting(true);
    setNotice(null);

    let res;
    if (req.kind === 'item') {
      if (!req.platform) {
        setConsentSubmitting(false);
        setConsentReq(null);
        setNotice({
          kind: 'error',
          title: 'Unsupported platform',
          detail: 'Could not determine your OS platform from the Companion app.',
        });
        return;
      }
      res = await sendExtensionMessage({
        type: 'companion.execute',
        itemId: req.item.id,
        itemName: req.item.name,
        itemType: req.item.type,
        platform: req.platform,
        op: req.op,
      });
    } else if (req.kind === 'revoked') {
      res = await sendExtensionMessage({
        type: 'companion.uninstallRevoked',
        itemId: req.revoked.id,
        itemName: req.revoked.name,
        itemType: req.revoked.type,
      });
    } else {
      res = await sendExtensionMessage({
        type: 'companion.selfUpdate',
        platform: req.release.platform,
        targetVersion: req.release.version,
      });
    }

    setConsentSubmitting(false);
    setConsentReq(null);

    if (!res.ok) {
      setNotice({
        kind: 'error',
        title: 'Could not start Companion request',
        detail: res.message,
      });
      return;
    }

    setActiveOp(res.data);
    prevOpStatusRef.current = res.data.status;
  };

  const handleLaunch = async (item: MergedCatalogItem) => {
    if (demoMode) {
      setNotice({
        kind: 'info',
        title: 'Demo Mode',
        detail: `Launching ${item.name} requires signing in and installing the Companion app.`,
      });
      return;
    }
    setNotice(null);
    setItemActionPending({ itemId: item.id, action: 'launch' });
    const res = await sendExtensionMessage({
      type: 'companion.launch',
      itemId: item.id,
      useToolSecrets: item.has_tool_secrets,
    });
    setItemActionPending(null);

    if (!res.ok) {
      setNotice({
        kind: 'error',
        title: `Could not launch ${item.name}`,
        detail: res.message,
      });
      return;
    }
    setNotice({
      kind: 'success',
      title: `Launched ${item.name}`,
      detail: item.has_tool_secrets
        ? 'Started with a short-lived team config token passed securely to the app.'
        : 'Application started via Companion.',
    });
  };

  const handleOpenFolder = async (item: MergedCatalogItem) => {
    if (demoMode) {
      setNotice({
        kind: 'info',
        title: 'Demo Mode',
        detail: `Opening the managed folder for ${item.name} requires signing in and the Companion app.`,
      });
      return;
    }
    setNotice(null);
    setItemActionPending({ itemId: item.id, action: 'open_folder' });
    const res = await sendExtensionMessage({
      type: 'companion.openFolder',
      itemId: item.id,
    });
    setItemActionPending(null);

    if (!res.ok) {
      setNotice({
        kind: 'error',
        title: `Could not open folder for ${item.name}`,
        detail: res.message,
      });
    }
  };

  const handleInstantInstallExtension = (item: MergedCatalogItem) => {
    const baseUrl = config.apiBaseUrl.replace(/\/+$/, '');
    if (demoMode) {
      setNotice({
        kind: 'info',
        title: 'Demo Mode',
        detail: `Demo Mode: would open ${baseUrl}/api/extensions/install/${item.id}`,
      });
      return;
    }
    if (!baseUrl || !isValidExtensionId(item.id)) {
      setNotice({
        kind: 'error',
        title: `Could not install ${item.name}`,
        detail: !baseUrl ? 'Missing API base URL configuration.' : 'Invalid Chrome extension ID.',
      });
      return;
    }
    setNotice(null);
    void chrome.tabs.create({
      url: `${baseUrl}/api/extensions/install/${encodeURIComponent(item.id)}`,
    });
  };

  const handleToggleExtensionEnabled = async (
    item: MergedCatalogItem,
    nextEnabled: boolean,
  ) => {
    if (demoMode) {
      setNotice({
        kind: 'info',
        title: 'Demo Mode',
        detail: `Demo Mode: would ${nextEnabled ? 'enable' : 'disable'} ${item.name}.`,
      });
      return;
    }
    setNotice(null);
    setExtTogglePendingId(item.id);
    try {
      await chrome.management.setEnabled(item.id, nextEnabled);
      await refreshInstalledExtensions();
    } catch (err) {
      setNotice({
        kind: 'error',
        title: `Could not ${nextEnabled ? 'enable' : 'disable'} ${item.name}`,
        detail: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setExtTogglePendingId(null);
    }
  };

  const handleUninstallExtension = async (item: MergedCatalogItem) => {
    if (demoMode) {
      setNotice({
        kind: 'info',
        title: 'Demo Mode',
        detail: `Demo Mode: would uninstall ${item.name} in Chrome.`,
      });
      return;
    }
    setNotice(null);
    try {
      await chrome.management.uninstall(item.id, { showConfirmDialog: true });
      await refreshInstalledExtensions();
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (/cancel|abort|dismiss/i.test(message)) {
        return;
      }
      setNotice({
        kind: 'error',
        title: `Could not uninstall ${item.name}`,
        detail: message,
      });
    }
  };

  const { items: mergedItems, revoked } = useMemo(
    () =>
      mergeUnifiedCatalog({
        catalog,
        installedExtensions,
        policyEntries,
        companionApps,
        managedExtensionIds: managedExtensions,
        cachedCatalog,
        platform: companionPlatform,
      }),
    [catalog, installedExtensions, policyEntries, companionApps, managedExtensions, cachedCatalog, companionPlatform],
  );

  const extensionCount = useMemo(
    () => mergedItems.filter((i) => i.type === 'chrome_extension').length,
    [mergedItems],
  );
  const appCount = useMemo(
    () => mergedItems.filter((i) => i.type === 'utility_app').length,
    [mergedItems],
  );
  const filteredItems = useMemo(
    () => filterCatalogItems(mergedItems, query, typeFilter),
    [mergedItems, query, typeFilter],
  );

  const shellClass =
    mode === 'popup'
      ? 'flex h-[600px] w-[400px] flex-col bg-[var(--surface-canvas)]'
      : 'mx-auto flex min-h-screen w-full max-w-4xl flex-col border-x border-[var(--border-subtle)] bg-[var(--surface-canvas)]';

  if (authLoading) {
    return (
      <div className={shellClass}>
        <div className="flex flex-1 items-center justify-center p-6 text-sm text-[var(--text-secondary)]">
          Loading…
        </div>
      </div>
    );
  }

  if (!user && !demoMode) {
    return (
      <div className={shellClass}>
        <LoginView
          loading={loginPending}
          error={loginError}
          privacyUrl={privacyUrl}
          onSignIn={handleSignIn}
          onEnterDemo={handleEnterDemo}
          onOpenPrivacy={handleOpenPrivacy}
        />
      </div>
    );
  }

  if (isPendingApproval && user) {
    return (
      <div className={shellClass}>
        <main className="flex flex-1 flex-col items-center justify-center p-6 text-center">
          <div className="w-full max-w-sm space-y-4 rounded-xl border border-[var(--border-default)] bg-[var(--surface-card)] p-5 text-left shadow-xs">
            <div className="space-y-1">
              <span className="inline-flex items-center rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-semibold text-amber-600 dark:text-amber-400">
                Pending admin approval
              </span>
              <h1 className="text-base font-semibold text-[var(--text-primary)]">
                Waiting for admin approval
              </h1>
              <p className="text-xs leading-relaxed text-[var(--text-secondary)]">
                Your Google account is signed in, but an administrator must approve your account before you can access the catalog or companion tools.
              </p>
            </div>

            <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-subtle)] px-3 py-2 text-xs">
              {user.name && <div className="font-medium text-[var(--text-primary)] truncate">{user.name}</div>}
              <div className="text-[var(--text-secondary)] truncate" title={user.email}>
                {user.email}
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void loadAuthenticatedData()}
                disabled={catalogLoading || signingOut}
                className="inline-flex min-h-8 flex-1 items-center justify-center rounded-lg bg-[var(--brand)] px-3 py-1.5 text-xs font-semibold text-[var(--brand-contrast)] hover:opacity-95 disabled:opacity-60"
              >
                {catalogLoading ? 'Checking…' : 'Check status'}
              </button>
              <button
                type="button"
                onClick={() => void handleSignOut()}
                disabled={signingOut || catalogLoading}
                className="inline-flex min-h-8 items-center justify-center rounded-lg border border-[var(--border-default)] bg-[var(--surface-card)] px-3 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)] disabled:opacity-60"
              >
                {signingOut ? 'Signing out…' : 'Sign out'}
              </button>
            </div>
          </div>
        </main>
      </div>
    );
  }

  return (
    <div className={shellClass}>
      {demoMode && (
        <div className="flex shrink-0 items-center justify-between gap-2 bg-[var(--brand)] px-3 py-1.5 text-[11px] font-medium text-[var(--brand-contrast)]">
          <span>Demo Mode — Sample Catalog (sign in for your team)</span>
          <button
            type="button"
            onClick={handleExitDemoToSignIn}
            className="inline-flex min-h-5 shrink-0 items-center rounded border border-current/40 px-2 py-0.5 text-[10px] font-semibold hover:opacity-90"
          >
            Sign In
          </button>
        </div>
      )}

      <Header
        user={user}
        demoMode={demoMode}
        mode={mode}
        adminWebUrl={config.adminWebUrl}
        signingOut={signingOut}
        diagnosticsOpen={diagnosticsOpen}
        onToggleDiagnostics={() => setDiagnosticsOpen((prev) => !prev)}
        onSignOut={handleSignOut}
        onSignInFromDemo={handleExitDemoToSignIn}
        onOpenInTab={handleOpenInTab}
        onOpenManager={handleOpenWebPortal}
      />

      <CompanionBanner
        status={companion}
        demoMode={demoMode}
        updateRelease={companionUpdate}
        adminWebUrl={config.adminWebUrl}
        releasesUrl={config.companionReleasesUrl}
        anyOpRunning={anyOpRunning}
        onRecheck={checkCompanion}
        onDownloadCompanion={handleDownloadCompanion}
        onOpenWebPortal={handleOpenWebPortal}
        onPromptCompanionUpdate={handleRequestCompanionUpdate}
      />

      {diagnosticsOpen && (
        <DiagnosticsPanel
          status={companion}
          demoMode={demoMode}
          logs={logs}
          logsLoading={logsLoading}
          logsError={logsError}
          onRefresh={() => {
            void checkCompanion();
          }}
          onLoadLogs={() => {
            void handleLoadLogs();
          }}
          onClose={() => setDiagnosticsOpen(false)}
        />
      )}

      <div className="shrink-0 space-y-2 border-b border-[var(--border-subtle)] bg-[var(--surface-card)] px-3 py-2">
        <div role="group" aria-label="Filter by item type" className="flex items-center gap-1.5">
          {(
            [
              { id: 'all', label: `All (${mergedItems.length})` },
              { id: 'chrome_extension', label: `Chrome Extensions (${extensionCount})` },
              { id: 'utility_app', label: `Utility Apps (${appCount})` },
            ] as const
          ).map((pill) => {
            const active = typeFilter === pill.id;
            return (
              <button
                key={pill.id}
                type="button"
                aria-pressed={active}
                onClick={() => setTypeFilter(pill.id)}
                className={`inline-flex min-h-6 items-center rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                  active
                    ? 'border-[var(--brand)] bg-[var(--brand)] text-[var(--brand-contrast)]'
                    : 'border-[var(--border-default)] bg-[var(--surface-card)] text-[var(--text-secondary)] hover:bg-[var(--surface-subtle)] hover:text-[var(--text-primary)]'
                }`}
              >
                {pill.label}
              </button>
            );
          })}
        </div>

        <div>
          <label htmlFor={searchInputId} className="visually-hidden">
            Search catalog
          </label>
          <div className="relative flex items-center">
            <svg
              aria-hidden="true"
              viewBox="0 0 16 16"
              className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[var(--text-secondary)]"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.6"
            >
              <circle cx="7" cy="7" r="4.5" />
              <path d="M10.5 10.5 14 14" strokeLinecap="round" />
            </svg>
            <input
              id={searchInputId}
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by name, strategy, platform, or ID…"
              autoComplete="off"
              spellCheck={false}
              className="min-h-8 w-full rounded-md border border-[var(--border-default)] bg-[var(--surface-canvas)] py-1 pr-3 pl-8 text-xs text-[var(--text-primary)] placeholder:text-[var(--text-secondary)]"
            />
          </div>
        </div>
      </div>

      <main className="scroller flex-1 overflow-y-auto pb-4">
        {activeOp && <ActiveOpBanner op={activeOp} onDismiss={() => void handleDismissOp()} />}

        {notice && <PolicyNotice notice={notice} onDismiss={() => setNotice(null)} />}

        <RevokedSection
          items={revoked}
          companionConnected={demoMode || companion.state === 'connected'}
          anyOpRunning={anyOpRunning}
          onUninstallRevoked={handleRequestRevokedUninstall}
        />

        {catalogLoading ? (
          <SkeletonList />
        ) : catalogError ? (
          <div
            role="alert"
            className="mx-3 mt-4 rounded-lg border border-[var(--danger-border)] bg-[var(--danger-bg)] p-4 text-center text-xs text-[var(--danger-text)]"
          >
            <p className="font-semibold">Unable to load catalog</p>
            <p className="mt-1">{catalogError}</p>
            <button
              type="button"
              onClick={() => void loadAuthenticatedData()}
              className="mt-3 inline-flex min-h-7 items-center rounded-md border border-[var(--danger-border)] bg-[var(--surface-card)] px-3 py-1 font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)]"
            >
              Retry
            </button>
          </div>
        ) : mergedItems.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm font-medium text-[var(--text-primary)]">No items available</p>
            <p className="mt-1 text-xs leading-relaxed text-[var(--text-secondary)]">
              No extensions or utility apps have been assigned to your account yet. Ask an
              administrator if you need access.
            </p>
            <button
              type="button"
              onClick={() => void loadAuthenticatedData()}
              className="mt-4 inline-flex min-h-7 items-center rounded-md border border-[var(--border-default)] bg-[var(--surface-card)] px-3 py-1 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)]"
            >
              Refresh
            </button>
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm font-medium text-[var(--text-primary)]">No matching items</p>
            <p className="mt-1 text-xs text-[var(--text-secondary)]">
              Try adjusting your filter pills or search query.
            </p>
            <button
              type="button"
              onClick={() => {
                setQuery('');
                setTypeFilter('all');
              }}
              className="mt-3 inline-flex min-h-7 items-center rounded-md border border-[var(--border-default)] bg-[var(--surface-card)] px-3 py-1 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)]"
            >
              Clear filters
            </button>
          </div>
        ) : (
          <div className="px-3 pt-2.5">
            <div className="mb-2 flex items-center justify-between text-[11px] text-[var(--text-secondary)]">
              <span>
                {filteredItems.length} of {mergedItems.length}{' '}
                {mergedItems.length === 1 ? 'item' : 'items'}
              </span>
              {!demoMode && (
                <button
                  type="button"
                  onClick={() => {
                    void refreshInstalledExtensions();
                    void checkCompanion();
                    void loadAuthenticatedData();
                  }}
                  className="inline-flex min-h-6 items-center rounded px-1.5 py-0.5 font-medium hover:bg-[var(--surface-subtle)] hover:text-[var(--text-primary)]"
                >
                  Refresh
                </button>
              )}
            </div>
            <ul role="list" className="space-y-2.5">
              {filteredItems.map((item) => (
                <CatalogItem
                  key={`${item.type}:${item.id}`}
                  item={item}
                  companionConnected={companion.state === 'connected'}
                  companionPlatform={companionPlatform}
                  demoMode={demoMode}
                  anyOpRunning={anyOpRunning}
                  actionPending={
                    itemActionPending?.itemId === item.id ? itemActionPending.action : null
                  }
                  extensionTogglePendingId={extTogglePendingId}
                  onRequestAction={handleRequestItemAction}
                  onInstantInstallExtension={handleInstantInstallExtension}
                  onToggleExtensionEnabled={(target, enabled) =>
                    void handleToggleExtensionEnabled(target, enabled)
                  }
                  onUninstallExtension={(target) => void handleUninstallExtension(target)}
                  onLaunch={(target) => void handleLaunch(target)}
                  onOpenFolder={(target) => void handleOpenFolder(target)}
                  onOpenHomepage={handleOpenHomepage}
                />
              ))}
            </ul>
          </div>
        )}
      </main>

      <ConsentDialog
        request={consentReq}
        submitting={consentSubmitting}
        onCancel={() => setConsentReq(null)}
        onConfirm={(req) => void handleConfirmConsent(req)}
      />
    </div>
  );
}
