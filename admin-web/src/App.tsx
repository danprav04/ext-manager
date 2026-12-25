import { lazy, Suspense, useCallback, useEffect, useRef, useState, type KeyboardEvent } from 'react';
import type { MeResponse } from '@extmanager/shared';
import {
  ApiClientError,
  api,
  formatApiError,
  setAccountPendingHandler,
  setReauthRequiredHandler,
  setUnauthorizedHandler,
} from './api';
import { ModalDialog } from './components/Dialog';
import { UserAvatar } from './components/ExtensionIcon';
import {
  AlertTriangleIcon,
  ClipboardListIcon,
  ClockIcon,
  KeyIcon,
  LaptopIcon,
  LayersIcon,
  LockIcon,
  LogOutIcon,
  PuzzleIcon,
  RefreshIcon,
  ShieldCheckIcon,
  StoreIcon,
  UsersIcon,
} from './components/Icons';
import { ToastProvider, useToast } from './components/Toast';
import {
  formatRemainingDuration,
  friendlyAuthError,
  friendlyChromePolicyError,
} from './auth-utils';

// Lazy-load all authenticated portal, companion, and admin views so unauthenticated
// and pending-approval sessions never download or mount portal/companion bundles.
const AccessControlTab = lazy(() =>
  import('./tabs/AccessControlTab').then((m) => ({ default: m.AccessControlTab })),
);
const AuditLogsTab = lazy(() =>
  import('./tabs/AuditLogsTab').then((m) => ({ default: m.AuditLogsTab })),
);
const CatalogTab = lazy(() =>
  import('./tabs/CatalogTab').then((m) => ({ default: m.CatalogTab })),
);
const ChromePolicyTab = lazy(() =>
  import('./tabs/ChromePolicyTab').then((m) => ({ default: m.ChromePolicyTab })),
);
const CompanionReleasesTab = lazy(() =>
  import('./tabs/CompanionReleasesTab').then((m) => ({ default: m.CompanionReleasesTab })),
);
const ItemsTab = lazy(() =>
  import('./tabs/ItemsTab').then((m) => ({ default: m.ItemsTab })),
);
const SecretsTab = lazy(() =>
  import('./tabs/SecretsTab').then((m) => ({ default: m.SecretsTab })),
);
const InstallExtensionDialog = lazy(() =>
  import('./components/InstallExtensionDialog').then((m) => ({ default: m.InstallExtensionDialog })),
);

type AdminTabId =
  | 'catalog'
  | 'items'
  | 'access'
  | 'secrets'
  | 'companion'
  | 'chrome-policy'
  | 'audit';

interface TabDef {
  id: AdminTabId;
  label: string;
}

const ADMIN_TABS: readonly TabDef[] = [
  { id: 'catalog', label: 'Catalog' },
  { id: 'items', label: 'Items' },
  { id: 'access', label: 'Access Control' },
  { id: 'secrets', label: 'Secrets' },
  { id: 'companion', label: 'Companion Releases' },
  { id: 'chrome-policy', label: 'Chrome Policy' },
  { id: 'audit', label: 'Audit Logs' },
];

function TabIcon({ id }: { id: AdminTabId }) {
  switch (id) {
    case 'catalog':
      return <StoreIcon className="w-4 h-4 shrink-0" />;
    case 'items':
      return <LayersIcon className="w-4 h-4 shrink-0" />;
    case 'access':
      return <UsersIcon className="w-4 h-4 shrink-0" />;
    case 'secrets':
      return <KeyIcon className="w-4 h-4 shrink-0" />;
    case 'companion':
      return <LaptopIcon className="w-4 h-4 shrink-0" />;
    case 'chrome-policy':
      return <ShieldCheckIcon className="w-4 h-4 shrink-0" />;
    case 'audit':
      return <ClipboardListIcon className="w-4 h-4 shrink-0" />;
  }
}

type AuthState =
  | { kind: 'loading' }
  | { kind: 'unauthenticated' }
  | { kind: 'authenticated'; me: MeResponse }
  | { kind: 'error'; message: string };

function GoogleMark() {
  return (
    <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
      <path
        fill="#4285F4"
        d="M23.49 12.27c0-.79-.07-1.54-.2-2.27H12v4.51h6.47a5.54 5.54 0 0 1-2.4 3.63v3h3.86c2.26-2.09 3.56-5.17 3.56-8.87z"
      />
      <path
        fill="#34A853"
        d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.86-3c-1.08.72-2.45 1.16-4.07 1.16-3.13 0-5.78-2.11-6.73-4.96H1.29v3.09A12 12 0 0 0 12 24z"
      />
      <path
        fill="#FBBC05"
        d="M5.27 14.29a7.17 7.17 0 0 1 0-4.58V6.62H1.29a12 12 0 0 0 0 10.76l3.98-3.09z"
      />
      <path
        fill="#EA4335"
        d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.29 6.62l3.98 3.09c.95-2.85 3.6-4.96 6.73-4.96z"
      />
    </svg>
  );
}

function TabLoadingFallback() {
  return (
    <div className="panel p-12 flex flex-col items-center justify-center gap-3 text-[var(--text-muted)]">
      <span className="spinner spinner-lg" aria-hidden="true" />
      <p className="m-0 text-sm">Loading view…</p>
    </div>
  );
}

function AdminApp() {
  const toast = useToast();
  const [auth, setAuth] = useState<AuthState>({ kind: 'loading' });
  const [authErrorMessage, setAuthErrorMessage] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<AdminTabId>('items');
  const [signingOut, setSigningOut] = useState(false);
  const [checkingApproval, setCheckingApproval] = useState(false);
  const [pendingApprovalCount, setPendingApprovalCount] = useState(0);
  const [installDialogOpen, setInstallDialogOpen] = useState(false);
  const [reauthPrompt, setReauthPrompt] = useState<string | null>(null);
  const [nowEpoch, setNowEpoch] = useState(() => Math.floor(Date.now() / 1000));
  const tabRefs = useRef<Partial<Record<AdminTabId, HTMLButtonElement | null>>>({});
  const pendingRecheckInFlightRef = useRef(false);
  const deferredAdminUrlRef = useRef<{
    tab?: AdminTabId;
    chromePolicyConnected?: boolean;
    chromePolicyError?: string;
  } | null>(null);

  const checkSession = useCallback(async (signal?: AbortSignal) => {
    setAuth({ kind: 'loading' });
    try {
      const me = await api.me({ signal, suppressUnauthorized: true });
      setAuth({ kind: 'authenticated', me });
      setActiveTab((prev) => (me.user.role === 'admin' ? prev : 'catalog'));
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      if (err instanceof ApiClientError && err.status === 401) {
        setAuth({ kind: 'unauthenticated' });
        return;
      }
      setAuth({ kind: 'error', message: formatApiError(err) });
    } finally {
      pendingRecheckInFlightRef.current = false;
    }
  }, []);

  const recheckApprovalStatus = useCallback(async () => {
    if (checkingApproval) return;
    setCheckingApproval(true);
    try {
      const me = await api.me({ suppressUnauthorized: true });
      setAuth({ kind: 'authenticated', me });
      if (me.user.approval_status === 'approved') {
        setActiveTab(me.user.role === 'admin' ? 'items' : 'catalog');
        toast.success('Your account has been approved.');
      } else {
        toast.info('Your account is still waiting for administrator approval.');
      }
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 401) {
        setAuth({ kind: 'unauthenticated' });
        return;
      }
      toast.error(`Could not check approval status: ${formatApiError(err)}`);
    } finally {
      setCheckingApproval(false);
    }
  }, [checkingApproval, toast]);

  useEffect(() => {
    const url = new URL(window.location.href);
    let urlDirty = false;

    const rawAuthError = url.searchParams.get('auth_error');
    if (rawAuthError !== null) {
      setAuthErrorMessage(friendlyAuthError(rawAuthError));
      url.searchParams.delete('auth_error');
      urlDirty = true;
    }

    const deferred: {
      tab?: AdminTabId;
      chromePolicyConnected?: boolean;
      chromePolicyError?: string;
    } = {};

    const tabParam = url.searchParams.get('tab');
    if (tabParam === 'chrome-policy') {
      deferred.tab = 'chrome-policy';
      url.searchParams.delete('tab');
      urlDirty = true;
    }

    const chromePolicyParam = url.searchParams.get('chrome_policy');
    if (chromePolicyParam !== null) {
      if (chromePolicyParam === 'connected') {
        deferred.chromePolicyConnected = true;
      }
      url.searchParams.delete('chrome_policy');
      urlDirty = true;
    }

    const chromePolicyError = url.searchParams.get('chrome_policy_error');
    if (chromePolicyError !== null) {
      deferred.chromePolicyError = chromePolicyError;
      url.searchParams.delete('chrome_policy_error');
      urlDirty = true;
    }

    if (deferred.tab || deferred.chromePolicyConnected || deferred.chromePolicyError !== undefined) {
      deferredAdminUrlRef.current = deferred;
    }

    if (urlDirty) {
      const cleaned = `${url.pathname}${url.search}${url.hash}`;
      window.history.replaceState({}, document.title, cleaned);
    }

    setUnauthorizedHandler(() => {
      setInstallDialogOpen(false);
      setReauthPrompt(null);
      setPendingApprovalCount(0);
      setAuth({ kind: 'unauthenticated' });
    });
    setReauthRequiredHandler((message) => {
      setReauthPrompt(message);
    });
    setAccountPendingHandler(() => {
      setInstallDialogOpen(false);
      setReauthPrompt(null);
      setPendingApprovalCount(0);
      if (pendingRecheckInFlightRef.current) return;
      pendingRecheckInFlightRef.current = true;
      void checkSession();
    });

    const controller = new AbortController();
    void checkSession(controller.signal);

    return () => {
      controller.abort();
      setUnauthorizedHandler(null);
      setReauthRequiredHandler(null);
      setAccountPendingHandler(null);
    };
  }, [checkSession]);

  const approvedAdminEmail =
    auth.kind === 'authenticated' &&
    auth.me.user.approval_status === 'approved' &&
    auth.me.user.role === 'admin'
      ? auth.me.user.email
      : null;

  // Apply admin-only URL return params only after verifying an approved admin session.
  useEffect(() => {
    if (!approvedAdminEmail) return;
    const deferred = deferredAdminUrlRef.current;
    if (!deferred) return;
    deferredAdminUrlRef.current = null;
    if (deferred.tab) {
      setActiveTab(deferred.tab);
    }
    if (deferred.chromePolicyConnected) {
      toast.success('Connected Google Admin for Chrome Policy sync.');
    }
    if (deferred.chromePolicyError !== undefined) {
      toast.error(friendlyChromePolicyError(deferred.chromePolicyError));
    }
  }, [approvedAdminEmail, toast]);

  // Load pending-approval badge count for approved admins.
  useEffect(() => {
    if (!approvedAdminEmail) {
      setPendingApprovalCount(0);
      return;
    }
    const controller = new AbortController();
    void api
      .listUsers(controller.signal)
      .then((list) => {
        setPendingApprovalCount(list.filter((u) => u.approval_status === 'pending').length);
      })
      .catch(() => {
        // Ignore transient count fetch error; AccessControlTab will display any load error.
      });
    return () => controller.abort();
  }, [approvedAdminEmail]);

  // Periodically update clock for the admin header step-up re-auth status indicator.
  useEffect(() => {
    const timer = window.setInterval(() => setNowEpoch(Math.floor(Date.now() / 1000)), 15000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (auth.kind === 'authenticated') {
      if (auth.me.user.approval_status !== 'approved') {
        document.title = 'Waiting for Approval | ExtManager';
      } else if (auth.me.user.role !== 'admin') {
        document.title = 'Team Catalog | ExtManager';
      } else {
        const tab = ADMIN_TABS.find((t) => t.id === activeTab);
        document.title = `${tab?.label ?? 'Console'} | ExtManager Admin`;
      }
    } else if (auth.kind === 'unauthenticated') {
      document.title = 'Sign in | ExtManager';
    } else {
      document.title = 'ExtManager';
    }
  }, [auth, activeTab]);

  const handleSignOut = async () => {
    if (signingOut) return;
    setSigningOut(true);
    try {
      await api.logout();
      window.location.reload();
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 401) {
        window.location.reload();
        return;
      }
      setSigningOut(false);
      toast.error(`Failed to sign out: ${formatApiError(err)}`);
    }
  };

  const handleTabKeyDown = (e: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number | null = null;
    if (e.key === 'ArrowRight') nextIndex = (index + 1) % ADMIN_TABS.length;
    else if (e.key === 'ArrowLeft') nextIndex = (index - 1 + ADMIN_TABS.length) % ADMIN_TABS.length;
    else if (e.key === 'Home') nextIndex = 0;
    else if (e.key === 'End') nextIndex = ADMIN_TABS.length - 1;

    if (nextIndex !== null) {
      e.preventDefault();
      const target = ADMIN_TABS[nextIndex];
      if (!target) return;
      setActiveTab(target.id);
      const btn = tabRefs.current[target.id];
      btn?.focus();
      btn?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  };

  if (auth.kind === 'loading') {
    return (
      <main className="min-h-dvh flex items-center justify-center p-6">
        <div className="flex flex-col items-center gap-3 text-[var(--text-muted)]">
          <span className="spinner spinner-lg" aria-hidden="true" />
          <p className="m-0 text-sm">Verifying session…</p>
        </div>
      </main>
    );
  }

  if (auth.kind === 'error') {
    return (
      <main className="min-h-dvh flex items-center justify-center p-6">
        <div className="panel w-full max-w-md p-6 flex flex-col gap-4">
          <div className="flex items-center gap-3">
            <span className="w-10 h-10 rounded-lg bg-[var(--danger-soft)] text-[var(--danger)] border border-[var(--danger-border)] flex items-center justify-center shrink-0">
              <AlertTriangleIcon className="w-5 h-5" />
            </span>
            <div>
              <h1 className="m-0 text-lg font-semibold text-[var(--text-primary)]">Could not connect</h1>
              <p className="m-0 text-sm text-[var(--text-muted)]">Session check failed unexpectedly.</p>
            </div>
          </div>
          <p className="m-0 text-sm text-[var(--text-secondary)]">{auth.message}</p>
          <button type="button" className="btn btn-primary self-start" onClick={() => void checkSession()}>
            <RefreshIcon className="w-4 h-4" />
            <span>Retry</span>
          </button>
        </div>
      </main>
    );
  }

  if (auth.kind === 'unauthenticated') {
    return (
      <main className="min-h-dvh flex items-center justify-center p-6">
        <div className="panel w-full max-w-md p-7 flex flex-col gap-6">
          <div className="flex flex-col items-start gap-3">
            <span className="w-11 h-11 rounded-xl bg-[var(--brand-btn)] text-white flex items-center justify-center">
              <ShieldCheckIcon className="w-6 h-6" />
            </span>
            <div>
              <h1 className="m-0 text-2xl font-semibold tracking-tight text-[var(--text-primary)]">
                ExtManager Portal
              </h1>
              <p className="mt-1.5 mb-0 text-sm text-[var(--text-muted)]">
                Sign in with Google to access approved organization tools. New accounts require administrator approval before access is granted.
              </p>
            </div>
          </div>

          {authErrorMessage && (
            <div className="alert alert-danger" role="alert">
              <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{authErrorMessage}</span>
            </div>
          )}

          <div className="flex flex-col gap-2.5">
            <a href="/auth/google?client=web" className="btn btn-secondary w-full min-block-size-[44px] font-semibold">
              <GoogleMark />
              <span>Sign in with Google</span>
            </a>
          </div>

          <div className="border-t border-[var(--border)] pt-4 flex flex-col gap-2 text-xs text-[var(--text-muted)]">
            <p className="m-0">
              We request only <code>openid email profile</code> scopes. Access is strictly restricted to administrator-approved accounts.
            </p>
            <div className="flex items-center justify-between gap-2">
              <span>Same-origin HttpOnly cookies &amp; RBAC</span>
              <a href="/privacy" className="text-[var(--brand)] font-medium hover:underline">
                Privacy Policy
              </a>
            </div>
          </div>
        </div>
      </main>
    );
  }

  const { user, session, config } = auth.me;

  if (user.approval_status !== 'approved') {
    return (
      <main className="min-h-dvh flex items-center justify-center p-6">
        <div className="panel w-full max-w-md p-7 flex flex-col gap-6">
          <div className="flex flex-col items-start gap-3">
            <span className="w-11 h-11 rounded-xl bg-[var(--warning-soft)] text-[var(--warning)] border border-[var(--warning-border)] flex items-center justify-center">
              <ClockIcon className="w-6 h-6" />
            </span>
            <div>
              <h1 className="m-0 text-2xl font-semibold tracking-tight text-[var(--text-primary)]">
                Waiting for admin approval
              </h1>
              <p className="mt-1.5 mb-0 text-sm text-[var(--text-muted)]">
                Your Google account is signed in, but an administrator must approve your account before you can access anything inside the portal.
              </p>
            </div>
          </div>

          <div className="surface-subtle p-3.5 flex items-center gap-3">
            <UserAvatar name={user.name} email={user.email} avatarUrl={user.avatar_url} size="md" />
            <div className="min-w-0 flex-1">
              {user.name && (
                <div className="text-sm font-semibold text-[var(--text-primary)] truncate">
                  {user.name}
                </div>
              )}
              <div className="text-xs text-[var(--text-muted)] truncate" title={user.email}>
                {user.email}
              </div>
              <div className="mt-1.5">
                <span className="badge badge-warning">Pending admin approval</span>
              </div>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row gap-2.5">
            <button
              type="button"
              className="btn btn-primary flex-1 min-block-size-[42px]"
              onClick={() => void recheckApprovalStatus()}
              disabled={checkingApproval || signingOut}
            >
              <RefreshIcon className={`w-4 h-4 ${checkingApproval ? 'animate-spin' : ''}`} />
              <span>{checkingApproval ? 'Checking…' : 'Check approval status'}</span>
            </button>
            <button
              type="button"
              className="btn btn-secondary min-block-size-[42px]"
              onClick={() => void handleSignOut()}
              disabled={signingOut || checkingApproval}
            >
              <LogOutIcon className="w-4 h-4" />
              <span>{signingOut ? 'Signing out…' : 'Sign out'}</span>
            </button>
          </div>

          <div className="border-t border-[var(--border)] pt-4 flex items-center justify-between gap-2 text-xs text-[var(--text-muted)]">
            <span>Ask your administrator to approve your email</span>
            <a href="/privacy" className="text-[var(--brand)] font-medium hover:underline">
              Privacy Policy
            </a>
          </div>
        </div>
      </main>
    );
  }

  const isAdmin = user.role === 'admin';
  const reauthValid = session.reauth_valid_until > nowEpoch;

  return (
    <div className="min-h-dvh flex flex-col">
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to main content
      </a>

      <header className="app-header">
        <div className="max-w-7xl mx-auto px-4 sm:px-6">
          <div className="flex items-center justify-between gap-4 py-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <span className="w-8 h-8 rounded-lg bg-[var(--brand-btn)] text-white flex items-center justify-center shrink-0">
                <ShieldCheckIcon className="w-4 h-4" />
              </span>
              <h1 className="m-0 text-base font-semibold leading-tight text-[var(--text-primary)] truncate">
                {isAdmin ? 'ExtManager Admin' : 'ExtManager Catalog'}
              </h1>
            </div>

            <div className="flex items-center gap-2.5 shrink-0">
              {isAdmin && (
                reauthValid ? (
                  <span
                    className="hidden md:inline-flex badge badge-success"
                    title="Step-up authentication is active for sensitive admin changes"
                  >
                    <LockIcon className="w-3 h-3" />
                    <span>Step-up: {formatRemainingDuration(session.reauth_valid_until, nowEpoch)}</span>
                  </span>
                ) : (
                  <a
                    href="/auth/google?client=web&reauth=1"
                    className="btn btn-secondary btn-sm text-xs border-[var(--warning-border)] text-[var(--warning)]"
                    title="Recent Google sign-in expired; re-authenticate for role, artifact, or release changes"
                  >
                    <ClockIcon className="w-3.5 h-3.5" />
                    <span className="hidden sm:inline">Re-auth</span>
                  </a>
                )
              )}

              <div className="hidden sm:flex items-center gap-2 min-w-0">
                <UserAvatar name={user.name} email={user.email} avatarUrl={user.avatar_url} size="sm" />
                <div className="text-end min-w-0">
                  <div className="text-sm font-medium text-[var(--text-primary)] leading-tight truncate max-w-[180px]" title={user.email}>
                    {user.email}
                  </div>
                  <div className={`text-[11px] font-semibold uppercase tracking-wide leading-tight ${isAdmin ? 'text-[var(--brand)]' : 'text-[var(--text-muted)]'}`}>
                    {isAdmin ? 'Admin' : 'Member'}
                  </div>
                </div>
              </div>

              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setInstallDialogOpen(true)}
                title="Install the standalone ExtManager Chrome extension"
              >
                <PuzzleIcon className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Install Extension</span>
              </button>

              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void handleSignOut()}
                disabled={signingOut}
              >
                <LogOutIcon className="w-3.5 h-3.5" />
                <span>{signingOut ? 'Signing out…' : 'Sign out'}</span>
              </button>
            </div>
          </div>

          {isAdmin && (
            <div role="tablist" aria-label="Admin sections" className="tablist-scroller -mb-px">
              {ADMIN_TABS.map((tab, index) => {
                const selected = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    ref={(el) => {
                      tabRefs.current[tab.id] = el;
                    }}
                    type="button"
                    role="tab"
                    id={`tab-${tab.id}`}
                    aria-selected={selected}
                    tabIndex={selected ? 0 : -1}
                    className="tab-btn"
                    onClick={() => setActiveTab(tab.id)}
                    onKeyDown={(e) => handleTabKeyDown(e, index)}
                  >
                    <TabIcon id={tab.id} />
                    <span>{tab.label}</span>
                    {tab.id === 'access' && pendingApprovalCount > 0 && (
                      <span
                        className="badge badge-warning text-[10px] px-1.5 py-0 min-w-[18px] justify-center"
                        title={`${pendingApprovalCount} account${pendingApprovalCount === 1 ? '' : 's'} waiting for approval`}
                      >
                        {pendingApprovalCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </header>

      <main id="main-content" className="flex-1 w-full max-w-7xl mx-auto px-4 sm:px-6 py-6">
        <Suspense fallback={<TabLoadingFallback />}>
          {!isAdmin ? (
            <CatalogTab onOpenInstallExtension={() => setInstallDialogOpen(true)} />
          ) : (
            <div role="tabpanel" aria-labelledby={`tab-${activeTab}`}>
              {activeTab === 'catalog' && (
                <CatalogTab onOpenInstallExtension={() => setInstallDialogOpen(true)} />
              )}
              {activeTab === 'items' && (
                <ItemsTab
                  allowedGithubOwners={config.allowed_github_owners}
                  r2PublicHost={config.r2_public_host}
                />
              )}
              {activeTab === 'access' && (
                <AccessControlTab
                  currentUserEmail={user.email}
                  onPendingCountChange={setPendingApprovalCount}
                  onSelfModified={() => {
                    void checkSession();
                  }}
                />
              )}
              {activeTab === 'secrets' && <SecretsTab />}
              {activeTab === 'companion' && (
                <CompanionReleasesTab
                  allowedGithubOwners={config.allowed_github_owners}
                  r2PublicHost={config.r2_public_host}
                />
              )}
              {activeTab === 'chrome-policy' && <ChromePolicyTab />}
              {activeTab === 'audit' && <AuditLogsTab />}
            </div>
          )}
        </Suspense>
      </main>

      <footer className="app-footer">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-2">
          <span>ExtManager &middot; Verified software distribution portal</span>
          <a href="/privacy" className="text-[var(--brand)] hover:underline">
            Privacy Policy
          </a>
        </div>
      </footer>

      {installDialogOpen && (
        <Suspense fallback={null}>
          <InstallExtensionDialog
            open={installDialogOpen}
            onClose={() => setInstallDialogOpen(false)}
            isAuthenticated={true}
            managerExtensionId={config.manager_extension_id}
          />
        </Suspense>
      )}

      <ModalDialog
        open={reauthPrompt !== null}
        onClose={() => setReauthPrompt(null)}
        title="Recent Google sign-in required"
        subtitle="Step-up authentication needed for this security-sensitive change."
      >
        <div className="dialog-body">
          <div className="alert alert-warning">
            <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
            <span>
              {reauthPrompt ||
                'For security, user approvals, role changes, artifact updates, and companion release publishing require a Google sign-in within the last 10 minutes.'}
            </span>
          </div>
        </div>
        <div className="dialog-footer">
          <button type="button" className="btn btn-secondary" onClick={() => setReauthPrompt(null)}>
            Cancel
          </button>
          <a href="/auth/google?client=web&reauth=1" className="btn btn-primary" autoFocus>
            <GoogleMark />
            <span>Re-authenticate with Google</span>
          </a>
        </div>
      </ModalDialog>
    </div>
  );
}

export function App() {
  return (
    <ToastProvider>
      <AdminApp />
    </ToastProvider>
  );
}
