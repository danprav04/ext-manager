import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  isValidEmail,
  normalizeEmail,
  type CatalogItem,
  type Role,
  type SessionSummary,
  type UserSummary,
} from '@extmanager/shared';
import { api, formatApiError } from '../api';
import { ConfirmDialog, ModalDialog } from '../components/Dialog';
import { ExtensionIcon, UserAvatar } from '../components/ExtensionIcon';
import {
  AlertTriangleIcon,
  ClockIcon,
  PlusIcon,
  RefreshIcon,
  SearchIcon,
  TrashIcon,
  UsersIcon,
} from '../components/Icons';
import { useToast } from '../components/Toast';
import { formatIsoUtc, formatTimestamp } from '../utils';

interface AccessControlTabProps {
  currentUserEmail: string;
  onSelfModified: () => void;
}

interface PendingRoleChange {
  user: UserSummary;
  nextRole: Role;
}

interface UserSessionsDialogProps {
  user: UserSummary | null;
  onClose: () => void;
  onSessionsChanged: (email: string, nextCount: number) => void;
  onSelfModified: () => void;
}

function UserSessionsDialog({
  user,
  onClose,
  onSessionsChanged,
  onSelfModified,
}: UserSessionsDialogProps) {
  const toast = useToast();
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<SessionSummary | null>(null);
  const [revokeAllOpen, setRevokeAllOpen] = useState(false);
  const [busy, setBusy] = useState(false);

  const loadSessions = useCallback(async (email: string, signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const list = await api.listUserSessions(email, signal);
      setSessions(list);
      onSessionsChanged(email, list.length);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setError(formatApiError(err));
    } finally {
      setLoading(false);
    }
  }, [onSessionsChanged]);

  useEffect(() => {
    if (!user) {
      setSessions([]);
      return;
    }
    const controller = new AbortController();
    void loadSessions(user.email, controller.signal);
    return () => controller.abort();
  }, [user, loadSessions]);

  const confirmRevokeOne = async () => {
    if (!user || !revokeTarget) return;
    setBusy(true);
    setError(null);
    try {
      await api.revokeSession(revokeTarget.id);
      const wasCurrent = revokeTarget.is_current;
      const next = sessions.filter((s) => s.id !== revokeTarget.id);
      setSessions(next);
      onSessionsChanged(user.email, next.length);
      setRevokeTarget(null);
      if (wasCurrent) {
        onSelfModified();
        return;
      }
      toast.success(`Revoked ${revokeTarget.client} session for ${user.email}.`);
    } catch (err) {
      setError(formatApiError(err));
      setRevokeTarget(null);
    } finally {
      setBusy(false);
    }
  };

  const confirmRevokeAll = async () => {
    if (!user) return;
    setBusy(true);
    setError(null);
    try {
      const hadCurrent = sessions.some((s) => s.is_current);
      await api.revokeAllUserSessions(user.email);
      setSessions([]);
      onSessionsChanged(user.email, 0);
      setRevokeAllOpen(false);
      if (hadCurrent) {
        onSelfModified();
        return;
      }
      toast.success(`Revoked all active sessions for ${user.email}.`);
    } catch (err) {
      setError(formatApiError(err));
      setRevokeAllOpen(false);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <ModalDialog
        open={user !== null}
        onClose={onClose}
        title={user ? `Sessions: ${user.email}` : 'Sessions'}
        subtitle="Active web and Chrome extension sessions for this account."
        xl
      >
        <div className="dialog-body">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-[var(--text-muted)]">
              {loading ? 'Loading sessions…' : `${sessions.length} active ${sessions.length === 1 ? 'session' : 'sessions'}`}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={loading || !user}
                onClick={() => user && void loadSessions(user.email)}
              >
                <RefreshIcon className="w-3.5 h-3.5" />
                <span>Refresh</span>
              </button>
              <button
                type="button"
                className="btn btn-danger-outline btn-sm"
                disabled={sessions.length === 0 || busy}
                onClick={() => setRevokeAllOpen(true)}
              >
                <TrashIcon className="w-3.5 h-3.5" />
                <span>Revoke all sessions</span>
              </button>
            </div>
          </div>

          {error && (
            <div className="alert alert-danger" role="alert">
              <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {loading && sessions.length === 0 ? (
            <div className="py-10 flex justify-center">
              <span className="spinner spinner-lg" aria-hidden="true" />
            </div>
          ) : sessions.length === 0 ? (
            <p className="m-0 py-8 text-center text-sm text-[var(--text-muted)]">
              No active sessions found for this account.
            </p>
          ) : (
            <div className="table-wrapper" tabIndex={0} role="region" aria-label="Active sessions">
              <table className="data-table text-xs">
                <thead>
                  <tr>
                    <th scope="col">Client</th>
                    <th scope="col">Created</th>
                    <th scope="col">Last seen</th>
                    <th scope="col">Expires</th>
                    <th scope="col">IP / User-Agent</th>
                    <th scope="col" className="text-end">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((s) => (
                    <tr key={s.id}>
                      <td className="whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <span className={`badge ${s.client === 'web' ? 'badge-brand' : 'badge-info'}`}>
                            {s.client}
                          </span>
                          {s.is_current && <span className="badge badge-success">current</span>}
                        </div>
                      </td>
                      <td className="whitespace-nowrap">
                        <time dateTime={formatIsoUtc(s.created_at)} title={formatIsoUtc(s.created_at)}>
                          {formatTimestamp(s.created_at)}
                        </time>
                      </td>
                      <td className="whitespace-nowrap">
                        <time dateTime={formatIsoUtc(s.last_seen_at)} title={formatIsoUtc(s.last_seen_at)}>
                          {formatTimestamp(s.last_seen_at)}
                        </time>
                      </td>
                      <td className="whitespace-nowrap">
                        <time dateTime={formatIsoUtc(s.expires_at)} title={formatIsoUtc(s.expires_at)}>
                          {formatTimestamp(s.expires_at)}
                        </time>
                      </td>
                      <td className="max-w-[220px]">
                        <div className="font-mono text-[11px] text-[var(--text-primary)]">
                          {s.ip || '—'}
                        </div>
                        {s.user_agent && (
                          <div className="text-[11px] text-[var(--text-muted)] truncate" title={s.user_agent}>
                            {s.user_agent}
                          </div>
                        )}
                      </td>
                      <td className="whitespace-nowrap text-end">
                        <button
                          type="button"
                          className="btn btn-danger-outline btn-sm text-xs"
                          disabled={busy}
                          onClick={() => setRevokeTarget(s)}
                        >
                          Revoke
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        <div className="dialog-footer">
          <button type="button" className="btn btn-primary" onClick={onClose}>
            Done
          </button>
        </div>
      </ModalDialog>

      <ConfirmDialog
        open={revokeTarget !== null}
        onClose={() => setRevokeTarget(null)}
        onConfirm={() => void confirmRevokeOne()}
        title="Revoke session?"
        confirmLabel="Revoke session"
        danger
        busy={busy}
      >
        <p className="m-0 text-sm text-[var(--text-secondary)]">
          Revoke this <strong>{revokeTarget?.client}</strong> session for{' '}
          <strong className="text-[var(--text-primary)]">{user?.email}</strong>?
          {revokeTarget?.is_current
            ? ' This is your current session and you will be signed out immediately.'
            : ''}
        </p>
      </ConfirmDialog>

      <ConfirmDialog
        open={revokeAllOpen}
        onClose={() => setRevokeAllOpen(false)}
        onConfirm={() => void confirmRevokeAll()}
        title="Revoke all sessions?"
        confirmLabel="Revoke all sessions"
        danger
        busy={busy}
      >
        <p className="m-0 text-sm text-[var(--text-secondary)]">
          Immediately revoke all <strong>{sessions.length}</strong> active web and extension sessions for{' '}
          <strong className="text-[var(--text-primary)]">{user?.email}</strong>?
          {sessions.some((s) => s.is_current)
            ? ' This includes your current session and will sign you out.'
            : ''}
        </p>
      </ConfirmDialog>
    </>
  );
}

interface UserAccessDialogProps {
  user: UserSummary | null;
  items: CatalogItem[];
  pendingCells: Set<string>;
  isUnsaved: boolean;
  isCurrentUser: boolean;
  onClose: () => void;
  onToggleGrant: (email: string, item: CatalogItem, grant: boolean) => Promise<string | null>;
  onOpenSessions: (user: UserSummary) => void;
  onRequestRoleChange: (user: UserSummary, nextRole: Role) => void;
  onRequestDelete: (user: UserSummary) => void;
}

function UserAccessDialog({
  user,
  items,
  pendingCells,
  isUnsaved,
  isCurrentUser,
  onClose,
  onToggleGrant,
  onOpenSessions,
  onRequestRoleChange,
  onRequestDelete,
}: UserAccessDialogProps) {
  const [filter, setFilter] = useState('');
  const [dialogError, setDialogError] = useState<string | null>(null);

  useEffect(() => {
    setFilter('');
    setDialogError(null);
  }, [user?.email]);

  const filteredItems = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (it) =>
        it.name.toLowerCase().includes(q) ||
        it.id.toLowerCase().includes(q) ||
        it.description.toLowerCase().includes(q),
    );
  }, [items, filter]);

  const handleToggle = async (item: CatalogItem, checked: boolean) => {
    if (!user) return;
    setDialogError(null);
    const err = await onToggleGrant(user.email, item, checked);
    if (err) setDialogError(err);
  };

  return (
    <ModalDialog
      open={user !== null}
      onClose={onClose}
      title={user ? user.name || user.email : 'Edit access'}
      subtitle={user?.name ? user.email : undefined}
      wide
    >
      {user && (
        <>
          <div className="dialog-body">
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[var(--border)]">
              <div className="flex items-center gap-3 min-w-0">
                <UserAvatar name={user.name} email={user.email} avatarUrl={user.avatar_url} size="md" />
                <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                  <span className={`badge ${user.role === 'admin' ? 'badge-brand' : ''}`}>
                    {user.role === 'admin' ? 'Admin' : 'User'}
                  </span>
                  {!user.has_logged_in && <span className="badge badge-warning">Never signed in</span>}
                  {isUnsaved && <span className="badge">Unsaved</span>}
                  {isCurrentUser && <span className="badge badge-info">You</span>}
                </div>
              </div>
              <div className="flex items-center gap-2 flex-wrap">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => onOpenSessions(user)}
                >
                  <ClockIcon className="w-3.5 h-3.5" />
                  <span>{user.active_session_count} sessions</span>
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => onRequestRoleChange(user, user.role === 'admin' ? 'user' : 'admin')}
                >
                  {user.role === 'admin' ? 'Demote' : 'Promote'}
                </button>
                <button
                  type="button"
                  className="btn btn-danger-outline btn-sm"
                  onClick={() => onRequestDelete(user)}
                >
                  <TrashIcon className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>

            {user.last_login_at !== null && (
              <p className="m-0 text-xs text-[var(--text-muted)]">
                Last signed in: {formatTimestamp(user.last_login_at)}
              </p>
            )}

            <div className="relative">
              <SearchIcon className="w-4 h-4 absolute start-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)] pointer-events-none" />
              <label htmlFor="drawer-item-search" className="visually-hidden">
                Filter catalog items
              </label>
              <input
                id="drawer-item-search"
                type="search"
                className="input ps-9"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="Filter extensions and utility apps…"
                autoFocus
              />
            </div>

            {dialogError && (
              <div className="alert alert-danger" role="alert">
                <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{dialogError}</span>
              </div>
            )}

            {items.length === 0 ? (
              <p className="m-0 text-sm text-[var(--text-muted)] py-4 text-center">
                No catalog items registered yet.
              </p>
            ) : filteredItems.length === 0 ? (
              <p className="m-0 text-sm text-[var(--text-muted)] py-4 text-center">
                No items match &quot;{filter}&quot;.
              </p>
            ) : (
              <div className="flex flex-col divide-y divide-[var(--border)] border border-[var(--border)] rounded-lg overflow-hidden">
                {filteredItems.map((item) => {
                  const explicitlyGranted = user.granted_item_ids.includes(item.id);
                  const busy = pendingCells.has(`${user.email}::${item.id}`);

                  return (
                    <div
                      key={item.id}
                      className="flex items-center justify-between gap-3 p-3 bg-[var(--bg-surface)]"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <ExtensionIcon name={item.name} iconUrl={item.icon_url} size="sm" />
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-medium text-sm text-[var(--text-primary)] truncate">
                              {item.name}
                            </span>
                            <span className={`badge text-[10px] ${item.type === 'chrome_extension' ? 'badge-brand' : 'badge-success'}`}>
                              {item.type === 'chrome_extension' ? 'ext' : 'app'}
                            </span>
                            {item.is_public_to_team && <span className="badge badge-info text-[10px]">team</span>}
                            {!item.is_active && <span className="badge text-[10px]">off</span>}
                          </div>
                          <code className="text-xs text-[var(--text-muted)] break-all">{item.id}</code>
                        </div>
                      </div>
                      <div className="shrink-0">
                        {item.is_public_to_team && !explicitlyGranted ? (
                          <span className="text-xs font-medium text-[var(--info)]">Included (team)</span>
                        ) : (
                          <label className="inline-flex items-center gap-2 text-xs cursor-pointer">
                            <input
                              type="checkbox"
                              className="matrix-checkbox"
                              checked={explicitlyGranted}
                              disabled={busy}
                              aria-label={`${explicitlyGranted ? 'Revoke' : 'Grant'} ${item.name} for ${user.email}`}
                              onChange={(e) => void handleToggle(item, e.target.checked)}
                            />
                            <span className="text-[var(--text-secondary)]">
                              {item.is_public_to_team ? 'Explicit grant' : explicitlyGranted ? 'Granted' : 'No access'}
                            </span>
                          </label>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
          <div className="dialog-footer">
            <button type="button" className="btn btn-primary" onClick={onClose}>
              Done
            </button>
          </div>
        </>
      )}
    </ModalDialog>
  );
}

export function AccessControlTab({ currentUserEmail, onSelfModified }: AccessControlTabProps) {
  const toast = useToast();
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [items, setItems] = useState<CatalogItem[]>([]);
  const [pendingEmails, setPendingEmails] = useState<Set<string>>(new Set());
  const [pendingCells, setPendingCells] = useState<Set<string>>(new Set());
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [viewMode, setViewMode] = useState<'matrix' | 'users'>('matrix');
  const [search, setSearch] = useState('');
  const [accountFilter, setAccountFilter] = useState<'all' | 'admin' | 'never'>('all');

  const [addEmail, setAddEmail] = useState('');
  const [addInitialItemId, setAddInitialItemId] = useState('');
  const [addError, setAddError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);

  const [drawerEmail, setDrawerEmail] = useState<string | null>(null);
  const [sessionsEmail, setSessionsEmail] = useState<string | null>(null);
  const [roleDialog, setRoleDialog] = useState<PendingRoleChange | null>(null);
  const [roleBusy, setRoleBusy] = useState(false);
  const [roleError, setRoleError] = useState<string | null>(null);

  const [deleteDialog, setDeleteDialog] = useState<UserSummary | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setLoadError(null);
    try {
      const [userList, itemList] = await Promise.all([
        api.listUsers(signal),
        api.listItems(signal),
      ]);
      setUsers((prevLocal) => {
        const serverEmails = new Set(userList.map((u) => normalizeEmail(u.email)));
        const stillLocal = prevLocal.filter(
          (u) => !serverEmails.has(normalizeEmail(u.email)) && pendingEmails.has(normalizeEmail(u.email)),
        );
        return [...stillLocal, ...userList];
      });
      setItems(itemList);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setLoadError(formatApiError(err));
    } finally {
      setLoading(false);
    }
  }, [pendingEmails]);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setLoadError(null);
    Promise.all([api.listUsers(controller.signal), api.listItems(controller.signal)])
      .then(([userList, itemList]) => {
        setUsers(userList);
        setItems(itemList);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === 'AbortError') return;
        setLoadError(formatApiError(err));
      })
      .finally(() => setLoading(false));
    return () => controller.abort();
  }, []);

  const filteredUsers = useMemo(() => {
    const q = search.trim().toLowerCase();
    return users.filter((u) => {
      if (accountFilter === 'admin' && u.role !== 'admin') return false;
      if (accountFilter === 'never' && u.has_logged_in) return false;
      if (!q) return true;
      return u.email.toLowerCase().includes(q) || (u.name?.toLowerCase().includes(q) ?? false);
    });
  }, [users, search, accountFilter]);

  const drawerUser = useMemo(
    () => (drawerEmail ? users.find((u) => u.email === drawerEmail) ?? null : null),
    [drawerEmail, users],
  );

  const sessionsUser = useMemo(
    () => (sessionsEmail ? users.find((u) => u.email === sessionsEmail) ?? null : null),
    [sessionsEmail, users],
  );

  const handleSessionsChanged = useCallback((email: string, nextCount: number) => {
    setUsers((prev) =>
      prev.map((u) => (u.email === email ? { ...u, active_session_count: nextCount } : u)),
    );
  }, []);

  const handleToggleGrant = async (
    rawEmail: string,
    item: CatalogItem,
    grant: boolean,
  ): Promise<string | null> => {
    const email = normalizeEmail(rawEmail);
    const cellKey = `${email}::${item.id}`;
    if (pendingCells.has(cellKey)) return null;

    const previousUser = users.find((u) => u.email === email);
    if (!previousUser) return null;
    const prevGrants = previousUser.granted_item_ids;

    setPendingCells((prev) => new Set(prev).add(cellKey));
    setUsers((prev) =>
      prev.map((u) => {
        if (u.email !== email) return u;
        const set = new Set(u.granted_item_ids);
        if (grant) set.add(item.id);
        else set.delete(item.id);
        return { ...u, granted_item_ids: Array.from(set) };
      }),
    );

    try {
      if (grant) {
        await api.grantAccess(email, [item.id]);
        setPendingEmails((prev) => {
          if (!prev.has(email)) return prev;
          const next = new Set(prev);
          next.delete(email);
          return next;
        });
        toast.success(`Granted ${item.name} to ${email}.`);
      } else {
        await api.revokeAccess(email, [item.id]);
        toast.success(`Revoked ${item.name} from ${email}.`);
      }
      return null;
    } catch (err) {
      setUsers((prev) =>
        prev.map((u) => (u.email === email ? { ...u, granted_item_ids: prevGrants } : u)),
      );
      const message = formatApiError(err);
      toast.error(`Failed to update access for ${email}: ${message}`);
      return message;
    } finally {
      setPendingCells((prev) => {
        const next = new Set(prev);
        next.delete(cellKey);
        return next;
      });
    }
  };

  const handleAddAccount = async (e: FormEvent) => {
    e.preventDefault();
    setAddError(null);
    const email = normalizeEmail(addEmail);
    if (!isValidEmail(email)) {
      setAddError('Enter a valid email address (for example, person@example.com).');
      return;
    }

    const existing = users.find((u) => normalizeEmail(u.email) === email);
    if (existing) {
      if (addInitialItemId) {
        const item = items.find((it) => it.id === addInitialItemId);
        if (item && !existing.granted_item_ids.includes(item.id)) {
          await handleToggleGrant(email, item, true);
          setAddEmail('');
          setAddInitialItemId('');
          return;
        }
      }
      setSearch(email);
      toast.info(`${email} is already in the list.`);
      setAddEmail('');
      return;
    }

    if (addInitialItemId) {
      const item = items.find((it) => it.id === addInitialItemId);
      setAdding(true);
      try {
        await api.grantAccess(email, [addInitialItemId]);
        setUsers((prev) => [
          {
            email,
            name: null,
            avatar_url: null,
            role: 'user',
            has_logged_in: false,
            last_login_at: null,
            active_session_count: 0,
            granted_item_ids: [addInitialItemId],
          },
          ...prev,
        ]);
        setAddEmail('');
        setAddInitialItemId('');
        toast.success(`Provisioned ${email} with access to ${item?.name ?? addInitialItemId}.`);
      } catch (err) {
        setAddError(formatApiError(err));
      } finally {
        setAdding(false);
      }
      return;
    }

    setUsers((prev) => [
      {
        email,
        name: null,
        avatar_url: null,
        role: 'user',
        has_logged_in: false,
        last_login_at: null,
        active_session_count: 0,
        granted_item_ids: [],
      },
      ...prev,
    ]);
    setPendingEmails((prev) => new Set(prev).add(email));
    setAddEmail('');
    toast.info(`Added ${email}. Toggle an item or set role to save it to the server.`);
  };

  const confirmRoleChange = async () => {
    if (!roleDialog) return;
    setRoleBusy(true);
    setRoleError(null);
    const { user, nextRole } = roleDialog;
    try {
      const updated = await api.changeUserRole(user.email, nextRole);
      setUsers((prev) =>
        prev.map((u) =>
          u.email === user.email
            ? {
                ...u,
                role: updated.role,
                name: updated.name ?? u.name,
                avatar_url: updated.avatar_url ?? u.avatar_url,
              }
            : u,
        ),
      );
      setPendingEmails((prev) => {
        if (!prev.has(user.email)) return prev;
        const next = new Set(prev);
        next.delete(user.email);
        return next;
      });
      setRoleDialog(null);
      if (user.email === currentUserEmail && nextRole !== 'admin') {
        onSelfModified();
        return;
      }
      toast.success(`${user.email} is now ${nextRole === 'admin' ? 'an Admin' : 'a User'}.`);
    } catch (err) {
      setRoleError(formatApiError(err));
    } finally {
      setRoleBusy(false);
    }
  };

  const confirmDeleteUser = async () => {
    if (!deleteDialog) return;
    const target = deleteDialog;
    if (pendingEmails.has(target.email) && target.granted_item_ids.length === 0) {
      setUsers((prev) => prev.filter((u) => u.email !== target.email));
      setPendingEmails((prev) => {
        const next = new Set(prev);
        next.delete(target.email);
        return next;
      });
      setDeleteDialog(null);
      if (drawerEmail === target.email) setDrawerEmail(null);
      toast.success(`Removed unsaved account ${target.email}.`);
      return;
    }

    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await api.deleteUser(target.email);
      setUsers((prev) => prev.filter((u) => u.email !== target.email));
      setDeleteDialog(null);
      if (drawerEmail === target.email) setDrawerEmail(null);
      if (target.email === currentUserEmail) {
        onSelfModified();
        return;
      }
      toast.success(`Deleted ${target.email}, their grants, and active sessions.`);
    } catch (err) {
      setDeleteError(formatApiError(err));
    } finally {
      setDeleteBusy(false);
    }
  };

  const teamCount = useMemo(() => items.filter((i) => i.is_public_to_team).length, [items]);

  return (
    <section aria-labelledby="access-heading" className="flex flex-col gap-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 id="access-heading" className="m-0 text-xl font-semibold tracking-tight text-[var(--text-primary)]">
            Access Control &amp; Sessions
          </h2>
          <p className="mt-1 mb-0 text-sm text-[var(--text-muted)]">
            Manage item grants across Chrome extensions and utility apps, admin roles (step-up auth required), and active session revocation.
          </p>
        </div>
        <button type="button" className="btn btn-secondary self-start sm:self-auto" onClick={() => void load()} disabled={loading}>
          <RefreshIcon className="w-4 h-4" />
          <span>Refresh</span>
        </button>
      </div>

      <form onSubmit={handleAddAccount} noValidate className="panel p-4 flex flex-col gap-3">
        <div className="flex flex-col lg:flex-row gap-3 lg:items-end">
          <div className="flex-1 min-w-0">
            <label htmlFor="add-account-email" className="field-label block mb-1">
              Add account (pre-login provisioning)
            </label>
            <input
              id="add-account-email"
              type="email"
              className="input"
              value={addEmail}
              onChange={(e) => {
                setAddEmail(e.target.value);
                if (addError) setAddError(null);
              }}
              aria-invalid={addError ? 'true' : 'false'}
              aria-describedby={addError ? 'add-account-error' : 'add-account-hint'}
              placeholder="teammate@example.com"
              autoComplete="off"
              spellCheck={false}
              disabled={adding}
            />
          </div>
          <div className="lg:w-72">
            <label htmlFor="add-account-item" className="field-label block mb-1">
              Initial catalog item (optional)
            </label>
            <select
              id="add-account-item"
              className="select"
              value={addInitialItemId}
              onChange={(e) => setAddInitialItemId(e.target.value)}
              disabled={adding || items.length === 0}
            >
              <option value="">None — assign in matrix</option>
              {items.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name} ({item.type === 'chrome_extension' ? 'ext' : 'app'})
                </option>
              ))}
            </select>
          </div>
          <button type="submit" className="btn btn-primary" disabled={adding}>
            <PlusIcon className="w-4 h-4" />
            <span>{adding ? 'Adding…' : 'Add account'}</span>
          </button>
        </div>
        {addError ? (
          <p id="add-account-error" className="field-error" role="alert">
            Error: {addError}
          </p>
        ) : (
          <p id="add-account-hint" className="field-hint">
            Emails are normalized to lowercase. Accounts added without an initial item remain unsaved until granted an item or assigned a role.
          </p>
        )}
      </form>

      <search>
        <form onSubmit={(e) => e.preventDefault()} className="flex flex-col md:flex-row gap-3 items-stretch md:items-center justify-between">
          <div className="flex flex-col sm:flex-row gap-3 flex-1 min-w-0">
            <div className="relative flex-1 min-w-0 max-w-md">
              <SearchIcon className="w-4 h-4 absolute start-3 top-1/2 -translate-y-1/2 text-[var(--text-muted)] pointer-events-none" />
              <label htmlFor="access-search" className="visually-hidden">Search accounts</label>
              <input
                id="access-search"
                type="search"
                className="input ps-9"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search by email or name…"
              />
            </div>
            <select
              aria-label="Filter accounts"
              className="select sm:w-48"
              value={accountFilter}
              onChange={(e) => setAccountFilter(e.target.value as 'all' | 'admin' | 'never')}
            >
              <option value="all">All accounts ({users.length})</option>
              <option value="admin">Admins only</option>
              <option value="never">Never signed in</option>
            </select>
          </div>
          <div role="group" aria-label="Access view layout" className="inline-flex rounded-lg border border-[var(--border-strong)] p-0.5 bg-[var(--bg-subtle)] self-start md:self-auto">
            <button
              type="button"
              className={`btn btn-sm border-0 ${viewMode === 'matrix' ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-xs' : 'btn-ghost'}`}
              aria-pressed={viewMode === 'matrix'}
              onClick={() => setViewMode('matrix')}
            >
              Matrix
            </button>
            <button
              type="button"
              className={`btn btn-sm border-0 ${viewMode === 'users' ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-xs' : 'btn-ghost'}`}
              aria-pressed={viewMode === 'users'}
              onClick={() => setViewMode('users')}
            >
              By user
            </button>
          </div>
        </form>
      </search>

      {loadError && (
        <div className="alert alert-danger" role="alert">
          <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="flex-1">{loadError}</div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>Retry</button>
        </div>
      )}

      {loading && users.length === 0 ? (
        <div className="panel p-12 flex flex-col items-center justify-center gap-3 text-[var(--text-muted)]">
          <span className="spinner spinner-lg" aria-hidden="true" />
          <p className="m-0 text-sm">Loading accounts and items…</p>
        </div>
      ) : filteredUsers.length === 0 ? (
        <div className="panel p-10 flex flex-col items-center justify-center text-center gap-2 text-[var(--text-muted)]">
          <UsersIcon className="w-6 h-6" />
          <p className="m-0 text-sm font-medium text-[var(--text-primary)]">
            {users.length === 0 ? 'No accounts yet' : 'No matching accounts'}
          </p>
        </div>
      ) : viewMode === 'matrix' ? (
        <div tabIndex={0} role="region" aria-labelledby="access-matrix-caption" className="table-wrapper">
          <table className="data-table matrix-table">
            <caption id="access-matrix-caption" className="visually-hidden">
              Catalog item access matrix by account
            </caption>
            <thead>
              <tr>
                <th scope="col">Account</th>
                {items.map((item) => (
                  <th key={item.id} scope="col" className="align-bottom">
                    <div className="flex flex-col items-center gap-1 whitespace-normal">
                      <ExtensionIcon name={item.name} iconUrl={item.icon_url} size="sm" />
                      <span className="text-xs font-semibold text-[var(--text-primary)] normal-case tracking-normal max-w-[120px] truncate" title={item.name}>
                        {item.name}
                      </span>
                      <div className="flex flex-wrap items-center justify-center gap-1">
                        <span className={`badge normal-case tracking-normal text-[10px] ${item.type === 'chrome_extension' ? 'badge-brand' : 'badge-success'}`}>
                          {item.type === 'chrome_extension' ? 'ext' : 'app'}
                        </span>
                        {item.is_public_to_team && <span className="badge badge-info normal-case tracking-normal text-[10px]">team</span>}
                        {!item.is_active && <span className="badge normal-case tracking-normal text-[10px]">off</span>}
                      </div>
                    </div>
                  </th>
                ))}
                {items.length === 0 && (
                  <th scope="col" className="text-center normal-case font-normal text-[var(--text-muted)]">
                    No items
                  </th>
                )}
              </tr>
            </thead>
            <tbody>
              {filteredUsers.map((user) => {
                const isSelf = user.email === currentUserEmail;
                const isUnsaved = pendingEmails.has(user.email);
                return (
                  <tr key={user.email}>
                    <th scope="row">
                      <div className="flex flex-col gap-2">
                        <div className="flex items-start gap-2.5">
                          <UserAvatar name={user.name} email={user.email} avatarUrl={user.avatar_url} size="sm" />
                          <div className="min-w-0">
                            <div className="font-medium text-sm text-[var(--text-primary)] truncate" title={user.email}>
                              {user.email}
                            </div>
                            {user.name && <div className="text-xs text-[var(--text-muted)] truncate">{user.name}</div>}
                            <div className="flex flex-wrap items-center gap-1 mt-1">
                              <span className={`badge text-[10px] ${user.role === 'admin' ? 'badge-brand' : ''}`}>{user.role}</span>
                              {!user.has_logged_in && <span className="badge badge-warning text-[10px]">never signed in</span>}
                              {isSelf && <span className="badge badge-info text-[10px]">you</span>}
                              {isUnsaved && <span className="badge text-[10px]">unsaved</span>}
                              <button
                                type="button"
                                className="badge text-[10px] cursor-pointer hover:underline bg-[var(--bg-subtle)]"
                                onClick={() => setSessionsEmail(user.email)}
                                aria-label={`Inspect ${user.active_session_count} active sessions for ${user.email}`}
                              >
                                <ClockIcon className="w-3 h-3" />
                                <span>{user.active_session_count} sess</span>
                              </button>
                            </div>
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center gap-1">
                          <button type="button" className="btn btn-secondary btn-sm text-xs px-2 py-0.5" onClick={() => setDrawerEmail(user.email)}>
                            Manage
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm text-xs px-2 py-0.5"
                            onClick={() => {
                              setRoleError(null);
                              setRoleDialog({ user, nextRole: user.role === 'admin' ? 'user' : 'admin' });
                            }}
                          >
                            {user.role === 'admin' ? 'Demote' : 'Promote'}
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm text-xs px-2 py-0.5 text-[var(--danger)]"
                            onClick={() => {
                              setDeleteError(null);
                              setDeleteDialog(user);
                            }}
                          >
                            Delete
                          </button>
                        </div>
                      </div>
                    </th>
                    {items.map((item) => {
                      const granted = user.granted_item_ids.includes(item.id);
                      const busy = pendingCells.has(`${user.email}::${item.id}`);

                      if (item.is_public_to_team) {
                        return (
                          <td key={item.id}>
                            <div className="inline-flex flex-col items-center gap-1">
                              <span className="badge badge-info">team</span>
                              {granted && (
                                <button
                                  type="button"
                                  className="text-[11px] text-[var(--text-muted)] hover:text-[var(--danger)] underline cursor-pointer bg-transparent border-0 p-0"
                                  disabled={busy}
                                  onClick={() => void handleToggleGrant(user.email, item, false)}
                                >
                                  remove explicit
                                </button>
                              )}
                            </div>
                          </td>
                        );
                      }

                      return (
                        <td key={item.id}>
                          <label className="inline-flex items-center justify-center p-2 cursor-pointer">
                            <input
                              type="checkbox"
                              className="matrix-checkbox"
                              checked={granted}
                              disabled={busy}
                              aria-label={`${granted ? 'Revoke' : 'Grant'} ${item.name} for ${user.email}`}
                              onChange={(e) => void handleToggleGrant(user.email, item, e.target.checked)}
                            />
                          </label>
                        </td>
                      );
                    })}
                    {items.length === 0 && <td className="text-xs text-[var(--text-muted)]">—</td>}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {filteredUsers.map((user) => {
            const isSelf = user.email === currentUserEmail;
            const isUnsaved = pendingEmails.has(user.email);
            return (
              <article key={user.email} className="panel p-4 flex flex-col gap-3">
                <div className="flex items-start gap-3">
                  <UserAvatar name={user.name} email={user.email} avatarUrl={user.avatar_url} size="md" />
                  <div className="min-w-0 flex-1">
                    <h3 className="m-0 text-sm font-semibold text-[var(--text-primary)] truncate" title={user.email}>
                      {user.email}
                    </h3>
                    <p className="m-0 text-xs text-[var(--text-muted)] truncate">
                      {user.name || (user.has_logged_in ? 'No display name' : 'Pre-provisioned')}
                    </p>
                    <div className="flex flex-wrap items-center gap-1.5 mt-2">
                      <span className={`badge ${user.role === 'admin' ? 'badge-brand' : ''}`}>{user.role}</span>
                      {!user.has_logged_in && <span className="badge badge-warning">never signed in</span>}
                      {isSelf && <span className="badge badge-info">you</span>}
                      {isUnsaved && <span className="badge">unsaved</span>}
                    </div>
                  </div>
                </div>
                <div className="text-xs text-[var(--text-secondary)] flex flex-wrap gap-x-4 gap-y-1">
                  <span>
                    <strong className="text-[var(--text-primary)]">{user.granted_item_ids.length}</strong> explicit grants
                  </span>
                  {teamCount > 0 && <span>+ {teamCount} team</span>}
                  <span>{user.active_session_count} active sessions</span>
                </div>
                <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[var(--border)] mt-auto">
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => setDrawerEmail(user.email)}>
                    Access
                  </button>
                  <button type="button" className="btn btn-secondary btn-sm" onClick={() => setSessionsEmail(user.email)}>
                    <ClockIcon className="w-3.5 h-3.5" />
                    <span>Sessions</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => {
                      setRoleError(null);
                      setRoleDialog({ user, nextRole: user.role === 'admin' ? 'user' : 'admin' });
                    }}
                  >
                    {user.role === 'admin' ? 'Demote' : 'Promote'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger-outline btn-sm ms-auto"
                    onClick={() => {
                      setDeleteError(null);
                      setDeleteDialog(user);
                    }}
                    aria-label={`Delete ${user.email}`}
                  >
                    <TrashIcon className="w-3.5 h-3.5" />
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}

      <UserAccessDialog
        user={drawerUser}
        items={items}
        pendingCells={pendingCells}
        isUnsaved={drawerUser ? pendingEmails.has(drawerUser.email) : false}
        isCurrentUser={drawerUser?.email === currentUserEmail}
        onClose={() => setDrawerEmail(null)}
        onToggleGrant={handleToggleGrant}
        onOpenSessions={(u) => setSessionsEmail(u.email)}
        onRequestRoleChange={(user, nextRole) => {
          setRoleError(null);
          setRoleDialog({ user, nextRole });
        }}
        onRequestDelete={(user) => {
          setDeleteError(null);
          setDeleteDialog(user);
        }}
      />

      <UserSessionsDialog
        user={sessionsUser}
        onClose={() => setSessionsEmail(null)}
        onSessionsChanged={handleSessionsChanged}
        onSelfModified={onSelfModified}
      />

      <ConfirmDialog
        open={roleDialog !== null}
        onClose={() => {
          setRoleDialog(null);
          setRoleError(null);
        }}
        onConfirm={() => void confirmRoleChange()}
        title={roleDialog?.nextRole === 'admin' ? 'Promote account to Admin' : 'Demote Admin to User'}
        confirmLabel={roleDialog?.nextRole === 'admin' ? 'Promote to Admin' : 'Demote to User'}
        danger={roleDialog?.nextRole === 'user'}
        busy={roleBusy}
        error={roleError}
      >
        {roleDialog && (
          <div className="flex flex-col gap-3 text-sm text-[var(--text-secondary)]">
            <p className="m-0">
              Change role for <strong className="text-[var(--text-primary)]">{roleDialog.user.email}</strong>{' '}
              from <strong>{roleDialog.user.role}</strong> to <strong>{roleDialog.nextRole}</strong>? Requires recent Google re-authentication.
            </p>
            <div className={`alert ${roleDialog.nextRole === 'admin' ? 'alert-warning' : 'alert-danger'}`}>
              <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
              <span>
                {roleDialog.nextRole === 'admin'
                  ? 'Admins have full access to manage items, artifacts, releases, secrets, grants, and sessions.'
                  : 'Demotion takes effect immediately and revokes all active sessions for this user.'}
              </span>
            </div>
          </div>
        )}
      </ConfirmDialog>

      <ConfirmDialog
        open={deleteDialog !== null}
        onClose={() => {
          setDeleteDialog(null);
          setDeleteError(null);
        }}
        onConfirm={() => void confirmDeleteUser()}
        title="Delete user account"
        confirmLabel="Delete user"
        danger
        busy={deleteBusy}
        error={deleteError}
      >
        {deleteDialog && (
          <div className="alert alert-danger">
            <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
            <p className="m-0">
              Permanently delete <strong>{deleteDialog.email}</strong>, all catalog grants, and revoke all active sessions?
            </p>
          </div>
        )}
      </ConfirmDialog>
    </section>
  );
}
