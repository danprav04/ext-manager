import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  AUDIT_ACTIONS,
  AUDIT_TARGET_TYPES,
  type AuditAction,
  type AuditLog,
  type AuditLogQuery,
  type AuditTargetType,
} from '@extmanager/shared';
import { api, formatApiError } from '../api';
import {
  AlertTriangleIcon,
  ClipboardListIcon,
  RefreshIcon,
} from '../components/Icons';
import {
  AUDIT_ACTION_LABELS,
  AUDIT_TARGET_LABELS,
  dateTimeLocalToEpoch,
  formatIsoUtc,
  formatTimestamp,
} from '../utils';

const PAGE_LIMIT = 50;

interface FilterDraft {
  actor: string;
  action: AuditAction | '';
  target_type: AuditTargetType | '';
  since: string;
  until: string;
}

const EMPTY_FILTERS: FilterDraft = {
  actor: '',
  action: '',
  target_type: '',
  since: '',
  until: '',
};

function actionBadgeClass(action: AuditAction): string {
  if (action === 'secret.reveal' || action === 'secret.tool_fetch' || action.endsWith('.delete')) {
    return 'badge-danger';
  }
  if (
    action === 'secret.rotate' ||
    action === 'access.revoke' ||
    action === 'user.role_change' ||
    action.startsWith('session.revoke')
  ) {
    return 'badge-warning';
  }
  if (
    action === 'access.grant' ||
    action.endsWith('.create') ||
    action === 'user.auto_promote' ||
    action === 'artifact.upsert' ||
    action === 'companion_release.upsert'
  ) {
    return 'badge-success';
  }
  if (action.startsWith('auth.') || action === 'ticket.issue' || action === 'companion.update_ticket') {
    return 'badge-info';
  }
  return 'badge-brand';
}

function buildQuery(draft: FilterDraft, cursor?: string): AuditLogQuery {
  const query: AuditLogQuery = { limit: PAGE_LIMIT };
  if (draft.actor.trim()) query.actor = draft.actor.trim();
  if (draft.action) query.action = draft.action;
  if (draft.target_type) query.target_type = draft.target_type;
  const since = dateTimeLocalToEpoch(draft.since);
  const until = dateTimeLocalToEpoch(draft.until);
  if (since !== undefined) query.since = since;
  if (until !== undefined) query.until = until;
  if (cursor) query.cursor = cursor;
  return query;
}

export function AuditLogsTab() {
  const [draft, setDraft] = useState<FilterDraft>(EMPTY_FILTERS);
  const [applied, setApplied] = useState<FilterDraft>(EMPTY_FILTERS);
  const [filterError, setFilterError] = useState<string | null>(null);

  const [items, setItems] = useState<AuditLog[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const fetchFirstPage = useCallback(async (filters: FilterDraft, signal?: AbortSignal) => {
    setLoading(true);
    setLoadError(null);
    try {
      const page = await api.listAuditLogs(buildQuery(filters), signal);
      setItems(page.items);
      setNextCursor(page.next_cursor);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      setLoadError(formatApiError(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void fetchFirstPage(applied, controller.signal);
    return () => controller.abort();
  }, [applied, fetchFirstPage]);

  const handleApply = (e: FormEvent) => {
    e.preventDefault();
    setFilterError(null);
    const since = dateTimeLocalToEpoch(draft.since);
    const until = dateTimeLocalToEpoch(draft.until);
    if (since !== undefined && until !== undefined && since > until) {
      setFilterError('"Since" must be earlier than or equal to "Until".');
      return;
    }
    setApplied({ ...draft });
  };

  const handleReset = () => {
    setFilterError(null);
    setDraft(EMPTY_FILTERS);
    setApplied(EMPTY_FILTERS);
  };

  const handleLoadMore = async () => {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    setLoadError(null);
    try {
      const page = await api.listAuditLogs(buildQuery(applied, nextCursor));
      setItems((prev) => {
        const seen = new Set(prev.map((row) => row.id));
        const fresh = page.items.filter((row) => !seen.has(row.id));
        return [...prev, ...fresh];
      });
      setNextCursor(page.next_cursor);
    } catch (err) {
      setLoadError(formatApiError(err));
    } finally {
      setLoadingMore(false);
    }
  };

  return (
    <section aria-labelledby="audit-heading" className="flex flex-col gap-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 id="audit-heading" className="m-0 text-xl font-semibold tracking-tight text-[var(--text-primary)]">
            Audit Logs
          </h2>
          <p className="mt-1 mb-0 text-sm text-[var(--text-muted)]">
            Append-only log of sign-ins, step-up re-auth, sessions, tickets, items, artifacts, releases, secrets, and GitHub imports.
          </p>
        </div>
        <button type="button" className="btn btn-secondary self-start sm:self-auto" onClick={() => void fetchFirstPage(applied)} disabled={loading}>
          <RefreshIcon className="w-4 h-4" />
          <span>Refresh</span>
        </button>
      </div>

      <search>
        <form onSubmit={handleApply} noValidate className="panel p-4 flex flex-col gap-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
            <div className="field">
              <label htmlFor="audit-actor" className="field-label text-xs">Actor email</label>
              <input
                id="audit-actor"
                type="text"
                className="input text-sm"
                value={draft.actor}
                onChange={(e) => setDraft((prev) => ({ ...prev, actor: e.target.value }))}
                placeholder="admin@example.com"
                autoComplete="off"
                spellCheck={false}
              />
            </div>

            <div className="field">
              <label htmlFor="audit-action" className="field-label text-xs">Action</label>
              <select
                id="audit-action"
                className="select text-sm"
                value={draft.action}
                onChange={(e) => setDraft((prev) => ({ ...prev, action: e.target.value as AuditAction | '' }))}
              >
                <option value="">All actions</option>
                {AUDIT_ACTIONS.map((action) => (
                  <option key={action} value={action}>
                    {AUDIT_ACTION_LABELS[action]} ({action})
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label htmlFor="audit-target" className="field-label text-xs">Target type</label>
              <select
                id="audit-target"
                className="select text-sm"
                value={draft.target_type}
                onChange={(e) => setDraft((prev) => ({ ...prev, target_type: e.target.value as AuditTargetType | '' }))}
              >
                <option value="">All targets</option>
                {AUDIT_TARGET_TYPES.map((type) => (
                  <option key={type} value={type}>
                    {AUDIT_TARGET_LABELS[type]}
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label htmlFor="audit-since" className="field-label text-xs">Since</label>
              <input
                id="audit-since"
                type="datetime-local"
                className="input text-sm"
                value={draft.since}
                onChange={(e) => setDraft((prev) => ({ ...prev, since: e.target.value }))}
              />
            </div>

            <div className="field">
              <label htmlFor="audit-until" className="field-label text-xs">Until</label>
              <input
                id="audit-until"
                type="datetime-local"
                className="input text-sm"
                value={draft.until}
                onChange={(e) => setDraft((prev) => ({ ...prev, until: e.target.value }))}
              />
            </div>
          </div>

          {filterError && <p className="field-error" role="alert">Error: {filterError}</p>}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <span className="text-xs text-[var(--text-muted)]">
              Showing {items.length} {items.length === 1 ? 'event' : 'events'}
              {nextCursor ? ' (more available)' : ''}
            </span>
            <div className="flex items-center gap-2">
              <button type="button" className="btn btn-secondary btn-sm" onClick={handleReset}>Reset</button>
              <button type="submit" className="btn btn-primary btn-sm" disabled={loading}>Apply filters</button>
            </div>
          </div>
        </form>
      </search>

      {loadError && (
        <div className="alert alert-danger" role="alert">
          <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="flex-1">{loadError}</div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void fetchFirstPage(applied)}>Retry</button>
        </div>
      )}

      {loading && items.length === 0 ? (
        <div className="panel p-12 flex flex-col items-center justify-center gap-3 text-[var(--text-muted)]">
          <span className="spinner spinner-lg" aria-hidden="true" />
          <p className="m-0 text-sm">Loading audit logs…</p>
        </div>
      ) : items.length === 0 && !loadError ? (
        <div className="panel p-12 flex flex-col items-center justify-center text-center gap-2 text-[var(--text-muted)]">
          <ClipboardListIcon className="w-6 h-6" />
          <p className="m-0 font-semibold text-[var(--text-primary)]">No audit events found</p>
        </div>
      ) : (
        <>
          <div tabIndex={0} role="region" aria-labelledby="audit-table-caption" className="table-wrapper">
            <table className="data-table">
              <caption id="audit-table-caption" className="visually-hidden">Security audit log events</caption>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Action</th>
                  <th scope="col">Target</th>
                  <th scope="col">IP</th>
                  <th scope="col">Metadata</th>
                </tr>
              </thead>
              <tbody>
                {items.map((log) => {
                  const hasMeta = log.metadata !== null && typeof log.metadata === 'object' && Object.keys(log.metadata).length > 0;
                  return (
                    <tr key={log.id}>
                      <td className="whitespace-nowrap">
                        <time className="text-xs font-medium text-[var(--text-primary)]" dateTime={formatIsoUtc(log.created_at)} title={formatIsoUtc(log.created_at)}>
                          {formatTimestamp(log.created_at)}
                        </time>
                      </td>
                      <td className="whitespace-nowrap text-sm text-[var(--text-primary)]">{log.actor_email}</td>
                      <td className="whitespace-nowrap">
                        <div className="flex flex-col items-start gap-0.5">
                          <span className={`badge ${actionBadgeClass(log.action)}`}>{AUDIT_ACTION_LABELS[log.action] ?? log.action}</span>
                          <code className="text-[11px] text-[var(--text-muted)]">{log.action}</code>
                        </div>
                      </td>
                      <td>
                        <div className="flex flex-col items-start gap-0.5">
                          <span className="text-xs font-medium text-[var(--text-secondary)]">{AUDIT_TARGET_LABELS[log.target_type] ?? log.target_type}</span>
                          {log.target_id && (
                            <code className="text-xs text-[var(--text-muted)] max-w-[200px] truncate block" title={log.target_id}>
                              {log.target_id}
                            </code>
                          )}
                        </div>
                      </td>
                      <td className="whitespace-nowrap">
                        {log.ip ? <code className="text-xs text-[var(--text-muted)]">{log.ip}</code> : <span className="text-[var(--text-muted)]">—</span>}
                      </td>
                      <td className="min-w-[160px]">
                        {hasMeta ? (
                          <details className="text-xs">
                            <summary className="cursor-pointer font-medium text-[var(--brand)] select-none">View JSON</summary>
                            <pre className="json-preview">{JSON.stringify(log.metadata, null, 2)}</pre>
                          </details>
                        ) : (
                          <span className="text-[var(--text-muted)]">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {nextCursor && (
            <div className="flex justify-center pt-1">
              <button type="button" className="btn btn-secondary" onClick={() => void handleLoadMore()} disabled={loadingMore}>
                {loadingMore ? 'Loading more…' : 'Load more'}
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
