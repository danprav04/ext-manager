import { useState } from 'react';
import type { User } from '@extmanager/shared';
import { safeHttpsUrl } from '../lib/security';

interface HeaderProps {
  user: User | null;
  demoMode: boolean;
  mode: 'popup' | 'tab';
  adminWebUrl: string;
  signingOut: boolean;
  diagnosticsOpen: boolean;
  onToggleDiagnostics: () => void;
  onSignOut: () => void;
  onSignInFromDemo: () => void;
  onOpenInTab: () => void;
  onOpenManager: () => void;
}

function getInitials(user: User): string {
  const source = (user.name?.trim() || user.email).trim();
  if (!source) return '?';
  const parts = source.split(/\s+/);
  if (parts.length >= 2 && parts[0] && parts[1]) {
    return `${parts[0][0] ?? ''}${parts[1][0] ?? ''}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

export function Header({
  user,
  demoMode,
  mode,
  adminWebUrl,
  signingOut,
  diagnosticsOpen,
  onToggleDiagnostics,
  onSignOut,
  onSignInFromDemo,
  onOpenInTab,
  onOpenManager,
}: HeaderProps) {
  const [avatarFailed, setAvatarFailed] = useState(false);
  const avatarUrl = avatarFailed || !user ? null : safeHttpsUrl(user.avatar_url);
  const canOpenManager = Boolean(user && user.role === 'admin' && adminWebUrl);

  return (
    <header className="shrink-0 border-b border-[var(--border-subtle)] bg-[var(--surface-card)] px-3 py-2">
      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <img
            src="icons/icon-32.png"
            alt=""
            className="h-5 w-5 shrink-0 rounded"
            width={20}
            height={20}
          />
          <h1 className="truncate text-[13px] font-semibold tracking-tight text-[var(--text-primary)]">
            Team Tool &amp; Extension Catalog
          </h1>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          {canOpenManager && (
            <button
              type="button"
              onClick={onOpenManager}
              className="inline-flex min-h-6 items-center gap-1 rounded border border-[var(--border-default)] bg-[var(--surface-card)] px-1.5 py-0.5 text-[11px] font-medium text-[var(--brand)] hover:bg-[var(--surface-subtle)]"
            >
              <span>Manager</span>
              <svg
                aria-hidden="true"
                viewBox="0 0 16 16"
                className="h-2.5 w-2.5 shrink-0"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.7"
              >
                <path d="M6.5 3.5H3.5a1 1 0 0 0-1 1v8a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1v-3" strokeLinecap="round" />
                <path d="M9.5 2.5h4v4M13.5 2.5 7 9" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </button>
          )}

          <button
            type="button"
            onClick={onToggleDiagnostics}
            aria-expanded={diagnosticsOpen}
            aria-label={diagnosticsOpen ? 'Close diagnostics' : 'Open diagnostics'}
            className={`inline-flex min-h-6 min-w-6 items-center justify-center rounded border text-[var(--text-secondary)] hover:bg-[var(--surface-subtle)] hover:text-[var(--text-primary)] ${
              diagnosticsOpen
                ? 'border-[var(--brand)] bg-[var(--info-bg)] text-[var(--info-text)]'
                : 'border-transparent'
            }`}
          >
            <svg
              aria-hidden="true"
              viewBox="0 0 16 16"
              className="h-3.5 w-3.5"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
            >
              <path
                d="M10.4 2.6a3.2 3.2 0 0 0-3.9 4.5L3 10.6a1.4 1.4 0 0 0 2 2l3.5-3.5a3.2 3.2 0 0 0 4.5-3.9L11.2 7 9.6 5.4l.8-2.8Z"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </button>

          {mode === 'popup' && (
            <button
              type="button"
              onClick={onOpenInTab}
              aria-label="Open catalog in new tab"
              className="inline-flex min-h-6 min-w-6 items-center justify-center rounded border border-transparent text-[var(--text-secondary)] hover:border-[var(--border-subtle)] hover:bg-[var(--surface-subtle)] hover:text-[var(--text-primary)]"
            >
              <svg
                aria-hidden="true"
                viewBox="0 0 16 16"
                className="h-3.5 w-3.5"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.5"
              >
                <path d="M3 3h4M3 3v4M13 13H9M13 13V9M13 3h-4M13 3v4M3 13h4M3 13V9" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </button>
          )}
        </div>
      </div>

      <div className="mt-1.5 flex items-center justify-between gap-2">
        {demoMode ? (
          <>
            <span className="truncate text-[11px] font-medium text-[var(--text-secondary)]">
              Sample viewer (no account signed in)
            </span>
            <button
              type="button"
              onClick={onSignInFromDemo}
              className="inline-flex min-h-6 shrink-0 items-center rounded px-2 py-0.5 text-[11px] font-medium text-[var(--brand)] hover:bg-[var(--surface-subtle)]"
            >
              Sign In
            </button>
          </>
        ) : user ? (
          <>
            <div className="flex min-w-0 items-center gap-1.5">
              {avatarUrl ? (
                <img
                  src={avatarUrl}
                  alt=""
                  referrerPolicy="no-referrer"
                  onError={() => setAvatarFailed(true)}
                  className="h-5 w-5 shrink-0 rounded-full border border-[var(--border-subtle)] object-cover"
                  width={20}
                  height={20}
                />
              ) : (
                <span
                  aria-hidden="true"
                  className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[var(--info-bg)] text-[9px] font-semibold text-[var(--info-text)]"
                >
                  {getInitials(user)}
                </span>
              )}
              <p className="truncate text-[11px] font-medium text-[var(--text-primary)]" title={user.email}>
                {user.email}
              </p>
              {user.role === 'admin' && (
                <span className="shrink-0 rounded border border-[var(--info-border)] bg-[var(--info-bg)] px-1 py-0.5 text-[9px] font-medium uppercase tracking-wide text-[var(--info-text)]">
                  Admin
                </span>
              )}
            </div>

            <button
              type="button"
              onClick={onSignOut}
              disabled={signingOut}
              className="inline-flex min-h-6 shrink-0 items-center rounded px-1.5 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] hover:bg-[var(--surface-subtle)] hover:text-[var(--text-primary)] disabled:opacity-60"
            >
              {signingOut ? 'Signing out…' : 'Sign out'}
            </button>
          </>
        ) : null}
      </div>
    </header>
  );
}
