interface LoginViewProps {
  loading: boolean;
  error: string | null;
  privacyUrl: string;
  onSignIn: () => void;
  onEnterDemo: () => void;
  onOpenPrivacy: () => void;
}

export function LoginView({
  loading,
  error,
  privacyUrl,
  onSignIn,
  onEnterDemo,
  onOpenPrivacy,
}: LoginViewProps) {
  return (
    <main className="scroller flex flex-1 flex-col items-center justify-center overflow-y-auto px-5 py-6 text-center">
      <img
        src="icons/icon-128.png"
        alt=""
        width={56}
        height={56}
        className="mb-3 h-14 w-14 rounded-2xl shadow-sm"
      />
      <h1 className="text-base font-semibold tracking-tight text-[var(--text-primary)]">
        Team Tool &amp; Extension Catalog
      </h1>
      <p className="mt-1.5 max-w-[310px] text-xs leading-relaxed text-[var(--text-secondary)]">
        Browse your team&apos;s approved Chrome extensions and desktop tools, inspect local install
        status, and verify checksums before handing off installs to the Companion app.
      </p>

      <section
        aria-label="What data this extension uses"
        className="mt-4 w-full max-w-[336px] rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-card)] p-3 text-left text-[11px] leading-relaxed text-[var(--text-secondary)]"
      >
        <h2 className="text-xs font-semibold text-[var(--text-primary)]">
          What data this extension uses
        </h2>
        <ul className="mt-1.5 list-disc space-y-1 pl-4">
          <li>
            Signs you in with Google (<code>openid email profile</code> only) to load your
            team&apos;s approved catalog.
          </li>
          <li>
            Checks locally installed extensions and apps on this device —{' '}
            <strong className="font-semibold text-[var(--text-primary)]">
              this inventory never leaves your computer
            </strong>
            .
          </li>
          <li>
            All installs and removals require explicit confirmation and run through the separate
            Companion app.
          </li>
        </ul>
        {privacyUrl && (
          <div className="mt-2 border-t border-[var(--border-subtle)] pt-2">
            <button
              type="button"
              onClick={onOpenPrivacy}
              className="inline-flex min-h-6 items-center gap-1 font-medium text-[var(--brand)] underline underline-offset-2 hover:opacity-85"
            >
              <span>Read Privacy Policy</span>
              <svg
                aria-hidden="true"
                viewBox="0 0 16 16"
                className="h-3 w-3 shrink-0"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.6"
              >
                <path d="M6.5 3.5H3.5a1 1 0 0 0-1 1v8a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1v-3" strokeLinecap="round" />
                <path d="M9.5 2.5h4v4M13.5 2.5 7 9" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </button>
          </div>
        )}
      </section>

      {error && (
        <div
          role="alert"
          className="mt-3 w-full max-w-[336px] rounded-lg border border-[var(--danger-border)] bg-[var(--danger-bg)] px-3 py-2 text-left text-xs text-[var(--danger-text)]"
        >
          {error}
        </div>
      )}

      <div className="mt-4 flex w-full max-w-[336px] flex-col gap-2">
        <button
          type="button"
          onClick={onSignIn}
          disabled={loading}
          className="inline-flex min-h-9 w-full items-center justify-center gap-2 rounded-lg bg-[var(--brand)] px-4 py-2 text-xs font-medium text-[var(--brand-contrast)] shadow-xs hover:bg-[var(--brand-hover)] disabled:cursor-wait disabled:opacity-70"
        >
          {loading && (
            <svg
              aria-hidden="true"
              viewBox="0 0 24 24"
              className="h-3.5 w-3.5 animate-spin"
              fill="none"
            >
              <circle cx="12" cy="12" r="9" stroke="currentColor" strokeOpacity="0.3" strokeWidth="3" />
              <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
            </svg>
          )}
          <span>{loading ? 'Opening sign-in…' : 'Sign in with Google'}</span>
        </button>

        <button
          type="button"
          onClick={onEnterDemo}
          disabled={loading}
          className="inline-flex min-h-9 w-full items-center justify-center rounded-lg border border-[var(--border-default)] bg-[var(--surface-card)] px-4 py-2 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)] disabled:opacity-60"
        >
          Explore with Sample Data
        </button>
      </div>

      <p className="mt-3 max-w-[310px] text-[10px] leading-snug text-[var(--text-secondary)]">
        Authentication runs securely in the background via Google OAuth and PKCE. Sample data uses
        the same catalog viewer without signing in.
      </p>
    </main>
  );
}
