export function SkeletonList() {
  return (
    <div aria-busy="true" aria-label="Loading extensions" className="space-y-2.5 px-3 py-3">
      <div className="sr-only">Loading extension catalog…</div>
      {[0, 1, 2].map((index) => (
        <div
          key={index}
          className="flex animate-pulse items-start gap-3 rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-card)] p-3"
        >
          <div className="h-9 w-9 shrink-0 rounded-lg bg-[var(--surface-subtle)]" />
          <div className="min-w-0 flex-1 space-y-2">
            <div className="h-3.5 w-2/5 rounded bg-[var(--surface-subtle)]" />
            <div className="h-3 w-4/5 rounded bg-[var(--surface-subtle)]" />
            <div className="flex items-center gap-2 pt-0.5">
              <div className="h-5 w-20 rounded-full bg-[var(--surface-subtle)]" />
              <div className="h-5 w-16 rounded-full bg-[var(--surface-subtle)]" />
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}
