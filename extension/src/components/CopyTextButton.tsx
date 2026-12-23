import { useEffect, useRef, useState } from 'react';

interface CopyTextButtonProps {
  text: string;
  label?: string;
}

let lastAnnouncedMessage = '';

export function CopyTextButton({ text, label }: CopyTextButtonProps) {
  const [status, setStatus] = useState<'idle' | 'copied' | 'failed'>('idle');
  const [announcement, setAnnouncement] = useState('');
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
    };
  }, []);

  async function handleCopy() {
    if (timerRef.current !== null) clearTimeout(timerRef.current);

    let ok = false;
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch {
      ok = false;
    }

    let message = ok ? 'Copied' : 'Copy failed';
    if (message === lastAnnouncedMessage) {
      message += '\u00A0'; // ensure VoiceOver re-announces identical feedback
    }
    lastAnnouncedMessage = message;

    setStatus(ok ? 'copied' : 'failed');
    setAnnouncement('');
    requestAnimationFrame(() => setAnnouncement(message));

    timerRef.current = setTimeout(() => {
      setStatus('idle');
      setAnnouncement('');
      timerRef.current = null;
    }, 2000);
  }

  return (
    <span className="relative inline-flex items-center gap-1.5">
      <button
        type="button"
        onClick={handleCopy}
        aria-label={label ?? `Copy ${text}`}
        data-copied={status === 'copied' ? '' : undefined}
        data-failed={status === 'failed' ? '' : undefined}
        className="inline-flex min-h-6 min-w-6 items-center gap-1 rounded border border-[var(--border-default)] bg-[var(--surface-card)] px-2 py-0.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--surface-subtle)]"
      >
        {status === 'copied' ? (
          <svg
            aria-hidden="true"
            viewBox="0 0 16 16"
            className="h-3.5 w-3.5 shrink-0 text-[var(--success-text)]"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
          >
            <path d="M3.5 8.5 6.5 11.5 12.5 4.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        ) : (
          <svg
            aria-hidden="true"
            viewBox="0 0 16 16"
            className="h-3.5 w-3.5 shrink-0"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
          >
            <rect x="5" y="5" width="8" height="8" rx="1.5" />
            <path d="M3 10.5V4a1 1 0 0 1 1-1h6.5" strokeLinecap="round" />
          </svg>
        )}
        <span>{status === 'copied' ? 'Copied' : status === 'failed' ? 'Failed' : 'Copy'}</span>
      </button>
      <span
        role="status"
        data-visible={announcement ? 'true' : 'false'}
        className="copy-tip visually-hidden"
      >
        {announcement}
      </span>
    </span>
  );
}
