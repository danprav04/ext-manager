import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { AlertTriangleIcon, CheckIcon, XIcon } from './Icons';

type ToastKind = 'success' | 'warning' | 'error' | 'info';

interface ToastItem {
  id: number;
  kind: ToastKind;
  message: string;
}

interface ToastContextValue {
  success: (message: string) => void;
  warning: (message: string) => void;
  error: (message: string) => void;
  info: (message: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

const AUTO_DISMISS_MS: Record<ToastKind, number> = {
  success: 4500,
  info: 5000,
  warning: 7000,
  error: 8000,
};

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [announcement, setAnnouncement] = useState('');
  const nextId = useRef(1);
  const pausedIds = useRef<Set<number>>(new Set());
  const timers = useRef<Map<number, number>>(new Map());

  const dismiss = useCallback((id: number) => {
    const timer = timers.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      timers.current.delete(id);
    }
    pausedIds.current.delete(id);
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const scheduleDismiss = useCallback(
    (id: number, kind: ToastKind) => {
      const existing = timers.current.get(id);
      if (existing !== undefined) {
        window.clearTimeout(existing);
      }
      const handle = window.setTimeout(() => {
        if (!pausedIds.current.has(id)) {
          dismiss(id);
        }
      }, AUTO_DISMISS_MS[kind]);
      timers.current.set(id, handle);
    },
    [dismiss],
  );

  const push = useCallback(
    (kind: ToastKind, message: string) => {
      const id = nextId.current++;
      setToasts((prev) => [...prev.slice(-3), { id, kind, message }]);
      setAnnouncement('');
      window.setTimeout(() => setAnnouncement(message), 30);
      scheduleDismiss(id, kind);
    },
    [scheduleDismiss],
  );

  useEffect(() => {
    const activeTimers = timers.current;
    return () => {
      activeTimers.forEach((handle) => window.clearTimeout(handle));
      activeTimers.clear();
    };
  }, []);

  const value = useMemo<ToastContextValue>(
    () => ({
      success: (msg) => push('success', msg),
      warning: (msg) => push('warning', msg),
      error: (msg) => push('error', msg),
      info: (msg) => push('info', msg),
    }),
    [push],
  );

  const handlePause = (id: number) => {
    pausedIds.current.add(id);
    const timer = timers.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      timers.current.delete(id);
    }
  };

  const handleResume = (item: ToastItem) => {
    pausedIds.current.delete(item.id);
    scheduleDismiss(item.id, item.kind);
  };

  return (
    <ToastContext.Provider value={value}>
      {children}
      <p className="visually-hidden">Notifications</p>
      <div className="visually-hidden" aria-live="polite" aria-atomic="true">
        {announcement}
      </div>
      <div role="region" aria-label="Notifications" className="toast-stack">
        {toasts.map((item) => (
          <div
            key={item.id}
            className={`toast-item toast-${item.kind}`}
            onMouseEnter={() => handlePause(item.id)}
            onMouseLeave={() => handleResume(item)}
            onFocus={() => handlePause(item.id)}
            onBlur={() => handleResume(item)}
          >
            <span
              className={`mt-0.5 shrink-0 ${
                item.kind === 'success'
                  ? 'text-[var(--success)]'
                  : item.kind === 'warning'
                    ? 'text-[var(--warning)]'
                    : item.kind === 'error'
                      ? 'text-[var(--danger)]'
                      : 'text-[var(--info)]'
              }`}
              aria-hidden="true"
            >
              {item.kind === 'error' || item.kind === 'warning' ? (
                <AlertTriangleIcon className="w-4 h-4" />
              ) : (
                <CheckIcon className="w-4 h-4" />
              )}
            </span>
            <span className="flex-1 min-w-0 break-words">{item.message}</span>
            <button
              type="button"
              className="btn btn-ghost btn-sm -my-1 -me-1 shrink-0 min-block-size-[28px] px-1.5"
              onClick={() => dismiss(item.id)}
              aria-label="Dismiss notification"
            >
              <XIcon className="w-3.5 h-3.5" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error('useToast must be used within a ToastProvider');
  }
  return ctx;
}
