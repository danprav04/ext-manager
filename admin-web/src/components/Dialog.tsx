import { useEffect, useId, useRef, type ReactNode } from 'react';
import { AlertTriangleIcon, XIcon } from './Icons';

interface ModalDialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  wide?: boolean;
  xl?: boolean;
  children: ReactNode;
}

/**
 * Native modal <dialog> wrapper.
 * Intentionally omits role="dialog", aria-modal, and manual focus traps because
 * HTMLDialogElement.showModal() provides top-layer stacking, inertness, Esc
 * handling, and focus return natively.
 */
export function ModalDialog({
  open,
  onClose,
  title,
  subtitle,
  wide = false,
  xl = false,
  children,
}: ModalDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;

    if (open) {
      if (!dialog.open) {
        dialog.showModal();
      }
    } else if (dialog.open) {
      dialog.returnValue = '';
      dialog.close();
    }
  }, [open]);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;

    const handleClose = () => {
      // Reset returnValue so stale values never leak on Esc dismissal.
      dialog.returnValue = '';
      onCloseRef.current();
    };

    dialog.addEventListener('close', handleClose);
    return () => {
      dialog.removeEventListener('close', handleClose);
    };
  }, []);

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      className={`app-dialog${xl ? ' dialog-xl' : wide ? ' dialog-wide' : ''}`}
    >
      {open && (
        <>
          <div className="dialog-header">
            <div className="min-w-0">
              <h1 id={titleId} className="m-0 text-lg font-semibold leading-snug text-[var(--text-primary)]">
                {title}
              </h1>
              {subtitle && (
                <p className="mt-1 mb-0 text-sm text-[var(--text-muted)] break-words">
                  {subtitle}
                </p>
              )}
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-sm -me-1 -mt-1 shrink-0"
              onClick={onClose}
              aria-label="Close dialog"
            >
              <XIcon className="w-4 h-4" />
            </button>
          </div>
          {children}
        </>
      )}
    </dialog>
  );
}

interface ConfirmDialogProps {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void;
  title: string;
  confirmLabel: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  error?: string | null;
  children: ReactNode;
}

/**
 * Confirmation modal that places autofocus on the safe Cancel button when destructive.
 */
export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  confirmLabel,
  cancelLabel = 'Cancel',
  danger = false,
  busy = false,
  error,
  children,
}: ConfirmDialogProps) {
  return (
    <ModalDialog open={open} onClose={onClose} title={title}>
      <div className="dialog-body">
        {children}
        {error && (
          <div className="alert alert-danger" role="alert">
            <AlertTriangleIcon className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}
      </div>
      <div className="dialog-footer">
        <button
          type="button"
          className="btn btn-secondary"
          onClick={onClose}
          disabled={busy}
          autoFocus={danger}
        >
          {cancelLabel}
        </button>
        <button
          type="button"
          className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`}
          onClick={onConfirm}
          disabled={busy}
          autoFocus={!danger}
        >
          {busy ? 'Working…' : confirmLabel}
        </button>
      </div>
    </ModalDialog>
  );
}
