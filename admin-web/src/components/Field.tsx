import { useId, type ReactNode } from 'react';

interface FieldProps {
  label: string;
  hint?: string;
  error?: string;
  required?: boolean;
  children: (props: {
    id: string;
    'aria-describedby': string | undefined;
    'aria-invalid': 'true' | 'false';
  }) => ReactNode;
}

/**
 * Accessible form field wrapper: places format hints above inputs so autocomplete
 * popovers do not cover them, and includes error IDs in aria-describedby only while invalid.
 */
export function Field({ label, hint, error, required = false, children }: FieldProps) {
  const id = useId();
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;

  const describedByIds: string[] = [];
  if (hint) describedByIds.push(hintId);
  if (error) describedByIds.push(errorId);

  return (
    <div className="field">
      <label htmlFor={id} className="field-label">
        {label}
        {required && (
          <span className="text-[var(--danger)] ms-0.5" aria-hidden="true">
            *
          </span>
        )}
      </label>
      {hint && (
        <p id={hintId} className="field-hint">
          {hint}
        </p>
      )}
      {children({
        id,
        'aria-describedby': describedByIds.length > 0 ? describedByIds.join(' ') : undefined,
        'aria-invalid': error ? 'true' : 'false',
      })}
      {error && (
        <p id={errorId} className="field-error">
          Error: {error}
        </p>
      )}
    </div>
  );
}
