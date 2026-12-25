import { useEffect, useState } from 'react';
import { getInitials, safeHttpsUrl } from '../auth-utils';

interface ExtensionIconProps {
  name: string;
  iconUrl: string | null | undefined;
  size?: 'sm' | 'md';
}

export function ExtensionIcon({ name, iconUrl, size = 'md' }: ExtensionIconProps) {
  const safeSrc = safeHttpsUrl(iconUrl);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    setFailed(false);
  }, [safeSrc]);

  const dim = size === 'sm' ? 'w-7 h-7 text-xs' : 'w-9 h-9 text-xs';

  if (safeSrc && !failed) {
    return (
      <img
        src={safeSrc}
        alt=""
        referrerPolicy="no-referrer"
        onError={() => setFailed(true)}
        className={`${dim} rounded-lg object-cover border border-[var(--border)] bg-[var(--bg-subtle)] shrink-0`}
      />
    );
  }

  return (
    <span
      aria-hidden="true"
      className={`${dim} rounded-lg inline-flex items-center justify-center font-semibold border border-[var(--brand-border)] bg-[var(--brand-soft)] text-[var(--brand)] shrink-0`}
    >
      {getInitials(name, name || 'EX')}
    </span>
  );
}

interface UserAvatarProps {
  name: string | null;
  email: string;
  avatarUrl: string | null;
  size?: 'sm' | 'md';
}

export function UserAvatar({ name, email, avatarUrl, size = 'sm' }: UserAvatarProps) {
  const safeSrc = safeHttpsUrl(avatarUrl);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    setFailed(false);
  }, [safeSrc]);

  const dim = size === 'sm' ? 'w-8 h-8 text-xs' : 'w-10 h-10 text-sm';

  if (safeSrc && !failed) {
    return (
      <img
        src={safeSrc}
        alt=""
        referrerPolicy="no-referrer"
        onError={() => setFailed(true)}
        className={`${dim} rounded-full object-cover border border-[var(--border)] bg-[var(--bg-subtle)] shrink-0`}
      />
    );
  }

  return (
    <span
      aria-hidden="true"
      className={`${dim} rounded-full inline-flex items-center justify-center font-semibold border border-[var(--border)] bg-[var(--bg-subtle)] text-[var(--text-secondary)] shrink-0`}
    >
      {getInitials(name, email)}
    </span>
  );
}
