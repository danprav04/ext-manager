import { safeExternalUrl } from './security';

export interface AppConfig {
  apiBaseUrl: string;
  adminWebUrl: string;
  companionReleasesUrl: string;
}

export function getAppConfig(): AppConfig {
  const apiBaseUrl = (import.meta.env.VITE_API_BASE_URL ?? '').trim().replace(/\/+$/, '');
  const rawAdminUrl = (import.meta.env.VITE_ADMIN_WEB_URL ?? '').trim();
  const rawReleasesUrl = (import.meta.env.VITE_COMPANION_RELEASES_URL ?? '').trim();

  return {
    apiBaseUrl,
    adminWebUrl: safeExternalUrl(rawAdminUrl) ?? safeExternalUrl(apiBaseUrl) ?? '',
    companionReleasesUrl: safeExternalUrl(rawReleasesUrl) ?? '',
  };
}
