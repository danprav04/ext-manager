/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_API_BASE_URL: string;
  readonly VITE_ADMIN_WEB_URL: string;
  readonly VITE_COMPANION_RELEASES_URL: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
