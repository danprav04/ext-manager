/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_MANAGER_EXTENSION_ID?: string;
  readonly VITE_MANAGER_EXTENSION_VERSION?: string;
  readonly VITE_MANAGER_EXTENSION_UPDATE_URL?: string;
  readonly VITE_MANAGER_EXTENSION_ZIP_URL?: string;
  readonly VITE_MANAGER_EXTENSION_RELEASES_URL?: string;
  readonly VITE_COMPANION_RELEASES_URL?: string;
  readonly VITE_SIGNING_PUBKEY?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
