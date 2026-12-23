import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig, loadEnv, type Plugin } from 'vite';
import { buildManifest, resolveBuildEnv } from './manifest.config';

const rootDir = dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(resolve(rootDir, 'package.json'), 'utf8')) as {
  version: string;
};

function manifestPlugin(manifestJson: string, extensionId?: string): Plugin {
  return {
    name: 'ext-manager-manifest',
    buildStart() {
      if (extensionId) {
        this.info(`Pinned extension ID: ${extensionId}`);
      }
    },
    generateBundle() {
      this.emitFile({
        type: 'asset',
        fileName: 'manifest.json',
        source: manifestJson,
      });
    },
  };
}

export default defineConfig(({ mode }) => {
  const fileEnv = loadEnv(mode, rootDir, '');
  const mergedEnv: Record<string, string | undefined> = {
    ...fileEnv,
    ...process.env,
  };

  const config = resolveBuildEnv(mergedEnv, pkg.version);
  const manifest = buildManifest(config);

  return {
    root: rootDir,
    base: './',
    plugins: [
      react(),
      tailwindcss(),
      manifestPlugin(`${JSON.stringify(manifest, null, 2)}\n`, config.extensionId),
    ],
    define: {
      'import.meta.env.VITE_API_BASE_URL': JSON.stringify(config.apiBaseUrl),
      'import.meta.env.VITE_ADMIN_WEB_URL': JSON.stringify(config.adminWebUrl),
      'import.meta.env.VITE_COMPANION_RELEASES_URL': JSON.stringify(config.companionReleasesUrl),
    },
    build: {
      outDir: 'dist',
      emptyOutDir: true,
      target: 'chrome116',
      modulePreload: false,
      sourcemap: mode === 'development',
      rollupOptions: {
        input: {
          popup: resolve(rootDir, 'popup.html'),
          catalog: resolve(rootDir, 'catalog.html'),
          background: resolve(rootDir, 'src/background/index.ts'),
        },
        output: {
          entryFileNames: (chunkInfo) =>
            chunkInfo.name === 'background' ? 'background.js' : 'assets/[name]-[hash].js',
          chunkFileNames: 'assets/[name]-[hash].js',
          assetFileNames: 'assets/[name]-[hash].[ext]',
        },
      },
    },
  };
});
