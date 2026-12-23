/// <reference types="@cloudflare/vitest-plugin/types" />
import type { WorkerEnv } from '../src/env';

declare module 'cloudflare:workers' {
  interface ProvidedEnv extends WorkerEnv {
    TEST_MIGRATIONS: Array<{ name: string; queries: string[] }>;
  }
}
