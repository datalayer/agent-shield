/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/// <reference types="vitest/config" />
import { defineConfig } from 'vitest/config';

// The React components' tests (`src/react/__tests__`), in jsdom. The framework-free
// model is tested with `node --test` on the built lib (`npm test`).
export default defineConfig({
  esbuild: { jsx: 'automatic' },
  test: {
    include: ['src/react/__tests__/**/*.test.tsx'],
    environment: 'jsdom',
    setupFiles: ['src/react/__tests__/setup.ts'],
    server: {
      deps: {
        // primer-addons' lib reaches Reactor's, which imports without extensions; Vite resolves them.
        inline: [/@datalayer\/reactor/, /@datalayer\/primer-addons/]
      }
    }
  }
});
