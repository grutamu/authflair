import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.jsonc' },
      miniflare: {
        bindings: {
          APP_URL: 'https://auth.test',
          ENCRYPTION_KEY: 'test-only-0123456789abcdef0123456789abcdef',
          SETUP_TOKEN: 'test-only-setup-token',
        },
      },
    }),
  ],
  test: { include: ['test/**/*.test.ts'] },
});
