import preact from '@preact/preset-vite';
import { defineConfig } from 'vite';

export default defineConfig({
  root: 'src/ui',
  publicDir: '../../public',
  plugins: [preact()],
  build: { outDir: '../../dist/ui', emptyOutDir: true, assetsInlineLimit: 0, modulePreload: { polyfill: false } },
  server: { proxy: Object.fromEntries(['/api', '/authorize', '/.well-known'].map((path) => [path, 'http://localhost:8787'])) },
});
