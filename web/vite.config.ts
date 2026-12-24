import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const backend = process.env.SNAPHOUND_DEV_BACKEND ?? 'http://127.0.0.1:8484';

// The server compares the Origin header with Host, so the proxy has to pass
// Host through unchanged.
const proxy = { target: backend, changeOrigin: false };

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    proxy: { '/api': proxy, '/healthz': proxy },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    // The content security policy forbids inline scripts, inline styles and
    // data: fonts, so every asset has to be a file.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
  },
});
