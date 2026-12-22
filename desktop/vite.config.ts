import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The bridge owns every privileged read. Vite only serves the renderer.
export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5273,
    strictPort: true,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8791',
        changeOrigin: false,
      },
    },
  },
  build: { outDir: 'dist', sourcemap: false },
});
