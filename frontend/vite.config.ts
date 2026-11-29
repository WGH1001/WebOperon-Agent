import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';

const backendOrigin = process.env.VITE_BACKEND_ORIGIN || 'http://127.0.0.1:8010';

export default defineConfig({
  plugins: [vue()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api/v1/ws': {
        target: backendOrigin,
        ws: true,
        changeOrigin: true,
      },
      '/api': {
        target: backendOrigin,
        changeOrigin: true,
      },
      '/health': {
        target: backendOrigin,
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
});
