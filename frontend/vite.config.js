import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The dashboard talks to the backend through this proxy, so the browser only
// ever sees one origin: no CORS setup and no "OFFLINE" socket problems.
const backend = process.env.CTI_BACKEND || 'http://127.0.0.1:5000';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': { target: backend, changeOrigin: true },
      '/socket.io': { target: backend, changeOrigin: true, ws: true },
    },
  },
  build: { chunkSizeWarningLimit: 1500 },
});
