import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// Dev server: http://localhost:5173 (API calls are proxied to the backend on :8000).
// Production: `npm run build` -> dist/, served by the FastAPI backend itself.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { '/api': { target: 'http://127.0.0.1:8000', changeOrigin: false } },
  },
  build: {
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        manualChunks: {
          echarts: ['echarts/core', 'echarts/charts', 'echarts/components', 'echarts/renderers'],
          flow: ['@xyflow/react'],
          react: ['react', 'react-dom', 'react-router-dom'],
        },
      },
    },
  },
})
