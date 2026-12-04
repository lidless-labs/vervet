import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

const devHost = process.env.VERVET_DEV_HOST ?? '127.0.0.1'
const loopbackHosts = ['127.0.0.1', 'localhost', '::1']

// https://vitejs.dev/config/
export default defineConfig({
  root: __dirname,
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  server: {
    host: devHost,
    port: 5174,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
        xfwd: !loopbackHosts.includes(devHost.toLowerCase()),
        rewrite: (path) => path.replace(/^\/api/, '/api/v1'),
      },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: true,
  },
})
