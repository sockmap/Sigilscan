import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { viteSingleFile } from 'vite-plugin-singlefile'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [react(), tailwindcss(), viteSingleFile({ removeViteModuleLoader: true })],
  build: { outDir: '../internal/report/dist', emptyOutDir: false, target: 'es2023' },
  test: { environment: 'jsdom', include: ['src/**/*.test.{ts,tsx}'], maxWorkers: 3 },
})
