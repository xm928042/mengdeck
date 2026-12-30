import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { readFileSync } from 'node:fs'
import { fileURLToPath, URL } from 'node:url'

const pkg = JSON.parse(
  readFileSync(new URL('./package.json', import.meta.url), 'utf8'),
) as { version?: string }

export default defineConfig({
  plugins: [vue()],
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version ?? '1.0.0'),
  },
  esbuild: {
    legalComments: 'none',
    drop: ['debugger'],
  },
  build: {
    target: 'es2020',
    cssCodeSplit: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          const nm = id.lastIndexOf('/node_modules/')
          if (nm < 0) return undefined
          const pkgName = id.slice(nm + '/node_modules/'.length)
          if (
            pkgName.startsWith('vue/') ||
            pkgName.startsWith('@vue/') ||
            pkgName.startsWith('pinia/') ||
            pkgName.startsWith('vue-i18n/')
          ) {
            return 'vendor-vue'
          }
          if (pkgName.startsWith('monaco-editor/')) {
            return 'vendor-monaco'
          }
          return undefined
        },
      },
    },
  },
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    host: '127.0.0.1',
    // 5273 与 simmock-server 的 5173 错开，便于两个开发环境同时运行。
    port: 5273,
    strictPort: true,
  },
})
