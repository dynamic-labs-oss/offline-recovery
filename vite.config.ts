import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import topLevelAwait from 'vite-plugin-top-level-await'
import { resolve, dirname } from 'path'
import { readFileSync } from 'fs'

/**
 * Handles the MPC SDK's `.wasm` imports.
 *   - Both modes: rewrite bare `.wasm` imports to `.wasm?init` (Vite errors on
 *     bare wasm ESM imports and points to the `?init` suffix).
 *   - Build: emit the wasm as an asset with a fetch + instantiate loader.
 *   - Dev: Vite's native `?init` handling covers the rewritten import, and the
 *     middleware below serves the SDK's `new URL(...)` wasm requests.
 *
 * The build-time asset emit is gated to `command === 'build'` because Rollup's
 * `emitFile` is unsupported (and warns) in serve mode.
 */
function wasmPlugin(): Plugin {
  let isBuild = false
  return {
    name: 'wasm-esm',
    enforce: 'pre',
    configResolved(config) {
      isBuild = config.command === 'build'
    },
    resolveId(source, importer) {
      if (source.endsWith('.wasm') && importer) {
        const resolved = resolve(dirname(importer), source)
        return resolved + '?init'
      }
      return null
    },
    async load(id) {
      if (isBuild && id.endsWith('.wasm?init')) {
        const wasmPath = id.replace('?init', '')
        const refId = this.emitFile({
          type: 'asset',
          name: wasmPath.split('/').pop()!,
          source: await (await import('fs/promises')).readFile(wasmPath),
        })
        return `
          export default async function(importObject) {
            const url = import.meta.ROLLUP_FILE_URL_${refId};
            const response = await fetch(url);
            const bytes = await response.arrayBuffer();
            return WebAssembly.instantiate(bytes, importObject);
          }
        `
      }
      return null
    },
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        if (req.url?.endsWith('.wasm')) {
          const wasmName = req.url.split('/').pop()!
          const candidates = [
            resolve(__dirname, 'public', wasmName),
            resolve(__dirname, 'node_modules/@dynamic-labs-wallet/browser/internal/web/generated', wasmName),
          ]
          for (const candidate of candidates) {
            try {
              const data = readFileSync(candidate)
              res.setHeader('Content-Type', 'application/wasm')
              res.end(data)
              return
            } catch { /* file not found — try next candidate */ }
          }
        }
        next()
      })
    },
  }
}

const __dirname = new URL('.', import.meta.url).pathname

export default defineConfig({
  plugins: [
    wasmPlugin(),
    react(),
    topLevelAwait(),
  ],
  build: {
    target: 'esnext',
  },
})
