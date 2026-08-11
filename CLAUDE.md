# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

This project uses **pnpm** (see `pnpm-lock.yaml`). Do not use npm — it produces a
conflicting `package-lock.json` and a different `node_modules` layout.

```bash
pnpm install      # installs deps
pnpm dev          # dev server at http://localhost:5173
pnpm build        # tsc + vite build
pnpm lint         # eslint
pnpm exec vite preview # production preview at http://localhost:4173
```

## Architecture

Single-page React app with no routing. All cryptography runs in the browser — nothing is sent to a server.

**Data flow:**
1. User provides two JSON share files (plaintext browser share + encrypted cloud/2-of-2 backup share), an environment ID, and an optional RSA private key for 2-of-2 offline recovery
2. `src/shares.ts` — `parseShares()` recursively walks any JSON structure, decrypts encrypted entries, and extracts `KeyShare[]` objects. Handles all three encryption versions (v1/v2/v3) and multiple share formats (flat, nested, combined files)
3. `src/decrypt.ts` — `decryptData()` dispatches to Web Crypto (PBKDF2 + AES-GCM for v1/v2) or a Vite worker module (Argon2id for v3). KDF parameters are read from the file's `metadata.encryption` when present (Argon2id work factors and PBKDF2 iteration count), falling back to the `ENCRYPTION_VERSIONS` table that mirrors the SDK. The v3 worker imports `hash-wasm` as a bundled dependency — no CDN fetch required
4. `src/encoding.ts` — `detectChain()` maps the derivation path's SLIP-44 coin type to a chain; `formatPrivateKey()` encodes the exported key per chain (EVM → 0x hex, SVM → base58)
5. `src/App.tsx` — auto-detects the chain from the shares, then calls `DynamicWalletClient.offlineExportKey()` from `@dynamic-labs-wallet/browser` to reconstruct the private key via MPC from the collected shares

**WASM handling:** The Dynamic MPC SDK loads `libmpc_executor_bg.wasm` (v1.0.68's wasm-bindgen glue imports it under the module name `./sodot_executor_bg.js`). A custom `wasmPlugin` in `vite.config.ts` handles it: in dev it serves `.wasm` with the `application/wasm` MIME type (from `public/` or the SDK's `internal/web/generated` dir); in build it emits the `.wasm` as an asset with a small JS loader. No manual copy step required.

## Key constraints

**Argon2id (v3) is fully bundled** — `hash-wasm` is a production dependency imported by `src/workers/argon2.worker.ts`. No CDN fetch occurs; the app works offline for all encryption versions.

**Encryption versions** in share files (default parameters from `version`, mirroring the SDK's `ENCRYPTION_VERSIONS`; `metadata.encryption` can override Argon2id work factors and PBKDF2 iteration count):
| Version | KDF | Parameters |
|---------|-----|------------|
| v1 | PBKDF2-SHA256 | 100,000 iterations |
| v2 | PBKDF2-SHA256 | 1,000,000 iterations |
| v3 | Argon2id | 3 iterations, 64 MB memory, parallelism 2 |

The decryption key is the user's password if set, otherwise the environment ID.
