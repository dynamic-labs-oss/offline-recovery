/**
 * Decryption utilities for Dynamic wallet encrypted shares.
 * Supports PBKDF2 (v1/v2) and Argon2id (v3) key derivation with AES-GCM.
 *
 * Key-derivation parameters are determined solely by the envelope `version`
 * field, mirroring the SDK's `ENCRYPTION_VERSIONS` table in
 * @dynamic-labs-wallet/core. The SDK's own `decryptData` ignores the file's
 * `metadata.encryption` block during decryption (it's informational only), so
 * we key off `version` too — this stays compatible with SDK-produced files even
 * if metadata ever drifts from the version's constants.
 */

interface KdfConfig {
  keyDerivation: "PBKDF2" | "Argon2id";
  iterations: number;
  memorySize?: number;
  parallelism?: number;
  hashLength?: number;
}

export interface Argon2Params {
  parallelism: number;
  iterations: number;
  memorySize: number;
  hashLength: number;
}

/** Mirror of the SDK's ENCRYPTION_VERSIONS (protocol constants). */
const ENCRYPTION_VERSIONS: Record<string, KdfConfig> = {
  v1: { keyDerivation: "PBKDF2", iterations: 100000 },
  v2: { keyDerivation: "PBKDF2", iterations: 1000000 },
  v3: {
    keyDerivation: "Argon2id",
    iterations: 3,
    memorySize: 65536,
    parallelism: 2,
    hashLength: 32,
  },
};

// SDK behavior: a missing version falls back to the v1 legacy config.
const DEFAULT_VERSION = "v1";

export async function decryptData(
  encryptedData: string,
  password: string,
  salt: string,
  iv: string,
  version: string
): Promise<string> {
  const encryptedBuffer = Uint8Array.from(atob(encryptedData), (c) => c.charCodeAt(0));
  const saltBuffer = Uint8Array.from(atob(salt), (c) => c.charCodeAt(0));
  const ivBuffer = Uint8Array.from(atob(iv), (c) => c.charCodeAt(0));

  const config = ENCRYPTION_VERSIONS[version] ?? ENCRYPTION_VERSIONS[DEFAULT_VERSION];

  let key: CryptoKey;

  if (config.keyDerivation === "Argon2id") {
    const params: Argon2Params = {
      parallelism: config.parallelism!,
      iterations: config.iterations,
      memorySize: config.memorySize!,
      hashLength: config.hashLength!,
    };
    const keyBytes = await deriveKeyArgon2id(password, saltBuffer, params);
    key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  } else {
    const passwordKey = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    key = await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBuffer, iterations: config.iterations, hash: "SHA-256" },
      passwordKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
  }

  try {
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: ivBuffer },
      key,
      encryptedBuffer
    );
    return new TextDecoder().decode(decrypted);
  } catch {
    throw new Error(
      `Decryption failed (${version}) — wrong password or environment ID`
    );
  }
}

async function deriveKeyArgon2id(
  password: string,
  salt: Uint8Array,
  params: Argon2Params
): Promise<ArrayBuffer> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(
      new URL('./workers/argon2.worker.ts', import.meta.url),
      { type: 'module' }
    );

    const timeout = setTimeout(() => {
      worker.terminate();
      reject(new Error('Argon2id timed out after 60s'));
    }, 60000);

    worker.onmessage = (e) => {
      clearTimeout(timeout);
      worker.terminate();
      if (e.data.success) {
        resolve(e.data.hash as ArrayBuffer);
      } else {
        reject(new Error(`Argon2id error: ${e.data.error}`));
      }
    };

    worker.onerror = (e) => {
      clearTimeout(timeout);
      worker.terminate();
      reject(new Error(`Argon2id worker failed: ${e.message}`));
    };

    worker.postMessage({ password, salt: Array.from(salt), params });
  });
}
