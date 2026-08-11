import { decryptData, type Argon2Params } from "./decrypt";
import { decryptHybridRsa, type HybridRsaEnvelope } from "./hybridRsaDecrypt";

export interface KeyShare {
  pubkey: unknown;
  secretShare: string;
}

export interface ParseResult {
  shares: KeyShare[];
  derivationPath?: unknown;
}

interface RecoveryBundle {
  derivationPath?: unknown;
  serverKeyShare: string;
}

/**
 * Normalize pubkey to array format regardless of input shape.
 */
function normalizePubkey(pubkey: unknown): unknown {
  if (Array.isArray(pubkey)) return pubkey;

  if (pubkey && typeof pubkey === "object") {
    const obj = pubkey as Record<string, unknown>;

    // Handle nested { pubkey: ... } wrapper
    if ("pubkey" in obj && typeof obj.pubkey === "object" && obj.pubkey !== null) {
      return normalizePubkey(obj.pubkey);
    }

    // Handle numeric-keyed objects like { "0": 1, "1": 2, ... }
    const keys = Object.keys(obj);
    if (keys.length > 0 && keys.every((k) => !isNaN(Number(k)))) {
      return keys.sort((a, b) => Number(a) - Number(b)).map((k) => obj[k]);
    }
  }

  return pubkey;
}

/**
 * Decrypt an encrypted share payload (base64-encoded JSON with cipher/salt/iv/version).
 */
async function decryptShare(
  base64Data: string,
  decryptionKey: string,
  argon2Params?: Argon2Params
): Promise<unknown> {
  const decoded = JSON.parse(atob(base64Data));
  const version = decoded.encryptionVersion || decoded.version;
  const decrypted = await decryptData(
    decoded.cipher,
    decryptionKey,
    decoded.salt,
    decoded.iv,
    version,
    argon2Params
  );
  return JSON.parse(decrypted);
}

/**
 * Extract a single KeyShare from an object with {pubkey, secretShare}.
 */
function extractShareFromObject(obj: unknown): KeyShare | null {
  if (!obj || typeof obj !== "object") return null;
  const o = obj as Record<string, unknown>;
  if (o.pubkey !== undefined && typeof o.secretShare === "string") {
    return { pubkey: normalizePubkey(o.pubkey), secretShare: o.secretShare };
  }
  return null;
}

/**
 * Recursively extract all KeyShares from any structure.
 * Handles nested objects, arrays, keyShares wrappers, etc.
 */
function extractAllShares(obj: unknown): KeyShare[] {
  if (!obj || typeof obj !== "object") return [];

  // Direct share match
  const direct = extractShareFromObject(obj);
  if (direct) return [direct];

  // Array — check each element
  if (Array.isArray(obj)) {
    const shares: KeyShare[] = [];
    for (const item of obj) {
      shares.push(...extractAllShares(item));
    }
    return shares;
  }

  // Object with keyShares — recurse into it
  const o = obj as Record<string, unknown>;
  if (Array.isArray(o.keyShares)) {
    const shares: KeyShare[] = [];
    for (const item of o.keyShares) {
      shares.push(...extractAllShares(item));
    }
    return shares;
  }

  return [];
}

/**
 * Find derivationPath anywhere in the parsed data.
 */
function findDerivationPath(obj: unknown): unknown | undefined {
  if (!obj || typeof obj !== "object") return undefined;
  const o = obj as Record<string, unknown>;
  if (o.derivationPath !== undefined) return o.derivationPath;
  if (Array.isArray(o.keyShares)) {
    for (const item of o.keyShares) {
      const dp = findDerivationPath(item);
      if (dp !== undefined) return dp;
    }
  }
  return undefined;
}

/**
 * Parse any input format into an array of KeyShares.
 * Accepts any JSON structure — encrypted or plaintext, nested or flat.
 */
export async function parseShares(
  input: string,
  decryptionKey?: string,
  rsaPrivateKeyPem?: string
): Promise<ParseResult> {
  const trimmed = input.trim();
  if (!trimmed) return { shares: [] };

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error("Invalid JSON input");
  }

  return extractFromParsed(parsed, decryptionKey, rsaPrivateKeyPem);
}

async function extractFromParsed(
  parsed: unknown,
  decryptionKey?: string,
  rsaPrivateKeyPem?: string
): Promise<ParseResult> {
  const envelope = findHybridRsaEnvelope(parsed);
  if (envelope) {
    return extractFromHybridRsaEnvelope(envelope, rsaPrivateKeyPem);
  }

  // First, handle any encrypted shares by decrypting them in-place
  const decrypted = await decryptAllEncrypted(parsed, decryptionKey);

  // Then extract all shares from the (now decrypted) structure
  const shares = extractAllShares(decrypted);
  const derivationPath = findDerivationPath(decrypted);

  if (shares.length === 0) {
    throw new Error("No key share found — check the JSON matches an expected share format");
  }

  return { shares, derivationPath };
}

/**
 * Recursively search the parsed structure for a HYBRID-RSA-AES-256 envelope, however
 * deeply it's nested (e.g. the bare envelope, `encryptedRecoveryShare`, or the full
 * `data.encryptedRecoveryShare` webhook body).
 */
function findHybridRsaEnvelope(obj: unknown): HybridRsaEnvelope | null {
  if (!obj || typeof obj !== "object") return null;

  if (!Array.isArray(obj) && (obj as Record<string, unknown>).alg === "HYBRID-RSA-AES-256") {
    return obj as unknown as HybridRsaEnvelope;
  }

  const values = Array.isArray(obj) ? obj : Object.values(obj as Record<string, unknown>);
  for (const value of values) {
    const found = findHybridRsaEnvelope(value);
    if (found) return found;
  }

  return null;
}

/**
 * Decrypt a webhook-delivered offline-recovery server share (HYBRID-RSA-AES-256 envelope)
 * and extract its {pubkey, secretShare} KeyShare.
 */
async function extractFromHybridRsaEnvelope(
  envelope: HybridRsaEnvelope,
  rsaPrivateKeyPem?: string
): Promise<ParseResult> {
  if (!rsaPrivateKeyPem) {
    throw new Error("RSA private key (PEM) required to decrypt this share");
  }

  let recoveryBundle: RecoveryBundle;
  try {
    recoveryBundle = (await decryptHybridRsa(envelope, rsaPrivateKeyPem)) as RecoveryBundle;
  } catch (err) {
    console.error("[offline-export] Failed to decrypt HYBRID-RSA-AES-256 webhook share:", err);
    const kid = envelope.kid ? ` (kid: ${envelope.kid})` : "";
    throw new Error(`Decryption failed — check that the RSA private key matches the one registered for this webhook${kid}`);
  }

  const parsedShare = extractShareFromObject(JSON.parse(recoveryBundle.serverKeyShare));
  if (!parsedShare) {
    throw new Error("Decrypted server key share missing pubkey/secretShare");
  }

  console.log("[offline-export] Decrypted HYBRID-RSA-AES-256 webhook share");

  return { shares: [parsedShare], derivationPath: recoveryBundle.derivationPath };
}

/**
 * Walk the parsed structure and decrypt any encrypted share entries.
 * Returns a new structure with encrypted strings replaced by decrypted objects.
 */
async function decryptAllEncrypted(parsed: unknown, decryptionKey?: string): Promise<unknown> {
  if (!parsed || typeof parsed !== "object") return parsed;

  if (Array.isArray(parsed)) {
    return Promise.all(parsed.map((item) => decryptAllEncrypted(item, decryptionKey)));
  }

  const obj = parsed as Record<string, unknown>;

  // If this object has a keyShares array, process each entry.
  // KDF params are read from the file's metadata.encryption when present,
  // falling back to the version constants inside decryptData.
  if (Array.isArray(obj.keyShares)) {
    const meta = obj.metadata as Record<string, unknown> | undefined;
    const enc = meta?.encryption as Record<string, unknown> | undefined;
    const argon2Params: Argon2Params | undefined = enc
      ? {
          parallelism: typeof enc.parallelism === "number" ? enc.parallelism : undefined,
          iterations: typeof enc.iterations === "number" ? enc.iterations : undefined,
          memorySize: typeof enc.memorySize === "number" ? enc.memorySize : undefined,
          hashLength: typeof enc.hashLength === "number" ? enc.hashLength : undefined,
        }
      : undefined;

    const processedShares = await Promise.all(
      obj.keyShares.map(async (item: unknown) => {
        if (typeof item === "string") {
          if (!decryptionKey) {
            throw new Error("Encrypted share detected — password or environment ID required");
          }
          try {
            return await decryptShare(item, decryptionKey, argon2Params);
          } catch (err) {
            console.error("[offline-export] Failed to decrypt share:", err);
            throw err;
          }
        }
        return item;
      })
    );
    return { ...obj, keyShares: processedShares };
  }

  return parsed;
}
