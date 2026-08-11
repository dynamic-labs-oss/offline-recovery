/**
 * Decryption for Dynamic's HYBRID-RSA-AES-256 envelope (webhook-delivered offline-recovery
 * server share): AES-256-GCM payload, AES key wrapped with RSA-OAEP to the developer's
 * RSA public key. See wallet-service/src/services/delegation/encryptWalletApiKey.ts.
 */

export interface HybridRsaEnvelope {
  alg: string;
  kid?: string;
  iv: string;
  ct: string;
  tag: string;
  ek: string;
}

function base64UrlToBytes(b64url: string): Uint8Array<ArrayBuffer> {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
  const base64 = pem
    .replace(/-----BEGIN [A-Z ]+-----/, "")
    .replace(/-----END [A-Z ]+-----/, "")
    .replace(/\s+/g, "");
  return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
}

/**
 * Decrypt a HYBRID-RSA-AES-256 envelope with the developer's RSA private key (PKCS8 PEM).
 * Returns the parsed JSON recoveryBundle.
 */
export async function decryptHybridRsa(
  envelope: HybridRsaEnvelope,
  privateKeyPem: string
): Promise<unknown> {
  const der = pemToDer(privateKeyPem);
  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    der,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"]
  );

  const ek = base64UrlToBytes(envelope.ek);
  const aesKeyBytes = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, privateKey, ek);
  const aesKey = await crypto.subtle.importKey("raw", aesKeyBytes, { name: "AES-GCM" }, false, [
    "decrypt",
  ]);

  const iv = base64UrlToBytes(envelope.iv);
  const ct = base64UrlToBytes(envelope.ct);
  const tag = base64UrlToBytes(envelope.tag);

  // Web Crypto expects ciphertext + auth tag concatenated; the wire format keeps them separate.
  const ctPlusTag: Uint8Array<ArrayBuffer> = new Uint8Array(ct.length + tag.length);
  ctPlusTag.set(ct);
  ctPlusTag.set(tag, ct.length);

  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ctPlusTag);
  const text = new TextDecoder().decode(decrypted);
  return JSON.parse(text);
}
