/**
 * Chain utilities: detecting the chain from a share and encoding the exported
 * private key into each chain's conventional wallet-import format.
 *
 * offlineExportKey returns the raw reconstructed key as a hex string:
 *   - EVM (ECDSA/secp256k1): 32-byte scalar
 *   - SVM (ed25519): 64-byte keypair (32-byte seed + 32-byte public key)
 *
 * The dashboard displays keys in the ecosystem's standard format, so we convert
 * to that format for a direct, importable, comparable result.
 */

export type Chain = "EVM" | "SVM" | "SUI";

/**
 * SLIP-44 coin type (derivationPath index 1) -> chain, per the SDK's
 * MPC_CHAIN_CONFIG in @dynamic-labs-wallet/core.
 */
const COIN_TYPE_TO_CHAIN: Record<number, Chain> = {
  60: "EVM",
  501: "SVM",
  784: "SUI",
};

/**
 * Derive the chain from a share's derivationPath. The path may be an array,
 * a numeric-keyed object ({"0":44,"1":501,...}), or a JSON string of either.
 * Returns undefined when the path is absent or the coin type is unrecognized.
 */
export function detectChain(derivationPath: unknown): Chain | undefined {
  let dp = derivationPath;
  if (typeof dp === "string") {
    try {
      dp = JSON.parse(dp);
    } catch {
      return undefined;
    }
  }
  if (!dp || typeof dp !== "object") return undefined;

  const values = Array.isArray(dp)
    ? dp
    : Object.keys(dp as Record<string, unknown>)
        .sort((a, b) => Number(a) - Number(b))
        .map((k) => (dp as Record<string, unknown>)[k]);

  const coinType = Number(values[1]);
  return Number.isNaN(coinType) ? undefined : COIN_TYPE_TO_CHAIN[coinType];
}

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** Bitcoin/Solana base58 encoding (no checksum). */
function base58Encode(bytes: Uint8Array): string {
  const digits = [0];
  for (const byte of bytes) {
    let carry = byte;
    for (let i = 0; i < digits.length; i++) {
      carry += digits[i] << 8;
      digits[i] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let str = "";
  for (const byte of bytes) {
    if (byte === 0) str += "1";
    else break;
  }
  for (let i = digits.length - 1; i >= 0; i--) str += BASE58_ALPHABET[digits[i]];
  return str;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Format the raw hex private key from offlineExportKey into the chain's
 * conventional import format.
 */
export function formatPrivateKey(rawHex: string, chain: Chain): string {
  const clean = rawHex.startsWith("0x") ? rawHex.slice(2) : rawHex;
  switch (chain) {
    case "SVM":
      // Solana: base58 of the full 64-byte ed25519 keypair.
      return base58Encode(hexToBytes(clean));
    case "EVM":
      // EVM: 0x-prefixed 32-byte hex (importable into MetaMask/viem).
      return "0x" + clean;
    case "SUI":
    default:
      // SUI is reconstructed correctly (ed25519), but its wallet-import format
      // is bech32 (`suiprivkey1...`), which is not implemented here — the raw
      // hex is returned as-is. EVM and SVM are the verified, importable formats.
      return rawHex;
  }
}
