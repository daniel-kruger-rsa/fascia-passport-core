// did:key for the two curves Fascia accepts (Spec 1, "Conventions and keys").
import { base58 } from "@scure/base";
import { concatBytes } from "./encoding.js";

// Multicodec prefixes as unsigned varints: ed25519-pub 0xed, p256-pub 0x1200.
const PREFIX = {
  Ed25519: Uint8Array.from([0xed, 0x01]),
  "P-256": Uint8Array.from([0x80, 0x24]),
};
const KEY_LENGTH = { Ed25519: 32, "P-256": 33 };

export const CURVES = Object.freeze(["Ed25519", "P-256"]);

export function didFromPublicKey(curve, publicKey) {
  const prefix = PREFIX[curve];
  if (!prefix) throw new TypeError(`unsupported curve ${curve}`);
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== KEY_LENGTH[curve]) {
    throw new TypeError(`${curve} public key must be ${KEY_LENGTH[curve]} bytes${curve === "P-256" ? ", compressed" : ""}`);
  }
  return `did:key:z${base58.encode(concatBytes(prefix, publicKey))}`;
}

// Returns { curve, publicKey } or throws. A did:key on any other curve is refused, not ignored:
// a verifier that skipped unknown keys would be one that accepted them by default.
export function parseDidKey(did) {
  if (typeof did !== "string" || !did.startsWith("did:key:z")) throw new TypeError("not a did:key");
  let bytes;
  try {
    bytes = base58.decode(did.slice("did:key:z".length));
  } catch {
    throw new TypeError("did:key is not base58btc");
  }
  for (const curve of CURVES) {
    const prefix = PREFIX[curve];
    if (bytes.length === prefix.length + KEY_LENGTH[curve] && bytes[0] === prefix[0] && bytes[1] === prefix[1]) {
      return { curve, publicKey: bytes.slice(prefix.length) };
    }
  }
  throw new TypeError("did:key is not Ed25519 or compressed P-256");
}

export function isDidKey(did) {
  try {
    parseDidKey(did);
    return true;
  } catch {
    return false;
  }
}
