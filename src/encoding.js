// Byte and text encodings used everywhere a value is signed, hashed or put on the wire.
// Spec 1, "Conventions and keys": JCS canonical JSON, SHA-256, base64url without padding,
// base32 lower case without padding, Unix seconds as integers.
import { base32nopad, base64urlnopad } from "@scure/base";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

export const utf8 = {
  encode: (text) => utf8Encoder.encode(text),
  decode: (bytes) => utf8Decoder.decode(bytes),
};

export const b64url = {
  encode: (bytes) => base64urlnopad.encode(bytes),
  // Strict: rejects padding, the standard alphabet and stray characters, so one token has one
  // spelling. Two spellings of a nonce would be two nonces.
  decode: (text) => {
    if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text)) {
      throw new TypeError("not base64url");
    }
    return base64urlnopad.decode(text);
  },
};

export const b32 = {
  encode: (bytes) => base32nopad.encode(bytes).toLowerCase(),
  decode: (text) => base32nopad.decode(String(text).toUpperCase()),
};

export function sha256(bytes) {
  return nobleSha256(bytes);
}

// JCS (RFC 8785) for the values Fascia signs: objects, arrays, strings, booleans, null and
// safe integers. Floats are refused rather than serialised, because nothing Fascia signs is a
// float and a float that slipped in would be a canonicalisation hazard across platforms.
export function canonicalize(value) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new TypeError("only safe integers can be signed");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  if (typeof value === "object") {
    if (value instanceof Uint8Array) throw new TypeError("bytes must be base64url text before canonicalisation");
    // Default string sort compares UTF-16 code units, which is what RFC 8785 specifies.
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(",")}}`;
  }
  throw new TypeError(`cannot canonicalise ${typeof value}`);
}

export function canonicalBytes(value) {
  return utf8.encode(canonicalize(value));
}

export function concatBytes(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function bytesEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function randomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}
