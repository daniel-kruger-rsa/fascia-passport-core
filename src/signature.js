// Signing and verification for both curves, and the software key used by servers, tests and
// development builds. Spec 1: ECDSA signatures are raw r||s, 64 bytes, with s in the lower half
// of the curve order; a high-s signature is refused.
import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { didFromPublicKey, parseDidKey } from "./did.js";
import { randomBytes } from "./encoding.js";

const N = p256.Point.CURVE().n;
const HALF_N = N >> 1n;

function bytesToBigInt(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

function bigIntTo32(n) {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

export function isHighS(signature) {
  return signature.length === 64 && bytesToBigInt(signature.subarray(32)) > HALF_N;
}

// Replaces s with n - s when s is high. Anyone can do this to a valid signature, which is why
// verifiers refuse high s and signers always emit low s.
export function normaliseP256(signature) {
  if (signature.length !== 64) throw new TypeError("P-256 signature must be 64 bytes");
  const s = bytesToBigInt(signature.subarray(32));
  if (s <= HALF_N) return signature;
  const out = new Uint8Array(64);
  out.set(signature.subarray(0, 32), 0);
  out.set(bigIntTo32(N - s), 32);
  return out;
}

// Android Keystore and the Secure Enclave return DER. Converts to raw r||s, then normalises s.
export function derToRawP256(der) {
  let at = 0;
  const expect = (tag) => {
    if (der[at++] !== tag) throw new TypeError("not a DER ECDSA signature");
  };
  const readLength = () => {
    const len = der[at++];
    if (len & 0x80) throw new TypeError("DER length form not expected for a P-256 signature");
    return len;
  };
  const readInt = () => {
    expect(0x02);
    const len = readLength();
    let int = der.subarray(at, at + len);
    at += len;
    while (int.length > 32 && int[0] === 0) int = int.subarray(1);
    if (int.length > 32) throw new TypeError("DER integer too long");
    const out = new Uint8Array(32);
    out.set(int, 32 - int.length);
    return out;
  };
  expect(0x30);
  readLength();
  const r = readInt();
  const s = readInt();
  const raw = new Uint8Array(64);
  raw.set(r, 0);
  raw.set(s, 32);
  return normaliseP256(raw);
}

export function verifySignature(did, message, signature) {
  let key;
  try {
    key = parseDidKey(did);
  } catch {
    return false;
  }
  if (!(signature instanceof Uint8Array) || signature.length !== 64) return false;
  try {
    if (key.curve === "Ed25519") return ed25519.verify(signature, message, key.publicKey);
    if (isHighS(signature)) return false;
    return p256.verify(signature, message, key.publicKey, { lowS: true });
  } catch {
    return false;
  }
}

// A software key: { did, curve, hardware: false, sign(bytes) }. The same shape as a KeyBackend
// after create(), so tests and servers exercise the code paths phones use.
export function softwareKey(curve = "P-256", secretKey = undefined) {
  if (curve === "Ed25519") {
    const sk = secretKey || randomBytes(32);
    const pk = ed25519.getPublicKey(sk);
    return {
      curve,
      hardware: false,
      secretKey: sk,
      did: didFromPublicKey(curve, pk),
      sign: async (bytes) => ed25519.sign(bytes, sk),
    };
  }
  if (curve === "P-256") {
    const sk = secretKey || p256.utils.randomSecretKey();
    const pk = p256.getPublicKey(sk, true);
    return {
      curve,
      hardware: false,
      secretKey: sk,
      did: didFromPublicKey(curve, pk),
      sign: async (bytes) => normaliseP256(p256.sign(bytes, sk, { lowS: true })),
    };
  }
  throw new TypeError(`unsupported curve ${curve}`);
}
