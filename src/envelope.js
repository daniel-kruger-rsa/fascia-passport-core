// Spec 1, "The sealed envelope": a message from one phone to another through a host that
// cannot read it. ECDH P-256, HKDF-SHA-256, AES-256-GCM.
import { p256 } from "@noble/curves/nist.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { gcm } from "@noble/ciphers/aes.js";
import { b64url, canonicalBytes, randomBytes, utf8 } from "./encoding.js";
import { verifyKeyCard } from "./ids.js";
import { verifySignature } from "./signature.js";

export const MAX_ENVELOPE_LIFE = 14 * 86_400;
const INFO = utf8.encode("fascia-envelope-v1");

export function makeBoxKey(secretKey = undefined) {
  const sk = secretKey || p256.utils.randomSecretKey();
  return { secretKey: sk, publicKey: p256.getPublicKey(sk, true) };
}

function deriveKey(secretKey, publicKey) {
  // The shared point's x coordinate; getSharedSecret returns it compressed (0x02/0x03 || x).
  const shared = p256.getSharedSecret(secretKey, publicKey, true).subarray(1);
  return hkdf(sha256, shared, undefined, INFO, 32);
}

// to: the recipient's key card. from: the sender's key card. signer: the sender's device key.
export async function seal({ to, from, signer, kind, body, now, ttl = MAX_ENVELOPE_LIFE }) {
  if (!verifyKeyCard(to)) throw new Error("recipient key card does not verify");
  if (ttl > MAX_ENVELOPE_LIFE) throw new Error("envelope lives at most 14 days");
  const issued = now ?? Math.floor(Date.now() / 1000);
  const exp = issued + ttl;
  const inner = { kind, from, body };
  const sig = b64url.encode(await signer.sign(canonicalBytes({ kind, to: to.device, body })));
  const plaintext = canonicalBytes({ ...inner, sig });
  const eph = makeBoxKey();
  const key = deriveKey(eph.secretKey, b64url.decode(to.box));
  const iv = randomBytes(12);
  const aad = canonicalBytes({ to: to.device, exp });
  const ct = gcm(key, iv, aad).encrypt(plaintext);
  return { v: 1, to: to.device, epk: b64url.encode(eph.publicKey), iv: b64url.encode(iv), ct: b64url.encode(ct), exp };
}

// Returns { kind, from, body } or throws.
export function open(envelope, { device, boxSecretKey, now }) {
  const t = now ?? Math.floor(Date.now() / 1000);
  if (envelope?.v !== 1 || envelope.to !== device) throw new Error("not addressed to this device");
  if (!Number.isSafeInteger(envelope.exp) || t > envelope.exp) throw new Error("envelope expired");
  const key = deriveKey(boxSecretKey, b64url.decode(envelope.epk));
  const aad = canonicalBytes({ to: envelope.to, exp: envelope.exp });
  let msg;
  try {
    msg = JSON.parse(utf8.decode(gcm(key, b64url.decode(envelope.iv), aad).decrypt(b64url.decode(envelope.ct))));
  } catch {
    throw new Error("envelope does not open with this box key");
  }
  if (!verifyKeyCard(msg.from)) throw new Error("sender key card does not verify");
  const ok = verifySignature(msg.from.device, canonicalBytes({ kind: msg.kind, to: envelope.to, body: msg.body }), b64url.decode(msg.sig));
  if (!ok) throw new Error("inner signature does not match the sender's key card");
  return { kind: msg.kind, from: msg.from, body: msg.body };
}
