// Spec 1, "Identifiers": the inception record and dcp_id, and the key card.
import { b32, b64url, canonicalBytes, randomBytes, sha256 } from "./encoding.js";
import { isDidKey } from "./did.js";
import { verifySignature } from "./signature.js";

export function dcpIdOf(record) {
  return `dcp:${b32.encode(sha256(canonicalBytes(record)))}`;
}

// signer: the device's key. Returns { dcpId, proof: { record, sig } }.
export async function makeInception(signer, { now, nonce } = {}) {
  const record = {
    v: 1,
    created_at: now ?? Math.floor(Date.now() / 1000),
    first_key: signer.did,
    nonce: nonce ?? b64url.encode(randomBytes(16)),
  };
  const sig = b64url.encode(await signer.sign(canonicalBytes(record)));
  return { dcpId: dcpIdOf(record), proof: { record, sig } };
}

// Returns the dcp_id the proof establishes, or null.
export function verifyInception(proof) {
  const r = proof?.record;
  if (!r || r.v !== 1 || !Number.isSafeInteger(r.created_at) || !isDidKey(r.first_key)) return null;
  if (typeof r.nonce !== "string" || safeLength(r.nonce) !== 16) return null;
  let sig;
  try {
    sig = b64url.decode(proof.sig);
  } catch {
    return null;
  }
  return verifySignature(r.first_key, canonicalBytes(r), sig) ? dcpIdOf(r) : null;
}

// A key card: what one device shows another. `box` opens sealed envelopes.
export async function makeKeyCard(signer, boxPublicKey, dcpId = undefined) {
  const card = { v: 1, device: signer.did, box: b64url.encode(boxPublicKey) };
  if (dcpId) card.dcp_id = dcpId;
  card.sig = b64url.encode(await signer.sign(canonicalBytes(card)));
  return card;
}

export function verifyKeyCard(card) {
  if (!card || card.v !== 1 || !isDidKey(card.device) || typeof card.box !== "string") return false;
  if (safeLength(card.box) !== 33) return false;
  const { sig, ...rest } = card;
  try {
    return verifySignature(card.device, canonicalBytes(rest), b64url.decode(sig));
  } catch {
    return false;
  }
}

function safeLength(text) {
  try {
    return b64url.decode(text).length;
  } catch {
    return -1;
  }
}
