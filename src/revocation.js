// Spec 1, "The revocation list": one grow-only signed list per community.
import { b64url, canonicalBytes } from "./encoding.js";
import { isDidKey } from "./did.js";
import { verifySignature } from "./signature.js";

export async function buildList({ signer, proof = [], communityId, seq, entries, now }) {
  const doc = {
    v: 1,
    community_id: communityId,
    seq,
    issued_at: now ?? Math.floor(Date.now() / 1000),
    entries,
    signer: signer.did,
    proof: proof.map((p) => (typeof p === "string" ? p : b64url.encode(p))),
  };
  doc.sig = b64url.encode(await signer.sign(canonicalBytes(doc)));
  return doc;
}

export function emptyList(communityId) {
  return { v: 1, community_id: communityId, seq: 0, issued_at: 0, entries: [] };
}

// Shape and signature only. Who may sign is the caller's question (the signer must be the
// Community Agent, or hold an issuer delegation, and not be revoked).
export function verifyListSignature(doc) {
  if (!doc || doc.v !== 1 || typeof doc.community_id !== "string") return false;
  if (!Number.isSafeInteger(doc.seq) || doc.seq < 1 || !Number.isSafeInteger(doc.issued_at)) return false;
  if (!Array.isArray(doc.entries) || !Array.isArray(doc.proof) || !isDidKey(doc.signer)) return false;
  for (const e of doc.entries) {
    if (!e || (e.kind !== "claim" && e.kind !== "key") || typeof e.id !== "string" || !Number.isSafeInteger(e.until)) return false;
    if (e.kind === "key" && !isDidKey(e.id)) return false;
  }
  const { sig, ...rest } = doc;
  try {
    return verifySignature(doc.signer, canonicalBytes(rest), b64url.decode(sig));
  } catch {
    return false;
  }
}

const entryKey = (e) => `${e.kind}:${e.id}`;

// The growth rule: every stored entry still live at `now` must be in the new list.
// Returns null when the new list may replace the stored one, or an error code.
export function checkReplacement(stored, next, now) {
  if (stored && next.seq <= stored.seq) return "revocation_seq_stale";
  if (stored) {
    const have = new Set(next.entries.map(entryKey));
    for (const e of stored.entries) {
      if (e.until >= now && !have.has(entryKey(e))) return "revocation_not_superset";
    }
  }
  return null;
}

// True when the list revokes any link of a checked chain (claim ids and every iss and aud).
export function listHits(list, chain) {
  if (!list || !list.entries.length) return false;
  const claimIds = new Set(chain.claimIds);
  const keys = new Set(chain.keys);
  return list.entries.some((e) => (e.kind === "claim" ? claimIds.has(e.id) : keys.has(e.id)));
}

export function isKeyRevoked(list, key) {
  return !!list?.entries.some((e) => e.kind === "key" && e.id === key);
}
