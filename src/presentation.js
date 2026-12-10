// Spec 1, "The presentation": Fascia's own signed request object, carrying UCAN chains.
//
//   Fascia-Presentation: v1.<canonical JSON>.<signature>.<claims>
//
// All three parts are base64url. The claims travel once, as one DAG-CBOR array of chains (each
// an array of delegation bytes, root first), and the signed JSON carries their SHA-256. Putting
// base64url claims inside the base64url JSON cost a second encoding: three two-link chains came
// to 6,058 bytes that way, and 4,741 this way.
import * as cbor from "@ipld/dag-cbor";
import { b64url, bytesEqual, canonicalBytes, canonicalize, randomBytes, sha256, utf8 } from "./encoding.js";
import { parseDidKey } from "./did.js";

export const MAX_PRESENTATION_BYTES = 8192;
export const MAX_CHAINS = 4;
export const HEADER = "fascia-presentation";

export function bodySha256(body) {
  const bytes = body === undefined || body === null ? new Uint8Array(0) : typeof body === "string" ? utf8.encode(body) : body;
  return b64url.encode(sha256(bytes));
}

// claims: an array of chains; each chain an array of delegation bytes, root first.
export async function buildPresentation({ signer, aud, method, path, body, claims = [], now, nonce }) {
  const claimsBytes = cbor.encode(claims.map((chain) => chain.map((link) => (typeof link === "string" ? b64url.decode(link) : link))));
  const obj = {
    v: 1,
    aud,
    method: method.toUpperCase(),
    path,
    body_sha256: bodySha256(body),
    iat: now ?? Math.floor(Date.now() / 1000),
    nonce: nonce ?? b64url.encode(randomBytes(16)),
    key: signer.did,
    claims_sha256: b64url.encode(sha256(claimsBytes)),
  };
  const signed = canonicalBytes(obj);
  const sig = await signer.sign(signed);
  return `v1.${b64url.encode(signed)}.${b64url.encode(sig)}.${b64url.encode(claimsBytes)}`;
}

const bad = (code) => ({ ok: false, code });
const FIELDS = ["v", "aud", "method", "path", "body_sha256", "iat", "nonce", "key", "claims_sha256"];

// Check 2: form. Returns { ok: true, obj, signedBytes, signature, claims, claimsMatch } or
// { ok: false, code }. claimsMatch says whether the claims are the ones the signature covers;
// the caller treats a mismatch as a signature failure (check 7), since it is one.
export function parsePresentation(header, { maxBytes = MAX_PRESENTATION_BYTES, maxChains = MAX_CHAINS } = {}) {
  if (typeof header !== "string" || header.length === 0) return bad("presentation_missing");
  if (header.length > maxBytes) return bad("presentation_too_large");
  const parts = header.split(".");
  if (parts.length !== 4 || parts[0] !== "v1") return bad("presentation_malformed");
  let signedBytes, signature, obj, claimsBytes, claims;
  try {
    signedBytes = b64url.decode(parts[1]);
    signature = b64url.decode(parts[2]);
    claimsBytes = b64url.decode(parts[3]);
    obj = JSON.parse(utf8.decode(signedBytes));
    claims = cbor.decode(claimsBytes);
  } catch {
    return bad("presentation_malformed");
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return bad("presentation_malformed");
  // Already canonical: one presentation, one byte spelling.
  try {
    if (canonicalize(obj) !== utf8.decode(signedBytes)) return bad("presentation_malformed");
  } catch {
    return bad("presentation_malformed");
  }
  if (Object.keys(obj).length !== FIELDS.length || Object.keys(obj).some((k) => !FIELDS.includes(k))) return bad("presentation_malformed");
  if (obj.v !== 1) return bad("presentation_malformed");
  for (const f of ["aud", "method", "path", "body_sha256", "nonce", "key", "claims_sha256"]) {
    if (typeof obj[f] !== "string") return bad("presentation_malformed");
  }
  if (!Number.isSafeInteger(obj.iat)) return bad("presentation_malformed");
  try {
    if (b64url.decode(obj.nonce).length !== 16) return bad("presentation_malformed");
    if (b64url.decode(obj.body_sha256).length !== 32) return bad("presentation_malformed");
    if (b64url.decode(obj.claims_sha256).length !== 32) return bad("presentation_malformed");
    parseDidKey(obj.key);
  } catch {
    return bad("presentation_malformed");
  }
  if (!Array.isArray(claims)) return bad("presentation_malformed");
  if (claims.length > maxChains) return bad("presentation_too_large");
  for (const chain of claims) {
    if (!Array.isArray(chain) || chain.length === 0 || chain.some((l) => !(l instanceof Uint8Array))) return bad("presentation_malformed");
  }
  if (!bytesEqual(cbor.encode(claims), claimsBytes)) return bad("presentation_malformed");
  const claimsMatch = bytesEqual(sha256(claimsBytes), b64url.decode(obj.claims_sha256));
  return { ok: true, obj, signedBytes, signature, claims, claimsMatch };
}
