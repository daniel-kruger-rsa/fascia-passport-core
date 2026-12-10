// Selective disclosure (decided 26 October 2026): a credential holds every detail its issuer
// vouches for, and the member chooses which ones each presentation shows. The method is SD-JWT's.
// The issuer signs `sd`, a sorted list of digests, one per detail; the member keeps each detail's
// disclosure, base64url(JSON [salt, name, value]); a presentation carries only the disclosures
// chosen, and a verifier accepts one only if its digest is in the signed list.
//
//   makeDisclosures({ family_name: "MOKOENA", age_over_18: true }) -> { sd, disclosures }
//   openDisclosures(sd, ["WyJ…"])                                    -> { ok, claims } | { ok: false, problem }
import { b64url, randomBytes, sha256, utf8 } from "./encoding.js";

export const SD_ALG = "sha-256";
export const MAX_SD = 32;
const NAME_RE = /^[a-z][a-z0-9_]{0,39}$/;
const DIGEST_RE = /^[A-Za-z0-9_-]{43}$/;
const MAX_DISCLOSURE_CHARS = 1024;
const valueOk = (v) => typeof v === "boolean" || Number.isSafeInteger(v) || (typeof v === "string" && v.length <= 500);

export const digestOf = (disclosure) => b64url.encode(sha256(utf8.encode(disclosure)));

// One disclosure per detail, each with 128 bits of salt so a digest gives nothing away. The digests
// are sorted, so their order says nothing about which detail is which.
export function makeDisclosures(fields) {
  const disclosures = {};
  for (const [name, value] of Object.entries(fields)) {
    if (!NAME_RE.test(name) || !valueOk(value)) throw new TypeError(`detail ${name.slice(0, 40)} cannot be disclosed`);
    disclosures[name] = b64url.encode(utf8.encode(JSON.stringify([b64url.encode(randomBytes(16)), name, value])));
  }
  const sd = Object.values(disclosures).map(digestOf).sort();
  if (sd.length === 0 || sd.length > MAX_SD) throw new TypeError(`a credential discloses 1 to ${MAX_SD} details`);
  return { sd, disclosures };
}

// Null when sd is a well-formed digest list, else what is wrong.
export function sdProblem(sd) {
  if (!Array.isArray(sd) || sd.length === 0 || sd.length > MAX_SD) return "sd count";
  if (!sd.every((d) => typeof d === "string" && DIGEST_RE.test(d))) return "sd digest";
  if (new Set(sd).size !== sd.length) return "sd duplicate";
  return null;
}

// The details a set of disclosures reveals, each checked against the signed digests.
export function openDisclosures(sd, disclosures) {
  const allowed = new Set(sd);
  const seen = new Set();
  const claims = {};
  for (const d of disclosures) {
    if (typeof d !== "string" || d.length > MAX_DISCLOSURE_CHARS) return { ok: false, problem: "disclosure_malformed" };
    const h = digestOf(d);
    if (!allowed.has(h)) return { ok: false, problem: "disclosure_unknown" };
    if (seen.has(h)) return { ok: false, problem: "disclosure_repeated" };
    seen.add(h);
    let parts;
    try {
      parts = JSON.parse(utf8.decode(b64url.decode(d)));
    } catch {
      return { ok: false, problem: "disclosure_malformed" };
    }
    if (!Array.isArray(parts) || parts.length !== 3 || typeof parts[0] !== "string" || !NAME_RE.test(parts[1]) || !valueOk(parts[2])) {
      return { ok: false, problem: "disclosure_malformed" };
    }
    if (Object.hasOwn(claims, parts[1])) return { ok: false, problem: "disclosure_repeated" };
    claims[parts[1]] = parts[2];
  }
  return { ok: true, claims };
}
