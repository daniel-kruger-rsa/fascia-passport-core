// Spec 1, "Claims as UCAN delegations": the eight types, how to issue them, and the ten Fascia
// profile rules a verifier enforces on top of UCAN's own.
import { decodeDelegation, encodeDelegation } from "./ucan.js";
import { b64url, canonicalBytes, randomBytes, sha256 } from "./encoding.js";
import { SD_ALG, sdProblem } from "./disclosure.js";

export const DAY = 86_400;

// Longest life of each type, in seconds. null = no limit of its own (bounded by the parent).
export const MAX_LIFE = Object.freeze({
  issuer: 180 * DAY,
  membership: 90 * DAY,
  device: null,
  session: 12 * 3_600,
  referral: 7 * DAY,
  standing: 30 * DAY,
  credential: 365 * DAY,
  locality: null,
});

export const CMD = Object.freeze({
  member: "/fascia/member",
  refer: "/fascia/member/refer",
  standing: "/fascia/member/standing",
  credential: "/fascia/member/credential",
  locality: "/fascia/locality",
});

const CMD_FOR_TYPE = {
  issuer: CMD.member,
  membership: CMD.member,
  device: CMD.member,
  session: CMD.member,
  referral: CMD.refer,
  standing: CMD.standing,
  credential: CMD.credential,
  locality: CMD.locality,
};

// sender (0.4.0, fascia-design decision 38): may ask for a send grant and nothing else. It ranks
// with member, so nothing a sender signs can widen into a steward's power.
const ROLE_RANK = { member: 1, sender: 1, steward: 2, agent: 3 };
export const MAX_DEPTH = 4;

// Credentials. A credential card is a community's signed statement about a member, of a type
// named by `schema` ("name/version") and pinned by `schema_hash`, the address of the schema
// document the issuer published in the Community Register. `claims` is what it says. Fascia
// checks the card, never what the claims mean: that is the schema's and the verifier's business.
const HASH_RE = /^sha256-[A-Za-z0-9_-]{43}$/;
const SCHEMA_RE = /^[a-z0-9][a-z0-9.-]{0,62}\/[1-9][0-9]{0,3}$/;
export const MAX_CREDENTIAL_CLAIMS_BYTES = 2048;

// The address of a published document (a credential schema, a policy profile): SHA-256 of its
// canonical JSON. Canonical JSON holds integers only, so a document writes fractions as integers
// (weights in basis points: 0.25 is 2500).
export function documentHash(doc) {
  return `sha256-${b64url.encode(sha256(canonicalBytes(doc)))}`;
}

const claimValue = (v) => typeof v === "boolean" || Number.isSafeInteger(v) || (typeof v === "string" && v.length <= 500);

// Returns null when meta is a well-formed credential, else what is wrong.
// ring: where the credential counts, set by its issuer. 1, only in the issuing community; 2, in
// any community the member belongs to; 3, with any community that trusts the issuer. A credential
// without one reaches ring 1.
export function credentialProblem(meta) {
  if (typeof meta.schema !== "string" || !SCHEMA_RE.test(meta.schema)) return "schema";
  if (meta.ring !== undefined && ![1, 2, 3].includes(meta.ring)) return "ring";
  if (typeof meta.schema_hash !== "string" || !HASH_RE.test(meta.schema_hash)) return "schema_hash";
  if (meta.policy_hash !== undefined && (typeof meta.policy_hash !== "string" || !HASH_RE.test(meta.policy_hash))) return "policy_hash";
  // Details signed as digests, each shown only when the member discloses it (disclosure.js). A
  // credential may hold all its details that way, with no plain claims at all.
  if (meta.sd !== undefined || meta.sd_alg !== undefined) {
    if (meta.sd_alg !== SD_ALG) return "sd_alg";
    const problem = sdProblem(meta.sd);
    if (problem) return problem;
  }
  const c = meta.claims;
  if (!c || typeof c !== "object" || Array.isArray(c)) return "claims";
  const entries = Object.entries(c);
  if ((entries.length === 0 && meta.sd === undefined) || entries.length > 32) return "claims count";
  for (const [k, v] of entries) {
    if (!/^[a-z][a-z0-9_]{0,39}$/.test(k)) return `claim name ${k.slice(0, 40)}`;
    const ok = Array.isArray(v) ? v.length <= 20 && v.every(claimValue) : claimValue(v);
    if (!ok) return `claim ${k}`;
  }
  if (canonicalBytes(c).length > MAX_CREDENTIAL_CLAIMS_BYTES) return "claims size";
  return null;
}

// Issues one claim. `signer` is the issuer's key; `fields` are the meta.fascia fields beyond
// v and type, plus aud, sub, nbf, exp. exp defaults to nbf + the type's longest life, capped by
// parentExp when given.
export async function issueClaim(signer, type, fields) {
  if (!(type in CMD_FOR_TYPE)) throw new TypeError(`unknown claim type ${type}`);
  const { aud, sub, nbf, exp, parentExp, nonce, ...rest } = fields;
  const start = nbf ?? Math.floor(Date.now() / 1000);
  let end = exp;
  if (end === undefined) {
    end = MAX_LIFE[type] === null ? (parentExp ?? null) : start + MAX_LIFE[type];
    if (parentExp != null && end !== null && end > parentExp) end = parentExp;
  }
  const meta = { v: 1, type };
  for (const [k, v] of Object.entries(rest)) if (v !== undefined) meta[k] = v;
  return encodeDelegation(
    {
      iss: signer.did,
      aud,
      sub: type === "locality" ? signer.did : sub,
      cmd: CMD_FOR_TYPE[type],
      pol: [],
      nonce: nonce ?? randomBytes(12),
      nbf: start,
      exp: end,
      meta: { fascia: meta },
    },
    signer,
  );
}

function covers(parent, child) {
  return child === parent || child.startsWith(`${parent}/`);
}

const fail = (rule, detail) => ({ ok: false, rule, detail });

// Checks one chain (root first) presented by `presentingKey`.
// registry.community(id) → { status, keys: [{ key, state, retire_after? }] } | null
// Returns { ok: true, kind, communityId?, dcpId, role?, ring?, claimIds, keys, expiresAt, via,
// standing?, areaId?, generation? } or { ok: false, rule, detail }.
export async function checkChain(chain, presentingKey, registry, now) {
  if (!Array.isArray(chain) || chain.length === 0) return fail("depth", "empty chain");
  // Depth first, before any signature is checked: a long chain costs nothing to refuse.
  if (chain.length > MAX_DEPTH) return fail("depth", `${chain.length} links`);

  const links = [];
  for (const raw of chain) {
    try {
      const d = decodeDelegation(raw);
      const meta = d.payload.meta?.fascia;
      if (!meta || meta.v !== 1 || !(meta.type in CMD_FOR_TYPE)) return fail("unknown", "type or version");
      links.push({ ...d, meta, type: meta.type });
    } catch (e) {
      return fail("link_signature", e.message);
    }
  }

  const types = links.map((l) => l.type);
  const first = links[0];
  const last = links[links.length - 1];

  // Locality: one link the presenting key issued to itself.
  if (types.includes("locality")) {
    if (links.length !== 1) return fail("type_order", "locality stands alone");
    const p = first.payload;
    if (p.iss !== presentingKey || p.aud !== presentingKey || p.sub !== presentingKey) return fail("alignment", "locality is self-issued");
    if (p.cmd !== CMD.locality) return fail("command", "locality command");
    const timeFail = checkTime(links, now);
    if (timeFail) return timeFail;
    if (typeof first.meta.area_id !== "string" || typeof first.meta.generation !== "string") return fail("unknown", "locality fields");
    return {
      ok: true,
      kind: "locality",
      dcpId: first.meta.dcp_id,
      areaId: first.meta.area_id,
      generation: first.meta.generation,
      claimIds: [first.claimId],
      keys: [presentingKey],
      expiresAt: first.payload.exp,
      via: ["locality"],
    };
  }

  // Rule 7, the order of types, decides which kind of chain this is.
  const kind = kindOf(types);
  if (!kind) return fail("type_order", types.join(","));

  if (kind === "credential") {
    const problem = credentialProblem(last.meta);
    if (problem) return fail("unknown", `credential ${problem}`);
  }

  // Rule 5: one community, named in every link.
  const communityId = first.meta.community_id;
  if (typeof communityId !== "string" || links.some((l) => l.meta.community_id !== communityId)) {
    return fail("one_community", "community_id differs");
  }

  // Rule 1: the root.
  const p0 = first.payload;
  if (p0.iss !== p0.sub) return fail("root", "first link is not issued by the subject");
  const community = await registry.community(communityId);
  if (!community) return fail("root", "community unknown");
  if (community.status !== "active") return fail("root", "community suspended");
  const rootKey = community.keys.find((k) => k.key === p0.sub);
  if (!rootKey || !(rootKey.state === "active" || (rootKey.state === "retiring" && (rootKey.retire_after == null || now <= rootKey.retire_after)))) {
    return fail("root", "subject is not a key of the community");
  }

  // Rule 2: alignment.
  for (let i = 0; i < links.length; i++) {
    if (links[i].payload.sub !== p0.sub) return fail("alignment", "sub differs");
    if (i > 0 && links[i].payload.iss !== links[i - 1].payload.aud) return fail("alignment", `link ${i}`);
  }
  if (last.payload.aud !== presentingKey) return fail("alignment", "last aud is not the presenting key");

  // Rule 3: time.
  const timeFail = checkTime(links, now);
  if (timeFail) return timeFail;

  // Rule 4: command.
  if (!covers(CMD.member, p0.cmd)) return fail("command", "root command");
  for (let i = 1; i < links.length; i++) {
    if (!covers(links[i - 1].payload.cmd, links[i].payload.cmd)) return fail("command", `link ${i}`);
  }
  const wantLast = { membership: CMD.member, standing: CMD.standing, credential: CMD.credential, referral: CMD.refer }[kind];
  if (last.payload.cmd !== wantLast) return fail("command", "last command");

  // Rule 6: who may name a person.
  for (let i = 0; i < links.length; i++) {
    const dcp = links[i].meta.dcp_id;
    if (typeof dcp !== "string" || !dcp.startsWith("dcp:")) return fail("who_names", `link ${i} has no dcp_id`);
    if (i === 0) continue;
    const parent = links[i - 1];
    if (dcp !== parent.meta.dcp_id && parent.type !== "issuer") return fail("who_names", `link ${i}`);
  }

  // An issuer link must allow what its child issues.
  if (first.type === "issuer") {
    const may = Array.isArray(first.meta.may_issue) ? first.meta.may_issue : [];
    if (!may.includes(links[1].type)) return fail("type_order", "issuer may not issue this type");
    // A steward may be appointed for some credential types only.
    const schemas = first.meta.may_issue_schemas;
    if (links[1].type === "credential" && Array.isArray(schemas) && !schemas.includes(links[1].meta.schema)) {
      return fail("type_order", "issuer may not issue this credential type");
    }
    if (first.meta.role !== "steward") return fail("widens", "issuer role");
  }

  // Rule 8: nothing widens.
  let role = null;
  let ring = null;
  for (let i = 0; i < links.length; i++) {
    const l = links[i];
    if (l.type === "membership") {
      if (!(l.meta.role in ROLE_RANK)) return fail("widens", "membership role");
      if (l.meta.role === "agent" && !(i === 0 && l.payload.aud === l.payload.iss)) return fail("widens", "agent role off the agent's own key");
      if (l.meta.role === "steward" && i !== 0) return fail("widens", "only the Community Agent names a steward");
      if (l.meta.role === "sender" && i !== 0) return fail("widens", "only the Community Agent names a sender");
      if (![1, 2, 3].includes(l.meta.ring)) return fail("widens", "ring");
      role = l.meta.role;
      ring = l.meta.ring;
    } else if (l.type === "device" || l.type === "session") {
      if (l.meta.role !== undefined && ROLE_RANK[l.meta.role] > ROLE_RANK[role]) return fail("widens", "role");
      if (l.meta.ring !== undefined && l.meta.ring > ring) return fail("widens", "ring");
    }
  }

  const keys = new Set();
  for (const l of links) {
    keys.add(l.payload.iss);
    keys.add(l.payload.aud);
  }
  return {
    ok: true,
    kind,
    communityId,
    dcpId: last.meta.dcp_id,
    role: kind === "membership" ? role : undefined,
    ring: kind === "membership" ? ring : undefined,
    standing: kind === "standing" ? last.meta.standing : undefined,
    credential:
      kind === "credential"
        ? { schema: last.meta.schema, schemaHash: last.meta.schema_hash, claims: last.meta.claims, policyHash: last.meta.policy_hash, ring: last.meta.ring ?? 1, sd: last.meta.sd }
        : undefined,
    claimIds: links.map((l) => l.claimId),
    keys: [...keys],
    expiresAt: Math.min(...links.map((l) => l.payload.exp)),
    via: types,
  };
}

function kindOf(types) {
  const t = types.join(",");
  if (/^(issuer,)?membership(,device)?(,session)?$/.test(t)) return "membership";
  if (/^(issuer,)?standing$/.test(t)) return "standing";
  if (/^(issuer,)?credential$/.test(t)) return "credential";
  if (/^(issuer,)?membership(,device)?,referral$/.test(t)) return "referral";
  return null;
}

function checkTime(links, now) {
  let parentExp = null;
  for (let i = 0; i < links.length; i++) {
    const { nbf, exp } = links[i].payload;
    const type = links[i].type;
    if (!Number.isSafeInteger(nbf)) return fail("time", `link ${i} has no nbf`);
    if (exp === null && type !== "locality") return fail("time", `link ${i} never expires`);
    if (now < nbf) return fail("time", `link ${i} not yet valid`);
    if (exp !== null && now > exp) return fail("time", `link ${i} expired`);
    if (exp !== null && parentExp !== null && exp > parentExp) return fail("time", `link ${i} outlives its parent`);
    if (MAX_LIFE[type] !== null && exp !== null && exp - nbf > MAX_LIFE[type]) return fail("time", `link ${i} lives longer than a ${type} may`);
    if (exp !== null) parentExp = exp;
  }
  return null;
}

// For a revocation list signer: the steward's issuer delegation, checked as a chain of one.
export async function checkIssuerProof(proof, signerKey, registry, communityId, now) {
  if (!Array.isArray(proof) || proof.length !== 1) return fail("type_order", "proof is one issuer link");
  let d;
  try {
    d = decodeDelegation(typeof proof[0] === "string" ? b64url.decode(proof[0]) : proof[0]);
  } catch (e) {
    return fail("link_signature", e.message);
  }
  const meta = d.payload.meta?.fascia;
  if (meta?.v !== 1 || meta.type !== "issuer" || meta.community_id !== communityId) return fail("type_order", "not an issuer link for this community");
  if (d.payload.aud !== signerKey) return fail("alignment", "issuer link is not to the signer");
  if (d.payload.iss !== d.payload.sub) return fail("root", "issuer link is not from the Community Agent");
  const community = await registry.community(communityId);
  const rootKey = community?.keys.find((k) => k.key === d.payload.sub);
  if (!community || community.status !== "active" || !rootKey || rootKey.state === "retired") return fail("root", "issuer is not a key of the community");
  const timeFail = checkTime([{ payload: d.payload, type: "issuer" }], now);
  if (timeFail) return timeFail;
  return { ok: true, claimIds: [d.claimId], keys: [d.payload.iss, d.payload.aud] };
}
