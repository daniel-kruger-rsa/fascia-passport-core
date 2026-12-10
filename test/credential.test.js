// Credential cards: any community-issued credential, of a type named by its schema. A Reputation
// Rating is one type; a vetted-volunteer card or a first-aid certificate are others.
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkChain, credentialProblem, documentHash, issueClaim, makeInception, softwareKey } from "../src/index.js";

const COMMUNITY = "6f1c2a9e-4b7d-4e8a-9c21-7d4e5f6a8b90";
const agent = softwareKey("P-256");
const steward = softwareKey("P-256");
const member = softwareKey("Ed25519");
const registry = { async community(id) { return id === COMMUNITY ? { status: "active", keys: [{ key: agent.did, state: "active" }] } : null; } };
const now = Math.floor(Date.now() / 1000);
const { dcpId } = await makeInception(member);
const { dcpId: stewardDcp } = await makeInception(steward);

const reputationSchema = { kind: "credential-schema", schema: "fascia.reputation-rating/1", title: "Reputation Rating", claims: { band: "string", score: "integer" } };
const volunteerSchema = { kind: "credential-schema", schema: "example.vetted-volunteer/1", title: "Vetted volunteer", claims: { role: "string" } };
const profile = { kind: "policy-profile", schema: "fascia.reputation-rating/1", algorithm_version: "fascia-rep/1.0", weights_bp: { integrity: 2500, reliability: 2500, contribution: 2000, appreciation: 1500, harm: 1500 } };

const base = { nbf: now - 60, sub: agent.did, community_id: COMMUNITY };
const reputation = (extra = {}) => ({
  schema: "fascia.reputation-rating/1",
  schema_hash: documentHash(reputationSchema),
  policy_hash: documentHash(profile),
  claims: { band: "trusted_member", label: "Trusted Member", score: 76, algorithm_version: "fascia-rep/1.0", as_of: now - 3600 },
  ...extra,
});

test("the document hash is stable and does not depend on key order", () => {
  const reordered = { claims: { score: "integer", band: "string" }, title: "Reputation Rating", schema: "fascia.reputation-rating/1", kind: "credential-schema" };
  assert.equal(documentHash(reputationSchema), documentHash(reordered));
  assert.match(documentHash(profile), /^sha256-[A-Za-z0-9_-]{43}$/);
});

test("a credential issued by the Community Agent checks out and says what it says", async () => {
  const card = await issueClaim(agent, "credential", { ...base, aud: member.did, dcp_id: dcpId, ...reputation() });
  const c = await checkChain([card], member.did, registry, now);
  assert.equal(c.ok, true, JSON.stringify(c));
  assert.equal(c.kind, "credential");
  assert.equal(c.credential.schema, "fascia.reputation-rating/1");
  assert.equal(c.credential.claims.band, "trusted_member");
  assert.equal(c.credential.policyHash, documentHash(profile));
});

test("a steward may be appointed for some credential types only", async () => {
  const issuer = await issueClaim(agent, "issuer", { ...base, aud: steward.did, dcp_id: stewardDcp, role: "steward", may_issue: ["credential"], may_issue_schemas: ["example.vetted-volunteer/1"] });
  const parentExp = now - 60 + 180 * 86_400;
  const volunteer = await issueClaim(steward, "credential", {
    ...base, aud: member.did, dcp_id: dcpId, parentExp, schema: "example.vetted-volunteer/1", schema_hash: documentHash(volunteerSchema), claims: { role: "youth work", check: "police clearance" },
  });
  assert.equal((await checkChain([issuer, volunteer], member.did, registry, now)).ok, true);
  const rating = await issueClaim(steward, "credential", { ...base, aud: member.did, dcp_id: dcpId, parentExp, ...reputation() });
  const refused = await checkChain([issuer, rating], member.did, registry, now);
  assert.equal(refused.ok, false);
  assert.equal(refused.rule, "type_order");
});

test("malformed credentials fail the card", async () => {
  for (const [extra, problem] of [
    [{ schema: "Reputation" }, "schema"],
    [{ schema_hash: "md5-x" }, "schema_hash"],
    [{ claims: {} }, "claims count"],
    [{ claims: { BadName: 1 } }, "claim name"],
    [{ claims: { nested: { a: 1 } } }, "claim nested"],
    [{ claims: { note: "x".repeat(501) } }, "claim note"],
  ]) {
    const card = await issueClaim(agent, "credential", { ...base, aud: member.did, dcp_id: dcpId, ...reputation(extra) });
    const c = await checkChain([card], member.did, registry, now);
    assert.equal(c.ok, false, problem);
    assert.equal(c.rule, "unknown");
    assert.match(c.detail, new RegExp(problem));
  }
});

test("a credential cannot be passed on to another device", async () => {
  const card = await issueClaim(agent, "credential", { ...base, aud: member.did, dcp_id: dcpId, ...reputation() });
  const other = softwareKey("P-256");
  const device = await issueClaim(member, "device", { ...base, aud: other.did, dcp_id: dcpId });
  assert.equal((await checkChain([card, device], other.did, registry, now)).ok, false);
});

test("the claims size is bounded", () => {
  const claims = {};
  for (let i = 0; i < 6; i++) claims[`field_${i}`] = "x".repeat(400);
  assert.equal(credentialProblem({ ...reputation(), claims }), "claims size");
});

test("a credential carries its ring; without one it reaches ring 1; a ring outside 1 to 3 fails", async () => {
  const issue = (extra) => issueClaim(agent, "credential", { ...base, aud: member.did, dcp_id: dcpId, ...reputation(extra) });
  assert.equal((await checkChain([await issue({ ring: 3 })], member.did, registry, now)).credential.ring, 3);
  assert.equal((await checkChain([await issue({})], member.did, registry, now)).credential.ring, 1);
  const bad = await checkChain([await issue({ ring: 5 })], member.did, registry, now);
  assert.equal(bad.ok, false);
  assert.match(bad.detail, /ring/);
});
