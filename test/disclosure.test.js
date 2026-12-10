// Selective disclosure: a credential's details signed as digests, and only the chosen ones shown.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  SD_ALG,
  buildPresentation,
  checkChain,
  credentialProblem,
  digestOf,
  documentHash,
  issueClaim,
  makeDisclosures,
  makeInception,
  openDisclosures,
  parsePresentation,
  softwareKey,
} from "../src/index.js";

const COMMUNITY = "6f1c2a9e-4b7d-4e8a-9c21-7d4e5f6a8b90";
const agent = softwareKey("P-256");
const member = softwareKey("P-256");
const registry = { async community(id) { return id === COMMUNITY ? { status: "active", keys: [{ key: agent.did, state: "active" }] } : null; } };
const now = Math.floor(Date.now() / 1000);
const { dcpId } = await makeInception(member);
const schema = { kind: "credential-schema", schema: "gov.identity-verified/1", family: "identity", claims: {} };
// A made-up person, as on the sample card.
const details = { family_name: "MOKOENA", given_name: "THANDI GRACE", birth_date: "1992-03-15", personal_administrative_number: "9203150123087", age_over_18: true };

test("each detail gets its own salted digest, and the digests say nothing about order", () => {
  const a = makeDisclosures(details);
  const b = makeDisclosures(details);
  assert.equal(a.sd.length, 5);
  assert.deepEqual([...a.sd].sort(), a.sd);
  assert.notDeepEqual(a.sd, b.sd, "fresh salt every time");
  for (const [name, d] of Object.entries(a.disclosures)) assert.ok(a.sd.includes(digestOf(d)), name);
  assert.throws(() => makeDisclosures({ "Bad-Name": "x" }));
  assert.throws(() => makeDisclosures({}));
});

test("only disclosures whose digest was signed open, once each", () => {
  const { sd, disclosures } = makeDisclosures(details);
  const shown = openDisclosures(sd, [disclosures.age_over_18, disclosures.family_name]);
  assert.deepEqual(shown, { ok: true, claims: { age_over_18: true, family_name: "MOKOENA" } });
  const other = makeDisclosures({ age_over_18: false });
  assert.equal(openDisclosures(sd, [other.disclosures.age_over_18]).problem, "disclosure_unknown", "a detail from another card");
  assert.equal(openDisclosures(sd, [disclosures.age_over_18, disclosures.age_over_18]).problem, "disclosure_repeated");
  assert.equal(openDisclosures(sd, [42]).problem, "disclosure_malformed");
});

test("a credential may hold all its details as digests", async () => {
  const { sd } = makeDisclosures(details);
  const meta = { schema: "gov.identity-verified/1", schema_hash: documentHash(schema), claims: { assurance: "in_person" }, sd, sd_alg: SD_ALG };
  assert.equal(credentialProblem(meta), null);
  assert.equal(credentialProblem({ ...meta, claims: {} }), null, "no plain claims at all");
  assert.equal(credentialProblem({ ...meta, sd_alg: "md5" }), "sd_alg");
  assert.equal(credentialProblem({ ...meta, sd: ["short"] }), "sd digest");
  assert.equal(credentialProblem({ ...meta, sd: [sd[0], sd[0]] }), "sd duplicate");

  const card = await issueClaim(agent, "credential", { nbf: now - 60, sub: agent.did, aud: member.did, community_id: COMMUNITY, dcp_id: dcpId, ...meta });
  const c = await checkChain([card], member.did, registry, now);
  assert.equal(c.ok, true, JSON.stringify(c));
  assert.deepEqual(c.credential.sd, sd);
  assert.equal(c.credential.claims.assurance, "in_person");
});

test("a presentation carries the chosen disclosures under its signature", async () => {
  const { sd, disclosures } = makeDisclosures(details);
  const card = await issueClaim(agent, "credential", { nbf: now - 60, sub: agent.did, aud: member.did, community_id: COMMUNITY, dcp_id: dcpId, schema: "gov.identity-verified/1", schema_hash: documentHash(schema), claims: {}, sd, sd_alg: SD_ALG });
  const header = await buildPresentation({ signer: member, aud: "https://host.test", method: "GET", path: "/x", claims: [[card]], disclosures: [disclosures.age_over_18] });
  const p = parsePresentation(header);
  assert.equal(p.ok, true);
  assert.equal(p.claimsMatch, true);
  assert.deepEqual(p.disclosures, [disclosures.age_over_18]);
  assert.ok(header.length < 4096, `${header.length} bytes`);

  // Swapping in another disclosure breaks the binding, as a changed claim does.
  const parts = header.split(".");
  const swapped = await buildPresentation({ signer: member, aud: "https://host.test", method: "GET", path: "/x", claims: [[card]], disclosures: [disclosures.birth_date] });
  const forged = parsePresentation([...parts.slice(0, 4), swapped.split(".")[4]].join("."));
  assert.equal(forged.claimsMatch, false);

  // Without disclosures it is the four-part form older verifiers read.
  const plain = await buildPresentation({ signer: member, aud: "https://host.test", method: "GET", path: "/x", claims: [[card]] });
  assert.equal(plain.split(".").length, 4);
  assert.deepEqual(parsePresentation(plain).disclosures, []);
  // A fifth part the signature does not name is refused.
  assert.equal(parsePresentation(`${plain}.${parts[4]}`).code, "presentation_malformed");
});
