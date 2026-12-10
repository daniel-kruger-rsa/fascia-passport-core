// Every object the core produces validates against its published JSON Schema in contracts/schemas.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import {
  b64url,
  buildList,
  buildPresentation,
  decodeDelegation,
  issueClaim,
  makeBoxKey,
  makeInception,
  makeKeyCard,
  seal,
  softwareKey,
  utf8,
} from "../src/index.js";

const dir = join(dirname(fileURLToPath(import.meta.url)), "schemas");
const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
addFormats(ajv);
const schema = async (name) => ajv.compile(JSON.parse(await readFile(join(dir, `${name}.json`), "utf8")));
const valid = (validate, value) => assert.ok(validate(value), JSON.stringify(validate.errors));

const agent = softwareKey("P-256");
const member = softwareKey("Ed25519");
const community = "6f1c2a9e-4b7d-4e8a-9c21-7d4e5f6a8b90";

test("inception record", async () => {
  const { proof } = await makeInception(member);
  valid(await schema("inception-record"), proof.record);
});

test("key card", async () => {
  const { dcpId } = await makeInception(member);
  const card = await makeKeyCard(member, makeBoxKey().publicKey, dcpId);
  valid(await schema("key-card"), card);
});

test("presentation signed part", async () => {
  const header = await buildPresentation({ signer: member, aud: "https://a.example", method: "post", path: "/x?y=1", body: "{}", claims: [] });
  valid(await schema("presentation"), JSON.parse(utf8.decode(b64url.decode(header.split(".")[1]))));
});

test("revocation list", async () => {
  const doc = await buildList({ signer: agent, communityId: community, seq: 1, entries: [{ kind: "key", id: member.did, until: 1 }] });
  valid(await schema("revocation-list"), doc);
});

test("sealed envelope", async () => {
  const box = makeBoxKey();
  const to = await makeKeyCard(member, box.publicKey);
  const from = await makeKeyCard(agent, makeBoxKey().publicKey);
  valid(await schema("sealed-envelope"), await seal({ to, from, signer: agent, kind: "claim-issue", body: {} }));
});

test("meta.fascia of all seven claim types", async () => {
  const validate = await schema("claim-meta");
  const { dcpId } = await makeInception(member);
  const base = { aud: member.did, sub: agent.did, community_id: community, dcp_id: dcpId };
  const claims = [
    await issueClaim(agent, "issuer", { ...base, role: "steward", may_issue: ["membership"] }),
    await issueClaim(agent, "membership", { ...base, role: "member", ring: 1 }),
    await issueClaim(member, "device", { ...base, parentExp: 4_000_000_000 }),
    await issueClaim(member, "session", { ...base, host_id: "h" }),
    await issueClaim(member, "referral", base),
    await issueClaim(agent, "standing", { ...base, standing: "trusted" }),
    await issueClaim(member, "locality", { aud: member.did, dcp_id: dcpId, area_id: "a", generation: "g" }),
  ];
  for (const c of claims) valid(validate, decodeDelegation(c).payload.meta.fascia);
});
