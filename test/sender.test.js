// The sender role (0.4.0): a card that lets its holder ask for a send grant, and nothing else.
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkChain, issueClaim, makeInception, softwareKey } from "../src/index.js";

const COMMUNITY = "0b6c9d4e-2f1a-4c3b-8d5e-6f7a8b9c0d1e";
const agent = softwareKey("P-256");
const steward = softwareKey("P-256");
const sender = softwareKey("P-256");
const laptop = softwareKey("Ed25519");
const registry = { async community(id) { return id === COMMUNITY ? { status: "active", keys: [{ key: agent.did, state: "active" }] } : null; } };
const now = Math.floor(Date.now() / 1000);
const { dcpId } = await makeInception(sender);
const { dcpId: stewardDcp } = await makeInception(steward);
const base = { nbf: now - 60, sub: agent.did, community_id: COMMUNITY };
const senderCard = () => issueClaim(agent, "membership", { ...base, aud: sender.did, dcp_id: dcpId, role: "sender", ring: 1 });

test("the Community Agent names a sender, and the card says so", async () => {
  const c = await checkChain([await senderCard()], sender.did, registry, now);
  assert.equal(c.ok, true);
  assert.equal(c.role, "sender");
});

test("a steward cannot name a sender", async () => {
  const issuer = await issueClaim(agent, "issuer", { ...base, aud: steward.did, dcp_id: stewardDcp, role: "steward", may_issue: ["membership"] });
  const card = await issueClaim(steward, "membership", { ...base, aud: sender.did, dcp_id: dcpId, role: "sender", ring: 1, parentExp: now + 86_400 });
  const c = await checkChain([issuer, card], sender.did, registry, now);
  assert.equal(c.ok, false);
  assert.equal(c.rule, "widens");
});

test("a sender ranks with a member: a device link may not raise it to steward", async () => {
  const card = await senderCard();
  const asMember = await issueClaim(sender, "device", { ...base, aud: laptop.did, dcp_id: dcpId, role: "member", parentExp: now + 86_400 });
  assert.equal((await checkChain([card, asMember], laptop.did, registry, now)).ok, true);
  const asSteward = await issueClaim(sender, "device", { ...base, aud: laptop.did, dcp_id: dcpId, role: "steward", parentExp: now + 86_400 });
  const c = await checkChain([card, asSteward], laptop.did, registry, now);
  assert.equal(c.ok, false);
  assert.equal(c.rule, "widens");
});

test("a sender card is no appointment: it cannot issue a member's card", async () => {
  const card = await senderCard();
  const { dcpId: otherDcp } = await makeInception(laptop);
  const member = await issueClaim(sender, "membership", { ...base, aud: laptop.did, dcp_id: otherDcp, role: "member", ring: 1 });
  assert.equal((await checkChain([card, member], laptop.did, registry, now)).ok, false);
});
