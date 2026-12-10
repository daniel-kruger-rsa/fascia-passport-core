import { test } from "node:test";
import assert from "node:assert/strict";
import { p256 } from "@noble/curves/nist.js";
import {
  b32,
  b64url,
  buildList,
  buildPresentation,
  canonicalize,
  checkReplacement,
  derToRawP256,
  didFromPublicKey,
  isHighS,
  listHits,
  makeBoxKey,
  makeInception,
  makeKeyCard,
  open,
  parseDidKey,
  parsePresentation,
  seal,
  softwareKey,
  verifyInception,
  verifyKeyCard,
  verifyListSignature,
  verifySignature,
  utf8,
} from "../src/index.js";

test("canonical JSON sorts keys by code unit and refuses floats", () => {
  assert.equal(canonicalize({ b: 1, a: [true, null, "x"], é: 2, Z: 3 }), '{"Z":3,"a":[true,null,"x"],"b":1,"é":2}');
  assert.throws(() => canonicalize({ x: 1.5 }));
  assert.throws(() => canonicalize({ x: 2 ** 60 }));
});

test("did:key prefixes are the ones the spec names", () => {
  const p = softwareKey("P-256");
  const e = softwareKey("Ed25519");
  assert.ok(p.did.startsWith("did:key:zDn"));
  assert.ok(e.did.startsWith("did:key:z6Mk"));
  assert.equal(parseDidKey(p.did).curve, "P-256");
  assert.equal(parseDidKey(e.did).curve, "Ed25519");
  assert.throws(() => didFromPublicKey("P-256", new Uint8Array(65)));
  assert.throws(() => parseDidKey("did:web:example.com"));
});

test("P-256 signatures are low-s, and a high-s copy is refused", async () => {
  const k = softwareKey("P-256");
  const msg = utf8.encode("hello");
  for (let i = 0; i < 20; i++) {
    const sig = await k.sign(utf8.encode(`m${i}`));
    assert.equal(isHighS(sig), false);
  }
  const sig = await k.sign(msg);
  const n = p256.Point.CURVE().n;
  let s = 0n;
  for (const b of sig.subarray(32)) s = (s << 8n) | BigInt(b);
  let hi = n - s;
  const high = sig.slice();
  for (let i = 63; i >= 32; i--) {
    high[i] = Number(hi & 0xffn);
    hi >>= 8n;
  }
  assert.equal(verifySignature(k.did, msg, sig), true);
  assert.equal(verifySignature(k.did, msg, high), false);
});

test("DER from a keystore converts to raw low-s r||s", async () => {
  const k = softwareKey("P-256");
  const msg = utf8.encode("der");
  const raw = await k.sign(msg);
  const der = p256.Signature.fromBytes(raw, "compact").toBytes("der");
  assert.deepEqual(derToRawP256(der), raw);
});

test("dcp_id is 56 characters and the inception proof verifies", async () => {
  const k = softwareKey("P-256");
  const { dcpId, proof } = await makeInception(k);
  assert.match(dcpId, /^dcp:[a-z2-7]{52}$/);
  assert.equal(verifyInception(proof), dcpId);
  const tampered = { ...proof, record: { ...proof.record, created_at: proof.record.created_at + 1 } };
  assert.equal(verifyInception(tampered), null);
});

test("key cards verify and refuse a swapped box key", async () => {
  const k = softwareKey("P-256");
  const box = makeBoxKey();
  const card = await makeKeyCard(k, box.publicKey, "dcp:abc");
  assert.equal(verifyKeyCard(card), true);
  assert.equal(verifyKeyCard({ ...card, box: b64url.encode(makeBoxKey().publicKey) }), false);
});

test("an envelope opens only for its recipient and proves its sender", async () => {
  const alice = softwareKey("P-256");
  const bob = softwareKey("Ed25519");
  const aliceBox = makeBoxKey();
  const bobBox = makeBoxKey();
  const aliceCard = await makeKeyCard(alice, aliceBox.publicKey);
  const bobCard = await makeKeyCard(bob, bobBox.publicKey);
  const env = await seal({ to: bobCard, from: aliceCard, signer: alice, kind: "renew-request", body: { claim_id: "x" } });
  assert.equal(env.to, bob.did);
  assert.ok(!JSON.stringify(env).includes("renew-request"), "kind is inside the ciphertext");
  const msg = open(env, { device: bob.did, boxSecretKey: bobBox.secretKey });
  assert.equal(msg.kind, "renew-request");
  assert.deepEqual(msg.body, { claim_id: "x" });
  assert.throws(() => open(env, { device: bob.did, boxSecretKey: aliceBox.secretKey }));
  assert.throws(() => open(env, { device: bob.did, boxSecretKey: bobBox.secretKey, now: env.exp + 1 }));
  assert.throws(() => open({ ...env, exp: env.exp + 60 }, { device: bob.did, boxSecretKey: bobBox.secretKey }), "exp is authenticated");
});

test("revocation lists: signature, growth rule, hits", async () => {
  const agent = softwareKey("P-256");
  const now = 1_800_000_000;
  const l1 = await buildList({ signer: agent, communityId: "c", seq: 1, entries: [{ kind: "claim", id: "aaa", until: now + 100 }], now });
  assert.equal(verifyListSignature(l1), true);
  assert.equal(verifyListSignature({ ...l1, seq: 2 }), false);
  const dropped = await buildList({ signer: agent, communityId: "c", seq: 2, entries: [], now });
  assert.equal(checkReplacement(l1, dropped, now), "revocation_not_superset");
  assert.equal(checkReplacement(l1, dropped, now + 101), null, "an expired entry may be pruned");
  assert.equal(checkReplacement(l1, l1, now), "revocation_seq_stale");
  assert.equal(listHits(l1, { claimIds: ["aaa"], keys: [] }), true);
  assert.equal(listHits(l1, { claimIds: ["bbb"], keys: [] }), false);
});

test("changing any one byte of a presentation makes it fail form or signature", async () => {
  const k = softwareKey("P-256");
  const header = await buildPresentation({ signer: k, aud: "https://a.example", method: "GET", path: "/x", claims: [] });
  const [v, body, sig] = header.split(".");
  const bodyBytes = b64url.decode(body);
  const sigBytes = b64url.decode(sig);
  let survived = 0;
  for (let i = 0; i < bodyBytes.length; i++) {
    const b = bodyBytes.slice();
    b[i] ^= 0x01;
    const h = `${v}.${b64url.encode(b)}.${sig}`;
    const parsed = parsePresentation(h);
    if (parsed.ok && verifySignature(parsed.obj.key, parsed.signedBytes, parsed.signature)) survived++;
  }
  for (let i = 0; i < sigBytes.length; i++) {
    const s = sigBytes.slice();
    s[i] ^= 0x01;
    const parsed = parsePresentation(`${v}.${body}.${b64url.encode(s)}`);
    if (parsed.ok && verifySignature(parsed.obj.key, parsed.signedBytes, parsed.signature)) survived++;
  }
  assert.equal(survived, 0);
});

test("base32 round-trips lower case", () => {
  const bytes = Uint8Array.from([0, 1, 2, 250, 251]);
  assert.deepEqual(b32.decode(b32.encode(bytes)), bytes);
  assert.equal(b32.encode(bytes), b32.encode(bytes).toLowerCase());
});
