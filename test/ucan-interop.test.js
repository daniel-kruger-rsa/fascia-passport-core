// Our UCAN codec against iso-ucan, an independent UCAN 1.0 implementation, in both directions
// and on both curves. If these pass, a Fascia claim is a UCAN delegation any conforming
// library reads, and a delegation any conforming library writes is one Fascia reads.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Delegation } from "iso-ucan/delegation";
import { Resolver } from "iso-signatures/verifiers/resolver.js";
import { verifier as ecdsaVerifier } from "iso-signatures/verifiers/ecdsa.js";
import { verifier as eddsaVerifier } from "iso-signatures/verifiers/eddsa.js";
import { ECDSASigner } from "iso-signatures/signers/ecdsa.js";
import { EdDSASigner } from "iso-signatures/signers/eddsa.js";
import { decodeDelegation, encodeDelegation } from "../src/ucan.js";
import { softwareKey } from "../src/signature.js";

const resolver = new Resolver({ ...ecdsaVerifier, ...eddsaVerifier }, { strict: true });
const now = Math.floor(Date.now() / 1000);

function payloadFor(iss, aud, sub) {
  return {
    iss,
    aud,
    sub,
    cmd: "/fascia/member",
    pol: [],
    nonce: Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
    nbf: now - 60,
    exp: now + 3600,
    meta: { fascia: { v: 1, type: "membership", community_id: "6f1c2a9e-4b7d-4e8a-9c21-7d4e5f6a8b90", dcp_id: "dcp:test", role: "member", ring: 2 } },
  };
}

for (const curve of ["P-256", "Ed25519"]) {
  test(`${curve}: iso-ucan reads a delegation we wrote`, async () => {
    const issuer = softwareKey(curve);
    const holder = softwareKey(curve);
    const bytes = await encodeDelegation(payloadFor(issuer.did, holder.did, issuer.did), issuer);
    const d = await Delegation.from({ bytes, verifierResolver: resolver, now });
    assert.equal(d.iss, issuer.did);
    assert.equal(d.aud, holder.did);
    assert.equal(d.cmd, "/fascia/member");
    assert.equal(d.meta.fascia.ring, 2);
  });
}

test("P-256: we read a delegation iso-ucan wrote", async () => {
  const signer = await ECDSASigner.generate("P-256");
  const holder = softwareKey("P-256");
  const d = await Delegation.create({
    iss: signer,
    aud: holder.did,
    sub: signer.did,
    cmd: "/fascia/member",
    pol: [],
    exp: now + 3600,
    meta: { fascia: { v: 1 } },
  });
  const ours = decodeDelegation(d.bytes);
  assert.equal(ours.alg, "ES256");
  assert.equal(ours.payload.iss, signer.did);
  assert.equal(ours.payload.aud, holder.did);
});

test("Ed25519: we read a delegation iso-ucan wrote", async () => {
  const signer = await EdDSASigner.generate();
  const holder = softwareKey("Ed25519");
  const d = await Delegation.create({
    iss: signer,
    aud: holder.did,
    sub: signer.did,
    cmd: "/fascia/member",
    pol: [],
    exp: now + 3600,
  });
  const ours = decodeDelegation(d.bytes);
  assert.equal(ours.alg, "Ed25519");
  assert.equal(ours.payload.iss, signer.did);
});

test("a flipped signature byte is refused by both", async () => {
  const issuer = softwareKey("P-256");
  const bytes = await encodeDelegation(payloadFor(issuer.did, issuer.did, issuer.did), issuer);
  const bad = bytes.slice();
  // The signature is the first element of the array: a few bytes of CBOR header, then 64 bytes.
  bad[10] ^= 0x01;
  assert.throws(() => decodeDelegation(bad));
  await assert.rejects(() => Delegation.from({ bytes: bad, verifierResolver: resolver, now }));
});
