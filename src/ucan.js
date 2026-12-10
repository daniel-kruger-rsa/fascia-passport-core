// A minimal UCAN 1.0 delegation codec (ucan/dlg@1.0.0): the envelope, the varsig header and the
// signature, for Ed25519 and ES256 only. It is deliberately small so that it runs on Hermes with
// no WebCrypto. The tests check its bytes against iso-ucan in both directions, which is what
// stands behind the claim that these are UCAN delegations rather than a look-alike.
//
// Envelope: DAG-CBOR [ signature, { h: varsig, "ucan/dlg@1.0.0": payload } ]
// Signed bytes: DAG-CBOR { h, "ucan/dlg@1.0.0": payload }
import * as cbor from "@ipld/dag-cbor";
import { parseDidKey } from "./did.js";
import { b32, bytesEqual, sha256 } from "./encoding.js";
import { verifySignature } from "./signature.js";

export const DLG_TAG = "ucan/dlg@1.0.0";

// varsig: 0x34 sigil, version 1, algorithm preset, payload encoding DAG-CBOR (0x71).
const VARSIG = {
  Ed25519: Uint8Array.from([0x34, 0x01, 0xed, 0x01, 0xed, 0x01, 0x13, 0x71]),
  ES256: Uint8Array.from([0x34, 0x01, 0xec, 0x01, 0x80, 0x24, 0x12, 0x71]),
};
const ALG_FOR_CURVE = { Ed25519: "Ed25519", "P-256": "ES256" };

function algFromHeader(h) {
  for (const [alg, header] of Object.entries(VARSIG)) if (bytesEqual(h, header)) return alg;
  return null;
}

function clean(payload) {
  // DAG-CBOR has no undefined; optional fields are omitted, never sent as null.
  const out = {};
  for (const [k, v] of Object.entries(payload)) if (v !== undefined) out[k] = v;
  return out;
}

export function signedBytesOf(payload, alg) {
  return cbor.encode({ h: VARSIG[alg], [DLG_TAG]: clean(payload) });
}

export function claimIdOf(signedBytes) {
  return b32.encode(sha256(signedBytes));
}

// signer: { did, curve, sign(bytes) }. payload.iss must be signer.did.
export async function encodeDelegation(payload, signer) {
  if (payload.iss !== signer.did) throw new Error("payload.iss must be the signer's did");
  const alg = ALG_FOR_CURVE[signer.curve];
  if (!alg) throw new TypeError(`unsupported curve ${signer.curve}`);
  assertPayloadShape(payload);
  const signed = signedBytesOf(payload, alg);
  const signature = await signer.sign(signed);
  return cbor.encode([signature, { h: VARSIG[alg], [DLG_TAG]: clean(payload) }]);
}

// Decodes and checks structure, canonical form and the signature. Throws with a short reason.
// Returns { payload, alg, signature, signedBytes, claimId, bytes }.
export function decodeDelegation(bytes) {
  let value;
  try {
    value = cbor.decode(bytes);
  } catch {
    throw new Error("not DAG-CBOR");
  }
  if (!Array.isArray(value) || value.length !== 2) throw new Error("not a UCAN envelope");
  const [signature, sp] = value;
  if (!(signature instanceof Uint8Array)) throw new Error("signature is not bytes");
  if (!sp || typeof sp !== "object" || Array.isArray(sp)) throw new Error("no signature payload");
  const keys = Object.keys(sp);
  if (keys.length !== 2 || !keys.includes("h") || !keys.includes(DLG_TAG)) throw new Error("not a ucan/dlg@1.0.0 delegation");
  const alg = sp.h instanceof Uint8Array ? algFromHeader(sp.h) : null;
  if (!alg) throw new Error("unsupported varsig header");
  const payload = sp[DLG_TAG];
  assertPayloadShape(payload);
  // One delegation has one byte spelling. A re-encoded copy would have a different content id.
  if (!bytesEqual(cbor.encode(value), bytes)) throw new Error("not canonical DAG-CBOR");
  const issuer = parseDidKey(payload.iss);
  if (ALG_FOR_CURVE[issuer.curve] !== alg) throw new Error("signature type does not match the issuer's key");
  const signedBytes = cbor.encode(sp);
  if (!verifySignature(payload.iss, signedBytes, signature)) throw new Error("bad signature");
  return { payload, alg, signature, signedBytes, claimId: claimIdOf(signedBytes), bytes };
}

function assertPayloadShape(p) {
  if (!p || typeof p !== "object") throw new Error("payload is not a map");
  for (const f of ["iss", "aud", "cmd"]) if (typeof p[f] !== "string") throw new Error(`payload.${f} missing`);
  if (!("sub" in p) || (p.sub !== null && typeof p.sub !== "string")) throw new Error("payload.sub missing");
  if (!Array.isArray(p.pol)) throw new Error("payload.pol missing");
  if (!(p.nonce instanceof Uint8Array)) throw new Error("payload.nonce missing");
  if (!("exp" in p) || (p.exp !== null && !Number.isSafeInteger(p.exp))) throw new Error("payload.exp missing");
  if (p.nbf !== undefined && !Number.isSafeInteger(p.nbf)) throw new Error("payload.nbf is not an integer");
  if (!/^\/([a-z0-9_-]+(\/[a-z0-9_-]+)*)?$/.test(p.cmd)) throw new Error("payload.cmd is not a command");
}
