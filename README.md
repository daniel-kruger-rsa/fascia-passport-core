# @fascia/passport-core

The rules of the Fascia passport, as JavaScript. It makes and checks:

- membership cards and the other signed claims;
- the chains that link a claim back to its community;
- the presentation a phone sends to a service;
- revocation lists;
- selective disclosure: a credential signs each detail on its own, and the member chooses which
  details each presentation shows;
- the sealed envelope: a message from one phone to another that the host carrying it cannot read.

Phones and servers use the same code, so a card that one side makes is a card the other side
accepts. It holds no keys. Signing goes through a `signer` that you pass in: a phone's hardware key
(see [@fascia/key-expo](https://github.com/daniel-kruger-rsa/fascia-key)) or, on a server or in a
test, `softwareKey()`.

Licensed under [Apache-2.0](LICENSE).

## Install

The package installs from a git tag. Pin the **commit**, not the tag name: tags are never moved,
but a commit cannot be.

```sh
npm install --save-exact "github:daniel-kruger-rsa/fascia-passport-core#<commit from the table below>"
```

## Entry points

| Import | What it gives you |
| --- | --- |
| `@fascia/passport-core` | Everything |
| `@fascia/passport-core/envelope` | `seal`, `open`, `makeBoxKey`, `MAX_ENVELOPE_LIFE` only |

A host that only carries sealed messages imports the second. A bundler then leaves the claims,
chains and presentation code out.

## Size and dependencies

Bundled for a browser or React Native, minified, from `npm run measure`:

| Entry point | Minified | Gzipped |
| --- | --- | --- |
| `@fascia/passport-core` | 131 KB | 46 KB |
| `@fascia/passport-core/envelope` | 72 KB | 28 KB |

Five runtime dependencies, pinned to exact versions. With what they bring, there are seven
packages in all:

| Package | Version | Licence | For |
| --- | --- | --- | --- |
| `@noble/curves` | 2.4.0 | MIT | P-256 and Ed25519 signatures, ECDH |
| `@noble/hashes` | 2.4.0 | MIT | SHA-256, HKDF |
| `@noble/ciphers` | 2.4.0 | MIT | AES-256-GCM, for envelopes |
| `@scure/base` | 2.4.0 | MIT | base32 and base64url |
| `@ipld/dag-cbor` | 10.0.2 | Apache-2.0 OR MIT | the UCAN encoding of claims |
| `cborg` | 6.x, from `@ipld/dag-cbor` | Apache-2.0 | |
| `multiformats` | 14.x, from `@ipld/dag-cbor` | Apache-2.0 OR MIT | |

The last two follow `@ipld/dag-cbor`'s ranges. Your lockfile fixes them.

## Sealing and opening an envelope

```js
import { seal, open, makeBoxKey } from "@fascia/passport-core/envelope";

// to and from are key cards: { device, box, ... }, signed by the passport.
const envelope = await seal({ to: recipientCard, from: myCard, signer, kind: "fascia.notify", body });
// The host stores and forwards `envelope`. It sees who it is for and when it expires, nothing else.

const { kind, from, body } = open(envelope, { device: myCard.device, boxSecretKey });
```

`seal` refuses a recipient card that does not verify. `open` refuses an envelope that has expired,
was meant for another device, does not decrypt, or whose inner signature does not match the
sender's card. An envelope lives at most 14 days.

The cryptography: ECDH on P-256 with a fresh key for each envelope, HKDF-SHA-256, AES-256-GCM. The
sender's signature is inside the ciphertext.

## Signatures from a phone's hardware key

Phones sign ECDSA P-256 over SHA-256 and return DER. Fascia's wire format is raw `r||s`, 64 bytes,
with a low `s`. Convert with `derToRawP256` before a signature leaves the phone:

```js
const signer = {
  sign: async (bytes) => derToRawP256(b64url.decode(await FasciaKey.sign("device", b64url.encode(bytes), reason))),
};
```

A signature with a high `s` is refused.

## Releases

Each release is tested by `npm run check` before it is tagged. The check runs the tests, which
include:

- the JSON Schemas of the Identity contract;
- reading and writing UCAN delegations against an independent implementation (`iso-ucan`).

| Version | Commit | Tested on |
| --- | --- | --- |
| 0.4.0 | `667aed3bde72cf48727a27ad89e9d57976457532` | Node 24 on Windows. Not yet run on a phone. |
| 0.3.0 | `34345370cf023c427bc0d956e4f9c88a7fd6f4a9` | Node 24 on Windows. Not yet run on a phone. |
| 0.2.0 | `6fd02f461b00fc1c78fb4887b1b370a6031789fa` | Node 24 on Windows. Its code is the same as 0.1.0, which runs in the Fascia Community App on Android (Hermes). |

`package.json` allows Node 20 and later, but only Node 24 has been tested.

Before 1.0, a minor version may change what a function takes or returns. The changelog says what
changed.

## Security

See [SECURITY.md](SECURITY.md) for reporting, advisories and the versions that receive fixes.
