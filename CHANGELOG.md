# Changelog

## 0.4.0 (14 December 2026)

**A membership role, `sender`** (fascia-design decision 38): a card that lets its holder ask
Identity for a send grant, and nothing else.

- **Only the Community Agent names a sender**, as it names a steward: a sender card is the first
  link of its chain. A steward's appointment cannot issue one (`widens`).
- **It ranks with `member`.** A device or session link below a sender card may carry `member` or
  `sender`, never `steward`. A sender cannot appoint, admit or issue: an issuer link still needs
  `steward`.
- `checkChain` returns `role: "sender"` for such a card.

**Upgrade verifiers before anyone holds a sender card.** A 0.3.0 verifier refuses a sender card as
`widens` ("membership role"). Nothing else changes for code written against 0.3.0.

## 0.3.0 (10 December 2026)

**Selective disclosure**, decided 26 October 2026: a credential holds every detail its issuer vouches
for, and the member chooses which ones each presentation shows. The method is SD-JWT's.

- **`disclosure.js`, new:** `makeDisclosures`, `openDisclosures`, `digestOf`, `sdProblem`, `SD_ALG`
  and `MAX_SD`.
  - The issuer signs `sd`: sorted, salted SHA-256 digests, one per detail, at most 32.
  - The member keeps each detail's disclosure, `base64url(JSON [salt, name, value])`.
- **Credentials** may carry `sd` with `sd_alg: "sha-256"` beside, or instead of, plain `claims`.
  `checkChain` returns `sd` with the credential.
- **Presentations** take `disclosures` in `buildPresentation`.
  - The chosen disclosures travel as an optional fifth part, bound under the signature by
    `disclosures_sha256`. There are at most 64 (`MAX_DISCLOSURES`).
  - `parsePresentation` returns them.
  - Without disclosures, a presentation is the four-part form 0.2.0 makes.

**Upgrade verifiers before members send disclosures.** A 0.3.0 verifier reads four-part and
five-part presentations. A 0.2.0 verifier refuses a five-part one as `presentation_malformed`.
Nothing else changes for code written against 0.2.0.

## 0.2.0 (10 December 2026)

First public release, under Apache-2.0. Until now the package lived inside the private Fascia
Identity repository as 0.1.0.

- **New entry point** `@fascia/passport-core/envelope`, with sealing only.
- **Dependencies pinned** to exact versions.
- The code is otherwise the same as 0.1.0.
