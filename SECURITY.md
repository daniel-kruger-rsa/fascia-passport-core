# Security

This package decides whether a card, a chain, a presentation or an envelope is genuine. Please
report anything that could make it accept something it should refuse, or let a host read a
sealed envelope.

## Reporting

Report privately through GitHub: on this repository, open **Security**, then **Report a
vulnerability**. Only the maintainers see the report. Please do not open a public issue.

We acknowledge a report within 3 working days and tell you what we will do about it.

## Advisories

Each fix that concerns security is published as a GitHub security advisory on this repository. The
advisory names:

- the versions affected and the version that fixes it;
- whether a card or envelope made by an affected version needs to be made again.

**Three ways to be told,** so that nobody has to remember to look:

- **Poll the advisories.** `GET https://api.github.com/repos/daniel-kruger-rsa/fascia-passport-core/security-advisories`
  lists the published advisories as JSON. It needs no sign-in.
- **Watch the releases feed.** Every fix ships as a release:
  <https://github.com/daniel-kruger-rsa/fascia-passport-core/releases.atom>.
- **Hosts who use the package** are also told directly, through the channel they already use with
  Fascia, when the advisory is published.

`npm audit` and dependency bots do not see this package, because it installs from a git tag.

## Supported versions

- The latest release of the current version line receives security fixes.
- Once 1.0 exists, when a new major version is released, the previous one keeps receiving security fixes for
  **6 months** from that release's date. The advisory says the date it ends.
