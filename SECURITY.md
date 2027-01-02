# Security

## Reporting a vulnerability

<!-- pubrules:begin report -->

Report it privately through GitHub: [report a vulnerability](https://github.com/Sustenaut/pubsign/security/advisories/new) (the repository's Security tab, "Report a vulnerability"). Please don't open a public issue for it.

Say which version is affected, how to reproduce it, and what an attacker could do.

<!-- pubrules:end report -->

## Supported versions

<!-- pubrules:begin versions -->

Releases are cut only from `main`, with pubrel. A fix is released as the next version of `pubsign`. Earlier versions get no separate fixes.

<!-- pubrules:end versions -->

## What pubsign protects against

A key that matters is held elsewhere, and what comes back from it may be wrong or
altered. pubsign accepts a signature only once it verifies against the request's
public key and the message itself, which must be the message the request was
prepared for. Requests, policies and a KMS's answers are read as text that anyone
may have written: reading one gives a result or an error, never a panic.

It doesn't decide whom to trust:

- It verifies against the public key in the request. Whether that key may sign is
  for the caller to check.
- The signature covers the message alone. A request's `message_id`, `purpose` and
  `key_ref` are not signed, so a caller that relies on one puts it in the message.
- `Algorithm::verify` asks no policy: a valid Ed25519 signature passes it. Whether
  it counts is for the caller to ask `Policy::check`.
- A policy counts a legacy signature only when a current one attests it, and takes
  the caller's word for whether one does.

It doesn't protect a key that `LocalSigner` holds, as described below.

## What is checked in pubsign itself

<!-- pubrules:begin checks -->

| CI checks | Pull request | Merge queue | Push to `main` | Nightly |
|---|---|---|---|---|
| Formatting | yes | yes | yes | yes |
| Clippy's lints | yes | yes | yes | yes |
| The documentation builds without a warning | yes | yes | yes | yes |
| Every public function has an example, and every `covers:` comment names a real item | yes | yes | yes | yes |
| Each crate builds as it would be published | yes | yes | yes | yes |
| The Rust tests, on Linux, macOS and Windows | yes | yes | yes | yes |
| The Gherkin suite, against the built programs | yes | yes | yes | yes |
| The test vectors are what their sources give | yes | yes | yes | yes |
| Each crate's SUPPLY-CHAIN.md is current | yes | yes | yes | yes |
| A build on the oldest Rust version the crates support | no | yes | yes | yes |
| Fuzzing, after a replay of every input that once found a bug | no | yes | yes | yes |
| The Rust tests, emulated, on `i686-unknown-linux-gnu` and `s390x-unknown-linux-gnu` | no | yes | yes | yes |
| `cargo deny`: the advisories, licences and sources of the dependencies | yes | yes | yes | yes |
| `cargo vet`: every dependency has an audit or a recorded exemption | yes | yes | yes | yes |
| OSV-Scanner: known vulnerabilities in the locked dependencies | yes | yes | yes | yes |
| GitHub's review of the dependencies a change adds | yes | no | no | no |
| The Rust tests on the latest stable and beta Rust | no | no | no | yes |
| SonarQube Cloud's scan, which on `main` only reports | yes | no | yes | yes |

CI may skip a check that already passed on the same files, except in the nightly run. The merge queue always runs the checks that a pull request doesn't. CI may also skip checks for a change to only `audit/`, `docs/`, the changelog, change notes and a release's records and version lines, where no code names what changed. A person can also start the nightly run by hand.

`ci.yml` has these jobs too:

- `release`, on a pull request, runs `pubrel check`, which holds that a change to the code records what it changes, that a release is signed and has the version its changes require and that a library's public API is compared with its last release. On a push to `main` it tags the version that was released, which it has the right to do.

The other workflows:

- `integrations.yml` runs on a pull request, in the merge queue and on a push to `main`.

<!-- pubrules:end checks -->

**Lints:** clippy's `all` and `pedantic` groups, `unwrap_used`, `expect_used`,
`panic` and `indexing_slicing`, with warnings as errors.

**What is fuzzed:** the readers of a request, a policy, a KMS key's name and a
KMS's answer, and the verification of a signature. Fuzzing has found nothing yet.

**Who vouches for a dependency:** an audit imported from Mozilla, Google, the
Bytecode Alliance, Zcash, ISRG or Embark Studios, a publisher those organisations
trust, or an exemption that records the evidence that does exist
(`supply-chain/`). It also imports the audits of pubunit, this project's own. This
project itself decided to trust the publisher of aws-lc-rs and aws-lc-sys
(justsmth) on 2026-12-14, rather than review AWS-LC's C and assembly. curve25519-dalek 5.1.0 is covered by an exemption for 5.0.0 and this
project's own audit of what changed since. An AI assistant read that change for
the maintainer, and it is not a cryptographer's review.
[`SUPPLY-CHAIN.md`](SUPPLY-CHAIN.md) lists every crate pubsign builds.

## The cryptography

- **ML-DSA-87 and SHA-384** come from [aws-lc-rs](https://github.com/aws/aws-lc-rs)
  with its default features: AWS-LC's non-FIPS build. NIST's certificate
  #5595 (AWS-LC 4, FIPS 140-3) lists ML-DSA KeyGen, SigGen and SigVer,
  SHA2-384 and SHAKE-256 as approved, but it validates the module that
  aws-lc-rs's `fips` feature links, not this build.
- **SHAKE256**, for external mu, comes from RustCrypto's `sha3`: aws-lc-rs
  does not expose SHAKE. A wrong mu cannot be accepted: `attach` verifies
  every signature against the message itself.
- **Ed25519** is verified, never made, with `ed25519-dalek`'s strict
  verification.
- **The context string** is always empty: the build does not enable
  aws-lc-rs's `unstable` feature, the only one that signs or verifies with
  a context, and a request that carries one is refused.
- **The Cloud KMS call** is written and read here, and sent by the caller's
  own client: this crate reaches no network and holds no credentials. Mu
  goes to KMS with its CRC32C, which KMS checks, and the signature comes
  back with its own, checked here. The CRC32C and base64 code is this
  crate's, tested against RFC 3720's check values and RFC 4648's vectors.
  KMS's signature counts only once `attach` verifies it.
- **The oracle:** RustCrypto's `ml-dsa`, a dev-dependency only, checks
  this crate's keys, mu and signatures, and runs NIST's external-mu sigVer
  cases. It is not in what a user of this crate builds.
- **`LocalSigner`** keeps its key in ordinary memory. It is for tests and
  throwaway corpora, never for a key that matters.

## How a release is made

<!-- pubrules:begin releases -->

`pubrel prepare` makes a release's signed record and a pull request that carries it. The release is tagged once that is merged into `main`.

The release's record is signed with a key release.json lists for `schryer`.
Before the release is cut, these checks must pass, and the signed record holds their results:

- advisories, licences, bans and sources
- supply-chain audits
- supply-chain report current
- quality audit current

What each release's record holds is in [CHANGELOG.md](https://github.com/Sustenaut/pubsign/blob/main/CHANGELOG.md).

<!-- pubrules:end releases -->

## In the code

<!-- pubrules:begin code -->

`unsafe` code is forbidden in the crate's own code (`unsafe_code = "forbid"`). Its dependencies may have some. Programs built in this repository keep integer overflow checks in a release build. A program that uses a crate from here as a library sets that itself. The fuzz targets are `key_version`, `kms_answer`, `policy_json`, `request_json` and `verify`.

<!-- pubrules:end code -->
