# Security

## Reporting a vulnerability

Report it privately through GitHub:
**[report a vulnerability](https://github.com/Sustenaut/pubsign/security/advisories/new)**
(the repository's Security tab, "Report a vulnerability"). Please don't open
a public issue for it.

## Supported versions

Releases are cut only from `main`, with pubrel. A fix is released as the
next version. Earlier versions get no separate fixes.

## What is checked

On every pull request, pubrules' `rust-ci.yml` runs every check the Rust
crate standard requires: formatting, clippy, docs, doc coverage, packaging,
the tests on Linux, macOS, Windows, i686 and s390x, the Gherkin suite, the
test vectors, the minimum Rust version, fuzzing, `cargo deny` and
`cargo vet`. A release also needs a current quality audit in `audit/`.

**Fuzzing found** nothing yet.

**In the code:** `unsafe` is forbidden (`unsafe_code = "forbid"`). Release
builds keep integer overflow checks.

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
- **`LocalSigner`** keeps its key in ordinary memory. It is for tests and
  throwaway corpora, never for a key that matters.
