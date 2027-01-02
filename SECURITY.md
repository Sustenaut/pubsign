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

pubrules' `rust-ci.yml`, called by `.github/workflows/ci.yml`, runs every
check the Rust crate standard requires.

**On every pull request, in the merge queue, on every push to `main` and
every night (03:17 UTC):** formatting, clippy, docs, doc coverage, packaging,
the tests on Linux, macOS and Windows, the Gherkin suite, the test vectors,
`cargo deny`, `cargo vet` and OSV-Scanner.

**In the merge queue, on every push to `main` and every night:** the tests on
i686 and s390x, a build on the minimum Rust version, and fuzzing. These don't
run on a pull request before it enters the merge queue.

A push to `main` skips a check that already passed on the same files. Every
check also runs when the workflow is started by hand. A release also needs a current quality audit in `audit/`.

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
