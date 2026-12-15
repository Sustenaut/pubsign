---
package: pubsign
version: 0.1.1
standard: 45390b67d5e4cbf27491f4de7ea4a2ca013482e4ebc474978fd5a1d49c65e163
blocking: 0
date: 2026-12-15
auditor: pubrules audit prepare (pubrules 0.58.1), judged rules reviewed by Claude Code following rust-crate-quality
commit: ed8adcce669f150e6f2fb0cec86bfe3c4d9caa83
last-release: v0.1.0
---

# Quality audit: pubsign 0.1.1

Prepared by `pubrules audit prepare` at `ed8adcc`, against the Rust crate standard named above. pubsign is a library. 0.1.1 is the version to release (`pubrel next --package pubsign`), after `v0.1.0`.

Every rule a machine can decide was decided by `pubrules audit prepare`. The 18 rules that need judgement were then judged against the code at `ed8adcc`, by reading `src/`, `tests/`, `fuzz/`, `testdata/`, the README, SECURITY.md and TESTING.md. What they found is in the sections below. Nothing blocks the release. Five findings fall short of the standard, none of them blocking: two in the crate page's form, one in the wording of older `# Errors` sections, and two in the tests (no property tests, and two indirect coverage claims). Of the 0.1.0 audit's six shortfalls, all six are met in 0.1.1: the Examples and Related crates sections, the `# Errors` of `Signer::sign` and `attach`, the `ml-dsa` oracle, the `KeyVersion::parse` fuzz target, and SECURITY.md.

## Blocks a release

None.

## Falls short of the standard

1. **The Examples are not `## Example:` blocks** (section 1.4; `src/lib.rs:45-110`). The section has three examples, and they show failures as well as the happy path. A KMS answer whose signature does not match its CRC32C is refused. A signature attached to another message is `Error::MuMismatch`. A legacy Ed25519 signature on its own is `Error::NotAccepted`. Each example is led by a bold sentence, not by a `## Example: <what it does>` heading, so none of them appears in rustdoc's sidebar or can be linked to.
2. **Related crates gives no version checked** (section 1.6; `src/lib.rs:125-141`). It names `ml-dsa`, `aws-lc-rs`, `ed25519-dalek` and Google's Cloud KMS client libraries, and says why this crate takes another approach. It does not say which version each claim was checked against: `ml-dsa` 0.1.3, `aws-lc-rs` 1.20.0 and `ed25519-dalek` 3.0.0 in `Cargo.lock`. The `ml-dsa` claims rest on checks that run in `tests/oracle.rs`: it signs and verifies from mu, and it agrees with this crate. The `aws-lc-rs` claim, that it has no external mu, is the reason `LocalSigner::sign` computes mu itself (`src/signer.rs:184-185`). The claim about Google's clients is a design choice, not a check.
3. **Some older `# Errors` are not worded as promises** (section 2.3). The sections that #5 rewrote are worded as promises: `Signer::sign` (`src/signer.rs:40-47`), `attach`, and `AsymmetricSign::new` and `signature`. `LocalSigner::generate`, `from_seed` and `expanded_private_key` (`src/signer.rs:108-161`), and `gcpkms::KeyVersion::parse` (`src/signer.rs:271`), still read "`Error::X` when …". They are exact, but they are not promises.
4. **No property tests** (section 3.2; `Cargo.toml`). proptest is not a dev-dependency. The invariants are tested in other ways, at many sizes:
   - The oracle attaches mu-only signatures for messages of 0, 5 and 70 000 bytes, and compares mu at five sizes up to 70 000 (`tests/oracle.rs`).
   - The base64 round trip runs over all 256 byte values (`src/kms.rs`).
   - The request's JSON round trip is a fuzz property.

   A proptest over random messages and seeds would still widen the coverage of `prepare`/`attach`.
5. **Two `// covers:` claims in `src/kms.rs` are indirect** (section 3.4; `src/kms.rs:283`, `src/kms.rs:292`). `crc32c_is_castagnoli` claims `AsymmetricSign::body`, and `base64_is_rfc_4648` claims `AsymmetricSign::signature`. Each tests a private helper that the method uses (CRC32C with RFC 3720's check value, base64 with RFC 4648's vectors), not the method itself. Both methods are exercised directly in `tests/kms.rs`, whose claims are true. The other 23 claims were spot-checked and are true. Among them, `tests/oracle.rs` now claims `attach` and `sign`, which TESTING.md showed as untested in 0.1.0.

## Worth considering

6. **`AsymmetricSign::signature` gives `Error::Backend` for every answer that fails a check** (section 2.3; `src/kms.rs`, `signature`). Its `# Errors` is exact and worded as a promise. A caller cannot tell the cases apart without reading the message, though:
   - an unreadable answer;
   - an answer for another key version;
   - an answer where KMS did not verify the mu's CRC32C;
   - a signature that changed in transit.

   Only a wrong length has its own error, `Error::Length`. The cases call for different actions. A CRC32C mismatch may pass on another try. An answer for another key version means the caller is wired wrong. A variant of its own (for example `Error::Kms { reason }`), or a reason field on `Backend`, would let the engine retry only what a retry can fix. The design review of #5 raised this. `Error` is `#[non_exhaustive]`, so a new variant is a minor release.

## Sections met

- **Section 1.1, what the crate is for:** one sentence (`src/lib.rs:2-4`), then a runnable example of its central use (`sign`, then `verify`).
- **Section 1.2, Overview:** a table of the main items, each linked, now with `gcpkms::AsymmetricSign` (`src/lib.rs:16-30`). It gives the invariants they keep: pure ML-DSA-87, the empty context, refusing a request with a context, and hedged signing.
- **Section 1.3, map:** `src/lib.rs:36-43` links every section of the page (examples, why this crate, related crates, crate features, the minimum Rust version and versioning) and the four longer documents.
- **Section 1.5, Why this crate?:** concrete. A KMS signs mu without seeing the message. The message's side must compute mu as FIPS 204 does and verify what comes back, which a general library leaves to the caller.
- **Section 2.4, `# Panics`:** nothing in the library can panic, so no section is needed. `Cargo.toml` denies `unwrap_used`, `expect_used`, `panic` and `indexing_slicing`, and forbids `unsafe_code`. The new `kms` module indexes only with `get` or fixed indexes into fixed-size arrays. Its base64 decoding returns `None` on any bad input rather than panicking.
- **Section 2.5, domain sections:** none applies. Nothing traverses or proves, and no result depends on the platform. CRC32C and base64 are byte-wise, and the 32-bit and big-endian tests run in CI.
- **Section 2.7, word size:** no value read from outside is a size, index or length. KMS's `signatureCrc32c` is compared as the decimal string of a `u32`, and the signature's length is the length of bytes in this process's memory.
- **Section 3.1, independent vectors:** the sources are independent of the code under test:
  - NIST's ACVP server, at a pinned commit, for ML-DSA-87, SHA2-384 and Ed25519. Each case names its file.
  - Python's `hashlib.shake_256` (OpenSSL's Keccak) for mu.
  - RFC 3720 and RFC 4648 for the new CRC32C and base64.

  ACVP's 15 external-mu sigVer cases, stored but not run in 0.1.0, now run through the `ml-dsa` oracle, which agrees with NIST on each (`tests/oracle.rs`).
- **Section 3.3, oracle:** RustCrypto's `ml-dsa` 0.1.3 is a dev-dependency only (`Cargo.toml`) and is compared with this crate in `tests/oracle.rs`. The two derive the same key from each ACVP seed and compute the same mu. Each verifies what the other signs, and `attach` accepts signatures from a signer that sees only mu. `tests/kms.rs` uses it as a stand-in Cloud KMS.
- **Section 4.1, fuzz targets:** every entry point that reads outside input is reached by a fuzz target:
  - `KeyVersion::parse`: the new `key_version` target.
  - `AsymmetricSign::signature`: the new `kms_answer` target, which reads arbitrary answers.
  - `hex::decode`: `request_json`, whose `public_key` and `mu` fields are hexadecimal.
  - `Algorithm::verify`: `verify`.
  - `Policy`: `policy_json`.
- **Section 5.5, README:** 84 lines. It has a Documentation link that says what the docs cover, Usage, one example, the minimum Rust version and Security. Its decision table, now with the `gcpkms` asymmetricSign call, is for someone choosing the crate, and the command list adds `kms-request` and `kms-signature`. It differs from the crate docs' Overview, which lists the API.
- **Section 7.1, SECURITY.md:** private reporting through the Security tab. It lists what is checked, including OSV-Scanner, and says when, matching `.github/workflows/ci.yml`: every pull request, every push to `main`, nightly at 03:17 UTC, and by hand. It says what fuzzing has found ("nothing yet"). Its cryptography section now covers the KMS call and the oracle.
- **Section 10.1, writing:** plain and specific. The semicolons at `README.md:49`, `README.md:51` and `src/lib.rs:20-21` are inside table cells, where they separate a registry's entries. They form a list, not joined sentences. The 0.1.0 audit's joined sentences in prose were split in #5. Nothing planned is described as done: the crate says it writes the KMS call as data and that the caller's client sends it, which is what `AsymmetricSign` does.

- **§1, features:** the Crate features section names every feature Cargo.toml declares.
- **§1, MSRV:** the section states 1.88 and the policy.
- **§1, versioning:** Cargo's convention, and the API checked by cargo-semver-checks, as release.json sets.
- **§2, examples:** every example uses `?`, with the error plumbing hidden.
- **§2, error types:** every public error enum is `#[non_exhaustive]` or says why not.
- **§2, hidden setup:** no example hides a setup line.
- **§5, metadata:** description, licence, repository, documentation, keywords, categories, `include` and `rust-version` are set, with docs.rs metadata.
- **§5, include:** every pattern is anchored with `/`.
- **§5, publish-check:** pubrules.mk's `publish-check` builds in `target/publish-check`.
- **§5, docs.rs:** the packaged crate's docs build on nightly with docs.rs's flags, with no warnings.
- **Not applicable to a library:** §9.1, §9.2, §9.3, §9.4, §9.5, §9.6, §9.7, §9.8.

## Checks run

| Check | Result |
|---|---|
| public items read (pubrules) | 43 items, 30 functions, 0 hidden setup line(s) |
| `cargo doc -p pubsign --no-deps` | pass |
| `cargo clippy -p pubsign --all-targets` | pass |
| `cargo test --doc -p pubsign` | pass (46 doctests) |
| docs.rs build: packaged crate, `cargo +nightly doc --no-deps --all-features` with `--cfg docsrs -Z unstable-options --generate-link-to-definition -D warnings` | pass, no warnings |
| `cargo publish --dry-run --locked -p pubsign` | pass |
| `cargo +1.88 check --locked -p pubsign` (MSRV) | pass |
| `make doc-coverage-check` (whole repository) | pass |
| `make vectors-check` (whole repository) | pass |
| `make supply-chain-check` (whole repository) | pass |
| `make deny` (whole repository) | pass |
| `make vet` (whole repository) | pass |

## Checks not run

- **`make fuzz-smoke` and `make functional`:** CI runs them on the release pull request.
