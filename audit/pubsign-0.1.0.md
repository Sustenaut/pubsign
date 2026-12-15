---
package: pubsign
version: 0.1.0
standard: 45390b67d5e4cbf27491f4de7ea4a2ca013482e4ebc474978fd5a1d49c65e163
blocking: 0
date: 2026-12-15
auditor: pubrules audit prepare (pubrules 0.58.1), judged rules reviewed by Claude Code following rust-crate-quality
commit: cc52c9d0f5f422a7e65d94cdcd8fa4c0381d06d3
last-release: none
---

# Quality audit: pubsign 0.1.0

Prepared by `pubrules audit prepare` at `cc52c9d`, against the Rust crate standard named above. pubsign is a library. 0.1.0 is the version to release (`pubrel next --package pubsign`), after no earlier release.

Every rule a machine can decide was decided by `pubrules audit prepare`. The 16 rules that need judgement were then judged against the code at `cc52c9d`, by reading `src/`, `tests/`, `fuzz/`, `testdata/`, the README, SECURITY.md and TESTING.md. What they found is in the sections below. Nothing blocks the release. Six findings fall short of the standard, and each is a gap in documentation or tests, not in what the code does.

## Blocks a release

None.

## Falls short of the standard

1. **No Examples section in the crate docs** (section 1.4; `src/lib.rs`). The page opens with one runnable example of `sign` (`src/lib.rs:6-14`), but has no Examples section showing the prepare/attach round trip with a signer elsewhere, a policy check, or a legacy Ed25519 verification. Each of those has an example only on its own item.
2. **No Related crates section in the crate docs** (section 1.6; `src/lib.rs`). The page names aws-lc-rs, under Crate features, but not the general ML-DSA crates a reader would weigh against this one: RustCrypto's `ml-dsa`, and aws-lc-rs used directly. The Why this crate? section (`src/lib.rs:43-54`) says what they leave to the caller, but does not name them.
3. **`Signer::sign`'s `# Errors` does not list every error its implementations return** (section 2.3; `src/signer.rs:38-44`). It names `Error::KeyMismatch` and `Error::Backend`. `LocalSigner::sign` also returns `Error::MuMismatch` when the message does not give the request's mu (`src/signer.rs:183-185`), and `KmsSigner::sign` returns `Error::Length` for a mu that is not 64 bytes (`src/signer.rs:370`). `attach`'s "and the errors of a request that fails its checks" (`src/request.rs:262-267`) points at the errors without naming them: `Error::Request` and `Error::Length`. No `# Errors` is worded as a promise ("fails only if"), which the standard asks for where the error list is part of the contract.
4. **No oracle** (section 3.3). No established crate's results are compared with this crate's in the tests. RustCrypto's `ml-dsa` (0.1.3 on crates.io) implements FIPS 204 and could verify every signature `LocalSigner` makes and compute mu independently. The design review of #1 already requires a μ-only signer from `ml-dsa`, as a dev-dependency, before PR 2 (the KMS transport) merges. That would meet this rule. Until then, mu is checked only against stored values from Python's hashlib (`testdata/mldsa87-mu.json`), and signatures only by aws-lc-rs itself.
5. **No fuzz target for `gcpkms::KeyVersion::parse`** (section 4.1; `src/signer.rs:267`). It reads a resource name from outside (configuration), and no target reaches it: `request_json` reads `key_ref` as a plain string. The other entry points that read outside input are reached. `hex::decode` is reached through `request_json`, whose `public_key` and `mu` fields are hexadecimal. `Algorithm::verify` and `mldsa87::external_mu` are reached through `verify`, and `Policy::from_json` and `Policy::validate` through `policy_json`. `attach` has no target of its own, but each of its steps is reached: the request's checks, mu and verification.
6. **SECURITY.md misstates when the checks run, and omits one** (section 7.1; `SECURITY.md:17-21`). It says the checks run "on every pull request". `.github/workflows/ci.yml` also runs them on pushes to `main`, nightly (cron `17 3 * * *`) and by hand. It does not mention OSV-Scanner, which `ci.yml` runs. The rest of section 7.1 is met: private reporting through the Security tab, the list of checks, "Fuzzing found nothing yet", and the cryptography section, which states plainly that the build is not the FIPS-validated module.

## Worth considering

7. **No property tests** (section 3.2; `Cargo.toml`). proptest is not a dev-dependency. The invariants that matter are tested in other ways. The hexadecimal round trip is tested over all 256 byte values (`src/hex.rs:86`). The request's JSON round trip is a fuzz property (`fuzz/fuzz_targets/request_json.rs`). A property test that a signature over a random message attaches, and fails to attach for any other message, would cover `prepare`/`attach` at random sizes.
8. **The ACVP external-mu sigVer cases are stored but not run** (section 3.1; `testdata/mldsa87-sigver.json`, `external_mu`). aws-lc-rs cannot verify from mu. Finding 4's `ml-dsa` oracle would let them run, as the design review requires for PR 2.
9. **TESTING.md shows no tests for `prepare`, `attach`, `sign`, `SignRequest` or `Policy`** (section 3.4; `TESTING.md`). Each has a doctest, and the Gherkin suite (`tests/features/prepare_attach.feature`, `context.feature`, `policy.feature`) drives them through the `pubsign` command. doc-coverage counts only `// covers:` comments in Rust, so a reader of TESTING.md sees these central items as untested beyond their examples. The 13 `// covers:` comments that do exist are true: each test exercises what it claims. `ids_parse_back` also checks `HashAlgorithm`'s ids, which it does not claim.
10. **Semicolons joining two ideas** (section 10.1). The README sentence at `README.md:23` joins two sentences: who signs, and when the signature is accepted. `src/mldsa87.rs:6`, `src/request.rs:23` and `src/signer.rs:13` do the same, each a sentence that would split cleanly. The table cells (`README.md:49-53`, `src/lib.rs:20-21`) use semicolons to separate the registry's entries, a list rather than joined sentences, and read well as they are. The writing is otherwise plain and specific. It uses no marketing words, and it describes the KMS signer as "the interface only" and its transport as still to come, so nothing planned is described as done.

## Sections met

- **Section 1.1, what the crate is for:** one sentence (`src/lib.rs:2-4`), then a runnable example of its central use (`sign`, then `verify`).
- **Section 1.2, Overview:** a table of the main items, each linked (`src/lib.rs:16-29`), and the invariants they keep: pure ML-DSA-87, the empty context, refusing a request with a context, hedged signing (`src/lib.rs:31-33`).
- **Section 1.3, map:** `src/lib.rs:35-41` links every section of the page and the four longer documents. There is no Examples or Related crates section to link (findings 1 and 2).
- **Section 1.5, Why this crate?:** concrete. A KMS signs mu without seeing the message. The message's side must compute mu as FIPS 204 does, and must verify what comes back before accepting it. A general library leaves both to the caller, and this crate pins the algorithm, context, hash and legacy rule.
- **Section 2.4, `# Panics`:** nothing in the library can panic, so no section is needed. `Cargo.toml` denies `unwrap_used`, `expect_used`, `panic` and `indexing_slicing`, and `unsafe_code` is forbidden. `hex::encode`'s `bytes.len() * 2` cannot overflow, as a slice is at most `isize::MAX` bytes.
- **Section 2.5, domain sections:** none applies. Nothing traverses or proves, and no result depends on the platform: the 32-bit and big-endian tests run in CI. Hedged signing, which gives a different signature each time, is documented on `LocalSigner` (`src/signer.rs:67-68`).
- **Section 2.7, word size:** no value read from outside is a size, index or length. The JSON carries byte strings, not lengths. The `usize` lengths in `Error::Length` and in `mldsa87`'s constants are lengths of slices in this process's memory.
- **Section 3.1, independent vectors:** independent of the code under test. ML-DSA-87 keyGen, sigGen and sigVer, SHA2-384 and Ed25519 sigVer come from NIST's ACVP server at a pinned commit, each case naming its file. Mu comes from Python's `hashlib.shake_256` (OpenSSL's Keccak), not the RustCrypto `sha3` the crate uses, over ACVP's public keys and messages. `make vectors-check` regenerates and compares them.
- **Section 5.5, README:** 83 lines, with a Documentation link that says what the docs cover, Usage, one example (prepare, sign, attach), the minimum Rust version and Security. Its other sections, the decision table, the `pubsign` command and the test vectors, are for someone choosing or porting the crate. They differ from the crate docs' Overview, which lists the API.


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
| public items read (pubrules) | 37 items, 25 functions, 0 hidden setup line(s) |
| `cargo doc -p pubsign --no-deps` | pass |
| `cargo clippy -p pubsign --all-targets` | pass |
| `cargo test --doc -p pubsign` | pass (37 doctests) |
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
