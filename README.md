# pubsign

Post-quantum signing for publet and the pub* packages: ML-DSA-87 with
external mu, SHA-384, and a prepare/attach contract for keys held
elsewhere.

### Documentation

[docs.rs/pubsign](https://docs.rs/pubsign): the overview, examples, how every
item is tested, and how each dependency is vouched for.

### Installing

<!-- pubrules:begin install -->

The program, from crates.io:

```sh
cargo install --locked pubsign
```

The library, in your own crate:

```sh
cargo add pubsign
```

<!-- pubrules:end install -->

### Example

A key held elsewhere signs a request's mu. The signature is accepted only
once it verifies against the public key and the message:

```rust
use pubsign::{LocalSigner, SignRequest, Signer};

// A throwaway key, for this example: a key that matters lives in a KMS.
let signer = LocalSigner::generate("test-key")?;

// The message's side: a request, as JSON, carries mu and not the message.
let request = pubsign::prepare(&signer, "msg-1", "release", b"hello")?;
let json = request.to_json();

// The key's side signs it...
let signature = signer.sign(&SignRequest::from_json(&json)?, b"hello")?;

// ...and the message's side accepts the signature only if it verifies.
let attached = pubsign::attach(&request, b"hello", &signature)?;
assert_eq!(attached.key_ref, "test-key");
# Ok::<(), pubsign::Error>(())
```

### What it decides

| | |
|---|---|
| Signing | `mldsa87`: ML-DSA-87 (FIPS 204), pure, hedged, and always the empty context string; a request carrying a context is refused |
| Hashing | `sha2-384`: SHA-384 (FIPS 180-4) |
| Legacy | `ed25519` and `sha2-256` verify what they made before and make nothing new; a legacy signature counts only when a current one attests it, never by date |
| Reserved | `slh-dsa`: the id is kept, nothing implements it |
| Signers | `LocalSigner`, for tests and throwaway corpora only. `gcpkms`, for a Google Cloud KMS key version: its asymmetricSign call as data, sent by the caller's own client |

The trust anchor, which keys a repository trusts, is not in the policy: it
belongs to the repository's own configuration.

### The `pubsign` command

`pubsign` runs the library's operations on hexadecimal and JSON: `keygen`,
`verify`, `mu`, `digest`, `prepare`, `local-sign`, `attach`, `kms-request`,
`kms-signature` and `policy`
(`pubsign --help`). The Gherkin suite in `tests/` drives it, so an
implementation in another language that provides the same command runs the
same scenarios, with `PUBSIGN_BIN_DIR` pointing at it.

### Test vectors

`testdata/` holds JSON vectors any implementation can read:
`tools/vectors/generate.py` writes them from NIST's ACVP server (ML-DSA-87
keyGen, sigGen and sigVer, SHA2-384, Ed25519 sigVer) at a pinned commit,
and from Python's `hashlib.shake_256` for external mu. `make vectors-check`
regenerates them and fails on any difference.

### Versioning

<!-- pubrules:begin versioning -->

pubrel works out each release's version from what changed since the last one. From 1.0, a change that breaks what users rely on raises the major version, an addition the minor version and a fix the patch version. Below 1.0 each moves one place: at `0.y.z`, a break raises `y`, and anything else raises `z`. CI compares the library's public API with its last release's.

What each release changed is in [`CHANGELOG.md`](https://github.com/Sustenaut/pubsign/blob/main/CHANGELOG.md).

<!-- pubrules:end versioning -->

### Minimum Rust version

<!-- pubrules:begin minimum -->

The oldest Rust version it builds on is `rust-version` in [`Cargo.toml`](https://github.com/Sustenaut/pubsign/blob/main/Cargo.toml). CI builds it on that version.

<!-- pubrules:end minimum -->

The minimum Rust version may rise in a release that bumps the minor version, and never in a patch release.

### Security

<!-- pubrules:begin security -->

Please report a vulnerability [privately](https://github.com/Sustenaut/pubsign/security/advisories/new), not in a public issue. [`SECURITY.md`](https://github.com/Sustenaut/pubsign/blob/main/SECURITY.md) says what is checked, and what it doesn't protect against.

<!-- pubrules:end security -->

[`SUPPLY-CHAIN.md`](SUPPLY-CHAIN.md) lists how each dependency is vouched for.

### Licence

<!-- pubrules:begin licence -->

Licensed under Apache-2.0: see [`LICENSE`](https://github.com/Sustenaut/pubsign/blob/main/LICENSE).

<!-- pubrules:end licence -->
