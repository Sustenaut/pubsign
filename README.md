# pubsign

Post-quantum signing for publet and the pub* packages: ML-DSA-87 with
external mu, SHA-384, and a prepare/attach contract for keys held
elsewhere.

Licensed under Apache-2.0.

### Documentation

[docs.rs/pubsign](https://docs.rs/pubsign): the overview, examples, how every
item is tested, and how each dependency is vouched for.

### Usage

```toml
[dependencies]
pubsign = "0.1"
```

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

### Minimum Rust version

Rust 1.88, tested in CI. The minimum may rise in a release that bumps the
minor version, and never in a patch release.

### Security

Report a vulnerability privately through the repository's Security tab.
[`SECURITY.md`](SECURITY.md) describes what is checked, and
[`SUPPLY-CHAIN.md`](SUPPLY-CHAIN.md) how each dependency is vouched for.
