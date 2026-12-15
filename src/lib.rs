/*!
Post-quantum signing for publet and the pub* packages: ML-DSA-87 with
external mu, SHA-384, and a prepare/attach contract for keys held
elsewhere.

```
use pubsign::{Algorithm, LocalSigner, Signer};

// A throwaway key: tests only. A key that matters lives in a KMS.
let signer = LocalSigner::generate("test-key")?;
let attached = pubsign::sign(&signer, "msg-1", "release", b"hello")?;
Algorithm::MlDsa87.verify(signer.public_key(), b"hello", &attached.signature)?;
# Ok::<(), pubsign::Error>(())
```

# Overview

| Item | What it is |
|---|---|
| [`Algorithm`] | the signature registry: `mldsa87` signs; `ed25519` is legacy, verify-only; `slh-dsa` is reserved |
| [`HashAlgorithm`] | the hash registry: `sha2-384`; `sha2-256` is legacy |
| [`mldsa87::external_mu`] | the 64-byte mu a KMS signs instead of the message (FIPS 204 section 6.2) |
| [`prepare`], [`SignRequest`] | a message's request to a signer, as JSON |
| [`attach`], [`Attached`] | a signature, accepted only once it verifies against the key and the message |
| [`sign`] | prepare, sign and attach in one call |
| [`Signer`] | a key that signs requests: [`LocalSigner`] for tests, [`gcpkms`] for a KMS |
| [`gcpkms::AsymmetricSign`] | Cloud KMS's asymmetricSign call for a request's mu, as data: its body, and the signature in KMS's answer |
| [`Policy`], [`LegacyRule`] | which algorithms sign and are accepted, the hash, and when a legacy signature counts |
| [`hex`] | the encoding of byte strings in the JSON |
| [`Error`] | why a call failed |

ML-DSA-87 is used pure, with the empty context string, always: nothing
here takes a context, and a request that carries one is refused. Signing
is hedged.

The rest of this page: [examples](#examples), [why this
crate](#why-this-crate), [related crates](#related-crates), [crate
features](#crate-features), [the minimum Rust version](#minimum-rust-version)
and [versioning](#versioning). Longer documents live in [`_documentation`]:
how every item is [tested](crate::_documentation::testing), how each
dependency is [vouched for](crate::_documentation::supply_chain), the
[security](crate::_documentation::security) policy, and the
[changelog](crate::_documentation::changelog).

# Examples

**A key in Cloud KMS.** The message's side prepares a request and writes
KMS's asymmetricSign call for it. The caller's own client sends the call;
this crate reaches no network. KMS's answer gives the signature, which is
attached only once it verifies. Here a throwaway key stands in for the KMS
key's public half, and the answer is made up to show its shape:

```
use pubsign::gcpkms::AsymmetricSign;
use pubsign::{Error, LocalSigner};

let key_version = "projects/p/locations/europe-north1/keyRings/release-keys/cryptoKeys/k/cryptoKeyVersions/1";
let stand_in = LocalSigner::from_seed(key_version, &[1; 32])?;
let request = pubsign::prepare(&stand_in, "msg-1", "release", b"hello")?;

let call = AsymmetricSign::new(&request)?;
// POST call.body() to https://cloudkms.googleapis.com/ + call.path().
assert!(call.body().contains("externalMu"));

// An answer whose signature does not match its CRC32C is refused.
let answer = format!(
    r#"{{"name":"{key_version}","signature":"AAAA","signatureCrc32c":"1","verifiedDigestCrc32c":true}}"#
);
assert!(matches!(call.signature(&answer), Err(Error::Backend(_))));
# Ok::<(), pubsign::Error>(())
```

**A request across a process boundary.** A request travels as JSON, and
the signer's answer is checked against the message before it counts:

```
use pubsign::{Error, LocalSigner, SignRequest, Signer};

let signer = LocalSigner::generate("test-key")?;
let json = pubsign::prepare(&signer, "msg-1", "release", b"hello")?.to_json();

// The signer's side reads the request, and sees mu, not the message.
let request = SignRequest::from_json(&json)?;
let signature = signer.sign(&request, b"hello")?;

// The message's side attaches the answer to the message it meant.
assert_eq!(pubsign::attach(&request, b"hello!", &signature), Err(Error::MuMismatch));
pubsign::attach(&request, b"hello", &signature)?;
# Ok::<(), pubsign::Error>(())
```

**A policy, and a legacy signature.** Ed25519 still verifies what it
made before, and counts only when a current signature attests it:

```
use pubsign::{Algorithm, Error, Policy};

let policy = Policy::default();
assert!(policy.check(Algorithm::MlDsa87, false).is_ok());
assert!(matches!(policy.check(Algorithm::Ed25519, false), Err(Error::NotAccepted(_))));

// RFC 8032 section 7.1, test 1: the empty message.
let public_key = pubsign::hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")?;
let signature = pubsign::hex::decode(concat!(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
))?;
Algorithm::Ed25519.verify(&public_key, b"", &signature)?;
# Ok::<(), pubsign::Error>(())
```

# Why this crate?

A signing key that matters is held by a key-management service, which
signs ML-DSA's mu and never sees the message. The message's side must
then compute mu exactly as FIPS 204 does, and must not take back whatever
the service returns: [`attach`] accepts a signature only once it verifies
against the public key and the message. A general-purpose ML-DSA library
signs and verifies messages in one process and leaves both halves of that
contract to the caller. This crate holds them, once, for every pub*
package, and pins the choices a general library leaves open: one
algorithm, the empty context, one hash, and legacy signatures that count
only when attested.

# Related crates

- [`ml-dsa`](https://docs.rs/ml-dsa), a FIPS 204 implementation in Rust, from `RustCrypto`. It
  signs and verifies from mu as well as from the message, and its key and
  signature types are generic over the parameter sets. This crate's tests
  use it as their oracle. It leaves computing mu for a remote key, and
  checking what comes back, to the caller.
- [`aws-lc-rs`](https://docs.rs/aws-lc-rs), which this crate uses for
  ML-DSA-87 and SHA-384. Used directly, it signs and verifies messages in
  one process. Its context strings are behind its `unstable` feature, and
  it has no external mu.
- [`ed25519-dalek`](https://docs.rs/ed25519-dalek), which this crate uses
  to verify legacy Ed25519 signatures strictly.
- Google's Cloud KMS client libraries reach KMS themselves. This crate
  writes the asymmetricSign call as data instead, so that the caller's own
  client, which records its calls, sends it.

# Crate features

None. The cryptography is [aws-lc-rs](https://docs.rs/aws-lc-rs) with its
default features: AWS-LC's non-FIPS build, not the FIPS-validated module.

# Minimum Rust version

1.88, the `rust-version` in `Cargo.toml`. It may rise in a release that
bumps the second number of the version, never in one that bumps only the
third.

# Versioning

Cargo's convention: below 1.0, a breaking change bumps the second number
and anything else the third. Each change is recorded with pubrel as it
lands, and the public API is checked against the last release by
cargo-semver-checks. The enums are `#[non_exhaustive]`: a new algorithm,
hash or error is not a breaking change.
*/

mod error;
pub mod hex;
mod kms;
pub mod mldsa87;
mod policy;
mod registry;
mod request;
mod signer;

pub use error::Error;
pub use policy::{LegacyRule, Policy};
pub use registry::{Algorithm, HashAlgorithm};
pub use request::{Attached, FORMAT_VERSION, SignRequest, attach, prepare, sign};
pub use signer::{LocalSigner, Signer, gcpkms};

/// Longer documents: testing, the supply chain, security, and the changelog.
///
/// These modules hold no code. Each is a document, kept in the repository as
/// Markdown and rendered here so it is versioned with the crate.
#[allow(clippy::doc_markdown, rustdoc::broken_intra_doc_links)]
pub mod _documentation {
    /// How every public item is tested.
    #[doc = include_str!("../TESTING.md")]
    pub mod testing {}

    /// Every crate this one depends on, and how its code is vouched for.
    #[doc = include_str!("../SUPPLY-CHAIN.md")]
    pub mod supply_chain {}

    /// How to report a vulnerability, and what is checked before each release.
    #[doc = include_str!("../SECURITY.md")]
    pub mod security {}

    /// Every release, newest first, generated from the package publet.
    #[doc = include_str!("../CHANGELOG.md")]
    pub mod changelog {}
}

/// The README's examples, run as tests without being rendered twice.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
