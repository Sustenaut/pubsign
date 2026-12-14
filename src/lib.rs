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
| [`Policy`], [`LegacyRule`] | which algorithms sign and are accepted, the hash, and when a legacy signature counts |
| [`hex`] | the encoding of byte strings in the JSON |
| [`Error`] | why a call failed |

ML-DSA-87 is used pure, with the empty context string, always: nothing
here takes a context, and a request that carries one is refused. Signing
is hedged.

The rest of this page: [why this crate](#why-this-crate), [crate
features](#crate-features), [the minimum Rust version](#minimum-rust-version)
and [versioning](#versioning). Longer documents live in [`_documentation`]:
how every item is [tested](crate::_documentation::testing), how each
dependency is [vouched for](crate::_documentation::supply_chain), the
[security](crate::_documentation::security) policy, and the
[changelog](crate::_documentation::changelog).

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
