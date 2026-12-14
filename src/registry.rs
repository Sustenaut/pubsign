//! The algorithm and hash registry: every id this crate knows, and what
//! each may still do.

use std::fmt;

use aws_lc_rs::{digest, signature as lc};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::Error;
use crate::mldsa87;

/// A signature algorithm, by its registry id.
///
/// | Id | Status |
/// |---|---|
/// | `mldsa87` | signs and verifies: ML-DSA-87, FIPS 204, pure, hedged, empty context |
/// | `ed25519` | legacy: verifies old signatures, signs nothing |
/// | `slh-dsa` | reserved: no implementation |
///
/// ```
/// use pubsign::Algorithm;
///
/// let alg: Algorithm = "mldsa87".parse()?;
/// assert_eq!(alg, Algorithm::MlDsa87);
/// assert_eq!(alg.id(), "mldsa87");
/// # Ok::<(), pubsign::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// ML-DSA-87 (FIPS 204), pure, with the empty context string, hedged
    /// when signing.
    MlDsa87,
    /// Ed25519 (RFC 8032), verify-only legacy.
    Ed25519,
    /// SLH-DSA (FIPS 205): the id is reserved, and nothing implements it.
    SlhDsa,
}

impl Algorithm {
    /// Every algorithm in the registry, in registry order.
    pub const ALL: [Algorithm; 3] = [Algorithm::MlDsa87, Algorithm::Ed25519, Algorithm::SlhDsa];

    /// The algorithm's registry id, as JSON and the command line spell it.
    ///
    /// ```
    /// assert_eq!(pubsign::Algorithm::Ed25519.id(), "ed25519");
    /// ```
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Algorithm::MlDsa87 => "mldsa87",
            Algorithm::Ed25519 => "ed25519",
            Algorithm::SlhDsa => "slh-dsa",
        }
    }

    /// Whether the algorithm may sign something new. Only `mldsa87` may.
    ///
    /// ```
    /// use pubsign::Algorithm;
    ///
    /// assert!(Algorithm::MlDsa87.signs());
    /// assert!(!Algorithm::Ed25519.signs());
    /// ```
    #[must_use]
    pub fn signs(self) -> bool {
        matches!(self, Algorithm::MlDsa87)
    }

    /// Whether the algorithm is legacy: kept only to verify what it signed
    /// before.
    ///
    /// ```
    /// assert!(pubsign::Algorithm::Ed25519.is_legacy());
    /// ```
    #[must_use]
    pub fn is_legacy(self) -> bool {
        matches!(self, Algorithm::Ed25519)
    }

    /// Fails unless the algorithm may sign: legacy and reserved ones may not.
    ///
    /// ```
    /// use pubsign::{Algorithm, Error};
    ///
    /// assert!(Algorithm::MlDsa87.require_signing().is_ok());
    /// assert_eq!(Algorithm::Ed25519.require_signing(), Err(Error::VerifyOnly("ed25519")));
    /// assert_eq!(Algorithm::SlhDsa.require_signing(), Err(Error::Reserved("slh-dsa")));
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::VerifyOnly`] for a legacy algorithm, [`Error::Reserved`] for
    /// a reserved one.
    pub fn require_signing(self) -> Result<(), Error> {
        match self {
            Algorithm::MlDsa87 => Ok(()),
            Algorithm::Ed25519 => Err(Error::VerifyOnly(self.id())),
            Algorithm::SlhDsa => Err(Error::Reserved(self.id())),
        }
    }

    /// Verifies `signature` of `message` under `public_key`.
    ///
    /// ML-DSA-87 is verified pure, with the empty context string: a
    /// signature made under any other context does not verify. Ed25519 is
    /// verified strictly (RFC 8032, refusing small-order keys and
    /// non-canonical encodings).
    ///
    /// ```
    /// use pubsign::{Algorithm, LocalSigner, Signer};
    ///
    /// let signer = LocalSigner::generate("test-key")?;
    /// let attached = pubsign::sign(&signer, "msg-1", "example", b"hello")?;
    /// Algorithm::MlDsa87.verify(signer.public_key(), b"hello", &attached.signature)?;
    /// assert!(Algorithm::MlDsa87.verify(signer.public_key(), b"other", &attached.signature).is_err());
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Length`] for a key or signature of the wrong length,
    /// [`Error::BadSignature`] when it does not verify, and
    /// [`Error::Reserved`] for a reserved algorithm.
    pub fn verify(self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        match self {
            Algorithm::MlDsa87 => {
                mldsa87::check_public_key(public_key)?;
                check_len("signature", mldsa87::SIGNATURE_LEN, signature)?;
                lc::UnparsedPublicKey::new(&lc::ML_DSA_87, public_key)
                    .verify(message, signature)
                    .map_err(|_| Error::BadSignature)
            }
            Algorithm::Ed25519 => {
                let key: [u8; 32] = fixed("public key", public_key)?;
                let sig: [u8; 64] = fixed("signature", signature)?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(&key)
                    .map_err(|_| Error::BadSignature)?;
                key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&sig))
                    .map_err(|_| Error::BadSignature)
            }
            Algorithm::SlhDsa => Err(Error::Reserved(self.id())),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl std::str::FromStr for Algorithm {
    type Err = Error;

    fn from_str(id: &str) -> Result<Self, Error> {
        Algorithm::ALL
            .into_iter()
            .find(|a| a.id() == id)
            .ok_or_else(|| Error::UnknownId {
                kind: "algorithm",
                id: id.to_owned(),
            })
    }
}

/// A hash function, by its registry id.
///
/// | Id | Status |
/// |---|---|
/// | `sha2-384` | current: SHA-384, FIPS 180-4 |
/// | `sha2-256` | legacy: hashes only to check what it identified before |
///
/// ```
/// use pubsign::HashAlgorithm;
///
/// let hash: HashAlgorithm = "sha2-384".parse()?;
/// assert_eq!(hash.digest(b"abc")?.len(), 48);
/// assert!(HashAlgorithm::Sha2_256.is_legacy());
/// # Ok::<(), pubsign::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// SHA-384 (FIPS 180-4).
    Sha2_384,
    /// SHA-256 (FIPS 180-4), legacy.
    Sha2_256,
}

impl HashAlgorithm {
    /// Every hash in the registry, in registry order.
    pub const ALL: [HashAlgorithm; 2] = [HashAlgorithm::Sha2_384, HashAlgorithm::Sha2_256];

    /// The hash's registry id.
    ///
    /// ```
    /// assert_eq!(pubsign::HashAlgorithm::Sha2_384.id(), "sha2-384");
    /// ```
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            HashAlgorithm::Sha2_384 => "sha2-384",
            HashAlgorithm::Sha2_256 => "sha2-256",
        }
    }

    /// Whether the hash is legacy: kept only to check what it identified
    /// before, never to identify anything new.
    ///
    /// ```
    /// assert!(!pubsign::HashAlgorithm::Sha2_384.is_legacy());
    /// ```
    #[must_use]
    pub fn is_legacy(self) -> bool {
        matches!(self, HashAlgorithm::Sha2_256)
    }

    /// The digest of `data`.
    ///
    /// ```
    /// use pubsign::{HashAlgorithm, hex};
    ///
    /// let digest = HashAlgorithm::Sha2_384.digest(b"abc")?;
    /// assert!(hex::encode(&digest).starts_with("cb00753f45a35e8b"));
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// None today: the `Result` leaves room for a hash whose library can
    /// fail.
    pub fn digest(self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let algorithm = match self {
            HashAlgorithm::Sha2_384 => &digest::SHA384,
            HashAlgorithm::Sha2_256 => &digest::SHA256,
        };
        Ok(digest::digest(algorithm, data).as_ref().to_vec())
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl std::str::FromStr for HashAlgorithm {
    type Err = Error;

    fn from_str(id: &str) -> Result<Self, Error> {
        HashAlgorithm::ALL
            .into_iter()
            .find(|h| h.id() == id)
            .ok_or_else(|| Error::UnknownId {
                kind: "hash",
                id: id.to_owned(),
            })
    }
}

macro_rules! serde_by_id {
    ($t:ty) => {
        impl Serialize for $t {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.id())
            }
        }

        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                String::deserialize(d)?.parse().map_err(de::Error::custom)
            }
        }
    };
}

serde_by_id!(Algorithm);
serde_by_id!(HashAlgorithm);

pub(crate) fn check_len(what: &'static str, expected: usize, bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(Error::Length {
            what,
            expected,
            got: bytes.len(),
        })
    }
}

fn fixed<const N: usize>(what: &'static str, bytes: &[u8]) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::Length {
        what,
        expected: N,
        got: bytes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // covers: Algorithm::id
    #[test]
    fn ids_parse_back() {
        for alg in Algorithm::ALL {
            assert_eq!(alg.id().parse::<Algorithm>(), Ok(alg));
        }
        for hash in HashAlgorithm::ALL {
            assert_eq!(hash.id().parse::<HashAlgorithm>(), Ok(hash));
        }
    }

    // covers: Algorithm::verify
    #[test]
    fn reserved_verifies_nothing() {
        assert_eq!(
            Algorithm::SlhDsa.verify(&[], &[], &[]),
            Err(Error::Reserved("slh-dsa"))
        );
    }
}
