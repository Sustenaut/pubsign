//! Signers: where a key is held, and how it signs a [`SignRequest`].

use std::fmt;

use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::{self as lc, KeyPair};

use crate::{Algorithm, Error, SignRequest, mldsa87};

/// A key that signs [`SignRequest`]s.
///
/// A signer checks that a request is for its own key, then signs. A signer
/// whose key is held elsewhere sends only the request's mu. The message is
/// passed too, for a signer whose library signs messages rather than mu,
/// which must first check that the message gives the request's mu.
/// Whatever a signer returns, [`attach`](crate::attach) verifies before it
/// is accepted.
///
/// ```
/// use pubsign::{LocalSigner, Signer};
///
/// let signer = LocalSigner::generate("test-key")?;
/// let request = pubsign::prepare(&signer, "msg-1", "release", b"hello")?;
/// let signature = signer.sign(&request, b"hello")?;
/// pubsign::attach(&request, b"hello", &signature)?;
/// # Ok::<(), pubsign::Error>(())
/// ```
pub trait Signer {
    /// The signer's name for its key, which requests carry as `key_ref`.
    fn key_ref(&self) -> &str;

    /// The key's algorithm.
    fn algorithm(&self) -> Algorithm;

    /// The key's public key.
    fn public_key(&self) -> &[u8];

    /// Signs `request`, whose message is `message`.
    ///
    /// # Errors
    ///
    /// The signers here fail only if the request is for another key
    /// ([`Error::KeyMismatch`]), its mu is not 64 bytes ([`Error::Length`]),
    /// `message` does not give the request's mu, for a signer that signs the
    /// message ([`Error::MuMismatch`]), or the key's holder fails or refuses
    /// ([`Error::Backend`]). Another implementation should fail with the
    /// same errors for the same reasons.
    fn sign(&self, request: &SignRequest, message: &[u8]) -> Result<Vec<u8>, Error>;
}

/// Fails unless `request` names `signer`'s key and public key.
fn for_this_key(signer: &dyn Signer, request: &SignRequest) -> Result<(), Error> {
    if request.key_ref == signer.key_ref()
        && request.public_key == signer.public_key()
        && request.algorithm == signer.algorithm()
    {
        Ok(())
    } else {
        Err(Error::KeyMismatch)
    }
}

/// An ML-DSA-87 key held in this process's memory.
///
/// **For tests and throwaway corpora only, never for a key that matters.**
/// Nothing protects the key: it lives in ordinary memory, it is gone when
/// the process ends unless its seed was kept, and whoever reads the seed
/// can sign as the key. A key that matters lives in a key-management
/// service, behind a [`Signer`] that sends it only mu.
///
/// Signing is hedged: each signature mixes fresh randomness into the
/// deterministic one, so signing a message twice gives two signatures.
///
/// ```
/// use pubsign::{LocalSigner, Signer};
///
/// let signer = LocalSigner::from_seed("test-key", &[7; 32])?;
/// let request = pubsign::prepare(&signer, "msg-1", "release", b"hello")?;
/// let first = signer.sign(&request, b"hello")?;
/// let second = signer.sign(&request, b"hello")?;
/// assert_ne!(first, second);
/// # Ok::<(), pubsign::Error>(())
/// ```
pub struct LocalSigner {
    key_ref: String,
    key_pair: lc::PqdsaKeyPair,
}

impl fmt::Debug for LocalSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSigner")
            .field("key_ref", &self.key_ref)
            .finish_non_exhaustive()
    }
}

impl LocalSigner {
    /// A new key, from the operating system's randomness.
    ///
    /// ```
    /// use pubsign::{LocalSigner, Signer};
    ///
    /// let signer = LocalSigner::generate("throwaway")?;
    /// assert_eq!(signer.public_key().len(), pubsign::mldsa87::PUBLIC_KEY_LEN);
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Backend`] when the cryptographic library cannot make a key.
    pub fn generate(key_ref: &str) -> Result<Self, Error> {
        let key_pair = lc::PqdsaKeyPair::generate(&lc::ML_DSA_87_SIGNING)
            .map_err(|_| Error::Backend("ML-DSA-87 key generation failed".to_owned()))?;
        Ok(LocalSigner {
            key_ref: key_ref.to_owned(),
            key_pair,
        })
    }

    /// The key ML-DSA-87's key generation derives from a 32-byte seed
    /// (FIPS 204, ML-DSA.KeyGen_internal).
    ///
    /// ```
    /// use pubsign::{LocalSigner, Signer};
    ///
    /// let a = LocalSigner::from_seed("a", &[1; 32])?;
    /// let b = LocalSigner::from_seed("b", &[1; 32])?;
    /// assert_eq!(a.public_key(), b.public_key());
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Length`] for a seed of another length than
    /// [`mldsa87::SEED_LEN`], and [`Error::Backend`] when the library
    /// refuses it.
    pub fn from_seed(key_ref: &str, seed: &[u8]) -> Result<Self, Error> {
        crate::registry::check_len("seed", mldsa87::SEED_LEN, seed)?;
        let key_pair = lc::PqdsaKeyPair::from_seed(&lc::ML_DSA_87_SIGNING, seed)
            .map_err(|e| Error::Backend(format!("the seed was refused: {e}")))?;
        Ok(LocalSigner {
            key_ref: key_ref.to_owned(),
            key_pair,
        })
    }

    /// The expanded private key, FIPS 204's `sk` encoding: for tests that
    /// compare key generation with published vectors.
    ///
    /// ```
    /// use pubsign::LocalSigner;
    ///
    /// let signer = LocalSigner::from_seed("test-key", &[1; 32])?;
    /// assert_eq!(signer.expanded_private_key()?.len(), 4896);
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Backend`] when the library cannot encode it.
    pub fn expanded_private_key(&self) -> Result<Vec<u8>, Error> {
        self.key_pair
            .private_key()
            .as_raw_bytes()
            .map(|raw| raw.as_ref().to_vec())
            .map_err(|_| Error::Backend("the private key could not be encoded".to_owned()))
    }
}

impl Signer for LocalSigner {
    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn algorithm(&self) -> Algorithm {
        Algorithm::MlDsa87
    }

    fn public_key(&self) -> &[u8] {
        self.key_pair.public_key().as_ref()
    }

    /// Signs `message`, after checking that it gives the request's mu:
    /// aws-lc-rs signs messages, not mu.
    fn sign(&self, request: &SignRequest, message: &[u8]) -> Result<Vec<u8>, Error> {
        for_this_key(self, request)?;
        let mu = mldsa87::external_mu(self.public_key(), message)?;
        if mu.as_slice() != request.mu.as_slice() {
            return Err(Error::MuMismatch);
        }
        let mut signature = vec![0; mldsa87::SIGNATURE_LEN];
        let len = self
            .key_pair
            .sign(message, &mut signature)
            .map_err(|_| Error::Backend("ML-DSA-87 signing failed".to_owned()))?;
        signature.truncate(len);
        Ok(signature)
    }
}

/// A key in Google Cloud KMS: the interface only.
///
/// The KMS signs a request's mu with an ML-DSA-87 key version, and never
/// sees the message. This module holds what does not need the network: the
/// key version's name, the asymmetricSign call as data
/// ([`AsymmetricSign`](gcpkms::AsymmetricSign)), and the [`Signer`] around
/// a key version. Whatever reaches KMS, a [`Transport`](gcpkms::Transport)
/// or a caller in another language, comes from elsewhere, so that every
/// outside call goes through one place that records it.
///
/// ```
/// use pubsign::gcpkms::{KeyVersion, KmsSigner, Transport};
/// use pubsign::{Error, LocalSigner, Signer};
///
/// /// A transport that answers with a signature of nothing useful.
/// struct Broken;
///
/// impl Transport for Broken {
///     fn sign_mu(&self, _key: &KeyVersion, _mu: &[u8]) -> Result<Vec<u8>, Error> {
///         Ok(vec![0; pubsign::mldsa87::SIGNATURE_LEN])
///     }
/// }
///
/// let name = "projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";
/// let public_key = LocalSigner::generate("stand-in")?.public_key().to_vec();
/// let signer = KmsSigner::new(KeyVersion::parse(name)?, public_key, Broken);
/// let request = pubsign::prepare(&signer, "msg-1", "release", b"hello")?;
/// let signature = signer.sign(&request, b"hello")?;
/// assert_eq!(pubsign::attach(&request, b"hello", &signature), Err(Error::BadSignature));
/// # Ok::<(), pubsign::Error>(())
/// ```
pub mod gcpkms {
    use std::fmt;

    use super::{Signer, for_this_key};
    use crate::{Algorithm, Error, SignRequest, mldsa87};

    pub use crate::kms::AsymmetricSign;

    /// A KMS key version's resource name:
    /// `projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/V`.
    ///
    /// ```
    /// use pubsign::gcpkms::KeyVersion;
    ///
    /// let name = "projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";
    /// assert_eq!(KeyVersion::parse(name)?.as_str(), name);
    /// assert!(KeyVersion::parse("projects/p/cryptoKeys/k").is_err());
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct KeyVersion(String);

    impl KeyVersion {
        const SHAPE: [&'static str; 5] = [
            "projects",
            "locations",
            "keyRings",
            "cryptoKeys",
            "cryptoKeyVersions",
        ];

        /// Reads a key version's resource name.
        ///
        /// ```
        /// use pubsign::gcpkms::KeyVersion;
        ///
        /// assert!(KeyVersion::parse("projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/2").is_ok());
        /// ```
        ///
        /// # Errors
        ///
        /// [`Error::Request`] when the name does not have the shape above,
        /// or a part of it is empty.
        pub fn parse(name: &str) -> Result<Self, Error> {
            let parts: Vec<&str> = name.split('/').collect();
            let shaped = parts.len() == 2 * Self::SHAPE.len()
                && parts
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .zip(Self::SHAPE)
                    .all(|([collection, id], word)| *collection == word && !id.is_empty());
            if shaped {
                Ok(KeyVersion(name.to_owned()))
            } else {
                Err(Error::Request(format!(
                    "{name:?} is not a KMS key version's resource name"
                )))
            }
        }

        /// The resource name.
        ///
        /// ```
        /// use pubsign::gcpkms::KeyVersion;
        ///
        /// let name = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/3";
        /// assert!(KeyVersion::parse(name)?.as_str().ends_with("/3"));
        /// # Ok::<(), pubsign::Error>(())
        /// ```
        #[must_use]
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }

    impl fmt::Display for KeyVersion {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.0)
        }
    }

    /// What reaches the KMS: asks it to sign mu with a key version.
    pub trait Transport {
        /// The KMS's signature of `mu` with `key`.
        ///
        /// # Errors
        ///
        /// [`Error::Backend`] when the KMS cannot be reached or refuses.
        fn sign_mu(&self, key: &KeyVersion, mu: &[u8]) -> Result<Vec<u8>, Error>;
    }

    /// A [`Signer`] whose key is a KMS key version. It sends the KMS a
    /// request's mu, never its message.
    #[derive(Debug)]
    pub struct KmsSigner<T> {
        key: KeyVersion,
        public_key: Vec<u8>,
        transport: T,
    }

    impl<T: Transport> KmsSigner<T> {
        /// A signer for `key`, whose public key is `public_key`, reached
        /// through `transport`. The public key is the one the KMS gave for
        /// the key version, kept by the caller.
        ///
        /// ```
        /// use pubsign::gcpkms::{KeyVersion, KmsSigner, Transport};
        /// use pubsign::{Error, Signer};
        ///
        /// struct Offline;
        /// impl Transport for Offline {
        ///     fn sign_mu(&self, _: &KeyVersion, _: &[u8]) -> Result<Vec<u8>, Error> {
        ///         Err(Error::Backend("offline".into()))
        ///     }
        /// }
        ///
        /// let key = KeyVersion::parse("projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1")?;
        /// let signer = KmsSigner::new(key, vec![0; 2592], Offline);
        /// assert_eq!(signer.key_ref(), "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1");
        /// # Ok::<(), pubsign::Error>(())
        /// ```
        pub fn new(key: KeyVersion, public_key: Vec<u8>, transport: T) -> Self {
            KmsSigner {
                key,
                public_key,
                transport,
            }
        }
    }

    impl<T: Transport> Signer for KmsSigner<T> {
        fn key_ref(&self) -> &str {
            self.key.as_str()
        }

        fn algorithm(&self) -> Algorithm {
            Algorithm::MlDsa87
        }

        fn public_key(&self) -> &[u8] {
            &self.public_key
        }

        fn sign(&self, request: &SignRequest, _message: &[u8]) -> Result<Vec<u8>, Error> {
            for_this_key(self, request)?;
            crate::registry::check_len("mu", mldsa87::MU_LEN, &request.mu)?;
            self.transport.sign_mu(&self.key, &request.mu)
        }
    }
}
