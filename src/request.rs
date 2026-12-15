//! The prepare/attach contract: what goes to a signer, and the checks a
//! signature passes before it is accepted.
//!
//! [`prepare`] turns a message into a [`SignRequest`]: the message's id,
//! the purpose, the key, its public key and the message's external mu. The
//! request is plain JSON, so it can travel to a key held anywhere, which
//! signs mu and never sees the message. [`attach`] takes the signature that
//! comes back and accepts it only when it verifies against the public key
//! and the message itself, which must also be the message the request was
//! prepared for.

use serde::{Deserialize, Serialize};

use crate::hex::serde_bytes;
use crate::{Algorithm, Error, mldsa87};

/// The version of the request and attached-signature JSON this crate
/// writes and reads.
pub const FORMAT_VERSION: u32 = 1;

/// A request to sign one message, as it travels to a signer.
///
/// Its JSON has exactly these fields. Any other, a context string among
/// them, is refused:
///
/// ```json
/// {"version": 1, "message_id": "…", "purpose": "…", "key_ref": "…",
///  "algorithm": "mldsa87", "public_key": "<hex>", "mu": "<hex>"}
/// ```
///
/// ```
/// use pubsign::{LocalSigner, SignRequest, Signer};
///
/// let signer = LocalSigner::generate("test-key")?;
/// let request = pubsign::prepare(&signer, "msg-1", "release", b"hello")?;
/// let json = request.to_json();
/// assert_eq!(SignRequest::from_json(&json)?, request);
/// # Ok::<(), pubsign::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "WireRequest")]
pub struct SignRequest {
    /// [`FORMAT_VERSION`].
    pub version: u32,
    /// The caller's id for the message, such as its content identifier.
    pub message_id: String,
    /// What the signature is for, as the key's owner audits it.
    pub purpose: String,
    /// The signer's name for the key.
    pub key_ref: String,
    /// The signature algorithm: `mldsa87`.
    pub algorithm: Algorithm,
    /// The key's public key.
    #[serde(with = "serde_bytes")]
    pub public_key: Vec<u8>,
    /// The message's external mu under `public_key`.
    #[serde(with = "serde_bytes")]
    pub mu: Vec<u8>,
}

/// The request's JSON as read, before it is checked: one field more than
/// a request has, so that a context string is refused by name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    version: u32,
    message_id: String,
    purpose: String,
    key_ref: String,
    algorithm: Algorithm,
    #[serde(with = "serde_bytes")]
    public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    mu: Vec<u8>,
    #[serde(default)]
    context: Option<serde_json::Value>,
}

impl TryFrom<WireRequest> for SignRequest {
    type Error = Error;

    fn try_from(w: WireRequest) -> Result<Self, Error> {
        if w.context.is_some() {
            return Err(Error::Context);
        }
        let request = SignRequest {
            version: w.version,
            message_id: w.message_id,
            purpose: w.purpose,
            key_ref: w.key_ref,
            algorithm: w.algorithm,
            public_key: w.public_key,
            mu: w.mu,
        };
        request.check()?;
        Ok(request)
    }
}

impl SignRequest {
    /// Reads a request from its JSON, and checks it.
    ///
    /// ```
    /// use pubsign::{Error, LocalSigner, SignRequest};
    ///
    /// let signer = LocalSigner::generate("test-key")?;
    /// let request = pubsign::prepare(&signer, "msg-1", "release", b"hello")?;
    /// assert_eq!(SignRequest::from_json(&request.to_json())?, request);
    ///
    /// // A context string is refused, empty or not.
    /// let with_context = request.to_json().replacen('{', r#"{"context":"6162","#, 1);
    /// assert_eq!(SignRequest::from_json(&with_context), Err(Error::Context));
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Context`] when it carries a context string,
    /// [`Error::Request`] when it is not a complete request of this
    /// version, or names an algorithm that does not sign, and
    /// [`Error::Length`] for a public key or mu of the wrong length.
    pub fn from_json(text: &str) -> Result<Self, Error> {
        serde_json::from_str(text).map_err(|e| {
            if e.to_string().contains(&Error::Context.to_string()) {
                Error::Context
            } else {
                Error::Request(e.to_string())
            }
        })
    }

    /// The request as JSON, one line.
    ///
    /// ```
    /// use pubsign::LocalSigner;
    ///
    /// let signer = LocalSigner::generate("test-key")?;
    /// let json = pubsign::prepare(&signer, "msg-1", "release", b"hello")?.to_json();
    /// assert!(json.starts_with(r#"{"version":1,"message_id":"msg-1""#));
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    #[must_use]
    pub fn to_json(&self) -> String {
        // Serializing strings, an id and byte strings as hex cannot fail.
        serde_json::to_string(self).unwrap_or_default()
    }

    fn check(&self) -> Result<(), Error> {
        if self.version != FORMAT_VERSION {
            return Err(Error::Request(format!(
                "version {}, where this pubsign reads {FORMAT_VERSION}",
                self.version
            )));
        }
        for (field, value) in [
            ("message_id", &self.message_id),
            ("purpose", &self.purpose),
            ("key_ref", &self.key_ref),
        ] {
            if value.is_empty() {
                return Err(Error::Request(format!("{field} is empty")));
            }
        }
        self.algorithm
            .require_signing()
            .map_err(|e| Error::Request(e.to_string()))?;
        mldsa87::check_public_key(&self.public_key)?;
        crate::registry::check_len("mu", mldsa87::MU_LEN, &self.mu)
    }
}

/// A signature, accepted by [`attach`]: what it signs, by whom, and the
/// signature itself.
///
/// ```
/// use pubsign::{Algorithm, LocalSigner};
///
/// let signer = LocalSigner::generate("test-key")?;
/// let attached = pubsign::sign(&signer, "msg-1", "release", b"hello")?;
/// assert_eq!(attached.algorithm, Algorithm::MlDsa87);
/// assert_eq!(attached.key_ref, "test-key");
/// # Ok::<(), pubsign::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attached {
    /// [`FORMAT_VERSION`].
    pub version: u32,
    /// The message's id, from the request.
    pub message_id: String,
    /// The purpose, from the request.
    pub purpose: String,
    /// The key's name, from the request.
    pub key_ref: String,
    /// The signature algorithm.
    pub algorithm: Algorithm,
    /// The public key the signature verifies under.
    #[serde(with = "serde_bytes")]
    pub public_key: Vec<u8>,
    /// The signature.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// Prepares a request to sign `message` with `signer`'s key.
///
/// ```
/// use pubsign::{LocalSigner, Signer, mldsa87};
///
/// let signer = LocalSigner::generate("test-key")?;
/// let request = pubsign::prepare(&signer, "msg-1", "release", b"hello")?;
/// assert_eq!(request.mu, mldsa87::external_mu(signer.public_key(), b"hello")?);
/// # Ok::<(), pubsign::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Request`] when `message_id` or `purpose` is empty, or the
/// signer's algorithm does not sign, and [`Error::Length`] when its public
/// key is not an ML-DSA-87 key.
pub fn prepare(
    signer: &dyn crate::Signer,
    message_id: &str,
    purpose: &str,
    message: &[u8],
) -> Result<SignRequest, Error> {
    let public_key = signer.public_key().to_vec();
    let mu = mldsa87::external_mu(&public_key, message)?.to_vec();
    let request = SignRequest {
        version: FORMAT_VERSION,
        message_id: message_id.to_owned(),
        purpose: purpose.to_owned(),
        key_ref: signer.key_ref().to_owned(),
        algorithm: signer.algorithm(),
        public_key,
        mu,
    };
    request.check()?;
    Ok(request)
}

/// Accepts `signature` for `request`, after checking that `message` is
/// the message the request was prepared for and that the signature
/// verifies against the request's public key and `message`.
///
/// ```
/// use pubsign::{Error, LocalSigner, Signer};
///
/// let signer = LocalSigner::generate("test-key")?;
/// let request = pubsign::prepare(&signer, "msg-1", "release", b"hello")?;
/// let signature = signer.sign(&request, b"hello")?;
/// let attached = pubsign::attach(&request, b"hello", &signature)?;
/// assert_eq!(attached.signature, signature);
///
/// let mut wrong = signature.clone();
/// wrong[0] ^= 1;
/// assert_eq!(pubsign::attach(&request, b"hello", &wrong), Err(Error::BadSignature));
/// assert_eq!(pubsign::attach(&request, b"hello!", &signature), Err(Error::MuMismatch));
/// # Ok::<(), pubsign::Error>(())
/// ```
///
/// # Errors
///
/// Fails only if the request fails its checks ([`Error::Request`] for an
/// empty `message_id`, `purpose` or `key_ref`, another version, or an
/// algorithm that does not sign; [`Error::Length`] for a public key or mu
/// of the wrong length), `message` is not the one the request was prepared for
/// ([`Error::MuMismatch`]), or the signature does not verify against the
/// request's public key and `message` ([`Error::Length`] for a signature of
/// the wrong length, [`Error::BadSignature`] otherwise).
pub fn attach(request: &SignRequest, message: &[u8], signature: &[u8]) -> Result<Attached, Error> {
    request.check()?;
    let mu = mldsa87::external_mu(&request.public_key, message)?;
    if mu.as_slice() != request.mu.as_slice() {
        return Err(Error::MuMismatch);
    }
    request
        .algorithm
        .verify(&request.public_key, message, signature)?;
    Ok(Attached {
        version: FORMAT_VERSION,
        message_id: request.message_id.clone(),
        purpose: request.purpose.clone(),
        key_ref: request.key_ref.clone(),
        algorithm: request.algorithm,
        public_key: request.public_key.clone(),
        signature: signature.to_vec(),
    })
}

/// Prepares, signs with `signer` and attaches, in one call: for a signer
/// in this process. A signer elsewhere gets the [`prepare`]d request, and
/// its answer goes to [`attach`].
///
/// ```
/// use pubsign::{Algorithm, LocalSigner, Signer};
///
/// let signer = LocalSigner::generate("test-key")?;
/// let attached = pubsign::sign(&signer, "msg-1", "release", b"hello")?;
/// Algorithm::MlDsa87.verify(signer.public_key(), b"hello", &attached.signature)?;
/// # Ok::<(), pubsign::Error>(())
/// ```
///
/// # Errors
///
/// Those of [`prepare`], the signer's, and [`attach`]'s.
pub fn sign(
    signer: &dyn crate::Signer,
    message_id: &str,
    purpose: &str,
    message: &[u8],
) -> Result<Attached, Error> {
    let request = prepare(signer, message_id, purpose, message)?;
    let signature = signer.sign(&request, message)?;
    attach(&request, message, &signature)
}
