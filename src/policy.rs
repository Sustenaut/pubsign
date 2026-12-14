//! Which algorithms sign, which are accepted, the hash, and when a legacy
//! signature counts.
//!
//! The trust anchor is not here: which keys a repository trusts is its own
//! configuration's. A policy says only what algorithms and hash it holds
//! signatures to.

use serde::{Deserialize, Serialize};

use crate::{Algorithm, Error, HashAlgorithm};

/// When a signature by a legacy algorithm counts.
///
/// There is one rule, and no other will be by date: a legacy signature
/// counts only while it is attested, that is, while a signature by a
/// current algorithm vouches for it. A date after which legacy signatures
/// stop counting, or before which they count, is refused, because a date
/// says nothing of whether the key was still safe when it signed.
///
/// ```
/// use pubsign::{LegacyRule, Policy};
///
/// assert_eq!(Policy::default().legacy, LegacyRule::Attested);
/// let dated = r#"{"sign": ["mldsa87"], "accept": ["mldsa87", "ed25519"], "hash": "sha2-384",
///                "legacy": {"until": "2030-01-01"}}"#;
/// assert!(Policy::from_json(dated).is_err());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum LegacyRule {
    /// A legacy signature counts only when a current one attests it.
    Attested,
}

/// A signing policy.
///
/// ```json
/// {"sign": ["mldsa87"], "accept": ["mldsa87", "ed25519"],
///  "hash": "sha2-384", "legacy": "attested"}
/// ```
///
/// ```
/// use pubsign::{Algorithm, Error, Policy};
///
/// let policy = Policy::from_json(
///     r#"{"sign": ["mldsa87"], "accept": ["mldsa87", "ed25519"], "hash": "sha2-384", "legacy": "attested"}"#,
/// )?;
/// assert!(policy.check(Algorithm::MlDsa87, false).is_ok());
/// assert!(policy.check(Algorithm::Ed25519, true).is_ok());
/// assert!(policy.check(Algorithm::Ed25519, false).is_err());
/// # Ok::<(), pubsign::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// The algorithms new signatures are made with.
    pub sign: Vec<Algorithm>,
    /// The algorithms whose signatures are accepted: every one in `sign`,
    /// and legacy ones under `legacy`.
    pub accept: Vec<Algorithm>,
    /// The hash that identifies what is signed.
    pub hash: HashAlgorithm,
    /// When a legacy signature counts.
    pub legacy: LegacyRule,
}

impl Default for Policy {
    /// ML-DSA-87 signs, ML-DSA-87 and attested Ed25519 are accepted, and
    /// SHA-384 hashes.
    fn default() -> Self {
        Policy {
            sign: vec![Algorithm::MlDsa87],
            accept: vec![Algorithm::MlDsa87, Algorithm::Ed25519],
            hash: HashAlgorithm::Sha2_384,
            legacy: LegacyRule::Attested,
        }
    }
}

impl Policy {
    /// Reads a policy from its JSON, and checks it.
    ///
    /// ```
    /// use pubsign::{Error, Policy};
    ///
    /// let refused = Policy::from_json(
    ///     r#"{"sign": ["ed25519"], "accept": ["ed25519"], "hash": "sha2-384", "legacy": "attested"}"#,
    /// );
    /// assert!(matches!(refused, Err(Error::Policy(_))));
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] when it cannot be read (an unknown field, such as
    /// a date, among the reasons) or [`Policy::validate`] refuses it.
    pub fn from_json(text: &str) -> Result<Self, Error> {
        let policy: Policy =
            serde_json::from_str(text).map_err(|e| Error::Policy(e.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Checks the policy: something signs, everything that signs may sign
    /// and is accepted, and the hash is current.
    ///
    /// ```
    /// use pubsign::{Algorithm, Policy};
    ///
    /// let mut policy = Policy::default();
    /// assert!(policy.validate().is_ok());
    /// policy.sign.push(Algorithm::SlhDsa);
    /// assert!(policy.validate().is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Policy`], saying what it refuses.
    pub fn validate(&self) -> Result<(), Error> {
        if self.sign.is_empty() {
            return Err(Error::Policy("sign names no algorithm".to_owned()));
        }
        for alg in &self.sign {
            alg.require_signing()
                .map_err(|e| Error::Policy(format!("sign: {e}")))?;
            if !self.accept.contains(alg) {
                return Err(Error::Policy(format!(
                    "{alg} signs, but accept does not name it"
                )));
            }
        }
        for alg in &self.accept {
            if *alg == Algorithm::SlhDsa {
                return Err(Error::Policy(format!(
                    "accept: {}",
                    Error::Reserved(alg.id())
                )));
            }
        }
        if self.hash.is_legacy() {
            return Err(Error::Policy(format!(
                "hash: {} is legacy, and identifies nothing new",
                self.hash
            )));
        }
        Ok(())
    }

    /// Whether a signature by `algorithm` counts under this policy;
    /// `attested` says whether a current signature attests it, which only a
    /// legacy algorithm needs.
    ///
    /// ```
    /// use pubsign::{Algorithm, Error, Policy};
    ///
    /// let policy = Policy::default();
    /// assert!(matches!(policy.check(Algorithm::Ed25519, false), Err(Error::NotAccepted(_))));
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::NotAccepted`] when the policy does not accept the
    /// algorithm, or it is legacy and not attested.
    pub fn check(&self, algorithm: Algorithm, attested: bool) -> Result<(), Error> {
        if !self.accept.contains(&algorithm) {
            return Err(Error::NotAccepted(format!(
                "the policy does not accept {algorithm}"
            )));
        }
        if algorithm.is_legacy() && !attested {
            return Err(Error::NotAccepted(format!(
                "{algorithm} is legacy, and counts only when a current signature attests it"
            )));
        }
        Ok(())
    }
}
