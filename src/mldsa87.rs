//! ML-DSA-87's sizes, and external mu (FIPS 204 section 6.2).
//!
//! A key held elsewhere, such as in a cloud KMS, signs mu rather than the
//! message: the 64-byte "message representative" that ML-DSA.Sign would
//! compute from the public key and the message itself. Computing it here
//! keeps the message on this side. The signature is the same pure ML-DSA
//! signature, and verifies against the message as any other does.

use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

use crate::Error;
use crate::registry::check_len;

/// The length of an ML-DSA-87 public key, in bytes.
pub const PUBLIC_KEY_LEN: usize = 2592;
/// The length of an ML-DSA-87 signature, in bytes.
pub const SIGNATURE_LEN: usize = 4627;
/// The length of the seed ML-DSA-87's key generation starts from, in bytes.
pub const SEED_LEN: usize = 32;
/// The length of mu, and of tr, in bytes.
pub const MU_LEN: usize = 64;

/// External mu for `message` under `public_key`, with the empty context
/// string: `tr = SHAKE256(pk, 64)`, then `mu = SHAKE256(tr || M', 64)`
/// where `M' = 0x00 || 0x00 || M` (pure ML-DSA, then the context's length,
/// zero, and no context bytes).
///
/// ```
/// use pubsign::{LocalSigner, Signer, mldsa87};
///
/// let signer = LocalSigner::generate("test-key")?;
/// let mu = mldsa87::external_mu(signer.public_key(), b"hello")?;
/// assert_eq!(mu.len(), 64);
/// assert_ne!(mu, mldsa87::external_mu(signer.public_key(), b"hello!")?);
/// # Ok::<(), pubsign::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Length`] when `public_key` is not an ML-DSA-87 public key's
/// length.
pub fn external_mu(public_key: &[u8], message: &[u8]) -> Result<[u8; MU_LEN], Error> {
    check_public_key(public_key)?;
    let tr = shake256(&[public_key]);
    Ok(shake256(&[&tr, &[0x00, 0x00], message]))
}

pub(crate) fn check_public_key(public_key: &[u8]) -> Result<(), Error> {
    check_len("ML-DSA-87 public key", PUBLIC_KEY_LEN, public_key)
}

fn shake256(parts: &[&[u8]]) -> [u8; MU_LEN] {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; MU_LEN];
    hasher.finalize_xof().read(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // covers: mldsa87::external_mu
    #[test]
    fn refuses_a_short_public_key() {
        assert_eq!(
            external_mu(&[0; 32], b""),
            Err(Error::Length {
                what: "ML-DSA-87 public key",
                expected: PUBLIC_KEY_LEN,
                got: 32
            })
        );
    }
}
