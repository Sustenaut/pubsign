//! Cloud KMS's asymmetricSign call for a request's mu, as data: the body
//! to send and the reading of the answer. Nothing here reaches the
//! network. A caller sends the body through its own client and hands the
//! answer back.

use serde::Deserialize;

use crate::gcpkms::KeyVersion;
use crate::{Algorithm, Error, SignRequest, mldsa87};

/// The asymmetricSign call that has Cloud KMS sign one request's mu.
///
/// The body carries mu as `digest.externalMu`, never the message, with its
/// CRC32C, which KMS checks before it signs. [`AsymmetricSign::signature`]
/// reads the answer and checks KMS's CRC32Cs: that KMS verified the mu it
/// was sent, and that the signature arrived as KMS sent it. It does not
/// check the signature itself: [`attach`](crate::attach) does, against
/// the public key and the message.
///
/// ```
/// use pubsign::LocalSigner;
/// use pubsign::gcpkms::AsymmetricSign;
///
/// // A request whose key_ref is the KMS key version's resource name. A
/// // throwaway key stands in for the KMS key's public half here.
/// let name = "projects/p/locations/europe-north1/keyRings/release-keys/cryptoKeys/k/cryptoKeyVersions/1";
/// let stand_in = LocalSigner::from_seed(name, &[9; 32])?;
/// let request = pubsign::prepare(&stand_in, "msg-1", "release", b"hello")?;
///
/// let call = AsymmetricSign::new(&request)?;
/// assert_eq!(call.path(), format!("v1/{name}:asymmetricSign"));
/// assert!(call.body().starts_with(r#"{"digest":{"externalMu":""#));
/// # Ok::<(), pubsign::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsymmetricSign {
    key: KeyVersion,
    mu: [u8; mldsa87::MU_LEN],
}

/// The fields of KMS's answer this reads. KMS may add others.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Answer {
    name: String,
    signature: String,
    signature_crc32c: String,
    #[serde(default)]
    verified_digest_crc32c: bool,
}

impl AsymmetricSign {
    /// The call for `request`, whose `key_ref` must be the KMS key
    /// version's resource name.
    ///
    /// # Errors
    ///
    /// Fails only if the request's algorithm is not `mldsa87`
    /// ([`Error::Request`]), its `key_ref` is not a key version's resource
    /// name ([`Error::Request`]), or its mu is not 64 bytes
    /// ([`Error::Length`]).
    ///
    /// ```
    /// use pubsign::LocalSigner;
    /// use pubsign::gcpkms::AsymmetricSign;
    ///
    /// let name = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";
    /// let request = pubsign::prepare(&LocalSigner::from_seed(name, &[9; 32])?, "m", "p", b"hi")?;
    /// let call = AsymmetricSign::new(&request)?;
    /// assert_eq!(call.key().as_str(), name);
    ///
    /// // A key that is not a KMS key version's gives no call.
    /// let local = pubsign::prepare(&LocalSigner::from_seed("test-key", &[9; 32])?, "m", "p", b"hi")?;
    /// assert!(AsymmetricSign::new(&local).is_err());
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    pub fn new(request: &SignRequest) -> Result<Self, Error> {
        if request.algorithm != Algorithm::MlDsa87 {
            return Err(Error::Request(format!(
                "KMS signs mldsa87 requests here, not {}",
                request.algorithm.id()
            )));
        }
        let key = KeyVersion::parse(&request.key_ref)?;
        let mu = request
            .mu
            .as_slice()
            .try_into()
            .map_err(|_| Error::Length {
                what: "mu",
                expected: mldsa87::MU_LEN,
                got: request.mu.len(),
            })?;
        Ok(AsymmetricSign { key, mu })
    }

    /// The key version the call signs with.
    ///
    /// ```
    /// use pubsign::LocalSigner;
    /// use pubsign::gcpkms::AsymmetricSign;
    ///
    /// let name = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";
    /// let request = pubsign::prepare(&LocalSigner::from_seed(name, &[9; 32])?, "m", "p", b"hi")?;
    /// assert_eq!(AsymmetricSign::new(&request)?.key().as_str(), name);
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    #[must_use]
    pub fn key(&self) -> &KeyVersion {
        &self.key
    }

    /// The path to POST the body to, under `https://cloudkms.googleapis.com/`.
    ///
    /// ```
    /// use pubsign::LocalSigner;
    /// use pubsign::gcpkms::AsymmetricSign;
    ///
    /// let name = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";
    /// let request = pubsign::prepare(&LocalSigner::from_seed(name, &[9; 32])?, "m", "p", b"hi")?;
    /// let path = AsymmetricSign::new(&request)?.path();
    /// assert_eq!(path, format!("v1/{name}:asymmetricSign"));
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    #[must_use]
    pub fn path(&self) -> String {
        format!("v1/{}:asymmetricSign", self.key)
    }

    /// The JSON body: mu as `digest.externalMu`, and its CRC32C as
    /// `digestCrc32c`, both as KMS's JSON encodes them (base64, and a
    /// decimal string).
    ///
    /// ```
    /// use pubsign::LocalSigner;
    /// use pubsign::gcpkms::AsymmetricSign;
    ///
    /// let name = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";
    /// let request = pubsign::prepare(&LocalSigner::from_seed(name, &[9; 32])?, "m", "p", b"hi")?;
    /// let body: serde_json::Value = serde_json::from_str(&AsymmetricSign::new(&request)?.body())
    ///     .map_err(|e| pubsign::Error::Backend(e.to_string()))?;
    /// assert!(body["digest"]["externalMu"].is_string());
    /// assert!(body["digestCrc32c"].is_string());
    /// // The message never goes: there is no data field.
    /// assert!(body.get("data").is_none());
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    #[must_use]
    pub fn body(&self) -> String {
        serde_json::json!({
            "digest": { "externalMu": base64::encode(&self.mu) },
            "digestCrc32c": crc32c(&self.mu).to_string(),
        })
        .to_string()
    }

    /// The signature in KMS's answer `response`, once its checks pass.
    ///
    /// ```
    /// use pubsign::gcpkms::AsymmetricSign;
    /// use pubsign::{Error, LocalSigner};
    ///
    /// let name = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";
    /// let request = pubsign::prepare(&LocalSigner::from_seed(name, &[9; 32])?, "m", "p", b"hi")?;
    /// let call = AsymmetricSign::new(&request)?;
    ///
    /// // An answer that does not say KMS verified the mu it was sent.
    /// let unverified = format!(r#"{{"name":"{name}","signature":"","signatureCrc32c":"0"}}"#);
    /// assert!(matches!(call.signature(&unverified), Err(Error::Backend(_))));
    /// # Ok::<(), pubsign::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Fails only if `response` is not KMS's answer to this call
    /// ([`Error::Backend`]: it cannot be read, names another key version,
    /// does not say KMS verified the mu's CRC32C, or its signature does not
    /// match its CRC32C), or the signature is not an ML-DSA-87 signature's
    /// length ([`Error::Length`]).
    pub fn signature(&self, response: &str) -> Result<Vec<u8>, Error> {
        let answer: Answer = serde_json::from_str(response)
            .map_err(|e| Error::Backend(format!("KMS's answer cannot be read: {e}")))?;
        if answer.name != self.key.as_str() {
            return Err(Error::Backend(format!(
                "KMS answered for {:?}, not {}",
                answer.name, self.key
            )));
        }
        if !answer.verified_digest_crc32c {
            return Err(Error::Backend(
                "KMS did not verify the CRC32C of the mu it was sent".to_owned(),
            ));
        }
        let signature = base64::decode(&answer.signature)
            .ok_or_else(|| Error::Backend("KMS's signature is not base64".to_owned()))?;
        if answer.signature_crc32c != crc32c(&signature).to_string() {
            return Err(Error::Backend(
                "KMS's signature does not match its CRC32C".to_owned(),
            ));
        }
        crate::registry::check_len("signature", mldsa87::SIGNATURE_LEN, &signature)?;
        Ok(signature)
    }
}

/// CRC32C (Castagnoli, RFC 3720), the checksum KMS uses.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

/// Base64, RFC 4648's standard alphabet with padding, as Google's JSON
/// encodes bytes.
mod base64 {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub(super) fn encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b = [
                chunk.first().copied().unwrap_or(0),
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    let six = usize::try_from((n >> (18 - 6 * i)) & 0x3f).unwrap_or(0);
                    out.push(char::from(ALPHABET.get(six).copied().unwrap_or(b'A')));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    /// The bytes `text` spells, or `None` when it is not padded base64.
    pub(super) fn decode(text: &str) -> Option<Vec<u8>> {
        let raw = text.as_bytes();
        if !raw.len().is_multiple_of(4) {
            return None;
        }
        let mut out = Vec::with_capacity(raw.len() / 4 * 3);
        let quads = raw.as_chunks::<4>().0;
        for (n, quad) in quads.iter().enumerate() {
            let last = n + 1 == quads.len();
            let pad = quad.iter().rev().take_while(|c| **c == b'=').count();
            if pad > 2 || (pad > 0 && !last) {
                return None;
            }
            let mut value = 0u32;
            for (i, c) in quad.iter().enumerate() {
                let six = if i >= 4 - pad {
                    0
                } else {
                    u32::try_from(ALPHABET.iter().position(|a| a == c)?).ok()?
                };
                value = value << 6 | six;
            }
            let bytes = value.to_be_bytes();
            out.extend_from_slice(bytes.get(1..4 - pad)?);
        }
        // Padding bits must be zero, so each text has one decoding.
        if encode(&out) != text {
            return None;
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // covers: AsymmetricSign::body
    #[test]
    fn crc32c_is_castagnoli() {
        // RFC 3720 appendix B.4's check value, and the empty string.
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c(&[0; 32]), 0x8A91_36AA);
    }

    // covers: AsymmetricSign::signature
    #[test]
    fn base64_is_rfc_4648() {
        // RFC 4648 section 10.
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64::encode(plain.as_bytes()), coded);
            assert_eq!(base64::decode(coded).as_deref(), Some(plain.as_bytes()));
        }
        for bad in ["Zg", "Zg=a", "Zh==", "Z===", "Zg==Zg==", "Zm9v\n"] {
            assert_eq!(base64::decode(bad), None, "{bad:?}");
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(base64::decode(&base64::encode(&all)), Some(all));
    }
}
