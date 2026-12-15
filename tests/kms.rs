//! The asymmetricSign call, against a stand-in for Cloud KMS that signs
//! only mu, with `ml-dsa`: what [`AsymmetricSign::body`] sends is what KMS
//! reads, and what KMS answers gives a signature [`pubsign::attach`]
//! accepts.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use ml_dsa::{MlDsa87, SigningKey};
use pubsign::gcpkms::AsymmetricSign;
use pubsign::{Algorithm, Error, SignRequest, Signer};
use serde_json::{Value, json};

const NAME: &str = "projects/p/locations/europe-north1/keyRings/release-keys/cryptoKeys/release-pubsign-schryer/cryptoKeyVersions/1";

/// Base64 as Google's JSON writes bytes, for the stand-in's answers.
fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                char::from(A[((n >> (18 - 6 * i)) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

fn unb64(text: &str) -> Vec<u8> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sixes: Vec<u32> = text
        .bytes()
        .filter(|c| *c != b'=')
        .map(|c| u32::try_from(A.iter().position(|a| *a == c).unwrap()).unwrap())
        .collect();
    let mut out = Vec::new();
    for q in sixes.chunks(4) {
        let n = q
            .iter()
            .enumerate()
            .fold(0, |n, (i, s)| n | s << (18 - 6 * i));
        for i in 0..q.len() - 1 {
            out.push(u8::try_from((n >> (16 - 8 * i)) & 0xff).unwrap());
        }
    }
    out
}

/// CRC32C, written again here so the test does not trust the crate's.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for b in data {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Cloud KMS as far as asymmetricSign on an external-mu key goes: it
/// checks the digest's CRC32C, signs mu, and answers with the signature's.
struct StandInKms {
    key: SigningKey<MlDsa87>,
    public_key: Vec<u8>,
}

impl StandInKms {
    fn new() -> Self {
        let key = SigningKey::<MlDsa87>::from_seed(&[8; 32].into());
        let public_key = key.expanded_key().verifying_key().encode().to_vec();
        StandInKms { key, public_key }
    }

    fn answer(&self, path: &str, body: &str) -> Value {
        assert_eq!(path, format!("v1/{NAME}:asymmetricSign"));
        let body: Value = serde_json::from_str(body).unwrap();
        let mu = unb64(body["digest"]["externalMu"].as_str().unwrap());
        assert_eq!(body["digestCrc32c"], crc32c(&mu).to_string());
        assert_eq!(
            body.as_object().unwrap().len(),
            2,
            "only digest and its CRC32C"
        );
        let signature = self
            .key
            .expanded_key()
            .sign_mu_deterministic(&mu.as_slice().try_into().unwrap())
            .encode()
            .to_vec();
        json!({
            "name": NAME,
            "signature": b64(&signature),
            "signatureCrc32c": crc32c(&signature).to_string(),
            "verifiedDigestCrc32c": true,
            "protectionLevel": "SOFTWARE",
        })
    }
}

impl Signer for StandInKms {
    fn key_ref(&self) -> &'static str {
        NAME
    }
    fn algorithm(&self) -> Algorithm {
        Algorithm::MlDsa87
    }
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    fn sign(&self, _: &SignRequest, _: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::Backend(
            "this key signs through AsymmetricSign".to_owned(),
        ))
    }
}

// covers: AsymmetricSign::new
// covers: AsymmetricSign::body
// covers: AsymmetricSign::signature
#[test]
fn what_kms_signs_attaches() {
    let kms = StandInKms::new();
    let message = b"pubsign 0.1.1 release";
    let request = pubsign::prepare(&kms, "msg-1", "release", message).unwrap();
    let call = AsymmetricSign::new(&request).unwrap();
    let answer = kms.answer(&call.path(), &call.body());
    let signature = call.signature(&answer.to_string()).unwrap();
    pubsign::attach(&request, message, &signature).unwrap();
}

// covers: AsymmetricSign::signature
#[test]
fn an_answer_that_fails_a_check_is_refused() {
    let kms = StandInKms::new();
    let request = pubsign::prepare(&kms, "msg-1", "release", b"hello").unwrap();
    let call = AsymmetricSign::new(&request).unwrap();
    let good = kms.answer(&call.path(), &call.body());
    let changed = |field: &str, value: Value| {
        let mut answer = good.clone();
        answer[field] = value;
        call.signature(&answer.to_string())
    };
    let mut flipped = unb64(good["signature"].as_str().unwrap());
    flipped[0] ^= 1;
    for (why, refused) in [
        (
            "another key version",
            changed("name", json!(NAME.replace("/1", "/2"))),
        ),
        (
            "not verified",
            changed("verifiedDigestCrc32c", json!(false)),
        ),
        (
            "signature changed in transit",
            changed("signature", json!(b64(&flipped))),
        ),
        ("wrong CRC32C", changed("signatureCrc32c", json!("1"))),
        ("not base64", changed("signature", json!("not base64!"))),
        ("unreadable", call.signature("{")),
    ] {
        assert!(
            matches!(refused, Err(Error::Backend(_))),
            "{why}: {refused:?}"
        );
    }
    // A short signature, with its CRC32C right, passes KMS's checks and
    // is refused for its length.
    let short = vec![1; 10];
    let mut answer = good.clone();
    answer["signature"] = json!(b64(&short));
    answer["signatureCrc32c"] = json!(crc32c(&short).to_string());
    assert_eq!(
        call.signature(&answer.to_string()),
        Err(Error::Length {
            what: "signature",
            expected: pubsign::mldsa87::SIGNATURE_LEN,
            got: 10
        })
    );
}

// covers: AsymmetricSign::new
#[test]
fn only_a_kms_key_versions_mldsa87_request_makes_a_call() {
    let kms = StandInKms::new();
    let request = pubsign::prepare(&kms, "msg-1", "release", b"hello").unwrap();
    let mut other = request.clone();
    other.key_ref = "release-pubsign-schryer".to_owned();
    assert!(matches!(
        AsymmetricSign::new(&other),
        Err(Error::Request(_))
    ));
    let mut short = request;
    short.mu.truncate(32);
    assert!(matches!(
        AsymmetricSign::new(&short),
        Err(Error::Length { .. })
    ));
}
