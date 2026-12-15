//! The `ml-dsa` crate (`RustCrypto`), an independent FIPS 204 implementation, as the
//! oracle for this crate's ML-DSA-87: the same keys from the same seeds,
//! the same mu, and each verifying what the other signs.
//!
//! `ml-dsa` also signs and verifies from mu, which aws-lc-rs cannot. That
//! makes it the stand-in here for a key-management service: [`MuSigner`]
//! signs only a request's mu, as a KMS does, and [`pubsign::attach`] must
//! accept what it returns for the same message. It runs NIST's
//! external-mu sigVer cases, which nothing else here can.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use ml_dsa::{MlDsa87, Signature, SigningKey, VerifyingKey};
use pubsign::{Algorithm, Error, LocalSigner, SignRequest, Signer, hex, mldsa87};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn bytes(case: &Value, key: &str) -> Vec<u8> {
    hex::decode(case[key].as_str().unwrap()).unwrap()
}

fn cases<'a>(file: &'a Value, key: &str) -> &'a Vec<Value> {
    let list = file[key].as_array().unwrap();
    assert!(!list.is_empty(), "no {key}");
    list
}

fn verifying_key(public_key: &[u8]) -> VerifyingKey<MlDsa87> {
    VerifyingKey::decode(&public_key.try_into().unwrap())
}

/// A signer that sees only mu, as a key-management service does: it is
/// handed the message too, by [`Signer::sign`], and never reads it.
struct MuSigner {
    key: SigningKey<MlDsa87>,
    public_key: Vec<u8>,
}

impl MuSigner {
    fn from_seed(seed: [u8; 32]) -> Self {
        let key = SigningKey::<MlDsa87>::from_seed(&seed.into());
        let public_key = key.expanded_key().verifying_key().encode().to_vec();
        MuSigner { key, public_key }
    }
}

impl Signer for MuSigner {
    fn key_ref(&self) -> &'static str {
        "mu-only"
    }

    fn algorithm(&self) -> Algorithm {
        Algorithm::MlDsa87
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign(&self, request: &SignRequest, _message: &[u8]) -> Result<Vec<u8>, Error> {
        if request.key_ref != self.key_ref() || request.public_key != self.public_key {
            return Err(Error::KeyMismatch);
        }
        let length = || Error::Length {
            what: "mu",
            expected: mldsa87::MU_LEN,
            got: request.mu.len(),
        };
        let mu = request.mu.as_slice().try_into().map_err(|_| length())?;
        Ok(self
            .key
            .expanded_key()
            .sign_mu_deterministic(&mu)
            .encode()
            .to_vec())
    }
}

// covers: attach
#[test]
fn attach_accepts_what_a_mu_only_signer_signs() {
    let signer = MuSigner::from_seed([3; 32]);
    let long = vec![0xa5; 70_000];
    for message in [&b""[..], b"hello", &long] {
        let request = pubsign::prepare(&signer, "msg-1", "release", message).unwrap();
        // What a KMS gets: the request, through its JSON, and no message.
        let sent = SignRequest::from_json(&request.to_json()).unwrap();
        let signature = signer.sign(&sent, b"").unwrap();
        let attached = pubsign::attach(&request, message, &signature).unwrap();
        assert_eq!(attached.signature, signature);
        Algorithm::MlDsa87
            .verify(&signer.public_key, message, &signature)
            .unwrap();
        assert_eq!(
            pubsign::attach(&request, b"another message", &signature),
            Err(Error::MuMismatch)
        );
    }
}

// covers: sign
#[test]
fn a_mu_only_signer_signs_in_one_call() {
    let signer = MuSigner::from_seed([4; 32]);
    let attached = pubsign::sign(&signer, "msg-1", "release", b"hello").unwrap();
    assert!(verifying_key(&signer.public_key).verify_with_context(
        b"hello",
        &[],
        &Signature::try_from(attached.signature.as_slice()).unwrap()
    ));
}

// covers: LocalSigner::from_seed
#[test]
fn both_derive_the_same_key_from_each_acvp_seed() {
    for case in cases(&load("mldsa87-keygen.json"), "cases") {
        let seed: [u8; 32] = bytes(case, "seed").try_into().unwrap();
        let ours = LocalSigner::from_seed("acvp", &seed).unwrap();
        assert_eq!(ours.public_key(), MuSigner::from_seed(seed).public_key);
    }
}

// covers: mldsa87::external_mu
#[test]
fn both_compute_the_same_mu() {
    for (seed, len) in [(1u8, 0usize), (2, 1), (3, 64), (4, 1000), (5, 70_000)] {
        let signer = MuSigner::from_seed([seed; 32]);
        let message: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let theirs = verifying_key(&signer.public_key)
            .compute_mu(
                |h| {
                    use ml_dsa::signature::digest::Update;
                    h.update(&message);
                    Ok(())
                },
                &[],
            )
            .unwrap();
        let ours = mldsa87::external_mu(&signer.public_key, &message).unwrap();
        assert_eq!(ours.as_slice(), theirs.as_slice(), "message of {len} bytes");
    }
}

// covers: LocalSigner
#[test]
fn ml_dsa_verifies_what_aws_lc_signs() {
    let signer = LocalSigner::from_seed("local", &[6; 32]).unwrap();
    let theirs = verifying_key(signer.public_key());
    for message in [&b""[..], b"hello", &[0x5a; 5000]] {
        let attached = pubsign::sign(&signer, "msg-1", "release", message).unwrap();
        let signature = Signature::try_from(attached.signature.as_slice()).unwrap();
        assert!(theirs.verify_with_context(message, &[], &signature));
        assert!(!theirs.verify_with_context(message, b"ctx", &signature));
    }
}

/// NIST's 15 external-mu sigVer cases, verified from mu by ml-dsa: its
/// verdict must be NIST's on each. A case gives mu and no message, so
/// this crate cannot verify it. The cases check the oracle, and the tests
/// above check this crate against the oracle.
#[test]
fn ml_dsa_agrees_with_nist_on_every_external_mu_case() {
    let file = load("mldsa87-sigver.json");
    let all = cases(&file, "external_mu");
    assert_eq!(all.len(), 15);
    for case in all {
        let verdict = Signature::<MlDsa87>::try_from(bytes(case, "signature").as_slice())
            .is_ok_and(|signature| {
                verifying_key(&bytes(case, "pk")).verify_mu(
                    &bytes(case, "mu").as_slice().try_into().unwrap(),
                    &signature,
                )
            });
        assert_eq!(
            verdict,
            case["testPassed"].as_bool().unwrap(),
            "case {}: {}",
            case["tcId"],
            case["reason"]
        );
    }
}
