//! The test vectors in `testdata/`, run against this crate. Their expected
//! values come from NIST's ACVP server and Python's hashlib, through
//! `tools/vectors/generate.py`, never from this crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use pubsign::{Algorithm, Error, HashAlgorithm, LocalSigner, Signer, hex, mldsa87};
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

// covers: LocalSigner::from_seed
// covers: LocalSigner::expanded_private_key
#[test]
fn keygen_matches_acvp() {
    let file = load("mldsa87-keygen.json");
    for case in cases(&file, "cases") {
        let signer = LocalSigner::from_seed("acvp", &bytes(case, "seed")).unwrap();
        assert_eq!(
            signer.public_key(),
            bytes(case, "pk"),
            "tcId {}",
            case["tcId"]
        );
        assert_eq!(
            signer.expanded_private_key().unwrap(),
            bytes(case, "sk"),
            "tcId {}",
            case["tcId"]
        );
    }
}

// covers: Algorithm::verify
#[test]
fn siggen_signatures_verify_only_under_the_empty_context() {
    let file = load("mldsa87-siggen.json");
    let mut empty = 0;
    for case in cases(&file, "cases") {
        let verdict = Algorithm::MlDsa87.verify(
            &bytes(case, "pk"),
            &bytes(case, "message"),
            &bytes(case, "signature"),
        );
        if case["context"] == "" {
            empty += 1;
            assert_eq!(verdict, Ok(()), "tcId {}", case["tcId"]);
        } else {
            assert_eq!(verdict, Err(Error::BadSignature), "tcId {}", case["tcId"]);
        }
    }
    assert!(empty > 0, "no case with the empty context");
}

// covers: Algorithm::verify
#[test]
fn sigver_accepts_only_what_nist_accepts_under_the_empty_context() {
    let file = load("mldsa87-sigver.json");
    for case in cases(&file, "pure") {
        let accepted = Algorithm::MlDsa87
            .verify(
                &bytes(case, "pk"),
                &bytes(case, "message"),
                &bytes(case, "signature"),
            )
            .is_ok();
        let expected = case["testPassed"] == true && case["context"] == "";
        assert_eq!(
            accepted, expected,
            "tcId {} ({})",
            case["tcId"], case["reason"]
        );
    }
}

// covers: mldsa87::external_mu
#[test]
fn external_mu_matches_hashlib() {
    let keys = load("mldsa87-keygen.json");
    let signed = load("mldsa87-siggen.json");
    let by_id = |file: &Value, id: &Value| {
        cases(file, "cases")
            .iter()
            .find(|c| c["tcId"] == *id)
            .unwrap()
            .clone()
    };
    for case in cases(&load("mldsa87-mu.json"), "cases") {
        let (pk, message) = if case.get("siggen").is_some() {
            let s = by_id(&signed, &case["siggen"]);
            (bytes(&s, "pk"), bytes(&s, "message"))
        } else {
            (
                bytes(&by_id(&keys, &case["keygen"]), "pk"),
                bytes(case, "message"),
            )
        };
        assert_eq!(
            mldsa87::external_mu(&pk, &message).unwrap().to_vec(),
            bytes(case, "mu")
        );
    }
}

// covers: HashAlgorithm::digest
#[test]
fn sha384_matches_acvp() {
    for case in cases(&load("sha2-384.json"), "cases") {
        let digest = HashAlgorithm::Sha2_384
            .digest(&bytes(case, "message"))
            .unwrap();
        assert_eq!(digest, bytes(case, "digest"), "tcId {}", case["tcId"]);
    }
}

// covers: Algorithm::verify
#[test]
fn ed25519_matches_acvp() {
    for case in cases(&load("ed25519-sigver.json"), "cases") {
        let accepted = Algorithm::Ed25519
            .verify(
                &bytes(case, "pk"),
                &bytes(case, "message"),
                &bytes(case, "signature"),
            )
            .is_ok();
        assert_eq!(
            accepted,
            case["testPassed"] == true,
            "tcId {} ({})",
            case["tcId"],
            case["reason"]
        );
    }
}
