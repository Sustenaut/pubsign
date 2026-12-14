//! Any public key, message and signature, under every algorithm, verify or
//! are refused, never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (u8, Vec<u8>, Vec<u8>, Vec<u8>)| {
    let (which, public_key, message, signature) = input;
    let all = pubsign::Algorithm::ALL;
    let alg = all[usize::from(which) % all.len()];
    let _ = alg.verify(&public_key, &message, &signature);
    let _ = pubsign::mldsa87::external_mu(&public_key, &message);
});
