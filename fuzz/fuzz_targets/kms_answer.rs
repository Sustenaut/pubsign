//! Any text read as KMS's answer to an asymmetricSign call gives a
//! signature of ML-DSA-87's length or an error, never a panic.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pubsign::gcpkms::AsymmetricSign;
use pubsign::{LocalSigner, mldsa87};

const NAME: &str = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";

/// The one call every input answers: made once, as key generation is slow.
fn call() -> Option<&'static AsymmetricSign> {
    static CALL: OnceLock<Option<AsymmetricSign>> = OnceLock::new();
    CALL.get_or_init(|| {
        let signer = LocalSigner::from_seed(NAME, &[1; 32]).ok()?;
        let request = pubsign::prepare(&signer, "m", "p", b"hello").ok()?;
        AsymmetricSign::new(&request).ok()
    })
    .as_ref()
}

fuzz_target!(|answer: &str| {
    let Some(call) = call() else { return };
    if let Ok(signature) = call.signature(answer) {
        assert_eq!(signature.len(), mldsa87::SIGNATURE_LEN);
    }
});
