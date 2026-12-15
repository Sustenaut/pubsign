//! Any text read as a KMS key version's name gives a key version or an
//! error, never a panic, and a key version reads back as itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pubsign::gcpkms::KeyVersion;

fuzz_target!(|text: &str| {
    if let Ok(key) = KeyVersion::parse(text) {
        assert_eq!(key.as_str(), text);
        assert_eq!(KeyVersion::parse(key.as_str()).ok(), Some(key));
    }
});
