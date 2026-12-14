//! Any text read as a policy gives a valid policy or an error, never a panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Ok(policy) = pubsign::Policy::from_json(text) {
        assert!(policy.validate().is_ok());
    }
});
