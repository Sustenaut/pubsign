//! Any text read as a sign request gives a request or an error, never a
//! panic, and a request read back from its own JSON is the same request.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Ok(request) = pubsign::SignRequest::from_json(text) {
        assert_eq!(
            pubsign::SignRequest::from_json(&request.to_json()).ok(),
            Some(request)
        );
    }
});
