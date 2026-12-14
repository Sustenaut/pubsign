//! Lower-case hexadecimal, the encoding of every byte string in this
//! crate's JSON.

use crate::Error;

const DIGITS: &[u8; 16] = b"0123456789abcdef";

/// `bytes` as lower-case hexadecimal.
///
/// ```
/// assert_eq!(pubsign::hex::encode(&[0x00, 0xab]), "00ab");
/// ```
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        for half in [b >> 4, b & 0x0f] {
            if let Some(d) = DIGITS.get(usize::from(half)) {
                out.push(char::from(*d));
            }
        }
    }
    out
}

/// The bytes `text` spells in hexadecimal, either case.
///
/// ```
/// assert_eq!(pubsign::hex::decode("00AB")?, vec![0x00, 0xab]);
/// assert!(pubsign::hex::decode("abc").is_err());
/// # Ok::<(), pubsign::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Hex`] when `text` has an odd length or a character that is not
/// a hexadecimal digit.
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
    let raw = text.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(Error::Hex(format!(
            "{} characters, an odd number",
            raw.len()
        )));
    }
    raw.as_chunks::<2>()
        .0
        .iter()
        .map(|[hi, lo]| Ok(nibble(*hi)? << 4 | nibble(*lo)?))
        .collect()
}

fn nibble(c: u8) -> Result<u8, Error> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(Error::Hex(format!(
            "{:?} is not a hexadecimal digit",
            char::from(c)
        ))),
    }
}

/// Serde helpers: a `Vec<u8>` field as a hexadecimal string.
pub(crate) mod serde_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::encode(bytes))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        super::decode(&text).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // covers: hex::encode
    // covers: hex::decode
    #[test]
    fn round_trips_every_byte() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode(&encode(&all)), Ok(all));
    }

    // covers: hex::decode
    #[test]
    fn refuses_a_non_digit() {
        assert!(matches!(decode("0g"), Err(Error::Hex(_))));
    }
}
