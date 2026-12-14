//! The one error type every fallible call in this crate returns.

use std::fmt;

/// Why a call failed.
///
/// Every variant says what was refused and why, in words fit for a person.
/// New variants may come in any release, so a `match` needs a `_` arm.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An algorithm or hash id this crate does not know.
    UnknownId {
        /// What kind of id it was: "algorithm" or "hash".
        kind: &'static str,
        /// The id as given.
        id: String,
    },
    /// The algorithm's id is reserved, and nothing implements it yet.
    Reserved(&'static str),
    /// The algorithm or hash is legacy: kept to verify what it signed
    /// before, never to sign or hash anything new.
    VerifyOnly(&'static str),
    /// A key, signature, seed or mu of the wrong length.
    Length {
        /// What had the wrong length.
        what: &'static str,
        /// The length it must have, in bytes.
        expected: usize,
        /// The length it had.
        got: usize,
    },
    /// Text that should be hexadecimal is not, or has an odd length.
    Hex(String),
    /// A context string was given. This crate signs and verifies ML-DSA
    /// with the empty context string only.
    Context,
    /// The signature does not verify against the public key and message.
    BadSignature,
    /// The message is not the one the request was prepared for: its mu
    /// differs from the request's.
    MuMismatch,
    /// The request names another key, or another public key, than the
    /// signer holds.
    KeyMismatch,
    /// A request or attached signature that cannot be read or is not
    /// complete.
    Request(String),
    /// A policy that cannot be read, or that this crate refuses.
    Policy(String),
    /// The policy does not accept a signature by this algorithm.
    NotAccepted(String),
    /// The signing backend failed, or the cryptographic library refused
    /// the operation.
    Backend(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnknownId { kind, id } => write!(f, "unknown {kind} id {id:?}"),
            Error::Reserved(id) => write!(f, "{id} is reserved: nothing implements it yet"),
            Error::VerifyOnly(id) => {
                write!(
                    f,
                    "{id} is legacy: it verifies old signatures and signs nothing new"
                )
            }
            Error::Length {
                what,
                expected,
                got,
            } => {
                write!(f, "{what} is {got} bytes, not {expected}")
            }
            Error::Hex(why) => write!(f, "not hexadecimal: {why}"),
            Error::Context => {
                f.write_str("pubsign signs and verifies ML-DSA with the empty context string only")
            }
            Error::BadSignature => f.write_str("the signature does not verify"),
            Error::MuMismatch => {
                f.write_str("the message is not the one the request was prepared for")
            }
            Error::KeyMismatch => f.write_str("the request is for another key"),
            Error::Request(why) => write!(f, "bad request: {why}"),
            Error::Policy(why) => write!(f, "bad policy: {why}"),
            Error::NotAccepted(why) => write!(f, "not accepted: {why}"),
            Error::Backend(why) => write!(f, "the signing backend failed: {why}"),
        }
    }
}

impl std::error::Error for Error {}
