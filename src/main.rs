//! The `pubsign` command: the library's operations on hexadecimal and JSON,
//! for scripts and for the Gherkin suite, which another implementation can
//! run by providing the same command.

use std::collections::BTreeMap;
use std::process::ExitCode;

use pubsign::gcpkms::AsymmetricSign;
use pubsign::{Algorithm, Error, HashAlgorithm, LocalSigner, Policy, SignRequest, Signer, hex};

const USAGE: &str = "usage: pubsign COMMAND [OPTIONS]

Byte strings are hexadecimal. Exit 0 on success, 1 when a signature or
request is refused, 2 on bad usage.

  keygen --seed HEX                      the ML-DSA-87 key pair a seed gives, as JSON
  verify ALG --public-key HEX --message HEX --signature HEX [--context HEX]
                                         prints `valid`, or fails; a non-empty context is refused
  mu --public-key HEX --message HEX      ML-DSA-87 external mu, empty context
  digest HASH --message HEX              the digest of a message
  prepare --key-ref REF --public-key HEX --message-id ID --purpose TEXT --message HEX
                                         a sign request, as JSON
  local-sign --seed HEX --key-ref REF --request FILE --message HEX
                                         sign a request with a throwaway local key (tests only)
  attach --request FILE --message HEX --signature HEX
                                         accept a signature for a request, as JSON
  kms-request --request FILE             the Cloud KMS asymmetricSign call for a request
                                         whose key_ref is a key version, as JSON: path and body
  kms-signature --request FILE --response FILE
                                         the signature in KMS's answer to that call, once
                                         KMS's CRC32Cs check out
  policy FILE [--accepts ALG [--attested]]
                                         check a policy, and whether it accepts an algorithm
  --version | --help";

/// A usage error (exit 2) or a refusal (exit 1).
enum Failure {
    Usage(String),
    Refused(Error),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Failure::Refused(e)
    }
}

struct Args {
    positional: Vec<String>,
    options: BTreeMap<String, String>,
    flags: Vec<String>,
}

impl Args {
    fn parse(raw: &[String], flags: &[&str]) -> Result<Args, Failure> {
        let mut args = Args {
            positional: Vec::new(),
            options: BTreeMap::new(),
            flags: Vec::new(),
        };
        let mut it = raw.iter();
        while let Some(arg) = it.next() {
            if let Some(name) = arg.strip_prefix("--") {
                if flags.contains(&name) {
                    args.flags.push(name.to_owned());
                } else {
                    let value = it
                        .next()
                        .ok_or_else(|| Failure::Usage(format!("--{name} needs a value")))?;
                    args.options.insert(name.to_owned(), value.clone());
                }
            } else {
                args.positional.push(arg.clone());
            }
        }
        Ok(args)
    }

    fn text(&self, name: &str) -> Result<&str, Failure> {
        self.options
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| Failure::Usage(format!("--{name} is required")))
    }

    fn bytes(&self, name: &str) -> Result<Vec<u8>, Failure> {
        hex::decode(self.text(name)?).map_err(|e| Failure::Usage(format!("--{name}: {e}")))
    }

    fn first(&self, what: &str) -> Result<&str, Failure> {
        self.positional
            .first()
            .map(String::as_str)
            .ok_or_else(|| Failure::Usage(format!("{what} is required")))
    }
}

fn read_request(path: &str) -> Result<SignRequest, Failure> {
    let text = std::fs::read_to_string(path).map_err(|e| Failure::Usage(format!("{path}: {e}")))?;
    Ok(SignRequest::from_json(&text)?)
}

fn json(value: &impl serde::Serialize) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

fn run(command: &str, rest: &[String]) -> Result<String, Failure> {
    match command {
        "keygen" => {
            let args = Args::parse(rest, &[])?;
            let signer = LocalSigner::from_seed("keygen", &args.bytes("seed")?)?;
            Ok(json(&serde_json::json!({
                "algorithm": signer.algorithm(),
                "public_key": hex::encode(signer.public_key()),
                "private_key": hex::encode(&signer.expanded_private_key()?),
            })))
        }
        "verify" => {
            let args = Args::parse(rest, &[])?;
            let alg: Algorithm = args.first("an algorithm")?.parse()?;
            if args.options.contains_key("context") && !args.bytes("context")?.is_empty() {
                return Err(Error::Context.into());
            }
            alg.verify(
                &args.bytes("public-key")?,
                &args.bytes("message")?,
                &args.bytes("signature")?,
            )?;
            Ok("valid".to_owned())
        }
        "mu" => {
            let args = Args::parse(rest, &[])?;
            let mu =
                pubsign::mldsa87::external_mu(&args.bytes("public-key")?, &args.bytes("message")?)?;
            Ok(hex::encode(&mu))
        }
        "digest" => {
            let args = Args::parse(rest, &[])?;
            let hash: HashAlgorithm = args.first("a hash")?.parse()?;
            Ok(hex::encode(&hash.digest(&args.bytes("message")?)?))
        }
        "prepare" => {
            let args = Args::parse(rest, &[])?;
            let holder = PublicOnly {
                key_ref: args.text("key-ref")?.to_owned(),
                public_key: args.bytes("public-key")?,
            };
            let request = pubsign::prepare(
                &holder,
                args.text("message-id")?,
                args.text("purpose")?,
                &args.bytes("message")?,
            )?;
            Ok(request.to_json())
        }
        "local-sign" => {
            let args = Args::parse(rest, &[])?;
            let signer = LocalSigner::from_seed(args.text("key-ref")?, &args.bytes("seed")?)?;
            let request = read_request(args.text("request")?)?;
            Ok(hex::encode(
                &signer.sign(&request, &args.bytes("message")?)?,
            ))
        }
        "attach" => {
            let args = Args::parse(rest, &[])?;
            let request = read_request(args.text("request")?)?;
            Ok(json(&pubsign::attach(
                &request,
                &args.bytes("message")?,
                &args.bytes("signature")?,
            )?))
        }
        "kms-request" => {
            let args = Args::parse(rest, &[])?;
            let call = AsymmetricSign::new(&read_request(args.text("request")?)?)?;
            let body: serde_json::Value = serde_json::from_str(&call.body())
                .map_err(|e| Error::Backend(format!("the body is not JSON: {e}")))?;
            Ok(json(
                &serde_json::json!({ "path": call.path(), "body": body }),
            ))
        }
        "kms-signature" => {
            let args = Args::parse(rest, &[])?;
            let call = AsymmetricSign::new(&read_request(args.text("request")?)?)?;
            let path = args.text("response")?;
            let response = std::fs::read_to_string(path)
                .map_err(|e| Failure::Usage(format!("{path}: {e}")))?;
            Ok(hex::encode(&call.signature(&response)?))
        }
        "policy" => {
            let args = Args::parse(rest, &["attested"])?;
            let path = args.first("a policy file")?;
            let text = std::fs::read_to_string(path)
                .map_err(|e| Failure::Usage(format!("{path}: {e}")))?;
            let policy = Policy::from_json(&text)?;
            match args.options.get("accepts") {
                Some(alg) => {
                    policy.check(alg.parse()?, args.flags.iter().any(|f| f == "attested"))?;
                    Ok("accepted".to_owned())
                }
                None => Ok(json(&policy)),
            }
        }
        other => Err(Failure::Usage(format!("unknown command {other:?}"))),
    }
}

/// A key known only by its name and public key: enough to prepare a
/// request for a signer elsewhere.
struct PublicOnly {
    key_ref: String,
    public_key: Vec<u8>,
}

impl Signer for PublicOnly {
    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn algorithm(&self) -> Algorithm {
        Algorithm::MlDsa87
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign(&self, _request: &SignRequest, _message: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::Backend("this key signs elsewhere".to_owned()))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((command, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match command.as_str() {
        "--version" => {
            println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        "-h" | "--help" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    match run(command, rest) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(Failure::Refused(e)) => {
            eprintln!("pubsign: {e}");
            ExitCode::from(1)
        }
        Err(Failure::Usage(why)) => {
            eprintln!("pubsign: {why}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
