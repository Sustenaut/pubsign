#!/usr/bin/env python3
"""Generate testdata/ from sources independent of pubsign.

Nothing here calls pubsign, and nothing here needs a package outside
Python's standard library. Expected values come from:

- NIST's ACVP server (usnistgov/ACVP-Server, gen-val/json-files), at the
  commit and sha256 pinned below: ML-DSA-87 keyGen, sigGen and sigVer
  (FIPS 204), SHA2-384 (FIPS 180-4) and pure Ed25519 sigVer (FIPS 186-5).
  Each file is fetched once into a cache and checked against its sha256 on
  every run.
- Python's hashlib.shake_256, for the external mu of FIPS 204 section 6.2
  (tr = SHAKE256(pk, 64), mu = SHAKE256(tr || 0x00 || 0x00 || M, 64)):
  another SHAKE256 than the one pubsign uses.

The vectors are committed; this script documents and reproduces them, and
`make vectors-check` fails when they differ from what it writes. Run from
the repository root: tools/vectors/generate.py
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
ACVP_URL = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/{commit}/gen-val/json-files/{name}/internalProjection.json"
ACVP_FILES = {
    "ML-DSA-keyGen-FIPS204": "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c",
    "ML-DSA-sigGen-FIPS204": "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6",
    "ML-DSA-sigVer-FIPS204": "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a",
    "SHA2-384-1.0": "b22d80da99444af78feecaaae49493ee6189f1e6675e49db8764fb77bf16e847",
    "EDDSA-SigVer-1.0": "8556b9c48ef7ff209a9f866ed83e3c3881cfdd3c4c1ee1abe2602da69c1e97b0",
}
CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "pubsign" / "acvp"


def acvp(name: str) -> dict:
    """An ACVP internal projection: prompts and expected results together."""
    sha256 = ACVP_FILES[name]
    path = CACHE / sha256 / f"{name}.json"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        url = ACVP_URL.format(commit=ACVP_COMMIT, name=name)
        with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310 (a pinned https URL)
            path.with_suffix(".part").write_bytes(response.read())
        path.with_suffix(".part").rename(path)
    data = path.read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        path.unlink()
        raise SystemExit(f"{name}: sha256 {got}, not the pinned {sha256}")
    return json.loads(data)


def source(name: str) -> str:
    return (f"NIST ACVP server, gen-val/json-files/{name}/internalProjection.json at "
            f"usnistgov/ACVP-Server@{ACVP_COMMIT} (sha256 {ACVP_FILES[name]})")


def groups(data: dict, **want) -> list[dict]:
    return [g for g in data["testGroups"] if all(g.get(k) == v for k, v in want.items())]


def write(name: str, data: dict) -> None:
    path = ROOT / "testdata" / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(data, indent=1) + "\n")
    print(f"wrote {path.relative_to(ROOT)}")


def low(text: str) -> str:
    return text.lower()


def mu(pk: str, message: str) -> tuple[str, str]:
    tr = hashlib.shake_256(bytes.fromhex(pk)).digest(64)
    return tr.hex(), hashlib.shake_256(tr + b"\x00\x00" + bytes.fromhex(message)).digest(64).hex()


def keygen() -> list[dict]:
    name = "ML-DSA-keyGen-FIPS204"
    cases = [{"tcId": t["tcId"], "seed": low(t["seed"]), "pk": low(t["pk"]), "sk": low(t["sk"])}
             for g in groups(acvp(name), parameterSet="ML-DSA-87") for t in g["tests"]]
    write("mldsa87-keygen.json", {
        "description": "ML-DSA-87 key generation: the public key and expanded private key "
                       "ML-DSA.KeyGen_internal derives from each 32-byte seed.",
        "source": source(name),
        "cases": cases,
    })
    return cases


def siggen() -> list[dict]:
    """The pure, external-interface groups: ML-DSA.Sign with a context string.

    pubsign signs and verifies with the empty context only, so a case NIST
    signed under a non-empty context must not verify with pubsign, and one
    under the empty context must."""
    name = "ML-DSA-sigGen-FIPS204"
    cases = []
    for g in groups(acvp(name), parameterSet="ML-DSA-87", signatureInterface="external", preHash="pure"):
        for t in g["tests"]:
            case = {"tcId": t["tcId"], "deterministic": g["deterministic"], "pk": low(t["pk"]),
                    "sk": low(t["sk"]), "message": low(t["message"]), "context": low(t["context"]),
                    "signature": low(t["signature"])}
            if "rnd" in t:
                case["rnd"] = low(t["rnd"])
            cases.append(case)
    write("mldsa87-siggen.json", {
        "description": "ML-DSA-87 signature generation, pure, external interface (FIPS 204 "
                       "algorithm 2): the signature ML-DSA.Sign makes of each message under its "
                       "context string, deterministic or with the hedging randomness rnd.",
        "source": source(name),
        "cases": cases,
    })
    return cases


def sigver() -> None:
    name = "ML-DSA-sigVer-FIPS204"
    data = acvp(name)
    pure = [{"tcId": t["tcId"], "pk": low(t["pk"]), "message": low(t["message"]),
             "context": low(t["context"]), "signature": low(t["signature"]),
             "testPassed": t["testPassed"], "reason": t["reason"]}
            for g in groups(data, parameterSet="ML-DSA-87", signatureInterface="external", preHash="pure")
            for t in g["tests"]]
    external_mu = [{"tcId": t["tcId"], "pk": low(t["pk"]), "mu": low(t["mu"]),
                    "signature": low(t["signature"]), "testPassed": t["testPassed"], "reason": t["reason"]}
                   for g in groups(data, parameterSet="ML-DSA-87", externalMu=True)
                   for t in g["tests"]]
    write("mldsa87-sigver.json", {
        "description": "ML-DSA-87 signature verification. `pure`: ML-DSA.Verify (FIPS 204 "
                       "algorithm 3) of a message under its context string, and whether NIST "
                       "accepts it. `external_mu`: ML-DSA.Verify_internal from the 64-byte mu "
                       "(section 6.2), for an implementation that verifies from mu; aws-lc-rs "
                       "has no such call, so pubsign's Rust crate does not run them.",
        "source": source(name),
        "pure": pure,
        "external_mu": external_mu,
    })


def external_mu(keys: list[dict], signed: list[dict]) -> None:
    """mu for the first keyGen key over the empty message and a short one,
    and for every sigGen case's key and message, which a case names by its
    sigGen tcId rather than repeating them."""
    cases = []
    for message in ("", b"pubsign".hex()):
        tr, m = mu(keys[0]["pk"], message)
        cases.append({"keygen": keys[0]["tcId"], "message": message, "tr": tr, "mu": m})
    for c in signed:
        tr, m = mu(c["pk"], c["message"])
        cases.append({"siggen": c["tcId"], "tr": tr, "mu": m})
    write("mldsa87-mu.json", {
        "description": "External mu for ML-DSA-87 with the empty context string (FIPS 204 "
                       "section 6.2): tr = SHAKE256(pk, 64) and mu = SHAKE256(tr || 0x00 || 0x00 "
                       "|| M, 64), M' being 0x00 (pure), then the context's length 0, then M. "
                       "A case names its public key by a tcId of mldsa87-keygen.json (with its "
                       "message here), or its key and message by a tcId of mldsa87-siggen.json.",
        "source": "Python's hashlib.shake_256, over public keys and messages from "
                  + source("ML-DSA-keyGen-FIPS204") + " and " + source("ML-DSA-sigGen-FIPS204"),
        "cases": cases,
    })


def sha384() -> None:
    """Byte-aligned messages only: pubsign hashes bytes. Every one up to 128
    bytes, and the four longest, which cross many blocks."""
    name = "SHA2-384-1.0"
    tests = [t for g in groups(acvp(name), testType="AFT") for t in g["tests"] if t["len"] % 8 == 0]
    longest = sorted(tests, key=lambda t: t["len"])[-4:]
    chosen = [t for t in tests if t["len"] <= 1024] + longest
    write("sha2-384.json", {
        "description": "SHA2-384 (FIPS 180-4) of byte-aligned messages: every ACVP AFT case "
                       "up to 128 bytes, and the four longest.",
        "source": source(name),
        "cases": [{"tcId": t["tcId"], "message": low(t["msg"]) if t["len"] else "", "digest": low(t["md"])}
                  for t in sorted(chosen, key=lambda t: t["tcId"])],
    })


def ed25519() -> None:
    name = "EDDSA-SigVer-1.0"
    cases = [{"tcId": t["tcId"], "pk": low(t["q"]), "message": low(t["message"]),
              "signature": low(t["signature"]), "testPassed": t["testPassed"], "reason": t["reason"]}
             for g in groups(acvp(name), curve="ED-25519", preHash=False) for t in g["tests"]]
    write("ed25519-sigver.json", {
        "description": "Pure Ed25519 signature verification (FIPS 186-5, RFC 8032): whether "
                       "NIST accepts each signature. pubsign verifies Ed25519 only as legacy.",
        "source": source(name),
        "cases": cases,
    })


if __name__ == "__main__":
    keys = keygen()
    signed = siggen()
    sigver()
    external_mu(keys, signed)
    sha384()
    ed25519()
