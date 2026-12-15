"""pubsign's own Givens and Whens; every Then is pubtest's.

Every scenario drives the built `pubsign` command, found by pubtest from
PUBSIGN_BIN_DIR, as a script would: byte strings in hexadecimal, requests
and policies as JSON. Nothing here imports the Rust, so an implementation
in another language that provides the same command runs this suite.

The vector scenarios read testdata/, which tools/vectors/generate.py writes
from NIST's ACVP server and Python's hashlib, and run each case through the
command. Their When keeps, as its result, how many cases ran and the
distinct outcomes they came to, for pubtest's Thens to compare.
"""

from __future__ import annotations

import base64
import json
import tomllib
from pathlib import Path

import pytest
from pubtest.core import Result
from pubtest.plugin import run_program
from pubtest.steps import phrase
from pubtest.steps.result import outcome as outcome_of
from pytest_bdd import given, scenarios, then, when

scenarios("../features")

REPO = Path(__file__).resolve().parents[2]
TESTDATA = REPO / "testdata"


@pytest.fixture
def pubsign(binary):
    """`pubsign(*args)`: the command's run, as a pubtest Result."""
    program = str(binary("pubsign"))

    def run(*args: str, cwd: Path | None = None) -> Result:
        done = run_program([program, *args], None, cwd or Path.cwd(), None, 120)
        return Result(code=done.code, stdout=done.stdout, stderr=done.stderr, argv=done.argv)

    return run


def outcome(run: Result) -> str:
    """What one run came to: `valid` or its output on success, else its message."""
    if run.code == 0:
        return run.stdout.strip()
    return run.stderr.strip().splitlines()[0]


def load(name: str) -> dict:
    return json.loads((TESTDATA / name).read_text())


# --- vectors -----------------------------------------------------------------


@given(phrase('the cases of "{name}"'))
def all_cases(ctx, name):
    ctx.cases = load(name)["cases"]


@given(phrase('the cases of "{name}" signed under the empty context'))
def empty_context_cases(ctx, name):
    ctx.cases = [c for c in load(name)["cases"] if c["context"] == ""]


@given(phrase('the cases of "{name}" signed under a non-empty context'))
def context_cases(ctx, name):
    ctx.cases = [c for c in load(name)["cases"] if c["context"] != ""]


@given(phrase('the pure cases of "{name}" NIST accepts'))
def accepted_cases(ctx, name):
    ctx.cases = [c for c in load(name)["pure"] if c["testPassed"]]


@given(phrase('the pure cases of "{name}" NIST rejects'))
def rejected_cases(ctx, name):
    ctx.cases = [c for c in load(name)["pure"] if not c["testPassed"]]


@given(phrase('the external mu cases of "{name}"'))
def mu_cases(ctx, name):
    keys = {c["tcId"]: c for c in load("mldsa87-keygen.json")["cases"]}
    signed = {c["tcId"]: c for c in load("mldsa87-siggen.json")["cases"]}
    ctx.cases = []
    for case in load(name)["cases"]:
        if "siggen" in case:
            source = signed[case["siggen"]]
            ctx.cases.append({**case, "pk": source["pk"], "message": source["message"]})
        else:
            ctx.cases.append({**case, "pk": keys[case["keygen"]]["pk"]})


def each(ctx, run_case):
    """Run every case; the result is how many ran, and the distinct outcomes."""
    def run_all():
        assert ctx.cases, "no cases"
        outcomes = sorted({run_case(case) for case in ctx.cases})
        return {"cases": len(ctx.cases), "outcomes": outcomes}
    ctx.attempt(run_all)


@when("pubsign derives a key pair from each case's seed")
def derive_each(ctx, pubsign):
    def run_case(case):
        run = pubsign("keygen", "--seed", case["seed"])
        if run.code != 0:
            return outcome(run)
        made = json.loads(run.stdout)
        same = made["public_key"] == case["pk"] and made["private_key"] == case["sk"]
        return "the key pair NIST derives" if same else "another key pair"
    each(ctx, run_case)


@when("pubsign verifies each case's ML-DSA-87 signature")
def verify_each_mldsa(ctx, pubsign):
    each(ctx, lambda c: outcome(pubsign("verify", "mldsa87", "--public-key", c["pk"],
                                        "--message", c["message"], "--signature", c["signature"])))


@when("pubsign verifies each case's Ed25519 signature")
def verify_each_ed25519(ctx, pubsign):
    def run_case(case):
        verdict = outcome(pubsign("verify", "ed25519", "--public-key", case["pk"],
                                  "--message", case["message"], "--signature", case["signature"]))
        agrees = (verdict == "valid") == case["testPassed"]
        return "NIST's verdict" if agrees else f"not NIST's verdict on case {case['tcId']}: {verdict}"
    each(ctx, run_case)


@when("pubsign computes each case's external mu")
def mu_each(ctx, pubsign):
    def run_case(case):
        got = outcome(pubsign("mu", "--public-key", case["pk"], "--message", case["message"]))
        return "hashlib's mu" if got == case["mu"] else f"another mu for {case}"
    each(ctx, run_case)


@when(phrase('pubsign hashes each case\'s message with "{hash}"'))
def digest_each(ctx, pubsign, hash):  # noqa: A002 - the step's own word
    def run_case(case):
        got = outcome(pubsign("digest", hash, "--message", case["message"]))
        return "NIST's digest" if got == case["digest"] else f"another digest for case {case['tcId']}"
    each(ctx, run_case)


# --- keys, requests and signatures ----------------------------------------------


@given(phrase('a throwaway key "{key_ref}" from the seed "{seed}"'))
def throwaway_key(ctx, pubsign, key_ref, seed):
    run = pubsign("keygen", "--seed", seed)
    assert run.code == 0, run.describe()
    keys = getattr(ctx, "keys", {})
    keys[key_ref] = {"seed": seed, "public_key": json.loads(run.stdout)["public_key"]}
    ctx.keys = keys


def prepared(ctx, pubsign, tmp_path, key_ref, message_id, purpose, message):
    run = pubsign("prepare", "--key-ref", key_ref, "--public-key", ctx.keys[key_ref]["public_key"],
                  "--message-id", message_id, "--purpose", purpose, "--message", message.encode().hex())
    assert run.code == 0, run.describe()
    path = tmp_path / f"request-{key_ref.replace('/', '_')}-{message.encode().hex()}.json"
    path.write_text(run.stdout)
    return path


def signed(pubsign, ctx, key_ref, request, message):
    run = pubsign("local-sign", "--seed", ctx.keys[key_ref]["seed"], "--key-ref", key_ref,
                  "--request", str(request), "--message", message.encode().hex())
    assert run.code == 0, run.describe()
    return run.stdout.strip()


@given(phrase('a request to sign "{message}" with "{key_ref}"'))
def a_request(ctx, pubsign, tmp_path, message, key_ref):
    ctx.request = prepared(ctx, pubsign, tmp_path, key_ref, "msg-1", "release", message)
    ctx.message = message


@given(phrase('"{key_ref}" signed the request'))
def key_signed(ctx, pubsign, key_ref):
    ctx.signature = signed(pubsign, ctx, key_ref, ctx.request, ctx.message)


@given(phrase('"{key_ref}" signed a request for "{message}" instead'))
def signed_another(ctx, pubsign, tmp_path, key_ref, message):
    other = prepared(ctx, pubsign, tmp_path, key_ref, "msg-2", "release", message)
    ctx.signature = signed(pubsign, ctx, key_ref, other, message)


@given("one byte of the signature is changed")
def flip_a_byte(ctx):
    raw = bytearray.fromhex(ctx.signature)
    raw[100] ^= 0x01
    ctx.signature = raw.hex()


@given(phrase('the request also carries the context "{context}"'))
def add_context(ctx, context):
    request = json.loads(ctx.request.read_text())
    ctx.request.write_text(json.dumps({**request, "context": context}))


@when(phrase('pubsign prepares a request to sign "{message}" with "{key_ref}", as "{message_id}" for "{purpose}"'))
def prepare(ctx, pubsign, message, key_ref, message_id, purpose):
    ctx.ran(pubsign("prepare", "--key-ref", key_ref, "--public-key", ctx.keys[key_ref]["public_key"],
                    "--message-id", message_id, "--purpose", purpose, "--message", message.encode().hex()))


@when("pubsign attaches the signature to the request")
def attach(ctx, pubsign):
    ctx.ran(pubsign("attach", "--request", str(ctx.request), "--message", ctx.message.encode().hex(),
                    "--signature", ctx.signature))


@when(phrase('pubsign attaches the signature to the request for the message "{message}"'))
def attach_other_message(ctx, pubsign, message):
    ctx.ran(pubsign("attach", "--request", str(ctx.request), "--message", message.encode().hex(),
                    "--signature", ctx.signature))


@when(phrase('"{key_ref}" signs the request'))
def sign_request(ctx, pubsign, key_ref):
    ctx.ran(pubsign("local-sign", "--seed", ctx.keys[key_ref]["seed"], "--key-ref", key_ref,
                    "--request", str(ctx.request), "--message", ctx.message.encode().hex()))


@when(phrase('"{key_ref}" signs the request twice'))
def sign_twice(ctx, pubsign, key_ref):
    def twice():
        first, second = (signed(pubsign, ctx, key_ref, ctx.request, ctx.message) for _ in range(2))
        attached = [outcome(pubsign("attach", "--request", str(ctx.request), "--message",
                                    ctx.message.encode().hex(), "--signature", s)).startswith("{")
                    for s in (first, second)]
        return {"different": first != second, "both attach": all(attached)}
    ctx.attempt(twice)


@when(phrase('pubsign verifies the signature with the context "{context}"'))
def verify_with_context(ctx, pubsign, context):
    key = ctx.keys[json.loads(ctx.request.read_text())["key_ref"]]
    ctx.ran(pubsign("verify", "mldsa87", "--public-key", key["public_key"], "--message",
                    ctx.message.encode().hex(), "--signature", ctx.signature, "--context", context))


# --- Cloud KMS's asymmetricSign, as data ------------------------------------------


def crc32c(data: bytes) -> int:
    """CRC32C (Castagnoli), as KMS computes it, written here from RFC 3720."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
    return crc ^ 0xFFFFFFFF


def kms_answer(ctx, pubsign, tmp_path, *, verified=True, changed=False, name=None):
    """KMS's answer to the request's call: the key's signature, made here
    with the throwaway key, as KMS would send it."""
    request = json.loads(ctx.request.read_text())
    signature = bytes.fromhex(signed(pubsign, ctx, request["key_ref"], ctx.request, ctx.message))
    crc = crc32c(signature)
    if changed:
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    answer = {
        "name": name or request["key_ref"],
        "signature": base64.b64encode(signature).decode(),
        "signatureCrc32c": str(crc),
        "verifiedDigestCrc32c": verified,
        "protectionLevel": "SOFTWARE",
    }
    ctx.response = tmp_path / "kms-answer.json"
    ctx.response.write_text(json.dumps(answer))


@given("KMS signed the call")
def kms_signed(ctx, pubsign, tmp_path):
    kms_answer(ctx, pubsign, tmp_path)


@given("KMS signed the call, without verifying the mu's CRC32C")
def kms_unverified(ctx, pubsign, tmp_path):
    kms_answer(ctx, pubsign, tmp_path, verified=False)


@given("KMS signed the call, and its signature changed on the way")
def kms_changed(ctx, pubsign, tmp_path):
    kms_answer(ctx, pubsign, tmp_path, changed=True)


@given("KMS signed the call, answering for another key version")
def kms_other_version(ctx, pubsign, tmp_path):
    key_ref = json.loads(ctx.request.read_text())["key_ref"]
    kms_answer(ctx, pubsign, tmp_path, name=key_ref[: key_ref.rindex("/")] + "/2")


@when("pubsign writes the KMS call for the request")
def kms_request(ctx, pubsign):
    ctx.ran(pubsign("kms-request", "--request", str(ctx.request)))


@when("pubsign reads the signature in KMS's answer")
def kms_signature(ctx, pubsign):
    ctx.ran(pubsign("kms-signature", "--request", str(ctx.request), "--response", str(ctx.response)))


@when("pubsign attaches the signature in KMS's answer")
def kms_attach(ctx, pubsign):
    read = pubsign("kms-signature", "--request", str(ctx.request), "--response", str(ctx.response))
    assert read.code == 0, read.describe()
    ctx.ran(pubsign("attach", "--request", str(ctx.request), "--message", ctx.message.encode().hex(),
                    "--signature", read.stdout.strip()))


@then("it prints its name and the version Cargo.toml states")
def prints_own_version(pubtest_ctx, result):
    # Read from Cargo.toml, never written here: a release bumps the version,
    # and a scenario naming one fails the release that changes it.
    package = tomllib.loads((REPO / "Cargo.toml").read_text())["package"]
    run = outcome_of(pubtest_ctx, result)
    assert run.stdout.strip() == f"{package['name']} {package['version']}", run.stdout
