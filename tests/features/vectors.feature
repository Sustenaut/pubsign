Feature: NIST's test vectors
  The ML-DSA-87, SHA2-384 and Ed25519 vectors from NIST's ACVP server, and
  external mu from Python's hashlib, run case by case through the pubsign
  command. testdata/ holds them as JSON, which tools/vectors/generate.py
  writes from those sources and never from pubsign.

  Scenario: Every key pair is the one NIST derives from its seed
    Given the cases of "mldsa87-keygen.json"
    When pubsign derives a key pair from each case's seed
    Then the result's "cases" is "25"
    And the result's "outcomes" is "["the key pair NIST derives"]"

  Scenario: NIST's signatures under the empty context verify
    Given the cases of "mldsa87-siggen.json" signed under the empty context
    When pubsign verifies each case's ML-DSA-87 signature
    Then the result's "cases" is "2"
    And the result's "outcomes" is "["valid"]"

  Scenario: A signature NIST made under a non-empty context does not verify
    Given the cases of "mldsa87-siggen.json" signed under a non-empty context
    When pubsign verifies each case's ML-DSA-87 signature
    Then the result's "cases" is "28"
    And the result's "outcomes" is "["pubsign: the signature does not verify"]"

  Scenario: A signature NIST accepts only under its non-empty context is rejected
    Given the pure cases of "mldsa87-sigver.json" NIST accepts
    When pubsign verifies each case's ML-DSA-87 signature
    Then the result's "cases" is "3"
    And the result's "outcomes" is "["pubsign: the signature does not verify"]"

  Scenario: Every signature NIST rejects is rejected
    Given the pure cases of "mldsa87-sigver.json" NIST rejects
    When pubsign verifies each case's ML-DSA-87 signature
    Then the result's "cases" is "12"
    And the result's "outcomes" is "["pubsign: the signature does not verify"]"

  Scenario: External mu is the one Python's hashlib computes
    Given the external mu cases of "mldsa87-mu.json"
    When pubsign computes each case's external mu
    Then the result's "cases" is "32"
    And the result's "outcomes" is "["hashlib's mu"]"

  Scenario: SHA-384 digests are NIST's
    Given the cases of "sha2-384.json"
    When pubsign hashes each case's message with "sha2-384"
    Then the result's "cases" is "53"
    And the result's "outcomes" is "["NIST's digest"]"

  Scenario: Legacy Ed25519 verification agrees with NIST on every case
    Given the cases of "ed25519-sigver.json"
    When pubsign verifies each case's Ed25519 signature
    Then the result's "cases" is "5"
    And the result's "outcomes" is "["NIST's verdict"]"
