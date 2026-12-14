Feature: The algorithm and hash registry
  mldsa87 signs and verifies; ed25519 and sha2-256 are legacy; slh-dsa is a
  reserved id with nothing behind it; any other id is unknown.

  Background:
    Given the program under test is "pubsign"

  Scenario: A reserved algorithm verifies nothing
    When I run "pubsign verify slh-dsa --public-key 00 --message 00 --signature 00"
    Then the exit code is 1
    And stderr mentions "slh-dsa is reserved"

  Scenario: An unknown algorithm is refused
    When I run "pubsign verify mldsa65 --public-key 00 --message 00 --signature 00"
    Then the exit code is 1
    And stderr mentions "unknown algorithm id \"mldsa65\""

  Scenario: The legacy hash still hashes, to check what it identified
    When I run "pubsign digest sha2-256 --message 616263"
    Then it succeeds
    And it prints "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

  Scenario: A seed of the wrong length is refused
    When I run "pubsign keygen --seed 0102"
    Then the exit code is 1
    And stderr mentions "seed is 2 bytes, not 32"

  Scenario: A public key of the wrong length is refused
    When I run "pubsign mu --public-key 0102 --message 00"
    Then the exit code is 1
    And stderr mentions "ML-DSA-87 public key is 2 bytes, not 2592"
