Feature: The signing policy
  A policy names the algorithms that sign, those whose signatures are
  accepted, the hash, and the one legacy rule: a legacy signature counts
  only when a current one attests it, never by date. The trust anchor is
  not in it: that is the repository's own configuration.

  Background:
    Given a scratch directory
    And the program under test is "pubsign"

  Scenario: The default policy is accepted
    Given a file "policy.json" holding:
      """
      {"sign": ["mldsa87"], "accept": ["mldsa87", "ed25519"], "hash": "sha2-384", "legacy": "attested"}
      """
    When I run "pubsign policy policy.json"
    Then it succeeds
    And the JSON it prints has "hash" equal to "sha2-384"
    And the JSON it prints has "legacy" equal to "attested"

  Scenario: A legacy algorithm does not sign
    Given a file "policy.json" holding:
      """
      {"sign": ["ed25519"], "accept": ["ed25519"], "hash": "sha2-384", "legacy": "attested"}
      """
    When I run "pubsign policy policy.json"
    Then the exit code is 1
    And stderr mentions "ed25519 is legacy"

  Scenario: A reserved algorithm does not sign
    Given a file "policy.json" holding:
      """
      {"sign": ["mldsa87", "slh-dsa"], "accept": ["mldsa87", "slh-dsa"], "hash": "sha2-384", "legacy": "attested"}
      """
    When I run "pubsign policy policy.json"
    Then the exit code is 1
    And stderr mentions "slh-dsa is reserved"

  Scenario: An algorithm that signs must be accepted
    Given a file "policy.json" holding:
      """
      {"sign": ["mldsa87"], "accept": ["ed25519"], "hash": "sha2-384", "legacy": "attested"}
      """
    When I run "pubsign policy policy.json"
    Then the exit code is 1
    And stderr mentions "mldsa87 signs, but accept does not name it"

  Scenario: The legacy hash identifies nothing new
    Given a file "policy.json" holding:
      """
      {"sign": ["mldsa87"], "accept": ["mldsa87"], "hash": "sha2-256", "legacy": "attested"}
      """
    When I run "pubsign policy policy.json"
    Then the exit code is 1
    And stderr mentions "sha2-256 is legacy"

  Scenario: A legacy rule by date is refused
    Given a file "policy.json" holding:
      """
      {"sign": ["mldsa87"], "accept": ["mldsa87", "ed25519"], "hash": "sha2-384", "legacy": {"until": "2030-01-01"}}
      """
    When I run "pubsign policy policy.json"
    Then the exit code is 1
    And stderr mentions "bad policy"

  Scenario: The trust anchor is not part of a policy
    Given a file "policy.json" holding:
      """
      {"sign": ["mldsa87"], "accept": ["mldsa87"], "hash": "sha2-384", "legacy": "attested", "anchor": "pub:sha2-256:abc"}
      """
    When I run "pubsign policy policy.json"
    Then the exit code is 1
    And stderr mentions "unknown field `anchor`"

  Scenario: An unattested legacy signature does not count
    Given a file "policy.json" holding:
      """
      {"sign": ["mldsa87"], "accept": ["mldsa87", "ed25519"], "hash": "sha2-384", "legacy": "attested"}
      """
    When I run "pubsign policy policy.json --accepts ed25519"
    Then the exit code is 1
    And stderr mentions "counts only when a current signature attests it"

  Scenario: An attested legacy signature counts
    Given a file "policy.json" holding:
      """
      {"sign": ["mldsa87"], "accept": ["mldsa87", "ed25519"], "hash": "sha2-384", "legacy": "attested"}
      """
    When I run "pubsign policy policy.json --accepts ed25519 --attested"
    Then it succeeds
    And it prints "accepted"
