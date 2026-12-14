Feature: The empty context string, always
  pubsign signs and verifies ML-DSA-87 with the empty context string only
  (FIPS 204 section 5.2), and refuses a context wherever one could come in.

  Background:
    Given a throwaway key "key-a" from the seed "0707070707070707070707070707070707070707070707070707070707070707"
    And a request to sign "hello" with "key-a"
    And "key-a" signed the request

  Scenario: Verifying with a non-empty context is refused
    When pubsign verifies the signature with the context "6162"
    Then the exit code is 1
    And stderr mentions "empty context string only"

  Scenario: Verifying with the empty context, spelled out, is the same as without
    When pubsign verifies the signature with the context ""
    Then it succeeds
    And it prints "valid"

  Scenario: A request that carries a context is refused
    Given the request also carries the context "6162"
    When pubsign attaches the signature to the request
    Then the exit code is 1
    And stderr mentions "empty context string only"

  Scenario: A request that carries the empty context is refused too
    Given the request also carries the context ""
    When "key-a" signs the request
    Then the exit code is 1
    And stderr mentions "empty context string only"
