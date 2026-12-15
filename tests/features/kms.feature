Feature: The Cloud KMS asymmetricSign call, as data
  A key held in Cloud KMS signs a request's mu. pubsign writes the call's
  body, with mu as digest.externalMu and its CRC32C, and reads the
  signature out of KMS's answer once KMS's CRC32Cs check out. The caller
  sends the call through its own client: pubsign reaches no network. The
  signature is then attached like any other, and verified against the
  public key and the message.

  Background:
    Given a throwaway key "projects/p/locations/europe-north1/keyRings/release-keys/cryptoKeys/release-pubsign-schryer/cryptoKeyVersions/1" from the seed "0909090909090909090909090909090909090909090909090909090909090909"
    And a request to sign "hello" with "projects/p/locations/europe-north1/keyRings/release-keys/cryptoKeys/release-pubsign-schryer/cryptoKeyVersions/1"

  Scenario: The call carries mu and its CRC32C, never the message
    When pubsign writes the KMS call for the request
    Then it succeeds
    And the JSON it prints has "path" equal to "v1/projects/p/locations/europe-north1/keyRings/release-keys/cryptoKeys/release-pubsign-schryer/cryptoKeyVersions/1:asymmetricSign"
    And it prints a line matching "*"externalMu": "*""
    And it prints a line matching "*"digestCrc32c": "*""
    And it does not print "68656c6c6f"
    And it does not print "aGVsbG8"

  Scenario: The signature in KMS's answer attaches
    Given KMS signed the call
    When pubsign attaches the signature in KMS's answer
    Then it succeeds
    And the JSON it prints has "message_id" equal to "msg-1"

  Scenario: An answer that does not say KMS verified the mu is refused
    Given KMS signed the call, without verifying the mu's CRC32C
    When pubsign reads the signature in KMS's answer
    Then the exit code is 1
    And stderr mentions "KMS did not verify the CRC32C of the mu it was sent"

  Scenario: A signature changed after KMS made it is refused
    Given KMS signed the call, and its signature changed on the way
    When pubsign reads the signature in KMS's answer
    Then the exit code is 1
    And stderr mentions "KMS's signature does not match its CRC32C"

  Scenario: An answer for another key version is refused
    Given KMS signed the call, answering for another key version
    When pubsign reads the signature in KMS's answer
    Then the exit code is 1
    And stderr mentions "KMS answered for"

  Scenario: A request whose key is not a KMS key version makes no call
    Given a throwaway key "key-a" from the seed "0707070707070707070707070707070707070707070707070707070707070707"
    And a request to sign "hello" with "key-a"
    When pubsign writes the KMS call for the request
    Then the exit code is 1
    And stderr mentions "is not a KMS key version's resource name"
