Feature: Prepare a request, attach its signature
  A key held elsewhere gets a request carrying the message's id, the
  purpose, the key, its public key and mu, never the message. The signature
  it sends back is attached only once it verifies against the public key
  and the message the request was prepared for.

  Background:
    Given a throwaway key "key-a" from the seed "0707070707070707070707070707070707070707070707070707070707070707"
    And a throwaway key "key-b" from the seed "0808080808080808080808080808080808080808080808080808080808080808"

  Scenario: A request carries what the signer needs, and not the message
    When pubsign prepares a request to sign "hello" with "key-a", as "msg-1" for "release"
    Then it succeeds
    And the JSON it prints has "message_id" equal to "msg-1"
    And the JSON it prints has "purpose" equal to "release"
    And the JSON it prints has "key_ref" equal to "key-a"
    And the JSON it prints has "algorithm" equal to "mldsa87"
    And the JSON it prints has "version" equal to "1"
    And it prints a line matching "*"mu":"*"*"
    And it does not print "68656c6c6f"

  Scenario: The key's signature is attached
    Given a request to sign "hello" with "key-a"
    And "key-a" signed the request
    When pubsign attaches the signature to the request
    Then it succeeds
    And the JSON it prints has "message_id" equal to "msg-1"
    And the JSON it prints has "key_ref" equal to "key-a"

  Scenario: A signature with one byte changed is refused
    Given a request to sign "hello" with "key-a"
    And "key-a" signed the request
    And one byte of the signature is changed
    When pubsign attaches the signature to the request
    Then the exit code is 1
    And stderr mentions "the signature does not verify"

  Scenario: The signature of another message is refused
    Given a request to sign "hello" with "key-a"
    And "key-a" signed a request for "goodbye" instead
    When pubsign attaches the signature to the request
    Then the exit code is 1
    And stderr mentions "the signature does not verify"

  Scenario: Another key's signature is refused
    Given a request to sign "hello" with "key-a"
    And "key-b" signed a request for "hello" instead
    When pubsign attaches the signature to the request
    Then the exit code is 1
    And stderr mentions "the signature does not verify"

  Scenario: A signature is not attached to another message than the request's
    Given a request to sign "hello" with "key-a"
    And "key-a" signed the request
    When pubsign attaches the signature to the request for the message "hello!"
    Then the exit code is 1
    And stderr mentions "not the one the request was prepared for"

  Scenario: A key refuses a request for another key
    Given a request to sign "hello" with "key-a"
    When "key-b" signs the request
    Then the exit code is 1
    And stderr mentions "the request is for another key"

  Scenario: Signing is hedged: the same request twice gives two signatures, both attached
    Given a request to sign "hello" with "key-a"
    When "key-a" signs the request twice
    Then the result's "different" is "true"
    And the result's "both attach" is "true"
