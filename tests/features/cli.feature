Feature: The pubsign command

  Background:
    Given the program under test is "pubsign"

  Scenario: --version prints the version
    When I run "pubsign --version"
    Then it succeeds
    And it prints its name and the version Cargo.toml states

  Scenario: --help lists the commands
    When I run "pubsign --help"
    Then it succeeds
    And it prints a line matching "  attach --request FILE*"

  Scenario: No arguments prints the usage and fails
    When I run "pubsign"
    Then the exit code is 2
    And stderr mentions "usage: pubsign"

  Scenario: An unknown command is a usage error
    When I run "pubsign frobnicate"
    Then the exit code is 2
    And stderr mentions "unknown command"
