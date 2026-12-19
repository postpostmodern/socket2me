# frozen_string_literal: true

require "test_helper"
require "yaml"
require "allowed_paths"

class AllowedPathsTest < Minitest::Test
  def test_no_patterns_allows_nothing
    paths = Socket2Me::AllowedPaths.new([])
    assert paths.empty?
    refute paths.allow?("/anything")
  end

  def test_matches_any_pattern
    paths = Socket2Me::AllowedPaths.new(["^/webhooks/.*", "^/mcp$"])
    assert paths.allow?("/webhooks/stripe")
    assert paths.allow?("/mcp")
    refute paths.allow?("/admin")
  end

  # The pattern sees the query string too, so an end anchor excludes it.
  def test_patterns_match_against_the_query_string_as_well
    paths = Socket2Me::AllowedPaths.new(["^/mcp$"])
    refute paths.allow?("/mcp?x=1")
  end

  def test_invalid_pattern_is_reported
    assert_raises(ArgumentError) { Socket2Me::AllowedPaths.new(["("]) }
  end

  # An empty pattern matches every path. These are easy to write by accident:
  # the two YAML lists below are a dangling "-" and a dash whose value is
  # commented out.
  def test_an_entry_that_is_not_a_pattern_stops_the_client_from_starting
    [nil, "", "   ", 5, true, ["^/a"], { "a" => 1 }].each do |entry|
      error = assert_raises(ArgumentError, entry.inspect) { Socket2Me::AllowedPaths.new(["^/webhooks/.*", entry]) }
      assert_match(/entry 2/, error.message)
    end
    ["- ^/webhooks/.*\n-\n", "- ^/webhooks/.*\n- # ^/old/.*\n"].each do |yaml|
      assert_raises(ArgumentError, yaml) { Socket2Me::AllowedPaths.new(YAML.safe_load(yaml)) }
    end
  end

  def test_a_target_that_is_not_utf8_matches_nothing
    paths = Socket2Me::AllowedPaths.new(["^/assets/.*", "^/.*"])
    refute paths.allow?("/assets/\xFF".b)
    assert paths.allow?("/assets/caf\xC3\xA9".b)
  end

  # Ruby matches most patterns in time proportional to the target, but not one
  # with a back-reference. This one tries every way of splitting forty "a"s
  # before giving up, which would take longer than anyone will wait, and holds
  # up every other fiber while it runs.
  def test_a_pattern_that_runs_away_is_cut_off_quickly_and_allows_nothing
    paths = Socket2Me::AllowedPaths.new(['^/(a+)+\1b$'])
    assert paths.allow?("/aab")
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    refute paths.allow?("/#{"a" * 40}")
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 0.5
  end

  # Every pattern is matched from the start of the target, with or without ^.
  # Otherwise the query string alone could satisfy it.
  def test_every_pattern_is_tied_to_the_start
    paths = Socket2Me::AllowedPaths.new(["/hooks/", "^/mcp|/status", "\\A/up\\z"])
    %w[/hooks/x /mcp /status /up].each { |target| assert paths.allow?(target), target }
    ["/secrets?next=/hooks/", "/admin?x=/status", "/x/mcp", "/admin/hooks/"].each do |target|
      refute paths.allow?(target), target
    end
  end

  # Only the pattern is anchored, not the end of the target.
  def test_a_pattern_still_matches_a_prefix
    assert Socket2Me::AllowedPaths.new(["/hooks"]).allow?("/hooks/stripe?a=1")
  end

  # A stray ")" would close the anchoring group early and leave the rest of the
  # pattern free to match anywhere.
  def test_a_pattern_that_would_escape_the_anchor_is_refused
    ["^/hooks/)|(/status", "/a)|(?:.*"].each do |pattern|
      assert_raises(ArgumentError, pattern) { Socket2Me::AllowedPaths.new([pattern]) }
    end
  end

  # Anchored at the start, a pattern that can match nothing at all matches
  # every target there. These are easy to write by accident.
  def test_a_pattern_that_matches_without_consuming_anything_is_refused
    ["^", "^/hooks/.*|", "()", ".*", "(/hooks/)?", "^/?"].each do |pattern|
      error = assert_raises(ArgumentError, pattern) { Socket2Me::AllowedPaths.new(["^/webhooks/", pattern]) }
      assert_match(/entry 2 .* matches every path/, error.message)
    end
    assert Socket2Me::AllowedPaths.new(["^/.*"]).allow?("/anything")
  end

  # `allowed_paths:` with every entry commented out is nil, and one pattern
  # written without its "-" is a string.
  def test_the_patterns_must_be_a_list
    [nil, "^/hooks/.*", { "a" => 1 }, 5].each do |value|
      error = assert_raises(ArgumentError, value.inspect) { Socket2Me::AllowedPaths.new(value) }
      assert_match(/must be a list/, error.message)
    end
  end
end
