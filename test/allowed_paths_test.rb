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
  # the two YAML lists below are a dangling "-" and a commented-out entry.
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
    paths = Socket2Me::AllowedPaths.new(["^/assets/.*", ".*"])
    refute paths.allow?("/assets/\xFF".b)
    assert paths.allow?("/assets/caf\xC3\xA9".b)
  end

  # Ruby matches most patterns in time proportional to the target, but not one
  # with a back-reference. This one tries every way of splitting forty "a"s
  # before giving up, which would take longer than anyone will wait.
  def test_a_pattern_that_runs_away_is_cut_off_and_allows_nothing
    paths = Socket2Me::AllowedPaths.new(['^/(a+)+\1b$'])
    assert paths.allow?("/aab")
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    refute paths.allow?("/#{"a" * 40}")
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 3
  end

  def test_reports_patterns_that_are_not_tied_to_the_start
    paths = Socket2Me::AllowedPaths.new(["^/webhooks/.*", "/hooks/", "\\A/mcp\\z", "admin"])
    assert_equal ["/hooks/", "admin"], paths.unanchored
    # Why it matters: the loose pattern is satisfied by the query string alone.
    assert paths.allow?("/secrets?next=/hooks/")
  end
end
