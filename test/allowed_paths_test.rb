# frozen_string_literal: true

require "test_helper"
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
end
