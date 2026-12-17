# frozen_string_literal: true

require "test_helper"
require "request_target"

class RequestTargetTest < Minitest::Test
  def test_ordinary_targets_are_fine
    [
      "/",
      "/webhooks/stripe",
      "/jobs/123?b=2&a=1&a=3",
      "/assets/app-0f3a.js",
      "/oauth/callback?state=x%2By&redirect_uri=https%3A%2F%2Fex.com%2Fcb",
      "/files/a..b/report.v2.pdf",
      "/.well-known/oauth-authorization-server",
      "/50%25off",
      "/search/100%",
    ].each { |target| assert_nil problem(target), target }
  end

  # ".." and encoded newlines are ordinary data inside a query string.
  def test_query_string_is_not_examined
    assert_nil problem("/search?q=../../etc&note=line1%0Aline2&path=a%5Cb")
  end

  def test_dot_dot_segments_are_refused
    [
      "/assets/../admin",
      "/assets/..",
      "/assets/%2e%2e/admin",
      "/assets/.%2E/admin",
      "/assets/%252e%252e/admin",
      "/assets/..%2fadmin",
      "/assets/..%252fadmin",
      "/assets/..;x=1/admin",
    ].each { |target| assert_equal "contains a .. segment", problem(target), target }
  end

  # The bypass this replaced: the old check decoded first and then cut the path
  # at "?" or "#", so an encoded one hid everything after it.
  def test_encoded_question_mark_or_hash_cannot_hide_a_traversal
    [
      "/assets/%3f/../../admin",
      "/assets/%3F/../../admin",
      "/assets/%23/../../admin",
      "/assets/%253f/../../admin",
    ].each { |target| assert_equal "contains a .. segment", problem(target), target }
  end

  # Each layer of encoding is peeled off and checked. A target wrapped more
  # times than the check will follow is refused, not waved through.
  def test_encoding_is_followed_down_and_refused_when_too_deep
    wrap = ->(text, times) { times.times.reduce(text) { |t, _| t.gsub("%", "%25") } }
    (0..4).each do |depth|
      assert_equal "contains a .. segment", problem("/assets/#{wrap.call("%2e%2e", depth)}/admin"), "depth #{depth}"
    end
    assert_equal "is percent-encoded too many times over", problem("/assets/#{wrap.call("%2e%2e", 6)}/admin")
    assert_equal "is percent-encoded too many times over", problem("/assets/#{wrap.call("%41", 6)}")
  end

  # What a server might cut off before resolving the segment: path parameters,
  # or a "?" or "#" that only appears once the path has been decoded.
  def test_dot_dot_followed_by_something_a_server_may_drop_is_refused
    ["/assets/..;/admin", "/assets/..;a=b;c/admin", "/assets/..%3bx/admin", "/assets/..%3fx/admin",
     "/assets/..%23/admin", "/assets/%2e%2e%3b/admin"].each do |target|
      assert_equal "contains a .. segment", problem(target), target
    end
    # Dots that are part of a longer name are not a parent segment.
    ["/assets/..x/a", "/assets/...;x/a", "/assets/a..;x/a", "/assets/.;x/a"].each do |target|
      assert_nil problem(target), target
    end
  end

  def test_targets_that_name_another_host_are_refused
    ["//127.0.0.1:5082/echo", "//169.254.169.254/latest/meta-data", "//example.com"].each do |target|
      assert_equal "must start with a single /", problem(target), target
    end
  end

  def test_targets_that_are_not_paths_are_refused
    ["http://example.com/x", "example.com/x", "", "*", "?x=1"].each do |target|
      assert_equal "must start with a single /", problem(target), target.inspect
    end
  end

  def test_anything_that_could_break_the_request_line_is_refused
    ["/a b", "/a\r\nHost: evil", "/a\tb", "/a\x00b", "/a\x7f", "/a?x=1 HTTP/1.1"].each do |target|
      assert_equal "contains whitespace or a control character", problem(target), target.inspect
    end
  end

  def test_encoded_control_characters_in_the_path_are_refused
    ["/a%0d%0ab", "/a%00b", "/a%250ab"].each do |target|
      assert_equal "contains an encoded control character", problem(target), target
    end
  end

  def test_backslashes_are_refused
    ["/a\\b", "/a%5cb", "/a%255Cb"].each do |target|
      assert_equal "contains a backslash", problem(target), target
    end
  end

  def test_fragments_are_refused
    assert_equal "contains a fragment", problem("/a#b")
  end

  def test_non_strings_are_refused
    [nil, 5, ["/a"], { "path" => "/a" }].each do |target|
      assert_equal "not a string", problem(target), target.inspect
    end
  end

  private

  def problem(target)
    Socket2Me::RequestTarget.problem(target)
  end
end
