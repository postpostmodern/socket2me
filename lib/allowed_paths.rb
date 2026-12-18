# frozen_string_literal: true

module Socket2Me
  # The user’s allowlist: regular expressions that a request’s path and query
  # string must match for the request to be forwarded.
  #
  # Every pattern is matched from the start of the target, as if it began
  # with \A, whether it starts with ^ or not. Otherwise a pattern could be
  # satisfied by the query string alone: /webhooks/ would allow
  # /admin?next=/webhooks/, and so would the second half of ^/hooks/|/webhooks/.
  class AllowedPaths
    # How long one pattern may spend on one request target. Everything here
    # runs on one thread, so a pattern that backtracks badly on a crafted
    # target holds up the whole client for that long. Matching a path takes
    # far less.
    MATCH_SECONDS = 0.1

    attr_reader :sources

    def initialize(patterns)
      unless patterns.is_a?(Array)
        raise ArgumentError, "local.allowed_paths must be a list of patterns, not #{patterns.inspect}"
      end

      @sources = patterns
      @patterns = patterns.each_with_index.map { |pattern, index| compile(pattern, index) }
    end

    def empty?
      @patterns.empty?
    end

    def allow?(target)
      # Fail closed: with no patterns configured, allow nothing.
      return false if @patterns.empty?

      # The target is bytes. Patterns are text, so it is read as UTF-8, and a
      # target that is not valid UTF-8 matches nothing.
      text = target.dup.force_encoding(Encoding::UTF_8)
      return false unless text.valid_encoding?

      @patterns.any? { |regex| regex.match?(text) }
    rescue Regexp::TimeoutError
      false
    end

    private

    # An entry that is not a non-empty string is refused outright. A dangling
    # "-" in the YAML list parses as nil, as does "- # pattern" (a dash whose
    # value is commented out), and a pattern built from nil or "" matches every
    # path. So does any pattern that can match without consuming anything,
    # such as "^" alone, one with a stray "|" at the end, or "()": anchored at
    # the start, it matches every target there.
    #
    # The pattern is compiled on its own first, so that one with a stray “)”
    # is refused rather than allowed to close the anchoring group early.
    def compile(pattern, index)
      unless pattern.is_a?(String) && !pattern.strip.empty?
        raise ArgumentError,
              "allowed_paths entry #{index + 1} is #{pattern.inspect}: each entry must be a non-empty pattern"
      end

      Regexp.new(pattern)
      regex = Regexp.new("\\A(?:#{pattern})", timeout: MATCH_SECONDS)
      return regex unless regex.match?("")

      raise ArgumentError, "allowed_paths entry #{index + 1} (#{pattern.inspect}) matches every path; " \
                           "to allow every path on purpose, write ^/.*"
    rescue RegexpError => e
      raise ArgumentError, "Invalid regex pattern in allowed_paths: #{pattern.inspect} - #{e.message}"
    end
  end
end
