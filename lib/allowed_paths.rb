# frozen_string_literal: true

module Socket2Me
  # The user's allowlist: regular expressions that a request's path and query
  # string must match for the request to be forwarded.
  class AllowedPaths
    # How long one pattern may spend on one request target. A pattern that
    # backtracks badly on a crafted target would otherwise stall the whole
    # client, since everything here runs on one thread.
    MATCH_SECONDS = 1

    def initialize(patterns)
      @sources = Array(patterns)
      @patterns = @sources.each_with_index.map { |pattern, index| compile(pattern, index) }
    end

    def empty?
      @patterns.empty?
    end

    # Patterns that are not tied to the start of the target. They match anywhere
    # in the path *or the query string*, which is rarely what was meant:
    # `/webhooks/` allows `/admin?next=/webhooks/`.
    def unanchored
      @sources.map(&:to_s).reject { |source| source.start_with?("^", "\\A") }
    end

    def allow?(target)
      # Fail closed: with no patterns configured, allow nothing. An empty
      # allowlist previously meant "allow every path", which silently exposed
      # the entire local server if allowed_paths was omitted or blank.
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
    # "-" or a commented-out line in the YAML list parses as nil, and a pattern
    # built from nil or "" matches every path.
    def compile(pattern, index)
      return pattern if pattern.is_a?(Regexp)

      unless pattern.is_a?(String) && !pattern.strip.empty?
        raise ArgumentError,
          "allowed_paths entry #{index + 1} is #{pattern.inspect}: each entry must be a non-empty pattern"
      end

      Regexp.new(pattern, timeout: MATCH_SECONDS)
    rescue RegexpError => e
      raise ArgumentError, "Invalid regex pattern in allowed_paths: #{pattern.inspect} - #{e.message}"
    end
  end
end
