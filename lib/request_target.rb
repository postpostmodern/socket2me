# frozen_string_literal: true

module Socket2Me
  # Decides whether a request target (the path and optional query string that
  # arrived over the tunnel) is safe to put on a request line at all. This runs
  # before the allowlist, and it exists so that a path which *matches* an allowed
  # pattern cannot end up somewhere else once the local app has interpreted it.
  #
  # The target is later sent to the local app byte for byte (see LocalApp), so
  # these checks and the allowlist look at exactly what the app will receive.
  module RequestTarget
    CONTROL_CHARACTER = /[\x00-\x1f\x7f]/n
    WHITESPACE_OR_CONTROL = /[\x00-\x20\x7f]/n
    # Percent-encoding can be nested. Each layer is peeled off and checked; a
    # target nested deeper than this is refused rather than trusted.
    MAX_DECODES = 5

    module_function

    # Returns nil when the target is acceptable, or a short reason when it is not.
    def problem(target)
      return "not a string" unless target.is_a?(String)

      raw = target.b
      # "//host/path" is a path to us but a different host to anything that
      # resolves it as a URL, and a target must be a path.
      return "must start with a single /" unless raw.start_with?("/") && !raw.start_with?("//")
      # Whitespace or a control character would break out of the request line.
      return "contains whitespace or a control character" if raw.match?(WHITESPACE_OR_CONTROL)
      return "contains a fragment" if raw.include?("#")

      path_problem(raw.split("?", 2).first)
    end

    # Looks at the path as sent and after each round of percent-decoding,
    # because the local app (or something in front of it) may decode before it
    # resolves ".." segments.
    #
    # The query string is split off first and deliberately not examined: an
    # encoded "?" in the path must not be able to hide what follows it, and
    # ".." or an encoded newline inside a query value is ordinary data.
    def path_problem(path)
      form = path
      (MAX_DECODES + 1).times do
        return "contains an encoded control character" if form.match?(CONTROL_CHARACTER)
        return "contains a backslash" if form.include?("\\")
        return "contains a .. segment" if form.split("/").any? { |segment| parent?(segment) }

        decoded = decode(form)
        return nil if decoded == form

        form = decoded
      end
      "is percent-encoded too many times over"
    end

    # ".." on its own, or followed by something a server might cut off before
    # resolving it: path parameters ("..;x"), or a "?" or "#" that only appeared
    # after decoding.
    def parent?(segment)
      segment[/\A[^;?#]*/] == ".."
    end

    # Lenient percent-decoding: a malformed escape is left as it is.
    def decode(string)
      string.gsub(/%\h\h/n) { |escape| escape[1, 2].hex.chr }
    end
  end
end
