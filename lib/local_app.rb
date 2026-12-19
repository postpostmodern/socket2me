# frozen_string_literal: true

require "net/http"
require "openssl"

module Socket2Me
  # Sends one request to the configured local app and returns its response.
  #
  # Two properties matter here, and both are why this uses Net::HTTP directly
  # instead of an HTTP client library that builds URLs:
  #
  # - The connection always goes to the configured host and port. The request
  #   target never takes part in choosing where to connect.
  # - The target is written onto the request line byte for byte. Nothing resolves
  #   ".." segments, reorders the query string or re-encodes it on the way.
  #
  # A new connection is opened for each request, so requests can run
  # concurrently without sharing one.
  class LocalApp
    class ResponseTooLarge < StandardError; end

    Response = Struct.new(:status, :headers, :body)

    SSL_OPTIONS = %w[verify ca_file].freeze

    def initialize(config)
      @protocol = config.fetch("protocol").to_s
      @host = config.fetch("host").to_s
      @port = Integer(config.fetch("port"))
      @ssl = config.fetch("ssl", {})
      @open_timeout = Integer(config.fetch("open_timeout", 5))
      # The server gives up on a request after 30s; there is no point waiting longer.
      @read_timeout = Integer(config.fetch("timeout", 30))
      # The server refuses a response body over 16MB by default, and drops the
      # connection that announces one. Stay within that.
      @max_response_bytes = Integer(config.fetch("max_response_bytes", 16 * 1024 * 1024))

      unless %w[http https].include?(@protocol)
        raise ArgumentError, "local.protocol must be http or https, not #{@protocol.inspect}"
      end
      raise ArgumentError, "local.ssl must be a mapping of options, not #{@ssl.inspect}" unless @ssl.is_a?(Hash)

      unknown = @ssl.keys.map(&:to_s) - SSL_OPTIONS
      return if unknown.empty?

      raise ArgumentError,
            "unsupported local.ssl option(s): #{unknown.join(", ")} (supported: #{SSL_OPTIONS.join(", ")})"
    end

    def url_for(target)
      "#{@protocol}://#{@host}:#{@port}#{target}"
    end

    # `headers` is a Hash of String names to String values. Net::HTTP sets Host
    # (to the local host and port) and Content-Length itself.
    #
    # Response headers come back as a Hash of lowercase names to Arrays, one
    # entry per header line, so repeated headers such as Set-Cookie stay separate.
    def call(method:, target:, headers:, body:)
      request = Net::HTTPGenericRequest.new(method, !body.empty?, method != "HEAD", target, headers)
      request.body = body unless body.empty?
      send_only_what_was_sent(request, headers)

      http = open
      http.request(request) do |response|
        return Response.new(response.code.to_i, response.to_hash, read_body(response))
      end
    ensure
      http.finish if http&.started?
    end

    private

    # Connects to the local app’s addresses in turn until one accepts.
    # Net::HTTP is told which address to connect to, and still uses the
    # configured name for the Host header and for TLS.
    def open
      addresses = look_up
      addresses.each_with_index do |address, index|
        http = connection
        http.ipaddr = address
        return http.start
      rescue SystemCallError, Net::OpenTimeout
        raise if index == addresses.length - 1
      end
    end

    # The local app’s addresses, from the system’s resolver. The lookup runs on
    # a thread of its own because, inside the reactor, TCPSocket’s own lookup
    # holds up every fiber until it is done: a name the resolver is slow to
    # give up on (a missing “.local” name takes about five seconds) would
    # freeze the whole client, pings included, once per request.
    def look_up
      lookup = Thread.new do
        Thread.current.report_on_exception = false
        Addrinfo.getaddrinfo(@host, @port, nil, :STREAM).map(&:ip_address).uniq
      end
      lookup.join(@open_timeout) or raise Net::OpenTimeout, "the local app’s name did not resolve in time"
      lookup.value
    end

    # Net::HTTP adds Accept, User-Agent and Accept-Encoding to a request that
    # has none, which would tell the local app things the caller never said.
    # When it adds Accept-Encoding it also decompresses the response itself and
    # rewrites the response headers to match. Taking the three back out leaves
    # the request as the caller sent it and the response as the app sent it.
    #
    # Assigning nil (rather than calling delete) is what turns the decompression
    # off: Net::HTTP resets it whenever Accept-Encoding is assigned.
    def send_only_what_was_sent(request, headers)
      sent = headers.keys.map(&:downcase)
      request["accept"] = nil unless sent.include?("accept")
      request["user-agent"] = nil unless sent.include?("user-agent")
      request["accept-encoding"] = nil unless sent.include?("accept-encoding")
    end

    def connection
      # The explicit nil turns off proxy lookup from the environment: this
      # request is for the local app and must not be sent via http_proxy.
      http = Net::HTTP.new(@host, @port, nil)
      http.open_timeout = @open_timeout
      http.read_timeout = @read_timeout
      http.write_timeout = @read_timeout
      http.max_retries = 0
      if @protocol == "https"
        http.use_ssl = true
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE if @ssl["verify"] == false
        http.ca_file = @ssl["ca_file"] if @ssl["ca_file"]
      end
      http
    end

    def read_body(response)
      body = String.new(encoding: Encoding::BINARY)
      response.read_body do |chunk|
        body << chunk
        raise ResponseTooLarge if body.bytesize > @max_response_bytes
      end
      body
    end
  end
end
