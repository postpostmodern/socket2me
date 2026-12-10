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
      @ssl = config["ssl"] || {}
      @open_timeout = Integer(config.fetch("open_timeout", 5))
      # The server gives up on a request after 30s; there is no point waiting longer.
      @read_timeout = Integer(config.fetch("timeout", 30))
      # A response travels to the server as base64 inside JSON, and the server
      # caps one message at 32MB by default. Stay under that.
      @max_response_bytes = Integer(config.fetch("max_response_bytes", 20 * 1024 * 1024))

      unless %w[http https].include?(@protocol)
        raise ArgumentError, "local.protocol must be http or https, not #{@protocol.inspect}"
      end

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

      connection.start do |http|
        http.request(request) do |response|
          return Response.new(response.code.to_i, response.to_hash, read_body(response))
        end
      end
    end

    private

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
