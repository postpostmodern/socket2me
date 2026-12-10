# frozen_string_literal: true

require "yaml"
require "json"
require "base64"
require "securerandom"
require "colorize"
require "async"
require "async/barrier"
require "async/queue"
require "async/semaphore"
require "async/http/endpoint"
require "async/websocket/client"

require_relative "./allowed_paths"
require_relative "./request_target"
require_relative "./local_app"

module Socket2Me
  # Request headers that must never be forwarded to the local server. Host is
  # set by Net::HTTP to the local server; hop-by-hop headers are
  # connection-specific; and the X-Forwarded-*/X-Real-Ip/X-S2M-Username values
  # are attacker-controllable over the public tunnel, so a local app must not be
  # able to trust them via us.
  STRIPPED_REQUEST_HEADERS = %w[
    host
    content-length
    connection
    keep-alive
    proxy-authenticate
    proxy-authorization
    te
    trailer
    transfer-encoding
    upgrade
    x-forwarded-for
    x-forwarded-host
    x-forwarded-proto
    x-real-ip
    x-s2m-username
  ].freeze

  # The client. One reactor (the `Async do` block in #run) runs everything as
  # fibers on a single thread:
  #
  # - the main fiber connects, authenticates and reads messages from the server;
  # - a writer fiber is the only one that writes to the connection — everything
  #   else puts its message on a queue;
  # - a heartbeat fiber queues a ping every few seconds;
  # - each incoming request gets a fiber of its own, so a slow response from the
  #   local app does not hold up the requests behind it;
  # - a stop fiber waits on a pipe that the Ctrl-C handler writes to.
  class Client
    HEARTBEAT_SECONDS = 15
    HTTP_METHOD = /\A[A-Z]{1,32}\z/

    def initialize(verbose: false, config_path: File.expand_path("../config/client.yml", __dir__))
      @config = YAML.load_file(config_path)
      @verbose = verbose
      @username = @config.fetch("username")
      @token = @config.fetch("key")
      @server = @config.fetch("server")
      @server_host = "#{@username}.#{@server}"
      @websocket_url = "#{websocket_scheme}://#{@server_host}/ws"
      @local = @config.fetch("local")
      @allowed_paths = AllowedPaths.new(@local.fetch("allowed_paths", []))
      @local_app = LocalApp.new(@local)
      # How many requests may be in flight to the local app at once. Further
      # ones wait their turn.
      @max_concurrent_requests = Integer(@local.fetch("max_concurrent_requests", 10))
    end

    # Default to encrypted wss. Only fall back to plaintext ws for a loopback
    # server (local development) or when the user explicitly opts in with
    # `insecure: true`. Previously any `server` containing ":" silently
    # downgraded to ws, so e.g. `server: example.com:443` sent the token and all
    # traffic in the clear.
    def websocket_scheme
      return "ws" if @config.fetch("insecure", false)

      host = @server.to_s.split(":").first.to_s
      loopback = %w[localhost 127.0.0.1 ::1 lvh.me].include?(host) || host.end_with?(".lvh.me", ".localhost")
      loopback ? "ws" : "wss"
    end

    def run
      @stop = false
      @stop_reader, @stop_writer = IO.pipe
      print_banner

      # A signal handler may not take locks, so it cannot safely call into the
      # reactor. It only writes to a pipe; the stop fiber below is waiting on
      # the other end and does the real shutdown from inside the reactor. A
      # second Ctrl-C, if the first did not get us out, exits immediately.
      Signal.trap("INT") do
        exit!(130) if @stop

        print "\nClosing connection...".green
        request_stop
      end

      Async do |task|
        task.async do
          @stop_reader.read
          task.stop
        end

        backoff = 1
        until @stop
          begin
            connect_and_serve { backoff = 1 }
          rescue StandardError => e
            puts "Error: #{e.message}".red.bold unless @stop
          end
          break if @stop

          puts "Backing off for #{backoff} seconds"
          sleep(backoff)
          backoff = [backoff * 2, 30].min
        end
      end

      puts "Later, tater!".green.bold
    end

    private

    def print_banner
      puts "Socket2Me Client Initializing...".green.bold
      puts "  Passthrough:     ".blue.bold + "https://#{@server_host}/" + "  ➤  ".yellow + @local_app.url_for("/")
      puts "  Allowed Paths:   ".blue.bold + @local.fetch("allowed_paths", []).join(", ")
      if @allowed_paths.empty?
        puts "\n"
        puts "  WARNING: no allowed_paths configured — ALL requests will be denied.".red.bold
        puts "  Add regex patterns under local.allowed_paths in config/client.yml.".red
      end
      puts "\n"
    end

    # Safe to call from the signal handler and from inside the reactor.
    def request_stop
      return if @stop

      @stop = true
      @stop_writer.write("stop")
      @stop_writer.close
    end

    # Connects, authenticates and then serves until the connection ends. Yields
    # once authenticated, so the caller can reset its reconnect backoff.
    def connect_and_serve
      endpoint = Async::HTTP::Endpoint.parse(@websocket_url, alpn_protocols: ["http/1.1"])
      Async::WebSocket::Client.connect(endpoint) do |connection|
        return unless authenticate(connection)

        yield
        serve(connection)
      end
    end

    # Returns true once the server has accepted us. Any other answer is final:
    # retrying with the same credentials would not help, so the client stops.
    def authenticate(connection)
      print "Connecting...\r"
      connection.write(JSON.dump(type: "ready", username: @username, token: @token))
      connection.flush

      reply = connection.read
      message = reply ? JSON.parse(reply) : {}

      case message.transform_keys(&:to_sym)
      in { type: "ready" }
        puts "Connection established to #{@websocket_url} as #{@username}"
        puts "Ready for requests! ".green.bold + "(ctrl-c to exit)\n"
        return true
      in { type: "error", message: "unauthorized" }
        puts "Authorization failed. Please check your credentials in config/client.yml".red.bold
      in { type: "error", message: reason }
        puts "ERROR: #{reason.inspect}".red.bold
      else
        puts "Unexpected auth response: #{message.inspect}".red.bold
      end

      request_stop
      false
    end

    def serve(connection)
      outbound = Async::Queue.new
      # Everything started here belongs to this connection and is stopped with it.
      barrier = Async::Barrier.new
      requests = Async::Semaphore.new(@max_concurrent_requests, parent: barrier)

      # The only fiber that writes to the connection. If a write fails the
      # connection is dead, so close it: that ends the read loop below and the
      # client reconnects.
      barrier.async do
        while (data = outbound.dequeue)
          connection.write(data)
          connection.flush
        end
      rescue StandardError
        connection.close
      end

      barrier.async do
        loop do
          outbound.enqueue(JSON.dump(type: "ping", id: SecureRandom.uuid, at: Time.now.to_i))
          sleep HEARTBEAT_SECONDS
        end
      end

      while (raw = connection.read)
        message = JSON.parse(raw)
        case message["type"]
        when "request"
          # Waits here when max_concurrent_requests are already in flight.
          requests.async { outbound.enqueue(JSON.dump(respond_to(message))) }
        when "ping"
          outbound.enqueue(JSON.dump(type: "pong", id: message["id"]))
        when "pong"
          # ignore for now
        when "error"
          puts "ERROR: #{message["message"].inspect}".red.bold
          request_stop
          break
        else
          puts "Received unknown message type: #{message["type"].inspect}"
        end
      end
    ensure
      barrier&.stop
    end

    # Handles one request from the server and returns the response message to
    # send back. It never raises: whatever goes wrong becomes a response, so the
    # caller on the internet is not left waiting.
    def respond_to(message)
      id = message["id"]
      target = message["path"]
      return deny(id, target) unless allowed?(target)

      method = message["method"].to_s.upcase
      return error_response(id, 400, "method not supported") unless method.match?(HTTP_METHOD)

      body = Base64.strict_decode64(message["body_b64"].to_s)
      headers = local_headers(message["headers"])

      puts "Handling request: ".blue + method.yellow.bold + " " + @local_app.url_for(target).yellow
      print_exchange("Request", headers, body) if @verbose

      response = @local_app.call(method: method, target: target, headers: headers, body: body)
      print_exchange("Response", { status: response.status, headers: response.headers }, response.body) if @verbose

      {
        type: "response",
        id: id,
        status: response.status,
        headers: response.headers,
        body_b64: Base64.strict_encode64(response.body),
      }
    rescue LocalApp::ResponseTooLarge
      puts "ERROR: response from the local app is too large to relay".red.bold
      error_response(id, 502, "response too large")
    rescue StandardError => e
      # The detail stays here. The caller is anyone on the internet, and the
      # message would tell them the local host and port.
      puts "ERROR: #{e.class}: #{e.message}".red.bold
      error_response(id, 502, "local app unavailable")
    end

    def allowed?(target)
      RequestTarget.problem(target).nil? && @allowed_paths.allow?(target)
    end

    def deny(id, target)
      reason = RequestTarget.problem(target)
      # inspect: the target came from the internet and is about to be printed
      # to a terminal.
      puts "Path not allowed: ".red.bold + target.inspect.red + (reason ? " (#{reason})".red : "")
      error_response(id, 403, "path not allowed")
    end

    def error_response(id, status, error)
      {
        type: "response",
        id: id,
        status: status,
        headers: { "content-type" => "application/json" },
        body_b64: Base64.strict_encode64(JSON.dump(error: error)),
      }
    end

    # The caller's headers, minus the ones in STRIPPED_REQUEST_HEADERS.
    def local_headers(headers)
      forwarded = (headers.is_a?(Hash) ? headers : {}).select do |name, value|
        name.is_a?(String) && value.is_a?(String) && !STRIPPED_REQUEST_HEADERS.include?(name.downcase)
      end

      # Optionally tell the local app its public-facing host/scheme. The Host
      # header names the local server (from `local`), which is what apps that
      # route by host (vhosts) need — but it hides the real public host. With
      # `forward_host: true`, also send the standard X-Forwarded-* headers so
      # the app can build absolute URLs (OAuth discovery, redirects) that point
      # back at the tunnel instead of the local host.
      if @local.fetch("forward_host", false)
        forwarded["X-Forwarded-Host"] = @server_host
        forwarded["X-Forwarded-Proto"] = "https"
      end

      forwarded
    end

    def print_exchange(label, headers, body)
      rule = ("=" * 60).green
      puts "", rule, "#{label} Headers".green, rule
      pp headers
      puts rule, "#{label} Body".green, rule
      pp body
      puts "\n"
    end
  end
end

Socket2Me::Client.new.run if $PROGRAM_NAME == __FILE__
