# frozen_string_literal: true

require "yaml"
require "json"
require "ipaddr"
require "securerandom"
require "colorize"
require "async"
require "async/queue"
require "async/semaphore"
require "async/http/endpoint"
require "async/websocket/client"
require "protocol/websocket/message"

require_relative "./allowed_paths"
require_relative "./request_target"
require_relative "./local_app"
require_relative "./limited_framer"
require_relative "./wire"

module Socket2Me
  # Request headers that are never passed on to the local app.
  #
  # Host and Content-Length are set by Net::HTTP for the local connection, and
  # the hop-by-hop headers describe the caller's connection, not ours.
  #
  # The rest are headers a web framework trusts to learn who is calling and how:
  # Rack and Rails read the client address, host and scheme from them. Over a
  # public tunnel the caller writes them, so a local app must not see the
  # caller's versions. (The client then sets X-Forwarded-For itself; see
  # Client#local_headers.)
  STRIPPED_REQUEST_HEADERS = %w[
    host
    content-length
    connection
    keep-alive
    proxy-authenticate
    proxy-authorization
    proxy-connection
    te
    trailer
    transfer-encoding
    upgrade
    forwarded
    client-ip
    x-client-ip
    true-client-ip
    x-real-ip
    x-sendfile-type
    x-accel-mapping
  ].freeze
  # Whole families: every X-Forwarded-* header, and anything in our own namespace.
  STRIPPED_REQUEST_PREFIXES = %w[x-forwarded- x-s2m-].freeze

  # The client. One reactor (the `Async do` block in #run) runs everything as
  # fibers on a single thread:
  #
  # - the main fiber connects, logs in and reads messages from the server;
  # - a writer fiber is the only one that writes to the connection — everything
  #   else puts its message on a queue;
  # - a heartbeat fiber queues a ping every few seconds;
  # - each incoming request gets a fiber of its own, so a slow response from the
  #   local app does not hold up the requests behind it;
  # - a stop fiber waits on a pipe that the Ctrl-C handler writes to.
  #
  # The message format is described in lib/wire.rb.
  class Client
    HEARTBEAT_SECONDS = 15
    # The server answers each of our pings and sends its own, so a healthy
    # connection is never quiet for long. After this much silence the
    # connection is taken for dead (a laptop that slept, a network that
    # changed) and the client reconnects.
    SILENCE_SECONDS = 45
    # How long connecting and logging in may take before the attempt is abandoned.
    HANDSHAKE_SECONDS = 15
    # How long closing a connection may take before it is abandoned.
    CLOSE_SECONDS = 5
    # The largest JSON message accepted from the server. The server sends
    # request envelopes of at most 256KB.
    ENVELOPE_BYTES = 1024 * 1024
    # Responses waiting to be written to the server. Small on purpose: when the
    # uplink is slower than the local app, finished responses wait here and
    # their request fibers wait behind them, instead of piling up in memory.
    OUTBOUND_MESSAGES = 4
    # Requests that may be waiting for a free slot before new ones are refused.
    WAITING_REQUESTS = 64
    HTTP_METHOD = /\A[A-Z]{1,32}\z/
    HEADER_NAME = /\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\z/
    CONTROL_BYTE = /[\x00-\x1f\x7f]/n
    # Sent as X-Forwarded-For when the caller's own address is unknown or is not
    # a public one. It belongs to a block reserved for documentation, so it is
    # never anyone's real address and never a local one.
    UNKNOWN_CALLER = "192.0.2.1"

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
      # The longest one request may take from start to finish. The server gives
      # up after 30 seconds, so there is nothing to gain from waiting longer.
      @request_seconds = Integer(@local.fetch("timeout", 30))
      # The largest request body accepted from the server (its own limit is 10MB).
      @max_request_bytes = Integer(@local.fetch("max_request_bytes", 16 * 1024 * 1024))
      @silence_seconds = SILENCE_SECONDS
      @close_seconds = CLOSE_SECONDS
      @stop = false
      @stop_reader, @stop_writer = IO.pipe
    end

    # Encrypted wss unless the server is on this machine, or the config says
    # `insecure: true` in exactly those words. Anything else that merely looks
    # true ("false" in quotes, 0, "no") is not an opt-in to sending the token
    # in the clear.
    def websocket_scheme
      return "ws" if @config["insecure"] == true

      host = @server.to_s.sub(/:\d+\z/, "").delete_prefix("[").delete_suffix("]").downcase
      loopback = host == "localhost" || host.end_with?(".localhost") || host == "::1" ||
                 host.match?(/\A127(\.\d{1,3}){3}\z/)
      loopback ? "ws" : "wss"
    end

    def run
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
            puts "Error: #{printable(e.message)}".red.bold unless @stop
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
      @allowed_paths.unanchored.each do |pattern|
        puts "  WARNING: #{pattern.inspect} does not start with ^, so it also matches inside a query string.".red
      end
      puts "\n"
    end

    # Text that came from the network, made safe to show in a terminal: anything
    # outside printable ASCII is escaped, so it cannot move the cursor, change
    # colours or hide what is on the line.
    def printable(text)
      text.to_s.b.gsub(/[^\x20-\x7e]/n) { |byte| format("\\x%02X", byte.ord) }
    end

    # Safe to call from the signal handler and from inside the reactor.
    def request_stop
      return if @stop

      @stop = true
      @stop_writer.write("stop")
      @stop_writer.close
    end

    # Connects, logs in and then serves until the connection ends. Yields once
    # logged in, so the caller can reset its reconnect backoff.
    def connect_and_serve
      endpoint = Async::HTTP::Endpoint.parse(@websocket_url, alpn_protocols: ["http/1.1"])
      client = nil
      connection = nil

      logged_in = within(HANDSHAKE_SECONDS, "no answer from #{@websocket_url}") do
        print "Connecting...\r"
        client = Async::WebSocket::Client.open(endpoint)
        # `extensions: nil`: no compression, so the size limits below count the
        # bytes that will actually be held in memory.
        connection = client.connect(endpoint.authority, endpoint.path, handler: method(:limited_connection),
          extensions: nil)
        authenticate(connection)
      end
      return unless logged_in

      yield
      serve(connection)
    ensure
      hang_up(connection, client)
    end

    # Closing waits for the other end in places, and a connection that is being
    # closed because it stopped responding may never oblige. Give it a moment,
    # then move on, so that the client always gets to try again.
    def hang_up(connection, client)
      Async::Task.current.with_timeout(@close_seconds) do
        connection&.close
        client&.close
      end
    rescue StandardError
      nil
    end

    # Runs the block, and raises an ordinary error if it takes too long.
    def within(seconds, complaint, &block)
      Async::Task.current.with_timeout(seconds, &block)
    rescue Async::TimeoutError
      raise "#{complaint} within #{seconds} seconds"
    end

    # Builds the connection around our size-limiting framer. The options come
    # from the WebSocket library and must be passed on: one of them turns on
    # masking, which every frame a client sends is required to have.
    def limited_connection(framer, protocol, extensions, **options)
      Async::WebSocket::Connection.call(LimitedFramer.new(framer, ENVELOPE_BYTES), protocol, extensions, **options)
    end

    # Returns true once the server has accepted us. Any other answer is final:
    # retrying with the same credentials would not help, so the client stops.
    def authenticate(connection)
      connection.send_text(JSON.dump(type: "ready", username: @username, token: @token, protocol: Wire::VERSION))
      connection.flush

      message = receive(connection)&.first || {}

      case message.transform_keys(&:to_sym)
      in { type: "ready", protocol: Wire::VERSION }
        puts "Connection established to #{@websocket_url} as #{@username}"
        puts "Ready for requests! ".green.bold + "(ctrl-c to exit)\n"
        return true
      in { type: "ready" }
        # An older server would send request bodies in a form this client does
        # not read, and they would be lost without a word.
        puts "This client speaks protocol #{Wire::VERSION} and the server does not. Update whichever is older.".red.bold
      in { type: "error", message: "unauthorized" }
        puts "Authorization failed. Please check your credentials in config/client.yml".red.bold
      in { type: "error", message: reason }
        puts "ERROR: #{printable(reason)}".red.bold
      else
        puts "Unexpected auth response: #{printable(message.inspect)}".red.bold
      end

      request_stop
      false
    end

    # Reads the next message from the server: a JSON envelope and, if the
    # envelope announces one, the binary body that follows it. Returns
    # [envelope, body], or nil when the server has closed the connection. Each
    # read is capped at what is expected next.
    def receive(connection)
      connection.framer.limit = ENVELOPE_BYTES
      message = connection.read or return nil
      unless message.is_a?(Protocol::WebSocket::TextMessage)
        raise "the server sent something that is not a text message"
      end

      envelope = JSON.parse(message.buffer)
      raise "the server sent something that is not a JSON object" unless envelope.is_a?(Hash)

      [envelope, receive_body(connection, envelope["body_bytes"])]
    end

    def receive_body(connection, size)
      return nil if [nil, 0].include?(size)
      unless size.is_a?(Integer) && size.between?(1, @max_request_bytes)
        raise "the server announced a body of #{size.inspect} bytes"
      end

      connection.framer.limit = size
      message = connection.read
      unless message.is_a?(Protocol::WebSocket::BinaryMessage) && message.buffer.bytesize == size
        raise "the server did not send the #{size}-byte body it announced"
      end

      message.buffer
    end

    def serve(connection)
      outbound = Async::LimitedQueue.new(OUTBOUND_MESSAGES)
      slots = Async::Semaphore.new(@max_concurrent_requests)
      @waiting = 0
      @serving = true
      # Every fiber started for this connection is a child of this one, so
      # stopping it at the end stops them all.
      scope = Async::Task.current.async { sleep }

      # The only fiber that writes to the connection. An envelope and its body
      # are one item on the queue and are written back to back. If a write
      # fails the connection is dead, so close it: that ends the read loop below
      # and the client reconnects.
      scope.async do
        while (item = outbound.dequeue)
          envelope, body = item
          connection.send_text(envelope)
          connection.send_binary(body) if body
          connection.flush
        end
      rescue StandardError
        connection.close
      end

      scope.async do
        loop do
          outbound.enqueue([JSON.dump(type: "ping", id: SecureRandom.hex(8)), nil])
          sleep HEARTBEAT_SECONDS
        end
      end

      while (message = within(@silence_seconds, "nothing heard from the server") { receive(connection) })
        envelope, body = message
        case envelope["type"]
        when "request"
          if @waiting >= WAITING_REQUESTS
            outbound.enqueue(error_response(envelope["id"], 503, "client busy"))
          else
            start_request(scope, slots, outbound, envelope, body)
          end
        when "ping"
          outbound.enqueue([JSON.dump(type: "pong", id: envelope["id"].to_s[0, 64]), nil])
        when "pong"
          # ignore for now
        when "error"
          puts "ERROR: #{printable(envelope["message"])}".red.bold
          request_stop
          break
        else
          puts "Received unknown message type: #{printable(envelope["type"].inspect)}"
        end
      end
    ensure
      # Cleared before the fibers are stopped. Stopping the one that holds a
      # slot frees it for the next in line, which would otherwise wake up and
      # send its request to the local app with no one left to answer.
      @serving = false
      scope&.stop
    end

    # Starts a fiber for one request. The read loop never waits for a slot
    # itself, so it keeps answering pings while requests queue; the new fiber
    # waits instead.
    #
    # This is a method, not a block inside the read loop, so that each fiber
    # holds its own `envelope` and `body`. The loop reuses its variables for the
    # next message, and a fiber that had to wait for a slot would otherwise
    # answer with whatever message arrived last.
    #
    # A request that waited so long for its slot that the server has already
    # given up on it is answered without troubling the local app.
    def start_request(scope, slots, outbound, envelope, body)
      @waiting += 1
      arrived = now
      scope.async do
        slots.acquire do
          @waiting -= 1
          next unless @serving

          expired = now - arrived > @request_seconds
          outbound.enqueue(expired ? error_response(envelope["id"], 504, "client busy") : respond_to(envelope, body))
        end
      end
    end

    def now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    # Handles one request from the server and returns the reply to queue: a JSON
    # envelope and a body. It never raises: whatever goes wrong becomes a
    # response, so the caller on the internet is not left waiting.
    def respond_to(envelope, body)
      id = envelope["id"]
      target = Wire.bytes(envelope["path"])
      return deny(id, target) unless allowed?(target)

      method = envelope["method"].to_s.upcase
      return error_response(id, 400, "method not supported") unless method.match?(HTTP_METHOD)

      headers = local_headers(envelope["headers"], envelope["remote_addr"])
      puts "Handling request: ".blue + method.yellow.bold + " " + printable(@local_app.url_for(target)).yellow
      print_exchange("Request", headers, body) if @verbose

      response = Async::Task.current.with_timeout(@request_seconds) do
        @local_app.call(method: method, target: target, headers: headers, body: body.to_s)
      end
      print_exchange("Response", { status: response.status, headers: response.headers }, response.body) if @verbose

      reply(id, response.status, response.headers, response.body)
    rescue Wire::Invalid
      puts "ERROR: the server sent a request that is not valid".red.bold
      error_response(id, 400, "bad request")
    rescue LocalApp::ResponseTooLarge
      puts "ERROR: response from the local app is too large to relay".red.bold
      error_response(id, 502, "response too large")
    rescue Async::TimeoutError, Net::ReadTimeout, Net::WriteTimeout
      puts "ERROR: the local app took longer than #{@request_seconds} seconds".red.bold
      error_response(id, 504, "local app timed out")
    rescue StandardError => e
      # The detail stays here. The caller is anyone on the internet, and the
      # message would tell them the local host and port.
      puts "ERROR: #{e.class}: #{printable(e.message)}".red.bold
      error_response(id, 502, "local app unavailable")
    end

    def allowed?(target)
      RequestTarget.problem(target).nil? && @allowed_paths.allow?(target)
    end

    def deny(id, target)
      reason = RequestTarget.problem(target)
      puts "Path not allowed: ".red.bold + printable(target).red + (reason ? " (#{reason})".red : "")
      error_response(id, 403, "path not allowed")
    end

    # A reply as the writer wants it: [JSON envelope, body or nil]. Header
    # values are bytes, so they go through Wire.text.
    def reply(id, status, headers, body)
      wire_headers = headers.to_h { |name, values| [name.to_s, Array(values).map { |value| Wire.text(value) }] }
      envelope = { type: "response", id: id, status: status, headers: wire_headers, body_bytes: body.bytesize }
      [JSON.dump(envelope), body.empty? ? nil : body]
    end

    def error_response(id, status, error)
      reply(id, status, { "content-type" => ["application/json"] }, JSON.dump(error: error))
    end

    # The headers the local app will see: the caller's, minus the ones in
    # STRIPPED_REQUEST_HEADERS, plus an X-Forwarded-For that we write ourselves.
    #
    # A header whose name or value is not well formed is refused (Wire::Invalid),
    # not dropped: the real server never sends one, and writing a name that
    # contains a line break would put a second header, or a second request, on
    # the wire to the local app.
    def local_headers(headers, remote_addr)
      forwarded = {}
      (headers.is_a?(Hash) ? headers : {}).each do |name, value|
        raise Wire::Invalid, "bad header name" unless name.is_a?(String) && name.match?(HEADER_NAME)

        bytes = Wire.bytes(value)
        raise Wire::Invalid, "control character in a header value" if bytes.match?(CONTROL_BYTE)

        forwarded[name] = bytes unless stripped?(name)
      end

      # Every tunnelled request reaches the local app from 127.0.0.1. Without
      # this header the app would take the caller for a local user, and tools
      # that trust local users (Rails' web-console, for one) would trust anyone
      # on the internet. So the header is always set, and always to an address
      # that is not local.
      forwarded["X-Forwarded-For"] = caller_address(remote_addr)

      # Optionally tell the local app its public-facing host/scheme. The Host
      # header names the local server (from `local`), which is what apps that
      # route by host (vhosts) need — but it hides the real public host. With
      # `forward_host: true`, also send the standard X-Forwarded-* headers so
      # the app can build absolute URLs (OAuth discovery, redirects) that point
      # back at the tunnel instead of the local host.
      if @local["forward_host"] == true
        forwarded["X-Forwarded-Host"] = @server_host
        forwarded["X-Forwarded-Proto"] = "https"
      end

      forwarded
    end

    def stripped?(name)
      name = name.downcase
      STRIPPED_REQUEST_HEADERS.include?(name) || name.start_with?(*STRIPPED_REQUEST_PREFIXES)
    end

    # The caller's address as the server reported it, if it is a public one.
    # Loopback, private and link-local addresses are replaced: frameworks treat
    # those as trusted proxies and look past them, which would leave the app
    # believing the request came from this machine after all.
    def caller_address(reported)
      address = IPAddr.new(reported.to_s).native
      public_address = !(address.loopback? || address.private? || address.link_local? || address.to_i.zero?)
      public_address && !reported.to_s.include?("/") ? address.to_s : UNKNOWN_CALLER
    rescue IPAddr::Error
      UNKNOWN_CALLER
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
