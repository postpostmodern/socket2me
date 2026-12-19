# frozen_string_literal: true

require "yaml"
require "json"
require "ipaddr"
require "securerandom"
require "socket"
require "delegate"
require "colorize"
require "async"
require "async/limited_queue"
require "async/http/endpoint"
require "async/websocket/client"

require_relative "allowed_paths"
require_relative "request_target"
require_relative "local_app"
require_relative "limited_framer"
require_relative "wire"
require_relative "writer"

module Socket2Me
  # Request headers that are never passed on to the local app.
  #
  # Host and Content-Length are set by Net::HTTP for the local connection, and
  # the hop-by-hop headers describe the caller’s connection, not ours.
  #
  # The rest are headers a web framework trusts to learn who is calling and how:
  # Rack and Rails read the client address, host and scheme from them. Over a
  # public tunnel the caller writes them, so a local app must not see the
  # caller’s versions. (The client then sets X-Forwarded-For itself; see
  # Client#local_headers.)
  #
  # Names are compared in lower case with “_” read as “-”, because Rack servers
  # can give X_Forwarded_For and X-Forwarded-For the same name in the
  # environment.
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

  # The client. One reactor (the `Sync` block in #run) runs everything as
  # fibers on a single thread:
  #
  # - the main fiber connects, logs in and reads messages from the server;
  # - a writer fiber is the only one that writes to the connection (Writer);
  # - a fixed number of worker fibers take requests from a bounded queue and
  #   send them to the local app, so a slow response does not hold up the
  #   requests behind it;
  # - a heartbeat fiber sends a ping every few seconds;
  # - a watchdog fiber ends a connection on which nothing has arrived for too
  #   long;
  # - a stop fiber waits on a pipe that the signal handler writes to.
  #
  # The message format is described in lib/wire.rb.
  class Client
    # The server did not answer in time: while connecting, or at all for
    # SILENCE_SECONDS. The client reconnects.
    class NoAnswer < StandardError; end

    # The connection to the server ended without a close: the server went
    # away, or the network did. The client reconnects.
    class ConnectionLost < StandardError; end

    # Opens connections as the endpoint it wraps does, and keeps the last
    # socket it opened so that the watchdog can close it outright.
    class Dialer < SimpleDelegator
      # The most the kernel may hold for the server, sent or not yet sent.
      # A pong or an ack written between two chunks of a body waits behind all
      # of it, and the server drops a client whose pong is late. Left to
      # itself the kernel let this grow past two megabytes on Linux (measured),
      # which a slow uplink takes longer to empty than the server waits.
      # Bounded here, a pong is never more than this behind. TCP cannot have
      # more than this in flight either, so it also caps the upload rate at
      # about this much per round trip: 2MB/s at 125ms. Linux doubles the
      # value it is given; macOS uses it as it is.
      SEND_BUFFER_BYTES = 256 * 1024

      attr_reader :socket

      def connect
        @socket = __getobj__.connect
        @socket.to_io.setsockopt(Socket::SOL_SOCKET, Socket::SO_SNDBUF, SEND_BUFFER_BYTES)
        @socket
      end
    end

    HEARTBEAT_SECONDS = 15
    # The server answers each of our pings and sends its own, so a healthy
    # connection is never quiet for long, and every chunk of a body counts as
    # something heard. After this much silence the connection is taken for
    # dead (a laptop that slept, a network that changed) and the client
    # reconnects.
    SILENCE_SECONDS = 45
    # How long connecting and logging in may take before the attempt is abandoned.
    HANDSHAKE_SECONDS = 15
    # How long each step of closing a connection may take.
    CLOSE_SECONDS = 5
    # Requests that may wait for a free worker before new ones are refused.
    WAITING_REQUESTS = 64
    HTTP_METHOD = /\A[A-Z]{1,32}\z/
    HEADER_NAME = /\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\z/
    # Sent as X-Forwarded-For when the caller’s own address is unknown or is not
    # a public one. It belongs to a block reserved for documentation, so it is
    # never anyone’s real address and never a local one.
    UNKNOWN_CALLER = "192.0.2.1"

    def initialize(verbose: false, config_path: File.expand_path("../config/client.yml", __dir__),
                   silence_seconds: SILENCE_SECONDS, close_seconds: CLOSE_SECONDS)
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
      # How many requests may be with the local app at once. Further ones wait
      # their turn.
      @max_concurrent_requests = Integer(@local.fetch("max_concurrent_requests", 10))
      raise ArgumentError, "local.max_concurrent_requests must be at least 1" if @max_concurrent_requests < 1

      # The longest one request may take from arriving to being answered. The
      # server gives up after 30 seconds, so there is nothing to gain from
      # waiting longer.
      @request_seconds = Integer(@local.fetch("timeout", 30))
      # The largest request body accepted from the server (its own limit is 10MB).
      @max_request_bytes = Integer(@local.fetch("max_request_bytes", 16 * 1024 * 1024))
      @silence_seconds = silence_seconds
      @close_seconds = close_seconds
      @stop = false
      @stop_reader, @stop_writer = IO.pipe
    end

    # Encrypted wss unless the config says `insecure: true`. Anything else that
    # merely looks true ("true" in quotes, 1) is not an opt-in to sending the
    # token in the clear.
    def websocket_scheme
      @config["insecure"] == true ? "ws" : "wss"
    end

    def run
      print_banner

      # A signal handler may not take locks, so it cannot safely call into the
      # reactor. It only writes to a pipe; the stop fiber below is waiting on
      # the other end and does the real shutdown from inside the reactor. A
      # second signal, if the first did not get us out, exits immediately.
      %w[INT TERM].each do |signal|
        Signal.trap(signal) do
          exit!(128 + Signal.list.fetch(signal)) if @stop

          print "\nClosing connection...".green
          request_stop
        end
      end

      Sync do |task|
        task.async do
          @stop_reader.read
          task.cancel
        end

        backoff = 1
        until @stop
          begin
            connect_and_serve { backoff = 1 }
          rescue StandardError => e
            puts "Error: #{Wire.printable(e.message)}".red.bold unless @stop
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
      puts "  Allowed Paths:   ".blue.bold + @allowed_paths.sources.join(", ")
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

    # Connects, logs in and then serves until the connection ends. Yields once
    # logged in, so the caller can reset its reconnect backoff.
    def connect_and_serve
      dialer = Dialer.new(Async::HTTP::Endpoint.parse(@websocket_url, alpn_protocols: ["http/1.1"]))
      client = nil
      connection = nil

      logged_in = within(HANDSHAKE_SECONDS, "no answer from #{@websocket_url}") do
        print "Connecting...\r"
        client = Async::WebSocket::Client.open(dialer)
        # `extensions: nil`: no compression, so the size limits count the bytes
        # that will actually be held in memory.
        connection = client.connect(dialer.authority, dialer.path, handler: method(:limited_connection),
                                                                   extensions: nil)
        authenticate(connection)
      end
      return unless logged_in

      yield
      serve(connection, dialer.socket)
    ensure
      hang_up(connection, client, dialer&.socket)
    end

    # Closing waits for the other end in places, and a connection that is being
    # closed because it stopped responding may never oblige. Each step gets
    # @close_seconds; in between, the socket is closed outright, which ends
    # whatever the first step left waiting on it.
    def hang_up(connection, client, socket)
      at_most(@close_seconds) { connection&.close }
      close_outright(socket)
      at_most(@close_seconds) { client&.close }
    end

    # Closes the TCP socket itself, beneath TLS when there is TLS. A closed
    # socket fails every read and write on it at once, so every fiber waiting on
    # it lets go. The TLS socket’s own close would not do: it first writes out
    # what it has buffered, which on a stalled link waits for ever.
    def close_outright(socket)
      socket&.to_io&.close
    end

    # Runs the block in a fiber of its own, waits at most `seconds` for it,
    # then cancels it. The time limit interrupts this fiber’s wait, not the
    # block, so code inside the block that rescues every error cannot swallow
    # it. Errors from the block are ignored.
    def at_most(seconds, &)
      job = Async::Task.current.async(&)
      Async::Task.current.with_timeout(seconds) { job.wait }
    rescue StandardError
      nil
    ensure
      job&.cancel
    end

    # Runs the block, and raises NoAnswer if it takes too long.
    def within(seconds, complaint, &)
      Async::Task.current.with_timeout(seconds, &)
    rescue Async::TimeoutError
      raise NoAnswer, "#{complaint} within #{seconds} seconds"
    end

    # Builds the connection around our size-limiting framer. The options come
    # from the WebSocket library and must be passed on: one of them turns on
    # masking, which every frame a client sends is required to have.
    def limited_connection(framer, protocol, extensions, **)
      Async::WebSocket::Connection.call(LimitedFramer.new(framer, Wire::REQUEST_ENVELOPE_BYTES), protocol,
                                        extensions, **)
    end

    # Returns true once the server has accepted us. Any other answer is final:
    # retrying with the same credentials would not help, so the client stops.
    def authenticate(connection)
      connection.send_text(JSON.dump(type: "ready", username: @username, token: @token, protocol: Wire::VERSION))
      connection.flush

      reader = Wire::Reader.new(connection, envelope_bytes: Wire::REQUEST_ENVELOPE_BYTES, body_bytes: 0)
      message = reader.read&.first || {}

      case message.transform_keys(&:to_sym)
      in { type: "ready", protocol: Wire::VERSION }
        puts "Connection established to #{@websocket_url} as #{@username}"
        puts "#{"Ready for requests! ".green.bold}(ctrl-c to exit)"
        return true
      in { type: "ready" }
        # A server on another protocol version would send messages this client
        # misreads. Stop instead.
        puts "This client speaks protocol #{Wire::VERSION} and the server does not. Update whichever is older.".red.bold
      in { type: "error", message: "unauthorized" }
        puts "Authorization failed. Please check your credentials in config/client.yml".red.bold
      in { type: "error", message: reason }
        puts "ERROR: #{Wire.printable(reason)}".red.bold
      else
        puts "Unexpected auth response: #{Wire.printable(message.inspect)}".red.bold
      end

      request_stop
      false
    end

    # Serves requests until the connection ends. Raises NoAnswer when the
    # watchdog gave up on the server, ConnectionLost when the connection broke
    # off, and Wire::Violation when the server broke the protocol; in each case
    # the client reconnects.
    #
    # The reader takes a request body of any size; `receive` turns away one
    # over @max_request_bytes before any of it is read (see `refuse_large`).
    # Left to the reader, a body over the limit would be a protocol violation,
    # and one caller could drop the connection, and every request on it.
    def serve(connection, socket)
      writer = Writer.new(connection)
      ack = ->(total) { writer.control(type: "ack", bytes: total) }
      reader = Wire::Reader.new(connection, envelope_bytes: Wire::REQUEST_ENVELOPE_BYTES,
                                            body_bytes: Float::INFINITY, ack: ack)
      requests = Async::LimitedQueue.new(WAITING_REQUESTS)
      task = Async::Task.current
      silent = false

      fibers = Array.new(@max_concurrent_requests) { task.async { work(requests, writer) } }
      fibers << task.async { write(writer, socket) }
      fibers << task.async { heartbeat(writer) }
      fibers << task.async do
        watch(reader)
        silent = true
        close_outright(socket)
      end
      receive(reader, requests, writer)
    rescue StandardError => e
      raise NoAnswer, "nothing heard from the server for #{@silence_seconds} seconds" if silent
      # A connection that ends, even in the middle of a frame, shows up as an
      # EOFError (an IOError) from the WebSocket library, and a reset as a
      # SystemCallError.
      raise ConnectionLost, "the connection to the server was lost" if e.is_a?(IOError) || e.is_a?(SystemCallError)

      raise
    ensure
      # Cancelling a worker hands nothing on, so no request still in the queue
      # can start on its way out. The server answers those callers itself when
      # the connection ends.
      fibers&.each(&:cancel)
    end

    def receive(reader, requests, writer)
      while (message = reader.read { |envelope| refuse_large(envelope, writer) })
        envelope, body = message
        case envelope["type"]
        when "request"
          if requests.limited?
            # The reader never waits for the writer, or it would stop reading
            # the server’s pings. If even this refusal finds no room, it is
            # dropped and the server times the request out.
            writer.offer(*error_response(envelope["id"], 503, "client busy"))
          else
            requests.push([envelope, body, now + @request_seconds])
          end
        when "ping"
          writer.control(type: "pong", id: envelope["id"].to_s[0, 64])
        when "pong"
          nil # Whatever arrives keeps the watchdog quiet; there is nothing more to do.
        when "error"
          puts "ERROR: #{Wire.printable(envelope["message"])}".red.bold
          request_stop
          break
        else
          puts "Received unknown message type: #{Wire.printable(envelope["type"].inspect)}"
        end
      end
    end

    # Asked by the reader about each message that announces a body, before any
    # of it is read. Returns true to have the body read. A request body over
    # @max_request_bytes is answered with a 413 straight away, and its chunks
    # are read and thrown away as they arrive. The reply is offered, not
    # queued, because the reader must never wait for the writer.
    def refuse_large(envelope, writer)
      size = envelope["body_bytes"]
      return true unless envelope["type"] == "request" && size > @max_request_bytes

      puts "Request body too large: #{size} bytes, over local.max_request_bytes (#{@max_request_bytes})".red.bold
      writer.offer(*error_response(envelope["id"], 413, "request body too large"))
      false
    end

    # If a write fails the connection is dead. Closing the socket ends the read
    # loop too, and the client reconnects.
    def write(writer, socket)
      writer.run
    rescue StandardError
      close_outright(socket)
    end

    def heartbeat(writer)
      loop do
        writer.control(type: "ping", id: SecureRandom.hex(8))
        sleep HEARTBEAT_SECONDS
      end
    end

    # Returns once nothing has arrived for @silence_seconds. The watchdog in
    # `serve` then closes the socket outright rather than the WebSocket, whose
    # close sends a close frame and so would wait behind any write that a
    # stalled link has stuck.
    def watch(reader)
      loop do
        quiet = now - reader.last_read_at
        return if quiet >= @silence_seconds

        sleep(@silence_seconds - quiet)
      end
    end

    # One worker: takes requests off the queue until the connection ends. A
    # request that waited so long that the server has already given up on it is
    # answered without troubling the local app; otherwise the local app gets
    # whatever time is left.
    def work(requests, writer)
      while (job = requests.dequeue)
        envelope, body, deadline = job
        left = deadline - now
        reply = left.positive? ? forward(envelope, body, left) : error_response(envelope["id"], 504, "client busy")
        writer.reply(*reply)
      end
    end

    def now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    # Sends one request to the local app and returns the reply for the writer:
    # a JSON envelope and a body. It never raises: whatever goes wrong becomes a
    # response, so the caller on the internet is not left waiting.
    def forward(envelope, body, seconds = @request_seconds)
      id = envelope["id"]
      target = Wire.bytes(envelope["path"])
      return deny(id, target) unless allowed?(target)

      method = envelope["method"].to_s.upcase
      return error_response(id, 400, "method not supported") unless method.match?(HTTP_METHOD)

      headers = local_headers(envelope["headers"], envelope["remote_addr"])
      puts "#{"Handling request: ".blue}#{method.yellow.bold} #{Wire.printable(@local_app.url_for(target)).yellow}"
      print_exchange("Request", headers, body) if @verbose

      response = Async::Task.current.with_timeout(seconds) do
        @local_app.call(method: method, target: target, headers: headers, body: body.to_s)
      end
      print_exchange("Response", { status: response.status, headers: response.headers }, response.body) if @verbose

      reply(id, response.status, response.headers, response.body)
    rescue Wire::Violation
      puts "ERROR: the server sent a request that is not valid".red.bold
      error_response(id, 400, "bad request")
    rescue LocalApp::ResponseTooLarge
      puts "ERROR: response from the local app is too large to relay".red.bold
      error_response(id, 502, "response too large")
    rescue Async::TimeoutError, Net::ReadTimeout, Net::WriteTimeout
      puts "ERROR: the local app did not answer within #{@request_seconds} seconds".red.bold
      error_response(id, 504, "local app timed out")
    rescue StandardError => e
      # The detail stays here. The caller is anyone on the internet, and the
      # message would tell them the local host and port.
      puts "ERROR: #{e.class}: #{Wire.printable(e.message)}".red.bold
      error_response(id, 502, "local app unavailable")
    end

    def allowed?(target)
      RequestTarget.problem(target).nil? && @allowed_paths.allow?(target)
    end

    def deny(id, target)
      reason = RequestTarget.problem(target)
      puts "Path not allowed: ".red.bold + Wire.printable(target).red + (reason ? " (#{reason})".red : "")
      error_response(id, 403, "path not allowed")
    end

    # A reply as the writer wants it: [JSON envelope, body or nil]. Header
    # values are bytes, so they go through Wire.text. The server hangs up on an
    # envelope over Wire::ENVELOPE_BYTES, which would fail every other request
    # in flight, so a response whose headers make it that large becomes a 502.
    def reply(id, status, headers, body)
      wire_headers = headers.to_h { |name, values| [name.to_s, Array(values).map { |value| Wire.text(value) }] }
      envelope = response_envelope(id, status, wire_headers, body)
      return [envelope, body.empty? ? nil : body] if envelope.bytesize <= Wire::ENVELOPE_BYTES

      puts "ERROR: the local app’s response headers are too large to relay".red.bold
      error_response(id, 502, "response headers too large")
    end

    def error_response(id, status, error)
      body = JSON.dump(error: error)
      [response_envelope(id, status, { "content-type" => ["application/json"] }, body), body]
    end

    def response_envelope(id, status, headers, body)
      JSON.dump(type: "response", id: id, status: status, headers: headers, body_bytes: body.bytesize)
    end

    # The headers the local app will see: the caller’s, minus the ones in
    # STRIPPED_REQUEST_HEADERS, plus an X-Forwarded-For that we write ourselves.
    #
    # A header whose name or value is not well formed is refused
    # (Wire::Violation), not dropped: the real server never sends one, and
    # writing a name or value that contains a line break would put a second
    # header, or a second request, on the wire to the local app.
    def local_headers(headers, remote_addr)
      forwarded = {}
      (headers.is_a?(Hash) ? headers : {}).each do |name, value|
        raise Wire::Violation, "bad header name" unless name.is_a?(String) && name.match?(HEADER_NAME)

        value = Wire.header_value(value)
        forwarded[name] = value unless stripped?(name)
      end

      # Every tunnelled request reaches the local app from 127.0.0.1. Without
      # this header the app would take the caller for a local user, and tools
      # that trust local users (Rails’ web-console, for one) would trust anyone
      # on the internet. So the header is always set, and always to an address
      # that is not local.
      forwarded["X-Forwarded-For"] = caller_address(remote_addr)

      # Host names the local app. With `forward_host: true` the app is also told
      # the public host and scheme, for absolute URLs that point at the tunnel.
      if @local["forward_host"] == true
        forwarded["X-Forwarded-Host"] = @server_host
        forwarded["X-Forwarded-Proto"] = "https"
      end

      forwarded
    end

    def stripped?(name)
      name = name.downcase.tr("_", "-")
      STRIPPED_REQUEST_HEADERS.include?(name) || name.start_with?(*STRIPPED_REQUEST_PREFIXES)
    end

    # The caller’s address as the server reported it, if it is a public one.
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
