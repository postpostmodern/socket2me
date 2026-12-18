# frozen_string_literal: true

require "test_helper"
require "stringio"
require "tempfile"
require "protocol/websocket/framer"
require "yaml"
require "client"

# The client’s request handling, run against a FakeApp as the local app.
# Nothing here needs a socket2me server: `forward` is given the message the
# server would send, and `serve` is given a stand-in connection.
class ClientTest < Minitest::Test
  USER = "k7x2pq9wz3ma"
  Wire = Socket2Me::Wire
  Reply = Struct.new(:id, :status, :headers, :body, :envelope)

  def setup
    @app = FakeApp.new
    @decoy = FakeApp.new
  end

  def teardown
    @app.stop
    @decoy.stop
  end

  # --- what may be forwarded --------------------------------------------------

  def test_allowed_request_is_forwarded_and_answered
    reply = forward(client, "path" => "/assets/app.js?v=2&v=1")
    assert_equal 200, reply.status
    assert_equal "ok", reply.body
    assert_equal ["GET /assets/app.js?v=2&v=1 HTTP/1.1"], lines
  end

  def test_path_outside_the_allowlist_is_403_and_never_sent
    reply = forward(client, "path" => "/admin")
    assert_equal 403, reply.status
    assert_equal({ "error" => "path not allowed" }, JSON.parse(reply.body))
    assert_empty lines
  end

  # Every one of these matches ^/assets/.* as a string. None may reach the app.
  def test_traversal_out_of_an_allowed_prefix_is_403_and_never_sent
    [
      "/assets/../admin",
      "/assets/%2e%2e/admin",
      "/assets/%3f/../../admin",
      "/assets/%23/../../admin",
      "/assets/..%2f..%2fadmin",
      "/assets/..;/admin"
    ].each do |path|
      assert_equal 403, forward(client, "path" => path).status, path
    end
    assert_empty lines
  end

  # A pattern is matched from the start of the target whether or not it says
  # so, so neither half of the first one, and none of the second, can be
  # satisfied by a query string.
  def test_a_pattern_cannot_be_satisfied_by_the_query_string
    loose = client("allowed_paths" => ["^/hooks/|/status", "/assets/"])
    ["/admin?x=/status", "/admin?next=/assets/x"].each do |path|
      assert_equal 403, forward(loose, "path" => path).status, path
    end
    assert_empty lines
    assert_equal 200, forward(loose, "path" => "/status").status
  end

  # With everything allowed, a target that names another host still goes nowhere.
  def test_target_naming_another_host_is_403_even_with_a_broad_allowlist
    broad = client("allowed_paths" => ["^/.*", "/"])
    ["//127.0.0.1:#{@decoy.port}/x", "http://127.0.0.1:#{@decoy.port}/x"].each do |path|
      assert_equal 403, forward(broad, "path" => path).status, path
    end
    assert_empty lines
    assert_empty @decoy.requests
  end

  def test_no_allowlist_denies_everything
    assert_equal 403, forward(client("allowed_paths" => []), "path" => "/assets/app.js").status
    assert_empty lines
  end

  def test_method_must_be_a_plain_token
    reply = forward(client, "method" => "GET /admin HTTP/1.1\r\nX:")
    assert_equal 400, reply.status
    assert_empty lines
  end

  # The path is bytes. One that is not text matches no pattern.
  def test_a_path_that_is_not_utf8_is_403_and_never_sent
    reply = forward(client("allowed_paths" => ["^/.*"]), "path" => Wire.text("/assets/\xFF".b))
    assert_equal 403, reply.status
    assert_empty lines
  end

  def test_a_path_that_is_not_bytes_at_all_is_400_and_never_sent
    ["/assets/snow\u2603", nil, 5, ["/assets/x"]].each do |path|
      assert_equal 400, forward(client, "path" => path).status, path.inspect
    end
    assert_empty lines
  end

  def test_request_body_reaches_the_app_exactly
    every_byte = (0..255).map(&:chr).join.b
    forward(client, { "method" => "POST" }, every_byte)
    assert_equal every_byte, @app.requests.first[:body].b
    assert_equal every_byte.bytesize.to_s, @app.requests.first[:headers]["content-length"]
  end

  # --- configuration ----------------------------------------------------------

  # A dangling "-" in the YAML list is nil, and a pattern made from nil matches
  # every path. The client refuses to start instead.
  def test_an_empty_allowlist_entry_stops_the_client_from_starting
    assert_raises(ArgumentError) { client("allowed_paths" => ["^/assets/.*", nil]) }
  end

  # `allowed_paths:` with every entry commented out is nil, and a single
  # pattern written without its "-" is a string.
  def test_allowed_paths_must_be_a_list
    [nil, "^/hooks/.*", { "a" => 1 }].each do |value|
      error = assert_raises(ArgumentError, value.inspect) { client("allowed_paths" => value) }
      assert_match(/allowed_paths must be a list/, error.message)
    end
  end

  def test_ssl_must_be_a_mapping
    [true, "verify: false", ["verify"], nil].each do |value|
      error = assert_raises(ArgumentError, value.inspect) { client("ssl" => value) }
      assert_match(/ssl must be a mapping/, error.message)
    end
  end

  def test_there_is_at_least_one_worker
    assert_raises(ArgumentError) { client("max_concurrent_requests" => 0) }
  end

  # --- headers ----------------------------------------------------------------

  def test_headers_that_say_who_is_calling_are_never_the_callers_own
    sent = {
      "Host" => "evil.example", "Forwarded" => "for=127.0.0.1", "X-Forwarded-For" => "127.0.0.1",
      "X-Forwarded-Host" => "evil.example", "X-Forwarded-Proto" => "https", "X-Forwarded-Port" => "443",
      "X-Forwarded-Anything-Else" => "x", "X-Real-Ip" => "127.0.0.1", "Client-Ip" => "127.0.0.1",
      "X-Client-Ip" => "127.0.0.1", "True-Client-Ip" => "127.0.0.1", "X-Sendfile-Type" => "X-Accel-Redirect",
      "X-Accel-Mapping" => "/=/", "X-S2m-Username" => "someone", "Connection" => "close",
      "Cookie" => "sid=abc", "Authorization" => "Bearer t", "X-Custom" => "kept"
    }
    forward(client, "headers" => sent)
    headers = @app.requests.first[:headers]
    expected = {
      "host" => "127.0.0.1:#{@app.port}", "cookie" => "sid=abc", "authorization" => "Bearer t",
      "x-custom" => "kept", "x-forwarded-for" => "203.0.113.9"
    }
    assert_equal expected, headers
  end

  # Rack servers can give X_Forwarded_For the same name in the environment as
  # X-Forwarded-For, so the underscore spellings are stripped too.
  def test_underscore_spellings_of_stripped_headers_are_stripped
    sent = {
      "X_Forwarded_For" => "127.0.0.1", "X_Forwarded_Host" => "evil.example", "X-Forwarded_Proto" => "https",
      "X_Real_Ip" => "127.0.0.1", "Client_Ip" => "127.0.0.1", "X_Sendfile_Type" => "X-Accel-Redirect",
      "X_S2m_Anything" => "1", "Transfer_Encoding" => "chunked", "X_Custom" => "kept"
    }
    forward(client, "headers" => sent)
    expected = { "host" => "127.0.0.1:#{@app.port}", "x_custom" => "kept", "x-forwarded-for" => "203.0.113.9" }
    assert_equal expected, @app.requests.first[:headers]
  end

  # Every request reaches the local app from 127.0.0.1. Without an
  # X-Forwarded-For naming somewhere else, the app would take an anonymous
  # caller for a local user. So the header is always there, and is never an
  # address a framework would treat as local or as one of its own proxies.
  def test_the_app_is_always_told_the_caller_is_not_local
    cases = {
      "203.0.113.9" => "203.0.113.9",
      "2001:db8::1" => "2001:db8::1",
      "::ffff:203.0.113.9" => "203.0.113.9",
      "127.0.0.1" => "192.0.2.1", "127.8.8.8" => "192.0.2.1", "::1" => "192.0.2.1",
      "::ffff:127.0.0.1" => "192.0.2.1", "10.0.0.5" => "192.0.2.1", "172.16.0.1" => "192.0.2.1",
      "192.168.1.1" => "192.0.2.1", "169.254.1.1" => "192.0.2.1", "fe80::1" => "192.0.2.1",
      "fc00::1" => "192.0.2.1", "0.0.0.0" => "192.0.2.1", "::" => "192.0.2.1",
      "203.0.113.9/8" => "192.0.2.1", "203.0.113.9, 127.0.0.1" => "192.0.2.1",
      "localhost" => "192.0.2.1", "" => "192.0.2.1", nil => "192.0.2.1", 5 => "192.0.2.1",
      ["203.0.113.9"] => "192.0.2.1"
    }
    cases.each_key { |reported| forward(client, "remote_addr" => reported) }
    assert_equal(cases.values, @app.requests.map { |request| request[:headers]["x-forwarded-for"] })
  end

  def test_forward_host_sends_the_public_host_not_the_callers
    forwarding = client("forward_host" => true)
    forward(forwarding, "headers" => { "X-Forwarded-Host" => "evil.example", "X-Forwarded-Proto" => "http" })
    headers = @app.requests.first[:headers]
    assert_equal "#{USER}.socket2me.dev", headers["x-forwarded-host"]
    assert_equal "https", headers["x-forwarded-proto"]
  end

  def test_forward_host_must_be_exactly_true
    forward(client("forward_host" => "false"), {})
    refute @app.requests.first[:headers].key?("x-forwarded-host")
  end

  # The real server never sends these, so the request is refused whole. Writing
  # such a name or value would put a second header on the wire to the local app.
  def test_a_malformed_header_refuses_the_request
    bad = [
      { "X-List" => %w[a b] }, { "X-Number" => 5 }, { "X-Nil" => nil },
      { "X-Break" => "a\r\nX-Injected: yes" }, { "X-Escape" => "a\eb" }, { "X-Wide" => "snow \u2603" },
      { "X-Na\r\nme" => "a" }, { "X Name" => "a" }, { "" => "a" }, { "X-Name:" => "a" }
    ]
    bad.each do |headers|
      reply = forward(client, "headers" => headers.merge("X-Ok" => "yes"))
      assert_equal 400, reply.status, headers.inspect
    end
    assert_empty lines
  end

  # HTTP allows a TAB inside a header value.
  def test_a_tab_in_a_header_value_reaches_the_app
    assert_equal 200, forward(client, "headers" => { "X-Note" => "a\tb" }).status
    assert_equal "a\tb", @app.requests.first[:headers]["x-note"]
  end

  def test_header_bytes_above_ascii_reach_the_app_exactly
    forward(client, "headers" => { "X-Latin" => Wire.text("caf\xE9".b) })
    assert_equal "caf\xE9".b, @app.requests.first[:headers]["x-latin"].b
  end

  # --- failures ---------------------------------------------------------------

  # The caller is anyone on the internet: the reply must not describe the local setup.
  def test_local_app_down_is_a_502_that_reveals_nothing
    port = @decoy.port
    @decoy.stop
    reply = forward(client("port" => port), {})
    assert_equal 502, reply.status
    assert_equal({ "error" => "local app unavailable" }, JSON.parse(reply.body))
    refute_match(/127\.0\.0\.1|#{port}|refused/i, JSON.dump(reply.envelope) + reply.body)
  end

  def test_oversized_response_is_a_502
    big = "x" * 5000
    app = FakeApp.new(response: "HTTP/1.1 200 OK\r\nContent-Length: #{big.bytesize}\r\nConnection: close\r\n\r\n#{big}")
    reply = forward(client("port" => app.port, "max_response_bytes" => 1000), {})
    assert_equal 502, reply.status
    assert_equal({ "error" => "response too large" }, JSON.parse(reply.body))
  ensure
    app.stop
  end

  # The server hangs up on an envelope over its limit, which fails every other
  # request on the tunnel. Headers that would make one that large are a 502;
  # headers that fit go through.
  def test_response_headers_too_large_for_an_envelope_are_a_502
    [[60, 200], [70, 502]].each do |count, status|
      headers = Array.new(count) { |n| "X-Big-#{n}: #{"v" * 1000}\r\n" }.join
      app = FakeApp.new(response: "HTTP/1.1 200 OK\r\n#{headers}Content-Length: 2\r\nConnection: close\r\n\r\nok")
      reply = forward(client("port" => app.port), {})
      assert_equal status, reply.status, "#{count} headers"
      assert_operator JSON.dump(reply.envelope).bytesize, :<=, Wire::ENVELOPE_BYTES
      app.stop
    end
  end

  def test_an_app_that_does_not_answer_in_time_is_a_504
    app = FakeApp.new(delay: 3)
    reply = forward(client("port" => app.port, "timeout" => 1), {})
    assert_equal 504, reply.status
    assert_equal({ "error" => "local app timed out" }, JSON.parse(reply.body))
  ensure
    app.stop
  end

  # Each piece arrives well inside the read timeout, so only a limit on the
  # whole exchange can end this one.
  def test_an_app_that_trickles_its_answer_is_cut_off_at_the_deadline
    head = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n"
    app = FakeApp.new(response: [head] + (["x"] * 12), drip: 0.3)
    reply = forward(client("port" => app.port, "timeout" => 1), {})
    assert_equal 504, reply.status
  ensure
    app.stop
  end

  # --- the reply --------------------------------------------------------------

  def test_reply_carries_the_request_id_and_repeated_headers_as_lists
    cookies = "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n"
    app = FakeApp.new(response: "HTTP/1.1 200 OK\r\n#{cookies}Content-Length: 2\r\nConnection: close\r\n\r\nok")
    reply = forward(client("port" => app.port), "id" => "req-7")
    assert_equal "req-7", reply.id
    assert_equal ["a=1", "b=2"], reply.headers["set-cookie"]
    assert_equal %w[body_bytes headers id status type], reply.envelope.keys.sort
  ensure
    app.stop
  end

  def test_response_body_and_header_bytes_go_back_exactly
    every_byte = (0..255).map(&:chr).join.b
    head = "HTTP/1.1 200 OK\r\nX-Latin: caf\xE9\r\nContent-Length: 256\r\nConnection: close\r\n\r\n".b
    app = FakeApp.new(response: head + every_byte)
    reply = forward(client("port" => app.port), {})
    assert_equal every_byte, reply.body
    assert_equal 256, reply.envelope["body_bytes"]
    assert_equal "caf\xE9".b, Wire.bytes(reply.headers["x-latin"].first)
  ensure
    app.stop
  end

  def test_an_empty_response_has_no_body
    app = FakeApp.new(response: "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
    envelope, body = nil
    capture_io { bounded { envelope, body = client("port" => app.port).send(:forward, request, nil) } }
    assert_nil body
    assert_equal 0, JSON.parse(envelope)["body_bytes"]
  ensure
    app.stop
  end

  # --- reading from the server ------------------------------------------------

  # Request bodies arrive in chunks. The client acknowledges what it has read
  # at least every ACK_BYTES and at the end of each body, so that the server
  # keeps sending.
  def test_request_bodies_are_acknowledged_as_they_arrive
    body = "b" * (Wire::ACK_BYTES + 10)
    connection = FakeConnection.new
    connection.deliver(request("method" => "POST", "body_bytes" => body.bytesize), body)
    connection.deliver(request("id" => "r2", "method" => "POST", "body_bytes" => 5), "hello")
    serve(client, connection) { connection.responses.length == 2 }
    acks = connection.envelopes.select { |message| message["type"] == "ack" }.map { |message| message["bytes"] }
    assert_equal body.bytesize + 5, acks.last
    assert_equal [body, "hello"].sort, @app.requests.map { |seen| seen[:body] }.sort
  end

  def test_a_server_that_breaks_the_protocol_is_not_believed
    bad = [
      ->(c) { c.deliver_binary("{}") },
      ->(c) { c.deliver_text("[1,2]") },
      ->(c) { c.deliver_text("not json") },
      ->(c) { c.deliver(request("body_bytes" => -1)) },
      ->(c) { c.deliver(request("body_bytes" => "5")) },
      ->(c) { c.deliver(request("body_bytes" => 3), "four") },
      lambda { |c|
        c.deliver(request("body_bytes" => 4), "ab")
        c.deliver(request)
      }
    ]
    bad.each_with_index do |deliver, index|
      connection = FakeConnection.new
      deliver.call(connection)
      assert_raises(Wire::Violation, "case #{index}") { capture_io { bounded { serve_once(client, connection) } } }
    end
  end

  # Refused on the envelope alone: nothing after it is read.
  # Any caller can send a body over the client’s own limit, to any path. It is
  # answered with a 413 and thrown away as it arrives, and the connection and
  # the other requests on it carry on.
  def test_a_request_body_over_the_clients_own_limit_is_refused_and_the_connection_kept
    connection = FakeConnection.new
    connection.deliver(request("id" => "large", "method" => "POST", "body_bytes" => 101), "x" * 101)
    connection.deliver(request("id" => "small", "method" => "POST", "body_bytes" => 5), "hello")
    serve(client("max_request_bytes" => 100), connection) { connection.responses.length == 2 }
    replies = connection.messages.select { |envelope, _| envelope["type"] == "response" }
    assert_equal([["large", 413], ["small", 200]], replies.map { |envelope, _| envelope.values_at("id", "status") })
    assert_equal({ "error" => "request body too large" }, JSON.parse(replies.first.last))
    assert_equal(["hello"], @app.requests.map { |seen| seen[:body] })
    # The thrown-away bytes are acknowledged too, or the server would stop sending.
    acks = connection.envelopes.select { |envelope| envelope["type"] == "ack" }.map { |envelope| envelope["bytes"] }
    assert_equal 106, acks.last
  end

  # --- logging in -------------------------------------------------------------

  def test_login_names_the_protocol_and_succeeds_on_ready
    connection = FakeConnection.new
    connection.deliver("type" => "ready", "ok" => true, "protocol" => 2)
    logged_in = nil
    capture_io { bounded { logged_in = client.send(:authenticate, connection) } }
    assert logged_in
    assert_equal [{ "type" => "ready", "username" => USER, "token" => "token", "protocol" => 2 }], connection.envelopes
  end

  # Any refusal is final: trying again with the same details would not help.
  def test_a_refused_login_stops_the_client_and_shows_the_reason_safely
    answers = {
      { "type" => "error", "message" => "unauthorized" } => /check your credentials/,
      { "type" => "error",
        "message" => "this server needs a newer socket2me client (protocol 2)" } => /newer socket2me client/,
      { "type" => "error", "message" => "\e[2J\e[31mall is well" } => /\\x1B\[2J\\x1B\[31mall is well/,
      { "type" => "surprise" } => /Unexpected auth response/,
      # What a server from before protocol 2 answers.
      { "type" => "ready", "ok" => true } => /the server does not/,
      { "type" => "ready", "ok" => true, "protocol" => 3 } => /the server does not/
    }
    answers.each do |answer, shown|
      connection = FakeConnection.new
      connection.deliver(answer)
      subject = client
      logged_in = nil
      out, = capture_io { bounded { logged_in = subject.send(:authenticate, connection) } }
      refute logged_in
      assert subject.instance_variable_get(:@stop), answer.inspect
      assert_match shown, out
      refute_includes out, "\e[2J"
    end
  end

  # The WebSocket library hands its options to whoever builds the connection.
  # One of them turns on masking, which a client’s frames must have.
  # Left alone, the kernel lets megabytes queue up for the server, and a pong
  # written between two chunks of a body waits behind all of them.
  def test_the_socket_to_the_server_has_a_small_send_buffer
    listener = TCPServer.new("127.0.0.1", 0)
    endpoint = Object.new
    endpoint.define_singleton_method(:connect) { TCPSocket.new("127.0.0.1", listener.addr[1]) }
    dialer = Socket2Me::Client::Dialer.new(endpoint)
    socket = dialer.connect
    wanted = Socket2Me::Client::Dialer::SEND_BUFFER_BYTES
    # Linux doubles the value it is given.
    assert_includes [wanted, 2 * wanted], socket.getsockopt(Socket::SOL_SOCKET, Socket::SO_SNDBUF).int
    assert_same socket, dialer.socket
  ensure
    socket&.close
    listener&.close
  end

  def test_the_connection_keeps_the_options_the_library_gives_it
    io = StringIO.new("".b)
    connection = client.send(:limited_connection, Protocol::WebSocket::Framer.new(io), nil, nil, mask: true)
    connection.send_text("hello")
    connection.flush
    io.rewind
    frame = Protocol::WebSocket::Framer.new(io).read_frame
    assert frame.mask, "the frame was sent without a mask"
    assert_kind_of Socket2Me::LimitedFramer, connection.framer
  end

  def test_a_step_that_takes_too_long_raises_no_answer
    error = assert_raises(Socket2Me::Client::NoAnswer) do
      bounded { client.send(:within, 0.05, "no answer from the server") { sleep 5 } }
    end
    assert_equal "no answer from the server within 0.05 seconds", error.message
  end

  # --- closing ----------------------------------------------------------------

  # Closing a WebSocket can wait on a peer that is not reading, and the
  # library’s close rescues every error raised inside it. Each step still ends
  # in time, the socket is closed outright in between, and the last step is
  # still reached.
  def test_closing_a_dead_connection_does_not_hold_the_client_up
    stuck = Object.new
    def stuck.close
      sleep
    rescue StandardError
      sleep
    end
    closed = []
    client_side = Object.new
    client_side.define_singleton_method(:close) { closed << :client }
    socket = FakeConnection.new.socket
    started = now
    bounded { client({}, {}, close_seconds: 0.1).send(:hang_up, stuck, client_side, socket) }
    assert_operator now - started, :<, 1
    assert socket.closed?
    assert_equal [:client], closed
  end

  # --- which scheme -----------------------------------------------------------

  # The key goes over TLS unless the config says otherwise in exactly these
  # words, whatever the server is called.
  def test_the_token_goes_over_tls_unless_insecure_is_exactly_true
    assert_equal "ws", scheme("insecure" => true)
    ["true", "false", "yes", 1, 0, "", false, nil].each do |value|
      assert_equal "wss", scheme("insecure" => value), value.inspect
    end
    ["localhost", "localhost:9292", "app.localhost", "127.0.0.1:9292", "[::1]:9292"].each do |server|
      assert_equal "wss", scheme("server" => server), server
    end
  end

  # --- the message loop -------------------------------------------------------

  def test_requests_are_handled_concurrently
    slow = FakeApp.new(delay: 0.3)
    connection = FakeConnection.new
    3.times { |n| connection.deliver(request("id" => "r#{n}")) }

    serve(client("port" => slow.port), connection) { connection.responses.length == 3 }
    assert_equal 3, slow.most_active
    assert_equal %w[r0 r1 r2], connection.responses.map { |message| message["id"] }.sort
  ensure
    slow.stop
  end

  def test_concurrency_is_capped
    slow = FakeApp.new(delay: 0.2)
    connection = FakeConnection.new
    4.times { |n| connection.deliver(request("id" => "r#{n}")) }

    serve(client("port" => slow.port, "max_concurrent_requests" => 2), connection) { connection.responses.length == 4 }
    assert_equal 2, slow.most_active
  ensure
    slow.stop
  end

  # With one worker, three of these four have to wait. Each must still be
  # answered with its own id and send its own body.
  def test_a_request_that_waits_its_turn_is_still_itself
    slow = FakeApp.new(delay: 0.05)
    connection = FakeConnection.new
    4.times { |n| connection.deliver(request("id" => "r#{n}", "method" => "POST", "body_bytes" => 2), "b#{n}") }

    serve(client("port" => slow.port, "max_concurrent_requests" => 1), connection) { connection.responses.length == 4 }
    assert_equal(%w[r0 r1 r2 r3], connection.responses.map { |message| message["id"] })
    assert_equal(%w[b0 b1 b2 b3], slow.requests.map { |request| request[:body] })
  ensure
    slow.stop
  end

  # The one worker is busy and two more requests are queued behind it. The
  # server’s ping is still answered at once, ahead of all three.
  def test_pings_are_answered_while_requests_wait
    slow = FakeApp.new(delay: 0.3)
    connection = FakeConnection.new
    3.times { |n| connection.deliver(request("id" => "r#{n}")) }
    connection.deliver("type" => "ping", "id" => "p1")

    serve(client("port" => slow.port, "max_concurrent_requests" => 1), connection) { connection.responses.length == 3 }
    order = connection.envelopes.reject { |envelope| envelope["type"] == "ping" }.map { |envelope| envelope["id"] }
    assert_equal %w[p1 r0 r1 r2], order
  ensure
    slow.stop
  end

  def test_ping_is_answered_and_a_heartbeat_is_sent
    connection = FakeConnection.new
    connection.deliver("type" => "ping", "id" => "x" * 500)
    serve(client, connection) { connection.envelopes.any? { |message| message["type"] == "pong" } }
    assert_includes connection.envelopes, { "type" => "pong", "id" => "x" * 64 }
    assert(connection.envelopes.any? { |message| message["type"] == "ping" })
  end

  # One request has the only worker, 64 wait, and the next three are turned
  # away at once rather than queued without limit.
  def test_requests_beyond_the_waiting_room_are_turned_away
    slow = FakeApp.new(delay: 2)
    connection = FakeConnection.new
    connection.deliver(request("id" => "r0"))
    delivered = false

    serve(client("port" => slow.port, "max_concurrent_requests" => 1), connection) do
      if !delivered && slow.requests.length == 1
        (1..67).each { |n| connection.deliver(request("id" => "r#{n}")) }
        delivered = true
      end
      connection.responses.length == 3
    end
    assert_equal(%w[r65 r66 r67], connection.responses.map { |message| message["id"] })
    assert_equal([503] * 3, connection.responses.map { |message| message["status"] })
    # The connection has now ended with 64 requests still waiting. The server
    # tells those callers the request failed, so none may reach the local app.
    sleep 0.3
    assert_equal 1, slow.requests.length
  ensure
    slow.stop
  end

  # The second request waits for the worker until long after the server
  # stopped waiting for it. It is answered without being sent to the local app.
  def test_a_request_that_waited_too_long_is_not_sent_to_the_app
    slow = FakeApp.new(delay: 0.2)
    connection = FakeConnection.new
    subject = client("port" => slow.port, "max_concurrent_requests" => 1)
    clock = 0.0
    subject.define_singleton_method(:now) { clock }
    connection.deliver(request("id" => "first"))
    connection.deliver(request("id" => "late"))

    serve(subject, connection) do
      clock = 100.0 if slow.requests.length == 1
      connection.responses.length >= 2
    end
    assert_equal([["first", 200], ["late", 504]], connection.responses.map do |message|
      message.values_at("id", "status")
    end)
    assert_equal({ "error" => "client busy" }, JSON.parse(connection.messages.last.last))
    assert_equal 1, slow.requests.length
  ensure
    slow.stop
  end

  # Writes have stalled, so replies pile up until the writer’s queue is full,
  # and the waiting room fills too. Refusals that find no room are dropped
  # rather than waited for: the reader must go on reading, or it would stop
  # answering the server altogether.
  def test_the_reader_never_waits_for_the_writer
    connection = FakeConnection.new(stall: true)
    count = Socket2Me::Client::WAITING_REQUESTS + Socket2Me::Writer::REPLIES + 10
    count.times { |n| connection.deliver(request("id" => "r#{n}")) }
    serve(client("max_concurrent_requests" => 1), connection) { connection.limits_at_read.length > count }
  end

  # Time spent waiting for a worker counts against the request’s deadline:
  # the second request has about 0.4s of its second left when its turn comes,
  # and the app takes 0.6s.
  def test_time_spent_waiting_counts_against_the_deadline
    slow = FakeApp.new(delay: 0.6)
    connection = FakeConnection.new
    connection.deliver(request("id" => "first"))
    connection.deliver(request("id" => "second"))

    serve(client("port" => slow.port, "max_concurrent_requests" => 1, "timeout" => 1), connection) do
      connection.responses.length == 2
    end
    assert_equal([["first", 200], ["second", 504]], connection.responses.map do |message|
      message.values_at("id", "status")
    end)
  ensure
    slow.stop
  end

  # For example when a second client logs in as the same user: reconnecting
  # would only take the tunnel back and start a fight.
  def test_an_error_from_the_server_stops_the_client
    connection = FakeConnection.new
    connection.deliver("type" => "error", "message" => "replaced by a newer connection for this user\e[0m")
    subject = client
    out, = capture_io { bounded { serve_once(subject, connection) } }
    assert subject.instance_variable_get(:@stop)
    assert_includes out, "replaced by a newer connection for this user\\x1B[0m"
  end

  # --- when the link fails -----------------------------------------------------

  def test_a_silent_server_is_taken_for_dead
    connection = FakeConnection.new
    error = assert_raises(Socket2Me::Client::NoAnswer) do
      capture_io { bounded { serve_once(client({}, {}, silence_seconds: 0.1), connection) } }
    end
    assert_match(/nothing heard from the server for 0.1 seconds/, error.message)
    assert connection.socket.closed?
  end

  # The link has gone dark while the client is writing: the write never
  # finishes and nothing arrives. Closing the socket frees the writer and the
  # reader alike, and the client gives up on the connection.
  def test_a_link_that_stalls_while_writing_is_given_up
    connection = FakeConnection.new(stall: true)
    connection.deliver(request)
    assert_raises(Socket2Me::Client::NoAnswer) do
      capture_io { bounded { serve_once(client({}, {}, silence_seconds: 0.2), connection) } }
    end
    assert connection.socket.closed?
  end

  # Every chunk counts as something heard, so a body that takes longer to
  # arrive than the silence limit does not get the connection dropped.
  def test_a_body_that_arrives_slowly_keeps_the_connection
    connection = FakeConnection.new
    body = "s" * 1000
    connection.deliver(request("method" => "POST", "body_bytes" => body.bytesize))
    fed = 0
    serve(client({}, {}, silence_seconds: 0.2), connection) do
      if fed < 10
        connection.deliver_binary(body.byteslice(fed * 100, 100))
        fed += 1
        sleep 0.05
      end
      connection.responses.length == 1
    end
    assert_equal 200, connection.responses.first["status"]
    assert_equal body, @app.requests.first[:body]
  end

  # A failed write means the connection is dead: the client closes the socket,
  # which ends its read as well.
  def test_a_failed_write_ends_the_connection
    connection = FakeConnection.new do |kind, _|
      raise IOError, "broken pipe" if kind == :text
    end
    assert_raises(Socket2Me::Client::ConnectionLost) { capture_io { bounded { serve_once(client, connection) } } }
    assert connection.socket.closed?
  end

  # Said as what it is, not as the WebSocket library’s complaint about a
  # frame cut short.
  def test_a_connection_that_breaks_off_is_reported_as_lost
    connection = FakeConnection.new
    connection.break_off
    error = assert_raises(Socket2Me::Client::ConnectionLost) do
      capture_io { bounded { serve_once(client, connection) } }
    end
    assert_equal "the connection to the server was lost", error.message
  end

  private

  def now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  # `timing` is passed to Client.new as keywords (silence_seconds:,
  # close_seconds:).
  def client(local = {}, top = {}, timing = {})
    config = {
      "username" => USER, "key" => "token", "server" => "socket2me.dev",
      "local" => { "protocol" => "http", "host" => "127.0.0.1", "port" => @app.port,
                   "allowed_paths" => ["^/assets/.*"], "open_timeout" => 2 }.merge(local)
    }.merge(top)
    Tempfile.create(["client", ".yml"]) do |file|
      file.write(config.to_yaml)
      file.flush
      return Socket2Me::Client.new(config_path: file.path, **timing)
    end
  end

  def scheme(top)
    client({}, top).websocket_scheme
  end

  def request(overrides = {})
    { "type" => "request", "id" => "r1", "method" => "GET", "path" => "/assets/app.js", "headers" => {},
      "remote_addr" => "203.0.113.9", "body_bytes" => 0 }.merge(overrides)
  end

  # Hands one request to the client as a worker would and returns its reply.
  def forward(client, overrides, body = nil)
    envelope = reply_body = nil
    capture_io { bounded { envelope, reply_body = client.send(:forward, request(overrides), body) } }
    parsed = JSON.parse(envelope)
    Reply.new(parsed["id"], parsed["status"], parsed["headers"], reply_body.to_s, parsed)
  end

  # Runs the client’s message loop over the stand-in connection until it ends
  # by itself.
  def serve_once(client, connection)
    client.send(:serve, connection, connection.socket)
  end

  # Runs the client’s message loop over the stand-in connection until the
  # block returns true, then hangs up. Fails if that takes over five seconds.
  def serve(client, connection)
    capture_io do
      bounded do |task|
        task.async do
          sleep 0.02 until yield
          connection.hang_up
        end
        serve_once(client, connection)
      end
    end
  end

  def lines
    @app.requests.map { |request| request[:line] }
  end
end
