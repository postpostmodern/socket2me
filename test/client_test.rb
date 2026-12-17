# frozen_string_literal: true

require "test_helper"
require "stringio"
require "tempfile"
require "protocol/websocket/framer"
require "yaml"
require "main"

# The client's request handling, run against a FakeApp as the local app.
# Nothing here needs a socket2me server: `respond_to` is given the message the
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
    reply = respond(client, "path" => "/assets/app.js?v=2&v=1")
    assert_equal 200, reply.status
    assert_equal "ok", reply.body
    assert_equal ["GET /assets/app.js?v=2&v=1 HTTP/1.1"], lines
  end

  def test_path_outside_the_allowlist_is_403_and_never_sent
    reply = respond(client, "path" => "/admin")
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
      "/assets/..;/admin",
    ].each do |path|
      assert_equal 403, respond(client, "path" => path).status, path
    end
    assert_empty lines
  end

  # With everything allowed, a target that names another host still goes nowhere.
  def test_target_naming_another_host_is_403_even_with_a_broad_allowlist
    broad = client("allowed_paths" => ["^/.*", ".*"])
    ["//127.0.0.1:#{@decoy.port}/x", "http://127.0.0.1:#{@decoy.port}/x"].each do |path|
      assert_equal 403, respond(broad, "path" => path).status, path
    end
    assert_empty lines
    assert_empty @decoy.requests
  end

  def test_no_allowlist_denies_everything
    assert_equal 403, respond(client("allowed_paths" => []), "path" => "/assets/app.js").status
    assert_empty lines
  end

  # A dangling "-" in the YAML list is nil, and a pattern made from nil matches
  # every path. The client refuses to start instead.
  def test_an_empty_allowlist_entry_stops_the_client_from_starting
    assert_raises(ArgumentError) { client("allowed_paths" => ["^/assets/.*", nil]) }
  end

  def test_method_must_be_a_plain_token
    reply = respond(client, "method" => "GET /admin HTTP/1.1\r\nX:")
    assert_equal 400, reply.status
    assert_empty lines
  end

  # The path is bytes. One that is not text matches no pattern.
  def test_a_path_that_is_not_utf8_is_403_and_never_sent
    reply = respond(client("allowed_paths" => ["^/.*"]), "path" => Wire.text("/assets/\xFF".b))
    assert_equal 403, reply.status
    assert_empty lines
  end

  def test_a_path_that_is_not_bytes_at_all_is_400_and_never_sent
    ["/assets/snow☃", nil, 5, ["/assets/x"]].each do |path|
      assert_equal 400, respond(client, "path" => path).status, path.inspect
    end
    assert_empty lines
  end

  def test_request_body_reaches_the_app_exactly
    every_byte = (0..255).map(&:chr).join.b
    respond(client, { "method" => "POST" }, every_byte)
    assert_equal every_byte, @app.requests.first[:body].b
    assert_equal every_byte.bytesize.to_s, @app.requests.first[:headers]["content-length"]
  end

  # --- headers ----------------------------------------------------------------

  def test_headers_that_say_who_is_calling_are_never_the_callers_own
    respond(client, "headers" => {
      "Host" => "evil.example", "Forwarded" => "for=127.0.0.1", "X-Forwarded-For" => "127.0.0.1",
      "X-Forwarded-Host" => "evil.example", "X-Forwarded-Proto" => "https", "X-Forwarded-Port" => "443",
      "X-Forwarded-Anything-Else" => "x", "X-Real-Ip" => "127.0.0.1", "Client-Ip" => "127.0.0.1",
      "X-Client-Ip" => "127.0.0.1", "True-Client-Ip" => "127.0.0.1", "X-Sendfile-Type" => "X-Accel-Redirect",
      "X-Accel-Mapping" => "/=/", "X-S2m-Username" => "someone", "Connection" => "close",
      "Cookie" => "sid=abc", "Authorization" => "Bearer t", "X-Custom" => "kept"
    })
    headers = @app.requests.first[:headers]
    expected = {
      "host" => "127.0.0.1:#{@app.port}", "cookie" => "sid=abc", "authorization" => "Bearer t",
      "x-custom" => "kept", "x-forwarded-for" => "203.0.113.9"
    }
    assert_equal expected, headers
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
    cases.each_key { |reported| respond(client, "remote_addr" => reported) }
    assert_equal(cases.values, @app.requests.map { |request| request[:headers]["x-forwarded-for"] })
  end

  def test_forward_host_sends_the_public_host_not_the_callers
    forwarding = client("forward_host" => true)
    respond(forwarding, "headers" => { "X-Forwarded-Host" => "evil.example", "X-Forwarded-Proto" => "http" })
    headers = @app.requests.first[:headers]
    assert_equal "#{USER}.socket2me.dev", headers["x-forwarded-host"]
    assert_equal "https", headers["x-forwarded-proto"]
  end

  def test_forward_host_must_be_exactly_true
    respond(client("forward_host" => "false"), {})
    refute @app.requests.first[:headers].key?("x-forwarded-host")
  end

  # The real server never sends these, so the request is refused whole. Writing
  # such a name or value would put a second header on the wire to the local app.
  def test_a_malformed_header_refuses_the_request
    bad = [
      { "X-List" => %w[a b] }, { "X-Number" => 5 }, { "X-Nil" => nil },
      { "X-Break" => "a\r\nX-Injected: yes" }, { "X-Tab" => "a\tb" }, { "X-Wide" => "snow ☃" },
      { "X-Na\r\nme" => "a" }, { "X Name" => "a" }, { "" => "a" }, { "X-Name:" => "a" }
    ]
    bad.each do |headers|
      reply = respond(client, "headers" => headers.merge("X-Ok" => "yes"))
      assert_equal 400, reply.status, headers.inspect
    end
    assert_empty lines
  end

  def test_header_bytes_above_ascii_reach_the_app_exactly
    respond(client, "headers" => { "X-Latin" => Wire.text("caf\xE9".b) })
    assert_equal "caf\xE9".b, @app.requests.first[:headers]["x-latin"].b
  end

  # --- failures ---------------------------------------------------------------

  # The caller is anyone on the internet: the reply must not describe the local setup.
  def test_local_app_down_is_a_502_that_reveals_nothing
    port = @decoy.port
    @decoy.stop
    reply = respond(client("port" => port), {})
    assert_equal 502, reply.status
    assert_equal({ "error" => "local app unavailable" }, JSON.parse(reply.body))
    refute_match(/127\.0\.0\.1|#{port}|refused/i, JSON.dump(reply.envelope) + reply.body)
  end

  def test_oversized_response_is_a_502
    big = "x" * 5000
    app = FakeApp.new(response: "HTTP/1.1 200 OK\r\nContent-Length: #{big.bytesize}\r\nConnection: close\r\n\r\n#{big}")
    reply = respond(client("port" => app.port, "max_response_bytes" => 1000), {})
    assert_equal 502, reply.status
    assert_equal({ "error" => "response too large" }, JSON.parse(reply.body))
  ensure
    app.stop
  end

  def test_an_app_that_does_not_answer_in_time_is_a_504
    app = FakeApp.new(delay: 3)
    started = now
    reply = respond(client("port" => app.port, "timeout" => 1), {})
    assert_equal 504, reply.status
    assert_equal({ "error" => "local app timed out" }, JSON.parse(reply.body))
    assert_operator now - started, :<, 2.5
  ensure
    app.stop
  end

  # Each piece arrives well inside the read timeout, so only a limit on the
  # whole exchange can end this one.
  def test_an_app_that_trickles_its_answer_is_cut_off_at_the_deadline
    head = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n"
    app = FakeApp.new(response: [head] + ["x"] * 12, drip: 0.3)
    started = now
    reply = respond(client("port" => app.port, "timeout" => 1), {})
    assert_equal 504, reply.status
    assert_operator now - started, :<, 2
  ensure
    app.stop
  end

  # --- the reply --------------------------------------------------------------

  def test_reply_carries_the_request_id_and_repeated_headers_as_lists
    cookies = "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n"
    app = FakeApp.new(response: "HTTP/1.1 200 OK\r\n#{cookies}Content-Length: 2\r\nConnection: close\r\n\r\nok")
    reply = respond(client("port" => app.port), "id" => "req-7")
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
    reply = respond(client("port" => app.port), {})
    assert_equal every_byte, reply.body
    assert_equal 256, reply.envelope["body_bytes"]
    assert_equal "caf\xE9".b, Wire.bytes(reply.headers["x-latin"].first)
  ensure
    app.stop
  end

  def test_an_empty_response_has_no_body_frame
    app = FakeApp.new(response: "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
    envelope, body = nil
    capture_io { Sync { envelope, body = client("port" => app.port).send(:respond_to, request, nil) } }
    assert_nil body
    assert_equal 0, JSON.parse(envelope)["body_bytes"]
  ensure
    app.stop
  end

  # --- reading from the server ------------------------------------------------

  # Each read is capped at what is expected next: the envelope limit, then
  # exactly the size the envelope announced.
  def test_each_read_is_capped_at_what_is_expected_next
    connection = FakeConnection.new
    Sync do
      connection.deliver(request("body_bytes" => 5), "hello")
      connection.deliver("type" => "pong")
      envelope, body = client.send(:receive, connection)
      assert_equal %w[r1 hello], [envelope["id"], body]
      assert_equal [{ "type" => "pong" }, nil], client.send(:receive, connection)
      assert_equal [1024 * 1024, 5, 1024 * 1024], connection.limits_at_read
    end
  end

  def test_a_server_that_breaks_the_protocol_is_not_believed
    bad = [
      ->(c) { c.deliver_binary("{}") },
      ->(c) { c.deliver_text("[1,2]") },
      ->(c) { c.deliver_text("not json") },
      ->(c) { c.deliver(request("body_bytes" => 10**9)) },
      ->(c) { c.deliver(request("body_bytes" => -1)) },
      ->(c) { c.deliver(request("body_bytes" => "5")) },
      ->(c) { c.deliver(request("body_bytes" => 5), "four") },
      lambda { |c|
        c.deliver(request("body_bytes" => 4))
        c.deliver_text("text")
      },
    ]
    bad.each_with_index do |deliver, index|
      connection = FakeConnection.new
      Sync do |task|
        deliver.call(connection)
        # The time limit turns a read that never returns into a failure here
        # (a timeout is not a StandardError) instead of a test that hangs.
        assert_raises(StandardError, "case #{index}") { task.with_timeout(2) { client.send(:receive, connection) } }
      end
    end
  end

  def test_a_request_body_over_the_clients_own_limit_is_never_read
    connection = FakeConnection.new
    Sync do
      connection.deliver(request("body_bytes" => 101))
      subject = client("max_request_bytes" => 100)
      assert_raises(RuntimeError) { Async::Task.current.with_timeout(2) { subject.send(:receive, connection) } }
      assert_equal [1024 * 1024], connection.limits_at_read
    end
  end

  # --- logging in -------------------------------------------------------------

  def test_login_names_the_protocol_and_succeeds_on_ready
    connection = FakeConnection.new
    connection.deliver("type" => "ready", "ok" => true, "protocol" => 2)
    logged_in = nil
    capture_io { Sync { logged_in = client.send(:authenticate, connection) } }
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
      { "type" => "ready", "ok" => true, "protocol" => 3 } => /the server does not/,
    }
    answers.each do |answer, shown|
      connection = FakeConnection.new
      connection.deliver(answer)
      subject = client
      logged_in = nil
      out, = capture_io { Sync { logged_in = subject.send(:authenticate, connection) } }
      refute logged_in
      assert subject.instance_variable_get(:@stop), answer.inspect
      assert_match shown, out
      refute_includes out, "\e[2J"
    end
  end

  # The WebSocket library hands its options to whoever builds the connection.
  # One of them turns on masking, which a client's frames must have; dropping
  # it once left the client unable to log in to a real server.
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

  # Closing a connection that has stopped responding may never finish. The
  # client gives up on it and goes on to reconnect.
  def test_closing_a_dead_connection_does_not_hold_the_client_up
    stuck = Object.new
    def stuck.close
      sleep
    end
    subject = client
    subject.instance_variable_set(:@close_seconds, 0.1)
    started = now
    Sync { subject.send(:hang_up, stuck, stuck) }
    assert_operator now - started, :<, 2
  end

  def test_a_step_that_takes_too_long_is_an_ordinary_error
    error = assert_raises(RuntimeError) { Sync { client.send(:within, 0.05, "no answer from the server") { sleep 5 } } }
    assert_equal "no answer from the server within 0.05 seconds", error.message
  end

  # --- which scheme -----------------------------------------------------------

  def test_the_token_goes_over_tls_unless_the_server_is_this_machine
    plain = ["localhost", "localhost:9292", "app.localhost:9292", "127.0.0.1:9292", "127.9.9.9", "[::1]:9292",
             "LOCALHOST"]
    plain.each { |server| assert_equal "ws", scheme("server" => server), server }

    encrypted = ["socket2me.dev", "lvh.me", "app.lvh.me:9292", "localhost.evil.example", "127.0.0.1.evil.example",
                 "notlocalhost", "10.0.0.5:9292", "192.168.1.10"]
    encrypted.each { |server| assert_equal "wss", scheme("server" => server), server }
  end

  def test_insecure_must_be_exactly_true
    assert_equal "ws", scheme("insecure" => true)
    ["true", "false", "yes", 1, 0, "", false, nil].each do |value|
      assert_equal "wss", scheme("insecure" => value), value.inspect
    end
  end

  # --- the message loop -------------------------------------------------------

  # Three requests to an app that takes 0.4s each. Handled one at a time that is
  # 1.2s; handled together it is about 0.4s.
  def test_requests_are_handled_concurrently
    slow = FakeApp.new(delay: 0.4)
    connection = FakeConnection.new
    3.times { |n| connection.deliver(request("id" => "r#{n}")) }

    elapsed = serve(client("port" => slow.port), connection, expect: 3)
    assert_operator elapsed, :<, 1.0
    assert_equal %w[r0 r1 r2], connection.responses.map { |message| message["id"] }.sort
  ensure
    slow.stop
  end

  def test_concurrency_is_capped
    slow = FakeApp.new(delay: 0.3)
    connection = FakeConnection.new
    4.times { |n| connection.deliver(request("id" => "r#{n}")) }

    elapsed = serve(client("port" => slow.port, "max_concurrent_requests" => 2), connection, expect: 4)
    # Two at a time means two rounds: clearly more than one, less than four.
    assert_operator elapsed, :>, 0.55
    assert_operator elapsed, :<, 1.1
  ensure
    slow.stop
  end

  # With one slot, three of these four have to wait. Each must still be
  # answered with its own id and send its own body, not the last one read.
  def test_a_request_that_waits_its_turn_is_still_itself
    slow = FakeApp.new(delay: 0.05)
    connection = FakeConnection.new
    4.times { |n| connection.deliver(request("id" => "r#{n}", "method" => "POST", "body_bytes" => 2), "b#{n}") }

    serve(client("port" => slow.port, "max_concurrent_requests" => 1), connection, expect: 4)
    assert_equal(%w[r0 r1 r2 r3], connection.responses.map { |message| message["id"] })
    assert_equal(%w[b0 b1 b2 b3], slow.requests.map { |request| request[:body] })
  ensure
    slow.stop
  end

  # The one slot is taken and two more requests are queued behind it. The
  # server's ping is still answered at once, ahead of all three.
  def test_pings_are_answered_while_requests_wait
    slow = FakeApp.new(delay: 0.3)
    connection = FakeConnection.new
    3.times { |n| connection.deliver(request("id" => "r#{n}")) }
    connection.deliver("type" => "ping", "id" => "p1")

    serve(client("port" => slow.port, "max_concurrent_requests" => 1), connection, expect: 3)
    order = connection.envelopes.reject { |envelope| envelope["type"] == "ping" }.map { |envelope| envelope["id"] }
    assert_equal %w[p1 r0 r1 r2], order
  ensure
    slow.stop
  end

  def test_ping_is_answered_and_a_heartbeat_is_sent
    connection = FakeConnection.new
    connection.deliver("type" => "ping", "id" => "p1")
    connection.deliver("type" => "ping", "id" => "x" * 500)
    serve(client, connection, expect: 0) { connection.envelopes.count { |message| message["type"] == "pong" } == 2 }
    assert_includes connection.envelopes, { "type" => "pong", "id" => "p1" }
    assert_includes connection.envelopes, { "type" => "pong", "id" => "x" * 64 }
    assert(connection.envelopes.any? { |message| message["type"] == "ping" })
  end

  # One request holds the only slot, 64 wait, and the next three are turned
  # away at once rather than queued without limit.
  def test_requests_beyond_the_waiting_room_are_turned_away
    slow = FakeApp.new(delay: 2)
    connection = FakeConnection.new
    68.times { |n| connection.deliver(request("id" => "r#{n}")) }

    elapsed = serve(client("port" => slow.port, "max_concurrent_requests" => 1), connection, expect: 3)
    assert_operator elapsed, :<, 1
    assert_equal(%w[r65 r66 r67], connection.responses.map { |message| message["id"] })
    assert_equal([503] * 3, connection.responses.map { |message| message["status"] })
    # The connection has now ended with 64 requests still waiting. Ending it
    # frees the slot, and none of them may take that as its turn: the caller
    # has been told the request failed, so the local app must not act on it.
    # (Without the check in start_request a few get through, on some runs.)
    sleep 0.2
    assert_equal 1, slow.requests.length
  ensure
    slow.stop
  end

  # The second request waits for the slot until long after the server stopped
  # waiting for it. It is answered without being sent to the local app.
  def test_a_request_that_waited_too_long_is_not_sent_to_the_app
    slow = FakeApp.new(delay: 0.2)
    connection = FakeConnection.new
    subject = client("port" => slow.port, "max_concurrent_requests" => 1)
    clock = 0.0
    subject.define_singleton_method(:now) { clock }
    connection.deliver(request("id" => "first"))
    connection.deliver(request("id" => "late"))

    serve(subject, connection, expect: 2) do
      clock = 100.0 if slow.requests.length == 1
      connection.responses.length >= 2
    end
    assert_equal([["first", 200], ["late", 504]], connection.responses.map do |message|
      message.values_at("id", "status")
    end)
    assert_equal 1, slow.requests.length
  ensure
    slow.stop
  end

  # For example when a second client logs in as the same user: reconnecting
  # would only take the tunnel back and start a fight.
  def test_an_error_from_the_server_stops_the_client
    connection = FakeConnection.new
    connection.deliver("type" => "error", "message" => "replaced by a newer connection for this user\e[0m")
    subject = client
    out, = capture_io { Sync { |task| task.with_timeout(5) { subject.send(:serve, connection) } } }
    assert subject.instance_variable_get(:@stop)
    assert_includes out, "replaced by a newer connection for this user\\x1B[0m"
  end

  def test_a_silent_server_is_taken_for_dead
    connection = FakeConnection.new
    subject = client
    subject.instance_variable_set(:@silence_seconds, 0.1)
    error = assert_raises(RuntimeError) do
      capture_io { Sync { |task| task.with_timeout(5) { subject.send(:serve, connection) } } }
    end
    assert_match(/nothing heard from the server/, error.message)
  end

  def test_what_is_printed_cannot_steer_the_terminal
    line = client.send(:printable, "ok\e[2J\r\n‮café\x07".b)
    assert_match(/\A[\x20-\x7e]*\z/, line)
    assert_includes line, "\\x1B[2J\\x0D\\x0A"
  end

  private

  def now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def client(local = {}, top = {})
    config = {
      "username" => USER, "key" => "token", "server" => "socket2me.dev",
      "local" => { "protocol" => "http", "host" => "127.0.0.1", "port" => @app.port,
                   "allowed_paths" => ["^/assets/.*"], "open_timeout" => 2 }.merge(local)
    }.merge(top)
    Tempfile.create(["client", ".yml"]) do |file|
      file.write(config.to_yaml)
      file.flush
      return Socket2Me::Client.new(config_path: file.path)
    end
  end

  def scheme(top)
    client({}, top).websocket_scheme
  end

  def request(overrides = {})
    { "type" => "request", "id" => "r1", "method" => "GET", "path" => "/assets/app.js", "headers" => {},
      "remote_addr" => "203.0.113.9", "body_bytes" => 0 }.merge(overrides)
  end

  # Hands one request to the client as the read loop would and returns its reply.
  def respond(client, overrides, body = nil)
    envelope = reply_body = nil
    capture_io { Sync { envelope, reply_body = client.send(:respond_to, request(overrides), body) } }
    parsed = JSON.parse(envelope)
    Reply.new(parsed["id"], parsed["status"], parsed["headers"], reply_body.to_s, parsed)
  end

  # Runs the client's message loop over the stand-in connection until `expect`
  # responses have been written (or the block says so), then hangs up. Returns
  # how long that took.
  def serve(client, connection, expect:)
    started = now
    elapsed = nil
    capture_io do
      Sync do |task|
        watcher = task.async do
          sleep 0.02 until block_given? ? yield : connection.responses.length >= expect
          elapsed = now - started
          connection.hang_up
        end
        task.with_timeout(10) { client.send(:serve, connection) }
        watcher.wait
      end
    end
    elapsed
  end

  def lines
    @app.requests.map { |request| request[:line] }
  end
end
