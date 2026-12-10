# frozen_string_literal: true

require "test_helper"
require "tempfile"
require "yaml"
require "main"

# The client's request handling, run against a FakeApp as the local app.
# Nothing here needs a socket2me server: `respond_to` is given the message the
# server would send, and `serve` is given a stand-in connection.
class ClientTest < Minitest::Test
  USER = "k7x2pq9wz3ma"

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
    assert_equal 200, reply[:status]
    assert_equal "ok", body_of(reply)
    assert_equal ["GET /assets/app.js?v=2&v=1 HTTP/1.1"], lines
  end

  def test_path_outside_the_allowlist_is_403_and_never_sent
    reply = respond(client, "path" => "/admin")
    assert_equal 403, reply[:status]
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
    ].each do |path|
      assert_equal 403, respond(client, "path" => path)[:status], path
    end
    assert_empty lines
  end

  # With everything allowed, a target that names another host still goes nowhere.
  def test_target_naming_another_host_is_403_even_with_a_broad_allowlist
    broad = client("allowed_paths" => ["^/.*", ".*"])
    ["//127.0.0.1:#{@decoy.port}/x", "http://127.0.0.1:#{@decoy.port}/x"].each do |path|
      assert_equal 403, respond(broad, "path" => path)[:status], path
    end
    assert_empty lines
    assert_empty @decoy.requests
  end

  def test_no_allowlist_denies_everything
    assert_equal 403, respond(client("allowed_paths" => []), "path" => "/assets/app.js")[:status]
    assert_empty lines
  end

  def test_method_must_be_a_plain_token
    reply = respond(client, "method" => "GET /admin HTTP/1.1\r\nX:")
    assert_equal 400, reply[:status]
    assert_empty lines
  end

  def test_body_that_is_not_base64_is_502_and_never_sent
    reply = respond(client, "method" => "POST", "body_b64" => "not base64!")
    assert_equal 502, reply[:status]
    assert_empty lines
  end

  # --- headers ----------------------------------------------------------------

  def test_spoofable_and_hop_by_hop_headers_are_stripped
    respond(client, "headers" => {
      "Host" => "evil.example", "X-Forwarded-For" => "6.6.6.6", "X-Forwarded-Host" => "evil.example",
      "X-Real-Ip" => "6.6.6.6", "X-S2m-Username" => "someone", "Connection" => "close",
      "Cookie" => "sid=abc", "Authorization" => "Bearer t", "X-Custom" => "kept"
    })
    headers = @app.requests.first[:headers]
    assert_equal "127.0.0.1:#{@app.port}", headers["host"]
    assert_equal "sid=abc", headers["cookie"]
    assert_equal "Bearer t", headers["authorization"]
    assert_equal "kept", headers["x-custom"]
    %w[x-forwarded-for x-forwarded-host x-real-ip x-s2m-username].each { |name| refute headers.key?(name), name }
  end

  def test_forward_host_sends_the_public_host_not_the_callers
    forwarding = client("forward_host" => true)
    respond(forwarding, "headers" => { "X-Forwarded-Host" => "evil.example", "X-Forwarded-Proto" => "http" })
    headers = @app.requests.first[:headers]
    assert_equal "#{USER}.socket2me.dev", headers["x-forwarded-host"]
    assert_equal "https", headers["x-forwarded-proto"]
  end

  def test_header_values_that_are_not_strings_are_dropped
    respond(client, "headers" => { "X-List" => %w[a b], "X-Ok" => "yes" })
    headers = @app.requests.first[:headers]
    assert_equal "yes", headers["x-ok"]
    refute headers.key?("x-list")
  end

  # --- failures ---------------------------------------------------------------

  # The caller is anyone on the internet: the reply must not describe the local setup.
  def test_local_app_down_is_a_502_that_reveals_nothing
    port = @decoy.port
    @decoy.stop
    reply = respond(client("port" => port), {})
    assert_equal 502, reply[:status]
    assert_equal({ "error" => "local app unavailable" }, JSON.parse(body_of(reply)))
    refute_match(/127\.0\.0\.1|#{port}|refused/i, JSON.dump(reply))
  end

  def test_oversized_response_is_a_502
    big = "x" * 5000
    app = FakeApp.new(response: "HTTP/1.1 200 OK\r\nContent-Length: #{big.bytesize}\r\nConnection: close\r\n\r\n#{big}")
    reply = respond(client("port" => app.port, "max_response_bytes" => 1000), {})
    assert_equal 502, reply[:status]
    assert_equal({ "error" => "response too large" }, JSON.parse(body_of(reply)))
  ensure
    app.stop
  end

  def test_reply_carries_the_request_id_and_repeated_headers_as_lists
    cookies = "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\n"
    app = FakeApp.new(response: "HTTP/1.1 200 OK\r\n#{cookies}Content-Length: 2\r\nConnection: close\r\n\r\nok")
    reply = respond(client("port" => app.port), "id" => "req-7")
    assert_equal "req-7", reply[:id]
    assert_equal ["a=1", "b=2"], reply[:headers]["set-cookie"]
  ensure
    app.stop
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

  def test_ping_is_answered_and_a_heartbeat_is_sent
    connection = FakeConnection.new
    connection.deliver("type" => "ping", "id" => "p1")
    serve(client, connection, expect: 0) { connection.written.any? { |message| message["type"] == "pong" } }
    assert_includes connection.written, { "type" => "pong", "id" => "p1" }
    assert(connection.written.any? { |message| message["type"] == "ping" })
  end

  private

  # Stands in for the WebSocket connection: `read` hands over whatever the test
  # delivered, and `write` records what the client sent.
  class FakeConnection
    attr_reader :written

    def initialize
      @inbound = Async::Queue.new
      @written = []
    end

    def deliver(message)
      @inbound.enqueue(JSON.dump(message))
    end

    def hang_up
      @inbound.enqueue(nil)
    end

    def read
      @inbound.dequeue
    end

    def write(data)
      @written << JSON.parse(data)
    end

    def flush; end

    def close; end

    def responses
      @written.select { |message| message["type"] == "response" }
    end
  end

  def client(local = {})
    config = {
      "username" => USER, "key" => "token", "server" => "socket2me.dev",
      "local" => { "protocol" => "http", "host" => "127.0.0.1", "port" => @app.port,
                   "allowed_paths" => ["^/assets/.*"], "open_timeout" => 2 }.merge(local)
    }
    Tempfile.create(["client", ".yml"]) do |file|
      file.write(config.to_yaml)
      file.flush
      return Socket2Me::Client.new(config_path: file.path)
    end
  end

  def request(overrides = {})
    { "type" => "request", "id" => "r1", "method" => "GET", "path" => "/assets/app.js", "headers" => {},
      "body_b64" => "" }.merge(overrides)
  end

  def respond(client, overrides)
    reply = nil
    capture_io { reply = client.send(:respond_to, request(overrides)) }
    reply
  end

  # Runs the client's message loop over the stand-in connection until `expect`
  # responses have been written (or the block says so), then hangs up. Returns
  # how long that took.
  def serve(client, connection, expect:)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    elapsed = nil
    capture_io do
      Sync do |task|
        watcher = task.async do
          sleep 0.02 until block_given? ? yield : connection.responses.length >= expect
          elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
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

  def body_of(reply)
    Base64.strict_decode64(reply[:body_b64])
  end
end
