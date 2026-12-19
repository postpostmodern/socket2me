# frozen_string_literal: true

require "test_helper"
require "zlib"
require "local_app"

# Stands in for the system’s name lookup while a test sets `lookup`.
module FakeLookup
  class << self
    attr_accessor :lookup
  end

  def getaddrinfo(...)
    FakeLookup.lookup ? FakeLookup.lookup.call(...) : super
  end
end
Addrinfo.singleton_class.prepend(FakeLookup)

# LocalApp against real sockets: one FakeApp is the configured local app, and a
# second is a decoy on another port that must never receive a request.
class LocalAppTest < Minitest::Test
  def setup
    @app = FakeApp.new
    @decoy = FakeApp.new
    @saved_proxy = ENV.to_h.slice("http_proxy", "HTTP_PROXY")
  end

  def teardown
    @app.stop
    @decoy.stop
    %w[http_proxy HTTP_PROXY].each { |key| ENV.delete(key) }
    @saved_proxy.each { |key, value| ENV[key] = value }
  end

  def test_target_reaches_the_app_byte_for_byte
    targets = [
      "/echo?b=2&a=1&a=3&empty=&flag&sp=a%20b+c",
      "/oauth/callback?state=x%2By&code=a%2Fb",
      "/list?ids[]=1&ids[]=2",
      "/p%2Fq/r%20s",
      "/a/../../admin"
    ]
    targets.each { |target| get(target) }
    assert_equal(targets.map { |target| "GET #{target} HTTP/1.1" }, @app.requests.map { |request| request[:line] })
  end

  # However the target is spelled, the connection goes to the configured port.
  def test_target_cannot_choose_the_host
    targets = ["//127.0.0.1:#{@decoy.port}/x", "http://127.0.0.1:#{@decoy.port}/x", "@127.0.0.1:#{@decoy.port}/x"]
    targets.each { |target| get(target) }
    assert_equal targets.length, @app.requests.length
    assert_empty @decoy.requests
  end

  # Ruby already skips environment proxies when the target is a loopback
  # address, so sending a request to 127.0.0.1 would pass either way. Ask the
  # connection directly instead: it must not consult the environment at all,
  # which is what matters when the local app is on another machine.
  def test_environment_proxy_is_never_consulted
    ENV["http_proxy"] = "http://127.0.0.1:#{@decoy.port}"
    refute local.send(:connection).proxy_from_env?
  end

  def test_host_header_names_the_local_app
    get("/x")
    assert_equal "127.0.0.1:#{@app.port}", @app.requests.first[:headers]["host"]
  end

  # Net::HTTP would add Accept, User-Agent and Accept-Encoding of its own.
  def test_the_app_is_sent_only_the_headers_it_was_given
    get("/x")
    assert_equal %w[host], @app.requests.first[:headers].keys

    local.call(method: "POST", target: "/x", headers: {}, body: "abc")
    assert_equal %w[content-length host], @app.requests.last[:headers].keys.sort
  end

  def test_the_callers_own_accept_headers_are_passed_on
    sent = { "Accept" => "text/html", "User-Agent" => "curl/8", "Accept-Encoding" => "br" }
    local.call(method: "GET", target: "/x", headers: sent, body: "")
    headers = @app.requests.first[:headers]
    assert_equal %w[text/html curl/8 br], headers.values_at("accept", "user-agent", "accept-encoding")
  end

  # Whether or not the caller asked for compression, a compressed response goes
  # back exactly as the app sent it: same bytes, same headers.
  def test_a_compressed_response_is_not_decoded
    zipped = Zlib.gzip("hello " * 50)
    head = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: #{zipped.bytesize}\r\n" \
           "Connection: close\r\n\r\n"
    app = FakeApp.new(response: head.b + zipped.b)
    [{}, { "Accept-Encoding" => "gzip" }].each do |headers|
      response = local(app).call(method: "GET", target: "/x", headers: headers, body: "")
      assert_equal zipped.b, response.body, headers.inspect
      assert_equal ["gzip"], response.headers["content-encoding"]
      assert_equal [zipped.bytesize.to_s], response.headers["content-length"]
    end
  ensure
    app.stop
  end

  def test_forwards_method_headers_and_body
    local.call(method: "POST", target: "/hook", headers: { "Content-Type" => "application/json", "X-Sig" => "abc" },
               body: '{"a":1}')
    request = @app.requests.first
    assert_equal "POST /hook HTTP/1.1", request[:line]
    assert_equal "application/json", request[:headers]["content-type"]
    assert_equal "abc", request[:headers]["x-sig"]
    assert_equal "7", request[:headers]["content-length"]
    assert_equal '{"a":1}', request[:body]
  end

  def test_repeated_response_headers_stay_separate
    cookies = "Set-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Expires=Wed, 09 Jun 2027 10:18:14 GMT\r\n"
    with_app("HTTP/1.1 201 Created\r\n#{cookies}Content-Length: 2\r\nConnection: close\r\n\r\nok") do |app|
      response = local(app).call(method: "GET", target: "/", headers: {}, body: "")
      assert_equal 201, response.status
      assert_equal ["a=1; Path=/", "b=2; Expires=Wed, 09 Jun 2027 10:18:14 GMT"], response.headers["set-cookie"]
      assert_equal "ok", response.body
    end
  end

  def test_response_over_the_limit_is_refused
    body = "x" * 5000
    with_app("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}") do |app|
      limited = local(app, "max_response_bytes" => 1000)
      assert_raises(Socket2Me::LocalApp::ResponseTooLarge) do
        limited.call(method: "GET", target: "/", headers: {}, body: "")
      end
    end
  end

  # A failed request must not be sent a second time behind the caller's back.
  def test_failed_request_is_not_retried
    with_app(nil) do |app|
      assert_raises(StandardError) { local(app).call(method: "GET", target: "/", headers: {}, body: "") }
      assert_equal 1, app.requests.length
    end
  end

  def test_app_that_is_not_running_raises
    port = @decoy.port
    @decoy.stop
    assert_raises(SystemCallError) { local_on(port).call(method: "GET", target: "/", headers: {}, body: "") }
  end

  def test_unsupported_ssl_option_is_reported
    err = assert_raises(ArgumentError) { local(@app, "ssl" => { "verify" => false, "min_version" => "TLS1_2" }) }
    assert_match(/unsupported local.ssl option\(s\): min_version/, err.message)
  end

  # The system resolver can take seconds to give up on a name, and while
  # TCPSocket waits for it inside the reactor nothing else runs. The lookup
  # here stands in for that: it blocks its thread for 0.5s. Another fiber must
  # keep running meanwhile.
  def test_a_slow_name_lookup_does_not_hold_up_other_fibers
    slow = lambda do |*|
      Fiber.blocking { sleep 0.5 }
      [Addrinfo.tcp("127.0.0.1", @app.port)]
    end
    gaps = []
    resolving_with(slow) do
      bounded do |task|
        last = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        ticker = task.async do
          loop do
            sleep 0.02
            now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
            gaps << (now - last)
            last = now
          end
        end
        local.call(method: "GET", target: "/", headers: {}, body: "")
        ticker.cancel
      end
    end
    assert_equal 1, @app.requests.length
    assert_operator gaps.max, :<, 0.25
  end

  # A name can have several addresses, and the app may listen on only one of
  # them. Each is tried in turn, and the request still names the configured
  # host, not the address.
  def test_each_address_is_tried_until_one_accepts
    addresses = [Addrinfo.tcp("::1", @app.port), Addrinfo.tcp("127.0.0.1", @app.port)]
    resolving_with(->(*) { addresses }) do
      local(@app, "host" => "app.test").call(method: "GET", target: "/", headers: {}, body: "")
    end
    assert_equal "app.test:#{@app.port}", @app.requests.first[:headers]["host"]
  end

  def test_ssl_must_be_a_mapping
    assert_raises(ArgumentError) { local(@app, "ssl" => true) }
  end

  def test_protocol_must_be_http_or_https
    assert_raises(ArgumentError) { local(@app, "protocol" => "ftp") }
  end

  private

  # Answers Addrinfo.getaddrinfo with `lookup` for the duration of the block.
  def resolving_with(lookup)
    FakeLookup.lookup = lookup
    yield
  ensure
    FakeLookup.lookup = nil
  end

  def local(app = @app, overrides = {})
    Socket2Me::LocalApp.new({ "protocol" => "http", "host" => "127.0.0.1", "port" => app.port }.merge(overrides))
  end

  def local_on(port)
    Socket2Me::LocalApp.new("protocol" => "http", "host" => "127.0.0.1", "port" => port, "open_timeout" => 2)
  end

  def get(target)
    local.call(method: "GET", target: target, headers: {}, body: "")
  end

  def with_app(response)
    app = FakeApp.new(response: response)
    yield app
  ensure
    app.stop
  end
end
