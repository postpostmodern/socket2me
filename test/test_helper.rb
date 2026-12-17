# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "socket"
require "json"
require "async"
require "async/queue"
require "protocol/websocket/message"

# A tiny HTTP server on a free loopback port that records exactly what it was
# sent. Tests use one as the local app, and a second as a decoy that must never
# hear anything.
class FakeApp
  OK = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"

  attr_reader :port

  # `response` is the raw bytes to answer with. Given a list, the pieces are
  # written one at a time with `drip` seconds between them.
  def initialize(response: OK, delay: 0, drip: 0)
    @response = response
    @delay = delay
    @drip = drip
    @requests = []
    @lock = Mutex.new
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @thread = Thread.new do
      loop { Thread.new(@server.accept) { |socket| handle(socket) } }
    rescue IOError
      nil
    end
  end

  # Each request as { line:, headers:, body: }, in arrival order.
  def requests
    @lock.synchronize { @requests.dup }
  end

  def stop
    @server.close
    @thread.join(1)
  end

  private

  def handle(socket)
    line = socket.gets or return
    headers = {}
    while (header = socket.gets) && header != "\r\n"
      name, value = header.chomp.split(": ", 2)
      headers[name.downcase] = value
    end
    body = headers["content-length"] ? socket.read(headers["content-length"].to_i) : ""
    @lock.synchronize { @requests << { line: line.chomp, headers: headers, body: body } }
    sleep @delay
    Array(@response).each do |piece|
      socket.write(piece)
      sleep @drip
    end
  rescue IOError, SystemCallError
    nil
  ensure
    socket.close
  end
end

# Stands in for the WebSocket connection to the server. A test delivers messages
# as the server would send them, and reads back what the client wrote.
class FakeConnection
  Framer = Struct.new(:limit)

  attr_reader :framer, :written, :limits_at_read

  def initialize
    @framer = Framer.new(0)
    @inbound = Async::Queue.new
    @written = []
    @limits_at_read = []
    @closed = false
  end

  def deliver(envelope, body = nil)
    deliver_text(JSON.dump(envelope))
    deliver_binary(body) if body
  end

  def deliver_text(string)
    @inbound.enqueue(Protocol::WebSocket::TextMessage.new(string))
  end

  def deliver_binary(bytes)
    @inbound.enqueue(Protocol::WebSocket::BinaryMessage.new(bytes.b))
  end

  def hang_up
    @inbound.enqueue(nil)
  end

  def closed?
    @closed
  end

  # Everything the client sent, as [envelope, body] pairs in order.
  def messages
    pairs = []
    @written.each do |kind, data|
      kind == :text ? pairs << [JSON.parse(data), nil] : pairs.last[1] = data
    end
    pairs
  end

  def envelopes
    messages.map(&:first)
  end

  def responses
    envelopes.select { |envelope| envelope["type"] == "response" }
  end

  # --- what the client calls --------------------------------------------------

  def read
    @limits_at_read << @framer.limit
    @inbound.dequeue
  end

  def send_text(string)
    @written << [:text, string]
  end

  def send_binary(bytes)
    @written << [:binary, bytes]
  end

  def flush; end

  def close
    @closed = true
    hang_up
  end
end
