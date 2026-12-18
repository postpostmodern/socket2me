# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "socket"
require "json"
require "async"
require "async/queue"
require "protocol/websocket/message"
require "wire"

# Runs a test’s fibers in a reactor, fails the test if they take longer than
# `seconds`, and stops whatever the test left running.
module Bounded
  def bounded(seconds = 5)
    Sync do |task|
      task.with_timeout(seconds) { yield task }
    ensure
      task.children&.each(&:cancel)
    end
  end
end
Minitest::Test.include(Bounded)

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
    @active = 0
    @most_active = 0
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

  # The most requests this app has been working on at the same moment.
  def most_active
    @lock.synchronize { @most_active }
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
    @lock.synchronize do
      @requests << { line: line.chomp, headers: headers, body: body }
      @active += 1
      @most_active = [@most_active, @active].max
    end
    sleep @delay
    @lock.synchronize { @active -= 1 }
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

# Stands in for the WebSocket connection to the server, and for the socket
# beneath it. A test delivers messages as the server would send them, and reads
# back what the client wrote.
class FakeConnection
  Framer = Struct.new(:limit)

  # The socket beneath the connection. Once it is closed every read and write
  # fails, as with a real one, and a read already waiting wakes up and fails.
  class Socket
    def initialize(on_close)
      @on_close = on_close
      @closed = false
    end

    def to_io
      self
    end

    def close
      return if @closed

      @closed = true
      @on_close.call
    end

    def closed?
      @closed
    end
  end

  CLOSED = Object.new.freeze

  attr_reader :framer, :written, :limits_at_read, :socket

  # With `stall: true` every write waits for ever, as on a link that has gone
  # dark, until the socket is closed. The block, if given, is called after
  # each write.
  def initialize(stall: false, &on_write)
    @framer = Framer.new(0)
    @inbound = Async::Queue.new
    @written = []
    @limits_at_read = []
    @stall = stall
    @on_write = on_write
    @socket = Socket.new(-> { @inbound.enqueue(CLOSED) })
  end

  # Delivers an envelope, and then its body in chunks if there is one.
  def deliver(envelope, body = nil)
    deliver_text(envelope.is_a?(String) ? envelope : JSON.dump(envelope))
    return unless body

    chunk = Socket2Me::Wire::CHUNK_BYTES
    (0...body.bytesize).step(chunk) { |offset| deliver_binary(body.byteslice(offset, chunk)) }
  end

  def deliver_text(string)
    @inbound.enqueue(Protocol::WebSocket::TextMessage.new(string))
  end

  def deliver_binary(bytes)
    @inbound.enqueue(Protocol::WebSocket::BinaryMessage.new(bytes.b))
  end

  # A clean close: the client’s read returns nil.
  def hang_up
    @inbound.enqueue(nil)
  end

  # The connection ends without a close, here in the middle of a frame: the
  # WebSocket library raises EOFError.
  def break_off
    @inbound.enqueue(EOFError.new("Incorrect payload length: 65536 != 1200!"))
  end

  # Everything the client sent, as [envelope, body] pairs in the order the
  # envelopes were written. A control message written between the chunks of a
  # body comes after that body’s envelope.
  def messages
    pairs = []
    receiving = nil
    @written.each do |kind, data|
      if kind == :binary
        receiving[1] << data
      else
        pairs << [JSON.parse(data), nil]
        if pairs.last[0]["body_bytes"].to_i.positive?
          pairs.last[1] = "".b
          receiving = pairs.last
        end
      end
    end
    pairs
  end

  def envelopes
    messages.map(&:first)
  end

  def responses
    envelopes.select { |envelope| envelope["type"] == "response" }
  end

  # The type of each thing written, in order, with each body chunk as :chunk.
  def kinds
    @written.map { |kind, data| kind == :binary ? :chunk : JSON.parse(data)["type"] }
  end

  # --- what the client calls --------------------------------------------------

  def read
    @limits_at_read << @framer.limit
    message = @socket.closed? ? CLOSED : @inbound.dequeue
    raise IOError, "closed stream" if message.equal?(CLOSED)
    raise message if message.is_a?(Exception)

    message
  end

  def send_text(string)
    write(:text, string)
  end

  def send_binary(bytes)
    write(:binary, bytes.b)
  end

  # A real flush lets other fibers run while the bytes go out.
  def flush
    raise IOError, "closed stream" if @socket.closed?

    sleep 0.001
  end

  def close
    @socket.close
  end

  private

  def write(kind, data)
    raise IOError, "closed stream" if @socket.closed?

    if @stall
      sleep 0.01 until @socket.closed?
      raise IOError, "closed stream"
    end

    @written << [kind, data]
    @on_write&.call(kind, data)
  end
end
