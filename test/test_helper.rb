# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "socket"

# A tiny HTTP server on a free loopback port that records exactly what it was
# sent. Tests use one as the local app, and a second as a decoy that must never
# hear anything.
class FakeApp
  OK = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"

  attr_reader :port

  def initialize(response: OK, delay: 0)
    @response = response
    @delay = delay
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
    socket.write(@response) if @response
  rescue IOError, SystemCallError
    nil
  ensure
    socket.close
  end
end
