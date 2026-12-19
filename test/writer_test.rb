# frozen_string_literal: true

require "test_helper"
require "io/stream"
require "protocol/websocket/framer"
require "async/websocket/connection"
require "writer"

class WriterTest < Minitest::Test
  Wire = Socket2Me::Wire
  CHUNK = Wire::CHUNK_BYTES

  def test_a_body_goes_out_in_chunks_after_its_envelope
    connection = FakeConnection.new
    body = "x" * ((CHUNK * 2) + 10)
    write(connection, writes: 4) { |writer| writer.reply(envelope("r1", body), body) }
    assert_equal ["response", :chunk, :chunk, :chunk], connection.kinds
    assert_equal([CHUNK, CHUNK, 10], connection.written.drop(1).map { |_, chunk| chunk.bytesize })
    assert_equal body, connection.messages.first.last
  end

  def test_a_reply_without_a_body_is_only_its_envelope
    connection = FakeConnection.new
    write(connection, writes: 1) { |writer| writer.reply(envelope("r1", ""), nil) }
    assert_equal ["response"], connection.kinds
  end

  # A pong that becomes due while a body is going out is sent before the next
  # chunk, not after the whole body.
  def test_control_messages_go_out_between_chunks
    writer = nil
    connection = FakeConnection.new do |kind, _|
      writer.control(type: "pong", id: "p1") if kind == :binary && writer
      writer = nil if kind == :binary # only once
    end
    body = "x" * (CHUNK * 3)
    write(connection, writes: 5) do |subject|
      writer = subject
      subject.reply(envelope("r1", body), body)
    end
    assert_equal ["response", :chunk, "pong", :chunk, :chunk], connection.kinds
  end

  def test_control_messages_go_ahead_of_waiting_replies
    connection = FakeConnection.new
    write(connection, writes: 2) do |writer|
      writer.reply(envelope("r1", ""), nil)
      writer.control(type: "ack", bytes: 5)
    end
    assert_equal %w[ack response], connection.kinds
  end

  # An ack counts everything so far and only the pong to the latest ping
  # counts, so the older ones are never sent.
  def test_only_the_latest_of_each_control_message_is_sent
    connection = FakeConnection.new
    write(connection, writes: 2) do |writer|
      writer.control(type: "pong", id: "p1")
      writer.control(type: "ack", bytes: 10)
      writer.control(type: "pong", id: "p2")
      writer.control(type: "ack", bytes: 20)
    end
    assert_equal [{ "type" => "pong", "id" => "p2" }, { "type" => "ack", "bytes" => 20 }], connection.envelopes
  end

  def test_an_idle_writer_wakes_for_a_control_message
    connection = FakeConnection.new
    bounded do |task|
      writer = Socket2Me::Writer.new(connection)
      task.async { writer.run }
      sleep 0.05
      writer.control(type: "ping", id: "p1")
      sleep 0.01 until connection.written.any?
    end
    assert_equal ["ping"], connection.kinds
  end

  # With REPLIES waiting and nothing writing, the next reply waits for room,
  # and an offer is turned down at once.
  def test_replies_wait_for_room_and_offers_do_not
    connection = FakeConnection.new
    bounded do |task|
      writer = Socket2Me::Writer.new(connection)
      Socket2Me::Writer::REPLIES.times { |n| writer.reply(envelope("r#{n}", ""), nil) }
      refute writer.offer(envelope("refused", ""), nil)
      waiting = task.async { writer.reply(envelope("waits", ""), nil) }
      sleep 0.05
      refute waiting.finished?
      task.async { writer.run }
      waiting.wait
      sleep 0.01 until connection.written.length == Socket2Me::Writer::REPLIES + 1
    end
    assert_equal(%w[r0 r1 r2 r3 waits], connection.envelopes.map { |message| message["id"] })
  end

  # A real connection over a socket pair whose far end reads 64KB every 0.05s,
  # so the body takes over a second to go out. A frame the far end sends at
  # 0.2s must be read then, not once the whole body is out.
  def test_the_reader_is_not_shut_out_while_a_body_goes_out
    ours, theirs = UNIXSocket.pair
    [ours, theirs].each { |socket| socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_SNDBUF, CHUNK) }
    far_end = Thread.new do
      loop do
        theirs.readpartial(CHUNK)
        sleep 0.05
      end
    rescue IOError, SystemCallError
      nil
    end
    body = "x" * (CHUNK * 24)
    read_at = nil
    bounded do |task|
      connection = Async::WebSocket::Connection.call(Protocol::WebSocket::Framer.new(IO::Stream(ours)))
      writer = Socket2Me::Writer.new(connection)
      writer.reply(envelope("r1", body), body)
      started = now
      task.async { writer.run }
      task.async do
        connection.read
        read_at = now - started
      end
      sleep 0.2
      theirs.write([0x81, 4, "ping"].pack("CCa*"))
      sleep 0.01 until read_at
    end
    assert_operator read_at, :<, 0.6
  ensure
    far_end&.kill
    [ours, theirs].each { |socket| socket&.close }
  end

  def test_a_failed_write_raises
    connection = FakeConnection.new
    connection.socket.close
    assert_raises(IOError) do
      bounded do
        writer = Socket2Me::Writer.new(connection)
        writer.control(type: "ping", id: "p1")
        writer.run
      end
    end
  end

  private

  def now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  def envelope(id, body)
    JSON.dump(type: "response", id: id, status: 200, headers: {}, body_bytes: body.bytesize)
  end

  # Runs a writer, lets the block hand it messages before it starts, and
  # waits for `writes` writes, and a moment more for any that should not come.
  def write(connection, writes:)
    bounded do |task|
      writer = Socket2Me::Writer.new(connection)
      yield writer
      task.async { writer.run }
      sleep 0.01 until connection.written.length >= writes
      sleep 0.05
    end
  end
end
