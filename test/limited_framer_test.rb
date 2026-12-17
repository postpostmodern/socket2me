# frozen_string_literal: true

require "test_helper"
require "stringio"
require "protocol/websocket/framer"
require "protocol/websocket/text_frame"
require "protocol/websocket/continuation_frame"
require "protocol/websocket/ping_frame"
require "limited_framer"

# Frames are written with the real protocol-websocket framer into a StringIO and
# read back through LimitedFramer, so the limit is exercised against real wire
# bytes rather than a stand-in.
class LimitedFramerTest < Minitest::Test
  Refused = Protocol::WebSocket::ProtocolError

  def test_reads_a_message_at_the_limit
    framer = framer_with(100) { |f| f.write_frame(text("x" * 100)) }
    assert_equal 100, framer.read_frame.length
  end

  # The frame's declared length is checked before its payload is read: only the
  # header has been consumed when the error is raised.
  def test_refuses_an_oversized_frame_before_reading_its_payload
    io = wire { |f| f.write_frame(text("x" * 5000)) }
    framer = Socket2Me::LimitedFramer.new(Protocol::WebSocket::Framer.new(io), 100)
    assert_raises(Refused) { framer.read_frame }
    assert_operator io.pos, :<, 20
  end

  # Each frame is under the limit, but together they are one message over it.
  def test_refuses_a_fragmented_message_over_the_limit
    framer = framer_with(100) do |f|
      f.write_frame(text("x" * 60, finished: false))
      f.write_frame(continuation("x" * 60))
    end
    framer.read_frame
    assert_raises(Refused) { framer.read_frame }
  end

  def test_the_total_starts_again_with_each_message
    framer = framer_with(100) do |f|
      3.times { f.write_frame(text("x" * 80)) }
    end
    3.times { assert_equal 80, framer.read_frame.length }
  end

  # The limit is changed between messages: small for an envelope, then exactly
  # the size of the body it announced.
  def test_the_limit_can_be_changed_between_messages
    framer = framer_with(10) do |f|
      f.write_frame(text("x" * 10))
      f.write_frame(text("x" * 500))
    end
    framer.read_frame
    framer.limit = 500
    assert_equal 500, framer.read_frame.length
  end

  # A ping is allowed its 125 bytes even when the limit for data is smaller,
  # and does not count towards the message in progress.
  def test_control_frames_are_not_counted
    framer = framer_with(10) do |f|
      f.write_frame(text("x" * 6, finished: false))
      f.write_frame(Protocol::WebSocket::PingFrame.new(true, "p" * 100))
      f.write_frame(continuation("x" * 4))
    end
    assert_equal([6, 100, 4], 3.times.map { framer.read_frame.length })
  end

  private

  def text(payload, finished: true)
    Protocol::WebSocket::TextFrame.new(finished, payload)
  end

  def continuation(payload, finished: true)
    Protocol::WebSocket::ContinuationFrame.new(finished, payload)
  end

  def wire
    io = StringIO.new("".b)
    yield Protocol::WebSocket::Framer.new(io)
    io.rewind
    io
  end

  def framer_with(limit, &block)
    Socket2Me::LimitedFramer.new(Protocol::WebSocket::Framer.new(wire(&block)), limit)
  end
end
