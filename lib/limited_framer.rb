# frozen_string_literal: true

require "protocol/websocket/error"

module Socket2Me
  # Sits between the WebSocket connection and its framer and caps how many
  # payload bytes the next message from the server may carry. The WebSocket
  # library's own limit is 2**63 bytes, so without this a faulty or hostile
  # server could make the client buffer a message of any size.
  #
  # The client does not offer permessage-deflate, so bytes on the wire are also
  # bytes in memory.
  class LimitedFramer
    # The largest payload a control frame (ping, pong, close) may have.
    CONTROL_BYTES = 125

    attr_accessor :limit

    def initialize(framer, limit)
      @framer = framer
      @limit = limit
      @message_bytes = 0
    end

    # The framer refuses a frame longer than the limit before reading its
    # payload. A message can also arrive as several frames, so the running
    # total for the message in progress is checked as well.
    def read_frame
      frame = @framer.read_frame([@limit, CONTROL_BYTES].max)
      return frame if frame.control?

      @message_bytes += frame.length
      if @message_bytes > @limit
        raise Protocol::WebSocket::ProtocolError, "message too large: more than #{@limit} bytes"
      end

      @message_bytes = 0 if frame.finished?
      frame
    end

    def write_frame(frame)
      @framer.write_frame(frame)
    end

    def flush
      @framer.flush
    end

    def close
      @framer.close
    end
  end
end
