# frozen_string_literal: true

require "json"
require "async"
require "async/limited_queue"
require "async/notification"
require_relative "wire"

module Socket2Me
  # The only fiber that writes to the connection runs Writer#run. Everything
  # else hands it messages:
  #
  # - Control messages (ping, pong, ack), with `control`. These go out ahead of
  #   any reply, and between the chunks of a reply’s body, so the server keeps
  #   hearing from this client while a large body is on its way. Only the latest
  #   of each type is kept: an ack counts every body byte read so far, and the
  #   server only looks for the pong to its latest ping, so an older one says
  #   nothing a newer one does not. A server that sends pings faster than they
  #   can be answered cannot make answers pile up.
  #
  # - Replies, with `reply`: a JSON envelope and a body (or nil). The body goes
  #   out in chunks of at most Wire::CHUNK_BYTES. At most REPLIES wait at once;
  #   past that `reply` waits for room, so when the uplink is slower than the
  #   local app the workers wait here instead of finished responses piling up
  #   in memory.
  class Writer
    REPLIES = 4

    def initialize(connection)
      @connection = connection
      @controls = {}
      @replies = Async::LimitedQueue.new(REPLIES)
      @ready = Async::Notification.new
    end

    def control(message)
      @controls[message.fetch(:type)] = JSON.dump(message)
      @ready.signal
    end

    def reply(envelope, body)
      @replies.push([envelope, body])
      @ready.signal
    end

    # Like `reply`, but never waits. When REPLIES are already waiting the reply
    # is dropped and this returns false.
    def offer(envelope, body)
      return false if @replies.limited?

      reply(envelope, body)
      true
    end

    # Writes for as long as the connection lasts. A failed write raises.
    def run
      loop do
        send_controls
        envelope, body = @replies.dequeue(timeout: 0)
        if envelope
          send_reply(envelope, body)
        elsif @controls.empty?
          @ready.wait
        end
      end
    end

    private

    # After each chunk the writer steps aside. The reader takes the stream’s
    # write lock too (each read starts by flushing), and a lock given up and
    # at once taken back for the next chunk is never had by the reader: it
    # would read nothing, pings from the server included, until the whole
    # body was out.
    def send_reply(envelope, body)
      @connection.send_text(envelope)
      (0...body.to_s.bytesize).step(Wire::CHUNK_BYTES) do |offset|
        send_controls
        @connection.send_binary(body.byteslice(offset, Wire::CHUNK_BYTES))
        @connection.flush
        Async::Task.current.yield
      end
      @connection.flush
    end

    # Writing can let other fibers run, and they may add controls meanwhile,
    # so the ones to send are taken out first.
    def send_controls
      return if @controls.empty?

      messages = @controls.values
      @controls.clear
      messages.each { |message| @connection.send_text(message) }
      @connection.flush
    end
  end
end
