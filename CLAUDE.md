# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Socket2Me is a Ruby-based HTTPS-to-local tunnel client that connects to a Socket2Me server (separate repo at https://github.com/postpostmodern/socket2me-server). It uses WebSocket connections to relay HTTP requests from a public server to a local development environment.

**Flow**: Server relays HTTP requests for `https://{username}.socket2me.dev/*` over WebSocket → Client forwards to local server → Returns response.

## Development Commands

### Setup
```bash
bundle install
cp config/client.example.yml config/client.yml
# Edit config/client.yml with your credentials and local server settings
```

### Running the Client
```bash
./socket2me                 # Run normally
./socket2me --verbose       # Print local request and response bodies for debugging
./socket2me --config PATH   # Read a config file other than config/client.yml
./socket2me --help          # Show usage
```

### Tests
```bash
bundle exec rake test   # unit tests; a stand-in plays the server
bin/e2e                 # the real client against a real server (needs ../socket2me-server)
```

Run `bin/e2e` after any change to the messages the client and server exchange: the unit
tests in each repository play the other side with a stand-in, so only this catches the two
disagreeing.

### Linting
```bash
bundle exec rubocop
```

## Architecture

### Core Components

**Entry Point** (`socket2me`):
- Executable script that parses CLI options (verbose mode) and initializes `Socket2Me::Client`

**Main Client** (`lib/main.rb`):
- `Socket2Me::Client` class handles the entire WebSocket lifecycle
- Configuration loaded from `config/client.yml` (YAML format)
- Uses `async` and `async-websocket` gems for concurrent I/O operations
- Establishes WebSocket connection to `wss://{username}.{server}/ws`

**Key Client Behaviors**:
- **Authentication**: Sends `ready` with username, token and protocol version; stops (does not retry) if the server refuses, or speaks another protocol version
- **Heartbeat**: Pings the server every 15 seconds and answers the server's pings; reconnects after 45 seconds of silence
- **Exponential Backoff**: Reconnects with backoff (1s → 2s → 4s → ... max 30s) on failures
- **Graceful Shutdown**: Traps INT signal (ctrl-c) to close connection cleanly
- **Request Handling**:
  - Receives each request as a JSON envelope, followed by the body as one binary frame when there is one (`lib/wire.rb`)
  - Validates paths against allowed patterns
  - Sets `X-Forwarded-For` to the caller's address (never a local or private one) and removes every other header that claims who is calling — requests arrive at the local app from 127.0.0.1, so without this they would look local
  - Forwards to local server via `Net::HTTP` (`lib/local_app.rb`), sending the path and query byte for byte to the configured host only, with only the headers the caller sent
  - Handles requests concurrently, one fiber each, capped by `max_concurrent_requests`; the read loop never waits, so pings are answered while requests queue
  - A single writer fiber owns all writes to the WebSocket; everything else enqueues on a small bounded queue
  - Returns responses the same way: JSON envelope, then the body as bytes

**Limits on what the server may send** (`lib/limited_framer.rb`): a JSON envelope is capped at 1MB and a body at `max_request_bytes`, checked before the bytes are read.

**Path Validation** (`lib/request_target.rb`, `lib/allowed_paths.rb`):
- `RequestTarget.problem` runs first and refuses any target that is not a plain path: `//host`, `..` segments (raw or percent-encoded), control characters, backslashes
- `AllowedPaths` class validates incoming request paths against regex patterns
- Configured via `allowed_paths` array in config (e.g., `^/webhooks/.*`)
- Returns 403 for disallowed paths as a security measure

### Message Protocol

Protocol version 2, described in full at the top of `lib/wire.rb` (the same file exists in
the server repository). Each message is a JSON envelope in a text frame; when the envelope
has `body_bytes` greater than zero, the next frame is binary and is exactly that many bytes.
- `ready`: Client → Server (username, token, `protocol: 2`), answered by `ready` or `error`
- `request`: Server → Client (method, path, headers, `remote_addr`, `body_bytes`)
- `response`: Client → Server (id, status, headers, `body_bytes`)
- `ping`/`pong`: Both directions
- `error`: Server → Client (e.g., "unauthorized", or replaced by a newer connection)

Paths and header values are bytes, not text: each byte travels as the character with the
same number (`Wire.text` / `Wire.bytes`), so anything survives the JSON.

### Configuration Structure

`config/client.yml`:
```yaml
username: <string>       # Server account username
key: <string>            # Server account password/token
server: <string>         # Server hostname (e.g., "socket2me.dev")
insecure: true           # optional: ws:// instead of wss://; must be exactly true
local:
  protocol: http|https   # Local server protocol
  host: <string>         # Local server host (e.g., "localhost")
  port: <integer>        # Local server port
  allowed_paths:         # Array of regex patterns; each must be a non-empty string
    - <regex_string>     # start with ^, or it also matches inside the query string
  ssl:                   # optional: `verify` and `ca_file` only
    verify: true|false   # Set false for self-signed certs
```

## Code Style

RuboCop configuration (`.rubocop.yml`):
- Double quotes for strings
- Fixed indentation for arguments
- Indented multiline method calls
- Trailing commas in multiline arrays/hashes/arguments

## Dependencies

Key gems:
- `async` / `async-websocket`: Asynchronous WebSocket client
- `net/http` (stdlib): local forwarding. Deliberately not an HTTP client library: those resolve `..` and `//host` in the path and rewrite the query string
- `colorize`: Terminal output formatting
