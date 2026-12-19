# CLAUDE.md

The Socket2Me client: it connects to a Socket2Me server
(https://github.com/postpostmodern/socket2me-server) over a WebSocket and forwards the
requests it is sent to a local app. `README.md` covers configuration and behaviour; the code
comments cover the rest.

## Commands

```bash
bundle exec rake test        # unit tests; a stand-in plays the server
bin/e2e [PATH_TO_SERVER]     # the real client against the real server (default ../socket2me-server)
bundle exec rubocop          # lint
./socket2me --config PATH    # run (--verbose prints each request and response)
```

## Do not get these wrong

- **Run `bin/e2e` after any change to the protocol** or to how either side reads or writes
  messages. Each repository’s unit tests play the other side with a stand-in, so only
  `bin/e2e` catches the two disagreeing.
- **Shared files stay identical in both repositories:** `lib/wire.rb`, `lib/limited_framer.rb`
  and `.rubocop.yml`, which `bin/e2e` compares, and `test/wire_test.rb` and
  `test/limited_framer_test.rb`. Change both copies, on branches of the same name: CI here
  fetches the server’s branch with this branch’s name.
- **One Ruby version, in three places:** `.ruby-version`, `mise.toml` and the floor in the
  `Gemfile`. It is the version on the `FROM` line of the server’s `Dockerfile`. CI fails when
  any of them differs, so change all three when the server moves to a new Ruby.
- **`lib/wire.rb` is the protocol**: the message format and the size limits, described at the
  top of the file, and the version number both sides check at login.
- One reactor thread runs everything as fibers (see the comment on `Socket2Me::Client`).
  Nothing may block the thread: a blocking call stops pings, and the server drops the client.
- Requests go to the local app through `Net::HTTP`, byte for byte (`lib/local_app.rb`
  explains why). Do not swap in an HTTP library that builds URLs.

## Where things are

- `socket2me`: the command; options and startup errors.
- `lib/client.rb`: connecting, logging in, reading, the worker pool, the watchdog, headers.
- `lib/writer.rb`: the only writer to the connection.
- `lib/local_app.rb`, `lib/allowed_paths.rb`, `lib/request_target.rb`: the local side.
