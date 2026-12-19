# Socket2Me client

A simple Ruby-based HTTPS-to-local tunnel using a Rack WebSocket server and a Ruby client.

> [!WARNING]
> This is a nascent experiment. There may be security issues. Use at your own risk.

This is the client. It connects to a Socket2Me server, which sends it every request for
`https://<username>.<server>/…`; the client forwards each one to an app on your machine (the
“local app”) and sends the response back.

You can use the public server at socket2me.dev, but you’ll have to contact me
(socket2me@apperception.dev) for an account. Or host your own
[Socket2Me server](https://github.com/postpostmodern/socket2me-server).

## Installation

Needs Bundler and the Ruby named in `.ruby-version`, or a later 4.0.x. rbenv and frum read that
file; mise reads `mise.toml`, which names the same version. With an older Ruby, Bundler stops
and says which one it wants.

```bash
git clone https://github.com/postpostmodern/socket2me.git
cd socket2me
bundle install
cp config/client.example.yml config/client.yml
```

## Configuration

`config/client.yml`:

- `username`: your username on the server, an opaque handle issued by its admin.
- `key`: your token, issued with the username.
- `server`: the server’s domain (`socket2me.dev`), with `:port` if it needs one. The client
  connects to `<username>.<server>`.
- `insecure`: `true` to connect with `ws://` instead of `wss://`, which sends the token in the
  clear. Only for a server you run yourself on a trusted network. Any value other than YAML’s
  `true` (which `yes` and `on` also are) means TLS.
- `local`: where requests go.
  - `protocol`, `host`, `port`: the local app’s address; `protocol` is `http` or `https`.
  - `allowed_paths`: the requests that may reach the local app (see below).
  - `ssl`: for an `https` local app. `verify: false` accepts a self-signed certificate;
    `ca_file` names a CA certificate to trust instead. No other options.
  - `forward_host`: `true` also sends `X-Forwarded-Host` (your public host) and
    `X-Forwarded-Proto: https`, for apps that build absolute URLs. Default `false`.
  - `timeout`: seconds a request may take from reaching the client to being answered,
    including any time spent waiting its turn (default 30, as long as the server waits).
  - `open_timeout`: seconds to look up and connect to the local app (default 5).
  - `max_concurrent_requests`: requests sent to the local app at once (default 10). Up to 64
    more wait their turn; beyond that the client answers 503.
  - `max_response_bytes`: the largest response body relayed (default 16MB, the server’s
    default limit).
  - `max_request_bytes`: the largest request body accepted from the server (default 16MB). A
    larger one is answered with a 413 and never reaches the local app.

### `allowed_paths`

A list of regular expressions. A request is forwarded only if one of them matches its path
and query string, exactly as sent.

- Each pattern is matched from the start of the path, whether or not it begins with `^`, so it
  cannot be satisfied by the query string alone.
- A pattern is a prefix: it allows every path that begins with a match. `/` or `.` alone allows
  everything, and `^/hooks` also allows `/hooksmith`. End a pattern with `$` to match the whole
  path and query string: `^/health$` allows `/health` and nothing else.
- A broad pattern such as `^/.*` exposes every path on your local app to anyone on the
  internet. If this is for webhooks, list only the webhook paths.
- The client refuses to start on an entry that is empty (a dangling `-`, or `- # pattern`) or
  that matches without consuming anything (`^` alone, a trailing `|`, `.*`). To allow every
  path on purpose, write `^/.*`.
- Paths with `..` segments, plain or percent-encoded, are always refused.
- `/up` and `/ws` are answered by the server itself and never forwarded.

With no `allowed_paths` at all, every request is refused.

## Run

```bash
./socket2me                  # reads config/client.yml
./socket2me --config PATH    # reads another file
./socket2me --verbose        # also prints the headers and body of each request and response
```

Ctrl-C or `TERM` stops it. When the connection drops, or nothing has been heard from the server
for 45 seconds, it reconnects, backing off from 1 to 30 seconds. It stops instead when the
server turns it away: a refused token, another protocol version, or another client logging in
with the same username.

### Against a server on your own machine

For a server started as its README describes, use `server: lvh.me:PORT` and `insecure: true`.
Every name under `lvh.me` resolves to `127.0.0.1`, and the server needs a host of at least
three labels to find the username in. Requests then go to `http://<username>.lvh.me:PORT/…`.

## What your local app sees

Every tunnelled request reaches your local app from `127.0.0.1`, because that is where the
client runs. Development tools that trust local visitors would otherwise trust anyone on the
internet, so the client sets the headers that say who is really calling:

- `X-Forwarded-For` is always set, to the caller’s address as the server saw it. When that
  address is unknown, or is not a public one, `192.0.2.1` (an address reserved for
  documentation) is sent instead, so the request never looks local.
- `Forwarded`, `Client-Ip`, `X-Real-Ip`, every other `X-Forwarded-*` header and a few similar
  ones are removed from what the caller sent, also when spelled with `_` for `-`. With
  `forward_host: true` the client then adds its own `X-Forwarded-Host` and
  `X-Forwarded-Proto`.
- `Host` names your local app, not the public hostname.
- The path, query string and body arrive byte for byte as the caller sent them. Other headers
  arrive with their values unchanged.

If your local app has tools that open up to local visitors (Rails’ `web-console` is one),
this is what keeps them closed to tunnelled requests. It relies on the app reading
`X-Forwarded-For`, as Rails and Rack do. Keep `allowed_paths` narrow all the same.

## What a caller can get from the client

| Status | When |
|---|---|
| 403 | The path is not allowed. |
| 400 | The method or the request is not one the client will forward. |
| 502 | The local app could not be reached, or its response or headers are too large to relay. |
| 504 | The local app did not answer within `timeout`, or the request waited too long for its turn. |
| 503 | Too many requests are already waiting. |

The server’s own statuses are in its README.

## Tests

```bash
bundle exec rake test   # unit tests; the server is played by a stand-in
bin/e2e                 # this client against a real server, over real sockets
bundle exec rubocop     # lint
```

`bin/e2e` needs a checkout of the server next to this one (`../socket2me-server`, or pass its
path), and DNS that resolves `lvh.me`. Run it after any change to the messages the two
exchange.

## Keeping up to date

The client and the server must speak the same protocol version, defined with the messages in
`lib/wire.rb`. When they differ the client stops and says so: pull this repository and
`bundle install`.

`bundle exec bundler-audit check --update` checks the installed gems against published
security advisories.
