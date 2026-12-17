# Socket2Me

A simple Ruby-based HTTPS-to-local tunnel using a Rack WebSocket server and a Ruby client.

> [!WARNING]
> This is a nacent experiment. There may be security issues. Use at your own risk.

## Client

This repo contains the Socket2Me client. You can use it to connect to the public server at socket2me.dev, but
you'll have to contact me (socket2me@apperception.dev) to get a client account.

Or you can host your own Socket2Me server, which can be found at https://github.com/postpostmodern/socket2me-server.

### Installation

1. Clone this repo: `git clone https://github.com/postpostmodern/socket2me.git`
2. Ensure you have a recent version of Ruby and Bundler.
3. Bundle: `bundle install`

### Configuration

1. Create your config file: `cp config/client.example.yml config/client.yml`
2. Edit `config/client.yml`
   - `username`: the username for your socket2me.dev client account — an opaque handle issued by the server admin, not a name you choose
   - `key`: the key/password for your socket2me.dev client account
   - `server`: the public host of the socket2me-server
   - `local`: settings that determine where the client forwards requests
     - `protocol`: the protocol for connections to your local server (`http` or `https`)
     - `host`: the host for your local server (probably something like `localhost` or `lvh.me`)
     - `port`: the port for connections to your local server
     - `allowed_paths`: a yaml array of regex patterns to match request paths against
       - Something like `^/.*` exposes every path on your local server to anyone on the internet. If this is only for something like webhooks, add just the patterns that will match your webhook paths.
       - Start each pattern with `^`. The pattern is matched against the path and query string exactly as they were sent, so a pattern without `^` also matches inside the query string: `/webhooks/` allows `/admin?x=/webhooks/`. The client warns about such patterns when it starts.
       - Paths containing `..` segments (plain or percent-encoded) are always refused.
       - Every entry must be a pattern. An empty entry (a dangling `-`, or a line that is only a comment) would match every path, so the client refuses to start.
       - `/up` and `/ws` are answered by the socket2me server itself and are never forwarded.
     - `ssl`: `verify: false` accepts a self-signed certificate from your local server; `ca_file` names a CA certificate to trust instead.
     - `forward_host`: when `true`, sends `X-Forwarded-Host` (your public host) and `X-Forwarded-Proto: https` to the local server, for apps that build absolute URLs.
     - `timeout` / `open_timeout`: seconds to wait for the local server (defaults 30 and 5).
     - `max_concurrent_requests`: how many requests are sent to the local server at once (default 10).
     - `max_response_bytes`: the largest response that will be relayed (default 20MB).
     - `max_request_bytes`: the largest request body accepted from the server (default 16MB).
   - `insecure`: set to `true` to connect without TLS (`ws://`). Only for a server you run yourself on a trusted network, since the key is then sent in the clear. A server at `localhost` or `127.0.0.1` is reached without TLS automatically.

### What your local server sees

Every tunnelled request reaches your local server from `127.0.0.1`, because that is where the
client runs. Development tools that trust local visitors would otherwise trust anyone on the
internet, so the client sets the headers that say who is really calling:

- `X-Forwarded-For` is always set, to the caller’s address as the socket2me server saw it.
  When that address is unknown, or is not a public one, `192.0.2.1` (an address reserved for
  documentation) is sent instead, so the request never looks local.
- `Forwarded`, `Client-Ip`, `X-Real-Ip`, every other `X-Forwarded-*` header and a few similar
  ones are removed from what the caller sent. With `forward_host: true` the client then adds
  its own `X-Forwarded-Host` and `X-Forwarded-Proto`.
- `Host` names your local server, not the public hostname.

Everything else the caller sent arrives unchanged.

If your local server has tools that open up to local visitors (Rails’ `web-console` is one),
this is what keeps them closed to tunnelled requests. It relies on the app reading
`X-Forwarded-For`, as Rails and Rack do. Keep `allowed_paths` narrow all the same.

### Run

Run the client: `./socket2me` (`--config PATH` reads a file other than `config/client.yml`;
`--verbose` prints each request and response).

Any https requests made to the server, where the subdomain matches your username, should get forwarded to your local host.
   
E.g.: If my username is `k7x2pq9wz3ma`, requests sent to `https://k7x2pq9wz3ma.socket2me.dev/` would get forwarded to my local server.

### Tests

```bash
bundle exec rake test   # unit tests; the server is played by a stand-in
bin/e2e                 # this client against a real server, over real sockets
```

`bin/e2e` needs a checkout of the server next to this one (`../socket2me-server`, or pass its
path). Run it after any change to the messages the two exchange.

### Keeping up to date

The client and the server must speak the same protocol version. The server tells an older
client to update, and this client stops if the server is the older one. Pull this repository
and `bundle install` when that happens.

`bundle exec bundler-audit check --update` checks the installed gems against published
security advisories.

## Flow

- Server relays HTTP requests for `https://{username}.socket2me.dev/*` over WebSocket to the client.
- Client forwards to local server and returns the response. The path, query string and body reach the local server exactly as they were sent.
- Each message is a small piece of JSON, followed by the body as raw bytes when there is one. `lib/wire.rb` describes the format.
