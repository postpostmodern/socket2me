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
       - The pattern is matched against the path and query string exactly as they were sent. Paths containing `..` segments (plain or percent-encoded) are always refused.
       - `/up` and `/ws` are answered by the socket2me server itself and are never forwarded.
     - `ssl`: `verify: false` accepts a self-signed certificate from your local server; `ca_file` names a CA certificate to trust instead.
     - `forward_host`: when `true`, sends `X-Forwarded-Host` (your public host) and `X-Forwarded-Proto: https` to the local server, for apps that build absolute URLs.
     - `timeout` / `open_timeout`: seconds to wait for the local server (defaults 30 and 5).
     - `max_concurrent_requests`: how many requests are sent to the local server at once (default 10).
     - `max_response_bytes`: the largest response that will be relayed (default 20MB).

### Run

Run the client: `./socket2me`

Any https requests made to the server, where the subdomain matches your username, should get forwarded to your local host.
   
E.g.: If my username is `k7x2pq9wz3ma`, requests sent to `https://k7x2pq9wz3ma.socket2me.dev/` would get forwarded to my local server.

### Tests

```bash
bundle exec rake test
```

## Flow

- Server relays HTTP requests for `https://{username}.socket2me.dev/*` over WebSocket to the client.
- Client forwards to local server and returns the response. The path, query string and body reach the local server exactly as they were sent.
