# HeDTLS

DTLS 1.2 servers in pure Elixir, with no sockets of its own: you pass it the
datagrams a client sends, and it returns the datagrams to send back, the
decrypted data and the timers to set. It is built for
[Heliostat](https://github.com/diego-schurch/heliostat), and works with any code
that owns its own UDP sockets.

## Why

- **No native code:** only OTP's `:crypto` and `:public_key`, so there is no
  OpenSSL to install or compile
- **Stateless cookie checks** before any state exists, so a spoofed address
  never gets a connection
- **Real client certificate chains**, checked against your CAs with
  `:public_key`
- **No sockets, no processes:** a connection is a plain value, so it fits any
  server design and can be tested without a network

## Usage

```elixir
config = HeDTLS.Config.new!(certfile: "cert.pem", keyfile: "key.pem")
```

For each datagram from a client:

```elixir
case HeDTLS.check_hello(datagram, peer, config) do
  # A new client: send the cookie back and keep nothing
  {:reply, hello_verify_request} -> send_to(peer, hello_verify_request)
  # The client returned the cookie: start its connection (or use it)
  :new -> HeDTLS.handle_datagram(conns[peer] || HeDTLS.new_server(config, peer), datagram)
  # Anything else goes to the client's connection, if it has one
  :not_hello -> if conn = conns[peer], do: HeDTLS.handle_datagram(conn, datagram)
  :drop -> :ok
end
```

`handle_datagram/2` returns the new connection and a list of actions, to carry
out in order:

- `{:send, iodata}`: a datagram for the client
- `{:data, binary}`: application data from the client
- `:established`: the handshake is done
- `{:timer, ms}` or `{:timer, :cancel}`: call `HeDTLS.handle_timeout/1` when
  the timer fires (it resends a lost flight)
- `{:closed, reason}`: the connection is over, always last

After the handshake, `HeDTLS.send/2` encrypts data for the client and
`HeDTLS.close/1` ends the connection with a close_notify.

[`examples/echo_server.exs`](https://github.com/diego-schurch/he_dtls/blob/main/examples/echo_server.exs) is a whole echo server on
`:gen_udp`:

```sh
mix run examples/echo_server.exs
openssl s_client -dtls1_2 -connect 127.0.0.1:4433
```

With Heliostat, use `Heliostat.Transports.DTLS`, which does all of this with a
process per client.

## Configuration

Everything is in `HeDTLS.Config`. The options most servers set:

- `:certfile` and `:keyfile` (or `:cert` and `:key`): the server's certificate
  chain and key, RSA or ECDSA (P-256, P-384 or P-521)
- `:verify` (`:none`, `:optional` or `:required`) with `:cacerts` or
  `:cacertfile`: client certificates. A certificate listed in the CAs itself
  is trusted too (pinning)
- `:cookie_secret`: servers that share a port or a load balancer must share it
- `:max_datagram_size`: the largest datagram we send, 1200 bytes by default;
  larger handshake messages are split
- `:retransmit`: the retransmission timer, from 1 second doubling up to 60

## Scope

DTLS 1.2 (RFC 6347), server role:

- Key exchange: ECDHE on x25519 or P-256
- Certificates: ECDSA on P-256, P-384 and P-521, and RSA (PKCS #1 v1.5 and PSS
  signatures)
- Ciphers: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 (AEAD only)
- Extended master secret (RFC 7627) and secure renegotiation's
  `renegotiation_info` (renegotiation itself is refused)
- Optional client certificates

Not in 0.1.0: the client role, session resumption, PSK, AES-CCM, Connection ID,
ALPN and SNI, and DTLS 1.3.

## How it is tested

The tests come from other implementations, listed one by one in
[`test/CATALOG.md`](https://github.com/diego-schurch/he_dtls/blob/main/test/CATALOG.md) with their source and commit: Project
Wycheproof and RFC vectors for the crypto, Pion DTLS, OpenSSL, BoringSSL's
BoGo, Mbed TLS's lossy-network scenarios, and DTLS-Fuzzer's state machine.
On top of those:

- interop with OpenSSL's `s_client`, GnuTLS's `gnutls-cli` and OTP's own DTLS
  client, across every suite and curve, and through a proxy that drops, delays
  and duplicates datagrams
- a conformance grid: every handshake message in every state
- property tests that fuzz the server with mutated client traffic, and random
  ("monkey") runs that check the connection's rules after every call
- regression tests for 13 DTLS CVEs found in OpenSSL, wolfSSL and Mbed TLS
- a security review: AEAD only, constant-time comparisons, bounded buffers,
  nonces that never repeat, and no crash on any input
- coverage, Dialyzer and a mutation sweep
- DTLS-Fuzzer learned the server's state machine (10 states, no way to skip a
  handshake step), and BoringSSL's BoGo runner passes every DTLS test that
  applies ([results]({G}/test/external/bogo/results/README.md))

```sh
mix test                       # the main suite
mix test --include interop     # also openssl, gnutls-cli and OTP's client
```

[`test/external/`](https://github.com/diego-schurch/he_dtls/blob/main/test/external) holds what is needed to run DTLS-Fuzzer
and BoringSSL's BoGo runner against HeDTLS by hand.

## Requirements

Elixir 1.20 and Erlang/OTP 29 or later.

## Installation

```elixir
def deps do
  [
    {:he_dtls, "~> 0.1.0"}
  ]
end
```

## Road to 1.0.0

0.x versions may still change the API between minor versions; the
changelog says what changed. 1.0.0 comes when all of these are done:

- [ ] Used in production through Heliostat for at least three months, with
      no breaking change needed in that time
- [ ] Used by at least one project other than Heliostat, and its feedback
      taken in
- [ ] A security review by someone outside the project
- [ ] Continuous integration on GitHub Actions: the suite, the interop
      tests (OpenSSL, GnuTLS, OTP), Dialyzer and the formatter, on every
      supported Elixir and OTP version
- [ ] DTLS-Fuzzer and BoGo rerun for the release, with no new failures
- [ ] A support policy for Elixir and OTP versions, written down
- [ ] Benchmarks: handshakes per second, throughput and memory per
      connection, published in the docs
- [ ] A guide for using HeDTLS from your own UDP server, and one on its
      security choices (cookies, epoch 0, what is refused and why)
- [ ] The scope for 1.0 decided: Connection ID (RFC 9146), changing the
      datagram size on a live connection, session resumption
- [ ] The public API reviewed once more, and anything deprecated removed

## Contributing

Pull requests are welcome. For anything bigger than a fix, open an issue
first, so we can agree on the approach before you write the code.

Every pull request needs:

- **A test first.** Write the failing test, then the code that makes it
  pass. A fix comes with a test that fails without it.
- **A source for each test,** where there is one: a row in
  [`test/CATALOG.md`](https://github.com/diego-schurch/he_dtls/blob/main/test/CATALOG.md) naming the RFC
  section, implementation or CVE it comes from, with the commit. Tests are
  rewritten in ExUnit; nothing is copied.
- **A comment on every function** saying what it does, with an example,
  private functions included.
- **No new runtime dependencies,** and no native code: only OTP.
- **A clean run** of:

  ```sh
  mix format --check-formatted
  mix compile --warnings-as-errors
  mix test --include interop
  ```

- **A changelog entry** for anything users will notice.

Security problems are the exception: don't open an issue or a pull request
for them. Report them privately through the repository's
[Security tab](https://github.com/diego-schurch/he_dtls/security/advisories/new) instead.

## License

MIT. See [LICENSE](https://github.com/diego-schurch/he_dtls/blob/main/LICENSE).
