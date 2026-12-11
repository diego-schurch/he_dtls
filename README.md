# HeDTLS

DTLS in pure Elixir, with no sockets of its own: you pass it the datagrams a
client sends, and it returns the datagrams to send back, the decrypted data and
the timers to set. It is built for
[Heliostat](https://github.com/diego-schurch/heliostat), and works with any code
that owns its own UDP sockets.

**Status: early work.** Nothing is usable yet.

## Why

- **No native code:** only OTP's `:crypto` and `:public_key`, so there is no
  OpenSSL to install or compile
- **Stateless cookie checks** against spoofed handshakes, before any state
  exists
- **Real client certificate chains**, checked with `:public_key`
- **Every record in every datagram**, of any size DTLS allows

## Version 1 scope

DTLS 1.2 server, ECDHE (x25519, P-256), RSA and ECDSA certificates, AES-GCM and
ChaCha20-Poly1305, extended master secret, optional client certificates and
stateless cookies. Later: CCM, PSK, Connection ID, resumption, ALPN and SNI,
the client role, and DTLS 1.3.

## Requirements

Elixir 1.20 and Erlang/OTP 29 or later, the same as Heliostat.

## Installation

Not published yet. Once it is:

```elixir
def deps do
  [
    {:he_dtls, "~> 0.1.0"}
  ]
end
```

## License

MIT. See [LICENSE](LICENSE).
