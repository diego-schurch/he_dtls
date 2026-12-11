# HeDTLS

DTLS in pure Elixir, with no sockets of its own: you pass it the datagrams a
client sends, and it returns the datagrams to send back, the decrypted data and
the timers to set. It is built for
[Heliostat](https://github.com/diego-schurch/heliostat), and works with any code
that owns its own UDP sockets.

**Status: early work.** Nothing is usable yet. See [plan.md](plan.md) for the
plan and [memory.md](memory.md) for where the work stands.

## Why

- **No native code:** only OTP's `:crypto` and `:public_key`, so there is no
  OpenSSL to install or compile
- **Stateless cookie checks** against spoofed handshakes, before any state
  exists
- **Real client certificate chains**, checked with `:public_key`
- **Every record in every datagram**, of any size DTLS allows

## Version 1 scope

DTLS 1.2 server, ECDHE (x25519, P-256), RSA and ECDSA certificates, AES-GCM and
ChaCha20-Poly1305, extended master secret, optional client certificates. The
full list, and what comes later, is in [plan.md](plan.md).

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
