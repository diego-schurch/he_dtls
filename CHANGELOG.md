# Changelog

## 0.1.0 (2026-12-16)

The first release: a DTLS 1.2 server, sans-IO.

### API

- `HeDTLS.check_hello/3`: a stateless cookie check for datagrams from
  clients that may not have a connection yet (HelloVerifyRequest, RFC 6347
  section 4.2.1)
- `HeDTLS.new_server/2`, `HeDTLS.handle_datagram/2`,
  `HeDTLS.handle_timeout/1` and `HeDTLS.close/1`, which return the new
  connection and a list of actions: `{:send, iodata}`, `{:data, binary}`,
  `:established`, `{:timer, ms | :cancel}` and `{:closed, reason}`
- `HeDTLS.send/2` to encrypt application data, `HeDTLS.info/1` for what the
  handshake negotiated
- `HeDTLS.Config` for every option, read and checked once

### Protocol

- DTLS 1.2 (RFC 6347), server role
- ECDHE on x25519 and P-256 (RFC 8422)
- ECDSA certificates on P-256, P-384 and P-521, and RSA certificates; RSA
  PKCS #1 v1.5 and PSS signatures
- AES-128-GCM, AES-256-GCM (RFC 5289) and ChaCha20-Poly1305 (RFC 7905)
- Extended master secret (RFC 7627) and `renegotiation_info`; renegotiation
  is refused
- Client certificates (`verify: :optional | :required`): the chain is
  checked against the configured CAs with `:public_key`; a certificate
  listed in the CAs itself is trusted (pinning)
- Retransmission with a doubling timer (RFC 6347 section 4.2.4), handshake
  messages split to fit `:max_datagram_size`, and records accepted in any
  order, fragmented, duplicated or several per datagram
- A replay window per epoch; close_notify both ways
- A client that starts over from the same address and port (RFC 6347
  section 4.2.8) gets a new connection once its new ClientHello returns a
  valid cookie: the old one ends with `{:closed, :peer_restarted}`
- The cookie check reads a ClientHello cut into pieces, as long as the
  pieces up to the cookie arrive in one datagram, and ignores ClientHellos
  with message_seq above 2, as OpenSSL does
- Handshake pieces still buffered when the handshake completes are freed
  (as OpenSSL's CVE-2016-2179)
- Handshake fragments that disagree with pieces kept from epoch 0 (which
  has no MAC) replace them: an authenticated (epoch 1) fragment always,
  and a newer epoch 0 fragment too, so one forged record can't block the
  client's flight

### Not included

The client role, session resumption, PSK, AES-CCM, Connection ID, ALPN, SNI
and DTLS 1.3.
