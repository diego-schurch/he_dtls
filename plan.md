# HeDTLS plan

How we build a DTLS 1.2 server in pure Elixir, from empty project to version
0.1.0 running inside Heliostat. [memory.md](memory.md) tracks where we are.

## Goal

A DTLS library with **no sockets and no native code**: the caller passes in
datagrams and gets back datagrams to send, decrypted data and timers. Heliostat
uses it through a thin transport (`Heliostat.Transports.DTLS`) built on its
session hook; any other code that owns UDP sockets can use it too.

Why our own library: ExDTLS (OpenSSL) has no cookie exchange, accepts only
self-signed client certificates, and reads one record per datagram into a
1500-byte buffer. OTP's `:ssl` has none of those problems but insists on owning
the socket.

## Scope

### Version 1

- DTLS 1.2 (RFC 6347), **server role**
- Record layer: epochs, 48-bit sequence numbers, anti-replay window
- Handshake state machine that rejects messages arriving in the wrong state
- Handshake message fragmentation and reassembly, out-of-order buffering
- Flight retransmission with timers; duplicate handling
- Stateless cookie exchange (HelloVerifyRequest), usable before any state exists
- Key exchange: ECDHE with x25519 and P-256
- Server certificates: RSA and ECDSA
- Cipher suites: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
  (with ECDHE-RSA and ECDHE-ECDSA)
- Extended master secret (RFC 7627), empty renegotiation_info
- Optional client certificates, chains checked with `:public_key`
- Alerts and close_notify
- Records of any size DTLS allows (2^14 bytes of plaintext), and every record
  in a datagram

### Later

| Feature | Why later |
| --- | --- |
| AES-CCM / CCM_8 | Needed by CoAP (IoT) |
| PSK (RFC 4279) | IoT devices without certificates |
| Connection ID (RFC 9146) | Sessions that survive NAT rebinding |
| Session resumption | Faster reconnects |
| ALPN, SNI | Several protocols or names on one port |
| Client role | Only needed beyond Heliostat; tests use OTP's `:ssl` client |
| DTLS 1.3 (RFC 9147) | Different design; shares a TLS 1.3 core with a future `he_quic` |

### Never

DTLS 1.0, CBC cipher suites, RSA key exchange, finite-field DHE, renegotiation,
compression, heartbeat, SRTP key export.

## Architecture

Pure functions on a connection struct; no processes, no sockets. Proposed
modules (to confirm while building):

| Module | Job |
| --- | --- |
| `HeDTLS` | Public API |
| `HeDTLS.Config` | Server settings, built once: certificate, key, cipher suites, CA certificates, cookie secret |
| `HeDTLS.Cookie` | Stateless HelloVerifyRequest cookies (HMAC over a rotating secret and the client's address) |
| `HeDTLS.Record` | Record header encoding and decoding; splitting a datagram into records |
| `HeDTLS.Record.Protection` | AEAD encryption and decryption of records, nonces |
| `HeDTLS.ReplayWindow` | Anti-replay sliding window per epoch |
| `HeDTLS.Handshake.Messages` | Encoding and decoding each handshake message and extension |
| `HeDTLS.Handshake.Reassembly` | Fragment reassembly and out-of-order buffering |
| `HeDTLS.Handshake.Server` | The server state machine |
| `HeDTLS.Flight` | The last flight sent, and its retransmission timer (doubling backoff) |
| `HeDTLS.CipherSuites` | Supported suites and their parameters |
| `HeDTLS.Crypto` | TLS 1.2 PRF, key block, master secret, ECDHE, signatures |
| `HeDTLS.Alert` | Alert codes, encoding and decoding |

## API (proposal, to decide in topic 3)

Shaped to match Heliostat's session actions:

```elixir
config = HeDTLS.Config.new!(certfile: "cert.pem", keyfile: "key.pem")

# Stateless, called by Heliostat's route/3 for packets from unknown clients
HeDTLS.check_cookie(datagram, peer, config)
#=> :ok | {:reply, hello_verify_request} | :drop

conn = HeDTLS.new_server(config, peer)
{conn, actions} = HeDTLS.handle_datagram(conn, datagram)
{conn, actions} = HeDTLS.handle_timeout(conn)
{conn, actions} = HeDTLS.send(conn, data)
{conn, actions} = HeDTLS.close(conn)

# actions: {:send, datagram} | {:data, binary} | :established
#          | {:timer, ms} | {:timer, :cancel} | :closed | {:alert, alert}
```

**Open issue:** encrypting a record advances the write sequence number, so
`send/2` returns a new state. Heliostat's `session_send/2` can't keep a new
state today, because `Heliostat.Session.send/2` returns only `:ok`. To decide:
keep the write sequence in a process-local `:atomics` counter, or change how
Heliostat sends through a protocol.

## Testing (proposal, to decide in topic 4)

- **Known-answer tests** for crypto: TLS 1.2 PRF, key block, AES-GCM and
  ChaCha20-Poly1305 records, Finished verify_data
- **Codec round-trips** for every record and handshake message, including
  property tests with generated input (StreamData, test-only dependency)
- **Interop** with OTP's `:ssl` DTLS client in the test suite; OpenSSL
  `s_client` when installed (tagged test)
- **Negative tests**: out-of-state messages, bad Finished, replayed records,
  wrong cookie, bad certificates, oversized fragments
- **Fuzzing** the datagram entry point with random and mutated packets
- **End to end** through Heliostat once the adapter exists

## Phases

Estimates are for one developer working steadily.

### Phase 0: project setup (done)

- [x] `mix new`, license, README, plan.md, memory.md

### Phase 1: decisions (~2 days)

- [ ] Topic 3: API, including the send-state issue
- [ ] Topic 4: testing strategy and test-only dependencies
- [ ] Minimum Elixir and OTP versions

### Phase 2: codecs (~1 week)

- [ ] Record header: encode, decode, split a datagram into records
- [ ] Handshake header: message type, length, message_seq, fragment offset and length
- [ ] ClientHello decoding with extensions (supported_groups,
      signature_algorithms, ec_point_formats, extended_master_secret,
      renegotiation_info); unknown extensions ignored
- [ ] Encoders: HelloVerifyRequest, ServerHello, Certificate,
      ServerKeyExchange, CertificateRequest, ServerHelloDone, Finished
- [ ] Decoders: ClientKeyExchange, Certificate, CertificateVerify, Finished
- [ ] Alerts and ChangeCipherSpec

Done when every message round-trips and malformed input returns an error, never
a crash.

### Phase 3: crypto (~1 week)

- [ ] TLS 1.2 PRF (P_SHA256, P_SHA384) with known-answer tests
- [ ] Extended master secret, key block, keys and IVs per suite
- [ ] ECDHE: key generation and shared secret for x25519 and P-256
- [ ] ServerKeyExchange signatures: RSA (PKCS#1 v1.5 and PSS) and ECDSA
- [ ] Record protection: AES-GCM (explicit nonce) and ChaCha20-Poly1305
      (sequence-based nonce), with the DTLS additional data
- [ ] Finished verify_data

Done when every function passes known-answer tests.

### Phase 4: cookie and handshake, happy path (~2 weeks)

- [ ] `HeDTLS.Cookie`: generate and verify, rotating secret, constant-time compare
- [ ] Server state machine: ClientHello → HelloVerifyRequest → ClientHello
      with cookie → server flight → client flight → ChangeCipherSpec and
      Finished
- [ ] Correct message_seq after the cookie round-trip
- [ ] Cipher suite and curve negotiation
- [ ] Handshake transcript hash

Done when OTP's `:ssl` DTLS client completes a handshake with no packet loss.

### Phase 5: unreliable delivery (~1 week)

- [ ] Fragmenting outgoing handshake messages to a maximum datagram size
- [ ] Reassembly, out-of-order buffering, duplicate detection, size limits
- [ ] Flight retransmission timers (1 s doubling, capped) and the
      retransmission rules from RFC 6347 section 4.2.4
- [ ] Anti-replay window

Done when handshakes complete through a test relay that drops, duplicates and
reorders packets.

### Phase 6: data, alerts, close (~3 days)

- [ ] Application data both ways, any size up to 2^14, several records per datagram
- [ ] Alerts in and out; fatal alerts end the connection
- [ ] close_notify

### Phase 7: client certificates (~3 days)

- [ ] CertificateRequest when configured
- [ ] Client Certificate and CertificateVerify
- [ ] Chain validation against configured CAs with `:public_key`

### Phase 8: hardening and interop (~1-2 weeks)

- [ ] Negative tests for every state
- [ ] Fuzzing the datagram entry point
- [ ] Interop with OpenSSL `s_client`
- [ ] Review against the security rules below

### Phase 9: Heliostat adapter (~3 days)

- [ ] `Heliostat.Transports.DTLS` on top of he_dtls (cookie in `route/3`,
      session callbacks)
- [ ] End-to-end tests in Heliostat, including suspend and
      `:max_new_sessions_per_ip`

### Phase 10: release 0.1.0 (~2 days)

- [ ] Docs, examples, changelog
- [ ] Publish to Hex

**Total: about 8-10 weeks.**

## Security rules

Checked during review in phase 8:

- Reject every handshake message that isn't expected in the current state
- Compare MACs, Finished and cookies with `:crypto.hash_equals/2`
- No CBC suites; AEAD only
- Bound every buffer: reassembly, out-of-order messages, records per datagram
- A malformed packet returns an error or is dropped, and never crashes the caller
- Never reuse an AEAD nonce: sequence numbers only move forward per epoch
- Decryption failures drop the record silently (RFC 6347 section 4.1.2.7)

## References

- RFC 6347: DTLS 1.2
- RFC 5246: TLS 1.2
- RFC 7627: extended master secret
- RFC 8422: ECC cipher suites for TLS 1.2
- RFC 5289: ECDHE AES-GCM cipher suites for TLS 1.2
- RFC 7905: ChaCha20-Poly1305 cipher suites
- RFC 8446 section 4.2.3: signature schemes (used by TLS 1.2 too)
