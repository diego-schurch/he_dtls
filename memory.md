# HeDTLS memory

Where the project stands, what was decided and why. Read this first when picking
the work back up; update it at the end of every working session. The plan
itself is in [plan.md](plan.md).

## Current state

- **Phase:** 1, decisions (phase 0 done)
- **Last updated:** 2026-12-11
- **Next step:** topic 3, the API, starting with the send-state issue (see Open
  questions)

## Decisions

| Date | Decision | Why |
| --- | --- | --- |
| 2026-12-11 | DTLS for Heliostat is a pure Elixir library, not ExDTLS or a NIF | ExDTLS has no cookie exchange, accepts only self-signed client certificates and reads one record per datagram into 1500 bytes. A NIF means owning native security code. OTP's `:ssl` can't run on sockets it doesn't own. |
| 2026-12-11 | Its own package, `he_dtls` (module `HeDTLS`), in `~/repos/he_dtls` | Usable beyond Heliostat; Heliostat keeps only a thin transport |
| 2026-12-11 | Version 1 scope: DTLS 1.2 server, ECDHE (x25519, P-256), RSA and ECDSA certificates, AES-GCM and ChaCha20-Poly1305, extended master secret, optional client certificates, stateless cookies | Full list in plan.md |
| 2026-12-11 | Later: CCM, PSK, Connection ID, resumption, ALPN/SNI, client role, DTLS 1.3 | Not needed for a first working server |
| 2026-12-11 | Never: DTLS 1.0, CBC, RSA key exchange, DHE, renegotiation, compression, heartbeat, SRTP | Obsolete or attack-prone |
| 2026-12-11 | QUIC goes in a separate library later (`he_quic`); a shared TLS 1.3 core is extracted when DTLS 1.3 starts | DTLS 1.2 and QUIC share almost no code |

## Open questions

- **Send changes state.** Encrypting advances the write sequence number, but
  Heliostat's `session_send/2` can't keep a new protocol state because
  `Heliostat.Session.send/2` returns only `:ok`. Options: a process-local
  `:atomics` counter for the write sequence, or change how Heliostat sends
  through a protocol.
- **API** (topic 3): the proposal in plan.md, still to confirm.
- **Testing** (topic 4): is StreamData acceptable as a test-only dependency?
- **Minimum versions:** Elixir 1.20 and OTP 29 like Heliostat, or support older?

## Context

- **Heliostat:** `~/repos/heliostat`, branch `udp-sessions-and-dtls`.
  - Commit `6b7ff73` added the session hook and the single model (no modes).
  - Commit `966b334` removed the ExDTLS transport, so Heliostat ships UDP only
    until he_dtls is ready.
- **Heliostat's session hook**, which the adapter will implement:
  - `init/1` once per server; `route/3` per packet
  - `session_init/2`, `session_recv/2`, `session_send/2`, `session_timer/1`,
    `session_close/1`
  - Actions: `{:send, datagram}`, `{:data, binary}`, `:established`,
    `{:timer, ms | :cancel}`, `:closed`
- **Toolchain:** Elixir 1.20.5 on OTP 29.1.3.

## Log

- **2026-12-11:** Project created with `mix new`; README, plan.md and
  memory.md written. A test checks that OTP's `:crypto` has AES-GCM,
  ChaCha20-Poly1305, x25519 and P-256.
