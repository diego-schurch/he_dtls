# BoGo results

BoringSSL's test runner (`ssl/test/runner` at BoringSSL `32e3494`, Go
1.27.5) against `he_dtls_shim`, run by hand on 2026-12-15 (see
`agent/blockers.md`, B2). Files:

- `bogo.log`, `bogo.json`: the last run (`-test '*DTLS*'`)
- `bogo_skips.txt`: one line per test the shim skipped: the reason, a
  tab, the test's flags (written with `HEDTLS_BOGO_SKIPS`)

## Result

70 passed, 0 failed. 82 tests are listed in `../config.json`, each with
its reason. 1,919 were skipped by the shim (exit code 89).

The first run had 58 passed and 94 failed, with no crash. Of the 94:

- 49 need DTLS 1.0, DTLS 1.3, encrypted ClientHello, RSA key exchange
  or CBC, which HeDTLS leaves out on purpose
- 32 are choices the RFCs allow, made differently from BoringSSL (for
  example the HelloVerifyRequest's record version, or which alert)
- 13 showed real gaps in the cookie check, fixed: a ClientHello in
  pieces in one datagram (BG-34), ClientHellos above message_seq 2
  (BG-35)

## Why 1,919 tests are skipped

BoGo tests all of BoringSSL. The shim skips any test whose flags ask for
something HeDTLS doesn't do, rather than run it set up wrongly:

- about 1,230 are client tests (BoGo's default kind): HeDTLS is a
  server only
- of the 778 server tests:
  - 346 need session resumption: the runner connects twice and expects
    the second connection to resume. HeDTLS has no resumption
  - about 150 choose among several certificates; HeDTLS takes one
  - most of the rest need OCSP, ECH, PSK, ALPN, SRTP, keying material
    exporters or post-quantum curves
  - about 35 could run with two more shim flags: `-verify-fail` (reject
    the client's certificate) and `-resume-count 1` with
    `-expect-session-miss` (two full handshakes). Not done: decided on
    2026-12-15 that BoGo is done without them

So BoGo covers what HeDTLS does. Adding session resumption to HeDTLS
would be the change that opens the most skipped tests.
