# The Illustrated TLS 1.2 Connection

From [syncsynchalt/illustrated-tls](https://github.com/syncsynchalt/illustrated-tls),
commit `02699ad5cc3fb46661b60d2bdaf68f69bd5d8e73`, shown at
<https://tls12.xargs.org>. MIT, see `LICENSE`.

`handshake.json` is derived from the repository's `captures/caps/` messages,
`captures/keylog.txt` and the ephemeral keys in `site/files/`. A script
computed the pre-master secret, master secret, a 104-byte key block and both
Finished verify_data values with the TLS 1.2 PRF (SHA-256), and checked them
against the keylog and the captured Finished messages before writing the file.

The handshake is TLS 1.2 (not DTLS) with TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
x25519 and no extended master secret. HeDTLS uses it for the PRF, the key
schedule, Finished, x25519 and the handshake message bodies.

`server.key` and `server.crt` are copied unchanged from `site/files/`: the
server's RSA key and certificate. Pion DTLS's signature test
(`internal/handshakecrypto/crypto_test.go`) uses the same key.
