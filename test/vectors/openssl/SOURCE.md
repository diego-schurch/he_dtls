# OpenSSL DTLS listener packets

From [openssl/openssl](https://github.com/openssl/openssl),
`test/dtlsv1listentest.c`, commit `da41929ba00006215589c27836f5510e1d659f83`.
Apache-2.0, see `LICENSE`.

Changed: the C byte arrays and the expected outcomes of the `testpackets`
table were converted to `dtlsv1listen.json` by a script. The bytes are
unchanged. The DTLS 1.3 variants were left out.

OpenSSL's test cookie is the 20 bytes `00 01 .. 13`. HeDTLS's cookies are
HMACs, so the tests check these packets with a cookie check that accepts the
OpenSSL test cookie.
