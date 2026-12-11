# Wycheproof test vectors

From [C2SP/wycheproof](https://github.com/C2SP/wycheproof), `testvectors_v1/`,
commit `c0cfeee0654850a5f407628a00381e6e685227cd`. Apache-2.0, see `LICENSE`.

Copied unchanged. Only the files for algorithms HeDTLS uses:

| File | Used for |
| --- | --- |
| `aes_gcm_test.json` | AES-128-GCM and AES-256-GCM record protection |
| `chacha20_poly1305_test.json` | ChaCha20-Poly1305 record protection |
| `x25519_test.json` | ECDHE with x25519 |
| `ecdh_secp256r1_ecpoint_test.json` | ECDHE with P-256, points as sent on the wire |
| `ecdsa_secp256r1_sha256_test.json` | ecdsa_secp256r1_sha256 in CertificateVerify |
| `ecdsa_secp384r1_sha384_test.json` | ecdsa_secp384r1_sha384 in CertificateVerify |
| `rsa_signature_2048_sha256_test.json` | rsa_pkcs1_sha256 |
| `rsa_signature_2048_sha384_test.json` | rsa_pkcs1_sha384 |
| `rsa_pss_2048_sha256_mgf1_32_test.json` | rsa_pss_rsae_sha256 |
| `rsa_pss_2048_sha384_mgf1_48_test.json` | rsa_pss_rsae_sha384 |
