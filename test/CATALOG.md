# Test catalog

Every test case HeDTLS takes from another project, one row each, plus our own.
This is the to-do list for test-driven development: the next piece of work is
a `todo` row of the current phase, taking first the modules others depend on.
Rows are never deleted.

- **Status:** `todo` (not written), `red` (written, failing), `green` (passing),
  `skipped` (out of scope for good, with the reason), `later` (a planned feature;
  the test is written then, tagged `:later`).
- **Phase:** the phase in the plan that makes the test pass.
- **Our test:** the file under `test/he_dtls/`.
- **Porting:** keep the bytes and the case name; put the source and commit in a
  comment above the test.

Generated on 2026-12-11 from the sources at the commits below. After that it is
edited by hand as tests are written.

## Sources

| Prefix | Source | Commit | License | In this repo |
| --- | --- | --- | --- | --- |
| WP | [Project Wycheproof](https://github.com/C2SP/wycheproof) | `c0cfeee06548` | Apache-2.0 | `test/vectors/wycheproof/` |
| IT | [The Illustrated TLS 1.2 Connection](https://github.com/syncsynchalt/illustrated-tls) | `02699ad5cc3f` | MIT | `test/vectors/illustrated_tls12/` |
| PI | [Pion DTLS](https://github.com/pion/dtls) | `105142842912` | MIT | rewritten in ExUnit |
| PT | [Pion transport (replay detector)](https://github.com/pion/transport) | `3537d36189cd` | MIT | rewritten in ExUnit |
| OS | [OpenSSL](https://github.com/openssl/openssl) | `da41929ba000` | Apache-2.0 | `test/vectors/openssl/` for the listener packets |
| BG | [BoringSSL BoGo (`ssl/test/runner`)](https://github.com/google/boringssl) | `8519ca628af2` | Apache-2.0 (Go parts BSD) | scenarios rewritten in ExUnit |
| MB | [Mbed TLS `tests/ssl-opt.sh` (proxy tests)](https://github.com/Mbed-TLS/mbedtls) | `ae4c2b2532fe` | Apache-2.0 | scenarios rewritten; `udp_proxy` rebuilt as `LossyPipe` |
| WS | [wolfSSL `scripts/dtls.test`](https://github.com/wolfSSL/wolfssl) |  | GPL (idea only) | nothing copied |
| DF | [DTLS-Fuzzer](https://github.com/assist-project/dtls-fuzzer) | `1085a5ac4c0d` | MIT | `test/vectors/dtls_fuzzer/` |
| OT | [OTP `:ssl` DTLS client (live)](https://www.erlang.org/doc/apps/ssl/) |  | Apache-2.0 | used live |
| CV | Known CVEs in other DTLS stacks (NVD, vendor advisories) |  |  | the attack rebuilt in ExUnit; nothing copied |
| HE | HeDTLS's own decisions |  |  | cases no source covers |

## Summary

| Prefix | Rows | green | red | todo | later | skipped |
| --- | --- | --- | --- | --- | --- | --- |
| WP | 11 | 10 | 0 | 0 | 0 | 1 |
| IT | 8 | 7 | 0 | 0 | 0 | 1 |
| PI | 130 | 109 | 0 | 0 | 10 | 11 |
| PT | 4 | 2 | 0 | 0 | 0 | 2 |
| OS | 30 | 23 | 0 | 0 | 2 | 5 |
| BG | 35 | 25 | 0 | 0 | 4 | 6 |
| MB | 91 | 28 | 0 | 0 | 28 | 35 |
| WS | 1 | 1 | 0 | 0 | 0 | 0 |
| DF | 7 | 6 | 0 | 0 | 0 | 1 |
| OT | 7 | 7 | 0 | 0 | 0 | 0 |
| CV | 14 | 13 | 0 | 0 | 0 | 1 |
| HE | 28 | 28 | 0 | 0 | 0 | 0 |
| **All** | **366** | **259** | **0** | **0** | **44** | **63** |

`todo` rows by phase: .

## WP: Project Wycheproof

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| WP-01 | aes_gcm_test.json | 3 | `crypto/aead_test.exs` | green | 128- and 256-bit keys with 96-bit IVs only; the other groups are skipped per case (DTLS never uses them). 128/256-bit keys, 96-bit IVs only |
| WP-02 | chacha20_poly1305_test.json | 3 | `crypto/aead_test.exs` | green |  |
| WP-03 | x25519_test.json | 3 | `crypto/key_exchange_test.exs` | green | Low-order public keys must be rejected (all-zero shared secret). All-zero shared secrets refused (RFC 8422 5.11); OpenSSL refuses them too |
| WP-04 | ecdh_secp256r1_ecpoint_test.json | 3 | `crypto/key_exchange_test.exs` | green | Uncompressed points as sent in ClientKeyExchange; invalid and compressed points must be rejected. Compressed points refused (only uncompressed is offered) |
| WP-05 | ecdsa_secp256r1_sha256_test.json | 7 | `crypto/signature_test.exs` | green | Verifying client CertificateVerify. Done early, in phase 3 (crypto/signature_test.exs) |
| WP-06 | ecdsa_secp384r1_sha384_test.json | 7 | `crypto/signature_test.exs` | green | Client certificates may use P-384 even though ECDHE does not. Done early, in phase 3 (crypto/signature_test.exs) |
| WP-07 | rsa_signature_2048_sha256_test.json | 7 | `crypto/signature_test.exs` | green | rsa_pkcs1_sha256. Done early, in phase 3 (crypto/signature_test.exs) |
| WP-08 | rsa_signature_2048_sha384_test.json | 7 | `crypto/signature_test.exs` | green | rsa_pkcs1_sha384. Done early, in phase 3 (crypto/signature_test.exs) |
| WP-09 | rsa_pss_2048_sha256_mgf1_32_test.json | 7 | `crypto/signature_test.exs` | green | rsa_pss_rsae_sha256. Done early, in phase 3 (crypto/signature_test.exs) |
| WP-10 | rsa_pss_2048_sha384_mgf1_48_test.json | 7 | `crypto/signature_test.exs` | green | rsa_pss_rsae_sha384. Done early, in phase 3 (crypto/signature_test.exs) |
| WP-11 | All other Wycheproof files |  |  | skipped | Algorithms HeDTLS does not use |

## IT: The Illustrated TLS 1.2 Connection

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| IT-01 | x25519 shared secret from the fixed keys | 3 | `crypto/key_exchange_test.exs` | green |  |
| IT-02 | Master secret (PRF SHA-256, no EMS) | 3 | `crypto/prf_test.exs` | green | Checked against the capture's keylog |
| IT-03 | Key block, 104 bytes | 3 | `crypto/prf_test.exs` | green | The suite is CBC, so only the PRF output is used, not the split into keys |
| IT-04 | Client Finished verify_data over the transcript | 3 | `crypto/prf_test.exs` | green |  |
| IT-05 | Server Finished verify_data over the transcript | 3 | `crypto/prf_test.exs` | green |  |
| IT-06 | Decode the ClientHello body | 2 | `handshake/messages_test.exs` | green | TLS framing: only the message bodies match DTLS. Adapted: an empty cookie is added to turn the TLS ClientHello into a DTLS one |
| IT-07 | Decode the Certificate, ServerKeyExchange and ClientKeyExchange bodies | 2 | `handshake/messages_test.exs` | green |  |
| IT-08 | Record protection (AES-128-CBC-SHA) |  |  | skipped | CBC is never supported |

## PI: Pion DTLS

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| PI-01 | pkg/protocol/recordlayer/header_test.go: TestFixedRecordCodec | 2 | `record_test.exs` | green | The Connection ID half waits for Connection ID |
| PI-02 | pkg/protocol/recordlayer/header_test.go: TestFixedRecordRejectsInvalidInputs | 2 | `record_test.exs` | green | The Connection ID mutations wait for Connection ID |
| PI-03 | pkg/protocol/recordlayer/header_test.go: FuzzRecordLayer_MarshalScan_RoundTrip | 2 | `record_test.exs` | green | Property test |
| PI-04 | pkg/protocol/recordlayer/header_test.go: FuzzRecordLayer_UnpackDatagram_RoundTrip | 2 | `record_test.exs` | green | Property test |
| PI-05 | pkg/protocol/recordlayer/header_test.go: FuzzHeaderCIDUnmarshal |  |  | later | Connection ID |
| PI-06 | pkg/protocol/recordlayer/recordlayer_test.go: TestUDPDecode | 2 | `record_test.exs` | green |  |
| PI-07 | pkg/protocol/recordlayer/recordlayer_test.go: TestUnpackDatagramMixedFixedRecords | 2 | `record_test.exs` | green | Adapted: no Connection ID, so the type 25 record ends the split |
| PI-08 | pkg/protocol/recordlayer/recordlayer_test.go: TestUnpackDatagramTargetVersion12RejectsUnified | 2 | `record_test.exs` | green | DTLS 1.3 header bytes must be rejected. The DTLS 1.3 record is built by hand |
| PI-09 | pkg/protocol/recordlayer/recordlayer_test.go: FuzzUnpackDatagram_No_Panics | 2 | `record_test.exs` | green | Property test |
| PI-10 | pkg/protocol/recordlayer/recordlayer_test.go: TestUnpackDatagramVersion12RequiresCIDAfterEpochZero |  |  | later | Connection ID |
| PI-11 | pkg/protocol/handshake/handshake_test.go: TestHandshakeMessage | 2 | `handshake/messages_test.exs` | green |  |
| PI-12 | pkg/protocol/handshake/handshake_test.go: TestHandshakeMessageDispatch | 2 | `handshake/messages_test.exs` | green | DTLS 1.2 cases only |
| PI-13 | pkg/protocol/handshake/message_client_hello_test.go: TestHandshakeMessageClientHello | 2 | `handshake/messages_test.exs` | green |  |
| PI-14 | pkg/protocol/handshake/message_client_hello_test.go: TestHandshakeMessageClientHelloSessionID | 2 | `handshake/messages_test.exs` | green |  |
| PI-15 | pkg/protocol/handshake/message_client_hello_test.go: TestHandshakeMessageClientHello_SessionIDTooLong | 2 | `handshake/messages_test.exs` | green |  |
| PI-16 | pkg/protocol/handshake/message_client_hello_test.go: TestHandshakeMessageClientHello_CompressionMethodsTooLong | 2 | `handshake/messages_test.exs` | green |  |
| PI-17 | pkg/protocol/handshake/message_client_key_exchange_test.go: TestHandshakeMessageClientKeyExchange | 2 | `handshake/messages_test.exs` | green |  |
| PI-18 | pkg/protocol/handshake/message_client_key_exchange_test.go: TestHandshakeMessageClientKeyExchange_PublicKeyTooLong | 2 | `handshake/messages_test.exs` | green |  |
| PI-19 | pkg/protocol/handshake/message_client_key_exchange_test.go: TestHandshakeMessageClientKeyExchange_ECDHEPSK |  |  | later | PSK |
| PI-20 | pkg/protocol/handshake/message_certificate_verify_test.go: TestHandshakeMessageCertificateVerify | 2 | `handshake/messages_test.exs` | green |  |
| PI-21 | pkg/protocol/handshake/message_certificate_verify_test.go: TestHandshakeMessageCertificateVerifyPSS | 2 | `handshake/messages_test.exs` | green |  |
| PI-22 | pkg/protocol/handshake/message_certificate_verify_test.go: TestHandshakeMessageCertificateVerify_InvalidAlgorithmValue | 2 | `handshake/messages_test.exs` | green | Adapted: our scheme is one value, so the PSS hash mismatch case can't be built |
| PI-23 | pkg/protocol/handshake/message_finished_test.go: TestHandshakeMessageFinished | 2 | `handshake/messages_test.exs` | green |  |
| PI-24 | pkg/protocol/handshake/message_hello_verify_request_test.go: TestHandshakeMessageHelloVerifyRequest | 2 | `handshake/messages_test.exs` | green |  |
| PI-25 | pkg/protocol/handshake/message_server_hello_done_test.go: TestHandshakeMessageServerHelloDone | 2 | `handshake/messages_test.exs` | green |  |
| PI-26 | pkg/protocol/handshake/message_server_hello_test.go: TestHandshakeMessageServerHello | 2 | `handshake/messages_test.exs` | green |  |
| PI-27 | pkg/protocol/handshake/message_server_hello_test.go: TestHandshakeMessageServerHelloSessionID | 2 | `handshake/messages_test.exs` | green |  |
| PI-28 | pkg/protocol/handshake/message_server_hello_test.go: TestHandshakeMessageServerHello_SessionIDTooLong | 2 | `handshake/messages_test.exs` | green |  |
| PI-29 | pkg/protocol/handshake/message_server_hello_test.go: TestMessageServerHelloExtensionFramingErrorIsClassified | 2 | `handshake/messages_test.exs` | green |  |
| PI-30 | pkg/protocol/handshake/message_server_hello_test.go: TestExtensionMessagesRejectMismatchedPayloadSize | 2 | `handshake/messages_test.exs` | green | Adapted: an extension too large for its length field |
| PI-31 | pkg/protocol/handshake/message_server_key_exchange_test.go: TestHandshakeMessageServerKeyExchange | 2 | `handshake/messages_test.exs` | green |  |
| PI-32 | pkg/protocol/handshake/message_server_key_exchange_test.go: TestHandshakeMessageServerKeyExchangeUnmarshalErrors | 2 | `handshake/messages_test.exs` | green | ECDHE cases; the PSK ones wait for PSK |
| PI-33 | pkg/protocol/handshake/dtls12/message_certificate_test.go: TestHandshakeMessageCertificate | 2 | `handshake/messages_test.exs` | green |  |
| PI-34 | pkg/protocol/handshake/dtls12/message_certificate_test.go: TestEmptyHandshakeMessageCertificate | 2 | `handshake/messages_test.exs` | green |  |
| PI-35 | pkg/protocol/handshake/dtls12/message_certificate_request_test.go: TestHandshakeMessageCertificateRequest | 2 | `handshake/messages_test.exs` | green |  |
| PI-36 | pkg/protocol/handshake/dtls12/message_certificate_request_test.go: TestHandshakeMessageCertificateRequest_SkipsUnknownAlgorithms | 2 | `handshake/messages_test.exs` | green | Adapted: unknown schemes keep their number instead of being dropped |
| PI-37 | pkg/protocol/handshake/dtls12/message_certificate_request_test.go: TestHandshakeMessageCertificateRequest_CertificateTypesTooLong | 2 | `handshake/messages_test.exs` | green |  |
| PI-38 | pkg/protocol/handshake/fuzz_test.go: FuzzDtlsHandshake | 2 | `handshake/messages_test.exs` | green | Property test |
| PI-39 | pkg/protocol/alert/alert_test.go: TestAlert | 2 | `alert_test.exs` | green |  |
| PI-40 | pkg/protocol/change_cipher_spec_test.go: TestChangeCipherSpecRoundTrip | 2 | `record_test.exs` | green |  |
| PI-41 | pkg/protocol/change_cipher_spec_test.go: TestChangeCipherSpecInvalid | 2 | `record_test.exs` | green |  |
| PI-42 | pkg/protocol/version_test.go: TestVersionMinorMajor | 2 | `record_test.exs` | green |  |
| PI-43 | pkg/protocol/version_test.go: TestVersionFromBytes | 2 | `record_test.exs` | green |  |
| PI-44 | pkg/protocol/compression_method_test.go: TestDecodeCompressionMethods | 2 | `handshake/messages_test.exs` | green |  |
| PI-45 | pkg/protocol/extension/dtls12/extensions_test.go: TestExtensionPayloads | 2 | `handshake/extensions_test.exs` | green | Only the extensions we read; cases for others check that they are skipped. Adapted for renegotiation_info: we read the whole opaque vector |
| PI-46 | pkg/protocol/extension/dtls12/extensions_test.go: TestExtensionPayloadErrors | 2 | `handshake/extensions_test.exs` | green |  |
| PI-47 | pkg/protocol/extension/dtls12/extensions_test.go: FuzzPayloadUnmarshal | 2 | `handshake/extensions_test.exs` | green | Property test |
| PI-48 | pkg/protocol/extension/raw_test.go: TestRawListRoundTrip | 2 | `handshake/extensions_test.exs` | green |  |
| PI-49 | pkg/protocol/extension/raw_test.go: TestParseListErrors | 2 | `handshake/extensions_test.exs` | green |  |
| PI-50 | pkg/protocol/extension/fuzz_test.go: FuzzExtensionSupportedGroupsUnmarshal | 2 | `handshake/extensions_test.exs` | green | Property test |
| PI-51 | pkg/protocol/extension/fuzz_test.go: FuzzExtensionSupportedPointFormatsUnmarshal | 2 | `handshake/extensions_test.exs` | green | Property test |
| PI-52 | pkg/protocol/extension/fuzz_test.go: FuzzRenegotiationInfoUnmarshal | 2 | `handshake/extensions_test.exs` | green | Property test |
| PI-53 | pkg/protocol/extension/fuzz_test.go: FuzzALPNUnmarshal, FuzzServerNameUnmarshal |  |  | later | ALPN and SNI |
| PI-54 | pkg/crypto/prf/prf_test.go: TestPreMasterSecret | 3 | `crypto/prf_test.exs` | green | In crypto/key_exchange_test.exs (it is an x25519 exchange) |
| PI-55 | pkg/crypto/prf/prf_test.go: TestPreMasterSecret_InvalidCurve | 3 | `crypto/key_exchange_test.exs` | green |  |
| PI-56 | pkg/crypto/prf/prf_test.go: TestPreMasterSecret_P256_Success_CaseHit | 3 | `crypto/key_exchange_test.exs` | green |  |
| PI-57 | pkg/crypto/prf/prf_test.go: TestMasterSecret | 3 | `crypto/prf_test.exs` | green |  |
| PI-58 | pkg/crypto/prf/prf_test.go: TestEncryptionKeys | 3 | `crypto/prf_test.exs` | green |  |
| PI-59 | pkg/crypto/prf/prf_test.go: TestVerifyData | 3 | `crypto/prf_test.exs` | green | Pion's transcript is the illustrated handshake's, read from that vector file |
| PI-60 | pkg/crypto/prf/prf_test.go: TestEcdhePSKPreMasterSecret_InvalidCurve |  |  | later | PSK |
| PI-61 | pkg/crypto/elliptic/elliptic_test.go: TestGenerateKeypair_InvalidCurve | 3 | `crypto/key_exchange_test.exs` | green |  |
| PI-62 | pkg/crypto/elliptic/elliptic_test.go: TestToECDH_InvalidCurve | 3 | `crypto/key_exchange_test.exs` | green | Adapted: no separate conversion step; deriving a public key refuses the unknown group |
| PI-63 | pkg/crypto/signaturehash/signaturehash_test.go: TestParseSignatureSchemes | 3 | `crypto/signature_test.exs` | green | Adapted: no scheme option; the cases become which schemes HeDTLS accepts (no SHA-1, EdDSA or rsa_pss_pss) |
| PI-64 | pkg/crypto/signaturehash/signaturehash_test.go: TestSelectSignatureScheme_VersionAware | 4 | `handshake/server_test.exs` | green | Only the DTLS 1.2 cases. We allow RSA-PSS in DTLS 1.2 (RFC 8446 4.2.3); Pion doesn't |
| PI-65 | pkg/crypto/signaturehash/signaturehash_test.go: TestFromCertificate | 4 | `handshake/server_test.exs` | skipped | One certificate, so nothing to choose by its signature algorithm |
| PI-66 | pkg/crypto/signature/signature_test.go: TestAlgorithms | 3 | `crypto/signature_test.exs` | green | Adapted to the schemes HeDTLS supports |
| PI-67 | pkg/crypto/signature/signature_test.go: TestIsPSS | 3 | `crypto/signature_test.exs` | green |  |
| PI-68 | internal/handshakecrypto/crypto_test.go: TestGenerateKeySignature | 3 | `crypto/signature_test.exs` | green |  |
| PI-69 | internal/handshakecrypto/crypto_test.go: TestRSAPSSSignatureGeneration | 3 | `crypto/signature_test.exs` | green |  |
| PI-70 | internal/handshakecrypto/crypto_test.go: TestRSAPSSSignatureVerification | 3 | `crypto/signature_test.exs` | green |  |
| PI-71 | internal/handshakecrypto/crypto_test.go: TestRSAPSSVsPKCS1v15 | 3 | `crypto/signature_test.exs` | green |  |
| PI-72 | internal/handshakecrypto/crypto_test.go: TestRSAPSSRSAEVariants | 3 | `crypto/signature_test.exs` | green |  |
| PI-73 | internal/handshakecrypto/crypto_test.go: TestCertificateVerifyVersionSchemes | 7 | `client_auth_test.exs` | green | Only the DTLS 1.2 cases. SHA-224 and SHA-1 aren't offered, so they are refused |
| PI-74 | internal/handshakecrypto/crypto_test.go: TestValidateCertificateSignatureAlgorithms | 7 | `client_auth_test.exs` | skipped | Checks a server chain's signature algorithms: the client's job |
| PI-75 | internal/handshakecrypto/crypto_test.go: TestCertificateOIDValidation | 7 | `client_auth_test.exs` | green |  |
| PI-76 | internal/ciphersuite/record_protection12_fuzz_test.go: FuzzGCM_RoundTrip | 3 | `crypto/aead_test.exs` | green | Property test |
| PI-77 | internal/ciphersuite/record_protection12_fuzz_test.go: FuzzGCM_Bidirectional_RoundTrip | 3 | `crypto/aead_test.exs` | green | Property test |
| PI-78 | internal/ciphersuite/record_protection12_fuzz_test.go: FuzzChaCha20Poly1305_RoundTrip | 3 | `crypto/aead_test.exs` | green | Property test |
| PI-79 | internal/ciphersuite/record_protection12_fuzz_test.go: FuzzChaCha20Poly1305_Bidirectional_RoundTrip | 3 | `crypto/aead_test.exs` | green | Property test |
| PI-80 | internal/ciphersuite/record_protection12_fuzz_test.go: FuzzCCM_RoundTrip, FuzzCCM_Open |  |  | later | AES-CCM |
| PI-81 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer | 5 | `handshake/reassembly_test.exs` | green |  |
| PI-82 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer_Overflow | 5 | `handshake/reassembly_test.exs` | green |  |
| PI-83 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBufferDuplicateBatch | 5 | `handshake/reassembly_test.exs` | green |  |
| PI-84 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBufferCachedNeighbors | 5 | `handshake/reassembly_test.exs` | green | Overlaps with agreeing bytes are accepted (RFC 6347 4.2.3); Pion refuses them |
| PI-85 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer_TooSmall | 5 | `handshake/reassembly_test.exs` | green |  |
| PI-86 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer_UnmarshalInvalidHandshake | 5 | `handshake/reassembly_test.exs` | green |  |
| PI-87 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer_InvalidBatchDoesNotCommit | 5 | `handshake/reassembly_test.exs` | green |  |
| PI-88 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer_InvalidFragmentDoesNotMutateCache | 5 | `handshake/reassembly_test.exs` | green | Pion's overlap case is accepted here for the same reason |
| PI-89 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer_InvalidMetadataWithinBatchDoesNotCommit | 5 | `handshake/reassembly_test.exs` | green |  |
| PI-90 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer_OverlapWithinBatchDoesNotCommit | 5 | `handshake/reassembly_test.exs` | green | Agreeing overlaps accepted, disagreeing ones refused |
| PI-91 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer_ExactDuplicateDoesNotConsumeResources | 5 | `handshake/reassembly_test.exs` | green | Within our 7-message window |
| PI-92 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer_CountOverflowDoesNotCommit | 5 | `handshake/reassembly_test.exs` | green | Limit counts separate pieces (joined when they touch), not fragments |
| PI-93 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer_ClonesRetainedPayload |  |  | skipped | Go memory aliasing; Elixir binaries are immutable |
| PI-94 | internal/fragmentbuffer/fragment_buffer_test.go: TestFragmentBuffer_RetransmitDetection | 5 | `handshake/reassembly_test.exs` | green |  |
| PI-95 | internal/flight/handshake_cache_test.go: TestClientHelloRetransmit | 5 | `scenarios/retransmit_test.exs` | green |  |
| PI-96 | internal/flight/handshake_cache_test.go: TestHandshakeCacheSessionHash | 3 | `crypto/prf_test.exs` | green | Session hash for extended master secret. The hash itself; which messages go in is the transcript's job (phase 4) |
| PI-97 | internal/flight/handshake_cache_test.go: TestHandshakeCachePullRejectsUnexpectedMessageAtRequiredSequence | 4 | `handshake/server_test.exs` | green |  |
| PI-98 | internal/flight/handshake_cache_test.go: TestHandshakeCachePullRejectsSequenceOverflow | 5 | `handshake/reassembly_test.exs` | green |  |
| PI-99 | internal/flight/handshake_cache_test.go: TestHandshakeCachePullValidatesMetadataAndHeader | 5 | `handshake/reassembly_test.exs` | skipped | Reassembly builds the whole message itself, so header and stored fields can't disagree |
| PI-100 | internal/flight/flight12/curves_test.go: TestServerSelectsClassicalCurveFromClientGroups | 4 | `handshake/server_test.exs` | green |  |
| PI-101 | internal/flight/flight12/flight4handler_test.go: TestFlight4_Process_CertificateVerify | 7 | `client_auth_test.exs` | green |  |
| PI-102 | internal/handshake/fsm_test.go: TestHandshakeFSMRetransmitTimeout | 5 | `scenarios/retransmit_test.exs` | green |  |
| PI-103 | internal/handshake/fsm_test.go: TestHandshakeFSMWaitCancellationResetsRetransmitInterval | 5 | `scenarios/retransmit_test.exs` | skipped | One waiting flight; nothing to reset |
| PI-104 | internal/negotiation/negotiation_test.go: TestRecordWirePreservesExactClientHello | 4 | `handshake/server_test.exs` | green | The transcript uses the exact ClientHello bytes |
| PI-105 | internal/negotiation/negotiation_test.go: TestRecordWireRejectsWrongHandshakeType | 4 | `handshake/server_test.exs` | green | We send unexpected_message, Pion decode_error |
| PI-106 | handshaker_test.go: TestHandshaker | 4 | `handshake/server_test.exs` | green | Full handshake between two in-memory peers; ours uses the scripted client |
| PI-107 | state_test.go: TestStateRejectsDTLS12EpochOverflow | 6 | `scenarios/records_test.exs` | green | In our terms: epochs other than 0 and 1 are dropped |
| PI-108 | conn_test.go: TestMarshalRecordContentEnforcesPlaintextLimit | 6 | `scenarios/records_test.exs` | green |  |
| PI-109 | conn_test.go: TestSequenceNumberOverflow | 6 | `scenarios/records_test.exs` | green | Our :sequence_exhausted |
| PI-110 | conn_test.go: TestSealRecordContentAcceptsMaximumContent | 6 | `scenarios/records_test.exs` | green |  |
| PI-111 | conn_test.go: TestOpenCiphertextRecordRejectsInvalidRecords | 6 | `scenarios/records_test.exs` | green |  |
| PI-112 | conn_test.go: TestAlertLevelsByVersion | 6 | `alert_test.exs` | green | Only the DTLS 1.2 cases. Fatal closes; close_notify closes at either level; other warnings are ignored |
| PI-113 | conn_test.go: TestReplayMarkerUsesReceivedEpoch | 5 | `replay_window_test.exs` | green |  |
| PI-114 | conn_test.go: TestDiscardMalformedDatagrams | 6 | `scenarios/records_test.exs` | green |  |
| PI-115 | conn_test.go: TestEmptyHandshakeRecordIsIgnored | 5 | `handshake/reassembly_test.exs` | green | Reassembly ignores empty records; the replay window still marks them, which is harmless |
| PI-116 | conn_test.go: TestDTLS12DiscardsACK | 6 | `scenarios/records_test.exs` | green | An ACK record (DTLS 1.3) is dropped |
| PI-117 | conn_test.go: TestReadReturnsDataReceivedBeforeCloseNotify | 6 | `scenarios/records_test.exs` | green |  |
| PI-118 | conn_test.go: TestReadDropsQueuedDataAfterFatalAlert | 6 | `scenarios/records_test.exs` | green | Differs: data that came before a fatal alert is still delivered (no queue); nothing after it is read |
| PI-119 | conn_test.go: TestFragmentBuffer_Retransmission | 5 | `handshake/reassembly_test.exs` | green |  |
| PI-120 | conn_test.go: the other 57 tests |  |  | skipped | DTLS 1.3, Connection ID, early data, key update, or Go net.Conn behaviour (deadlines, non-blocking writes); OTP interop and Heliostat end-to-end tests cover the connection as a whole |
| PI-121 | Other tests in the files above not listed |  |  | skipped | Go API details (MarshalTo byte counts, hooks, String methods) or DTLS 1.3 variants |
| PI-122 | internal/flight/flight12: flight1, flight3, flight5 handler tests |  |  | later | Client role |
| PI-123 | internal/flight/flight12/srtp_test.go, pkg/crypto/fingerprint |  |  | skipped | SRTP and WebRTC fingerprints are never supported |
| PI-124 | internal/flight/flight13, internal/handshake (DTLS 1.3 FSM and transcript), internal/state, internal/ech, internal/rrc, keyschedule, header_13, inner_plaintext, ack, encrypted_extensions, key_update, new_session_ticket, flight_test.go |  |  | skipped | DTLS 1.3 |
| PI-125 | connection_id_test.go, message_new_connection_id, message_request_connection_id, return_routability_check |  |  | later | Connection ID |
| PI-126 | pkg/crypto/ccm |  |  | later | AES-CCM |
| PI-127 | pkg/protocol/extension/alpn_test.go |  |  | later | ALPN |
| PI-128 | X25519MLKEM768 tests (prf, elliptic, curves) |  |  | skipped | Post-quantum hybrid groups are not planned |
| PI-129 | bench_test.go, fuzz_test.go (connection fuzzing), errors_*, options_test.go, receive_buffer_size_test.go, sync_test.go, certificate_test.go: TestGetCertificate |  |  | skipped | Go benchmarks and API; our datagram fuzzing is HE rows |
| PI-130 | certificate_test.go: TestClientCertificateSignatureSchemes | 7 | `client_auth_test.exs` | green | From the server's side: ECDSA and RSA client certificates, PKCS#1 and PSS |

## PT: Pion transport (replay detector)

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| PT-01 | replaydetector/replaydetector_test.go: TestReplayDetector | 5 | `replay_window_test.exs` | green |  |
| PT-02 | replaydetector/replaydetector_test.go: TestCheckSeqDoesNotCommit | 5 | `replay_window_test.exs` | green | Check before decrypting, mark seen only after the record authenticates |
| PT-03 | replaydetector/replaydetector_test.go: TestReplayDetectorWrapped |  |  | skipped | Sequence numbers never wrap in DTLS 1.2; we stop at 2^48 |
| PT-04 | replaydetector: TestRejectedTokenIsInert, TestCheckAccepterNoAllocation, TestFixedBigIntShiftAcrossWindow |  |  | skipped | Go API and allocation details |

## OS: OpenSSL

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| OS-01 | dtlsv1listentest.c: clienthello_nocookie | 4 | `cookie_test.exs` | green | Expected {:reply, hvr} |
| OS-02 | dtlsv1listentest.c: clienthello_nocookie_frag | 4 | `cookie_test.exs` | green | Expected {:reply, hvr} |
| OS-03 | dtlsv1listentest.c: clienthello_nocookie_short | 4 | `cookie_test.exs` | green | Expected :drop |
| OS-04 | dtlsv1listentest.c: clienthello_2ndfrag | 4 | `cookie_test.exs` | green | Expected :drop |
| OS-05 | dtlsv1listentest.c: clienthello_cookie | 4 | `cookie_test.exs` | green | Expected :new |
| OS-06 | dtlsv1listentest.c: clienthello_cookie_frag | 4 | `cookie_test.exs` | green | Expected :new |
| OS-07 | dtlsv1listentest.c: clienthello_badcookie | 4 | `cookie_test.exs` | green | Expected {:reply, hvr} |
| OS-08 | dtlsv1listentest.c: clienthello_cookie_short | 4 | `cookie_test.exs` | green | Expected :drop |
| OS-09 | dtlsv1listentest.c: record_short | 4 | `cookie_test.exs` | green | Expected :drop |
| OS-10 | dtlsv1listentest.c: the HelloVerifyRequest bytes | 4 | `cookie_test.exs` | green | Record and message headers, version 0xFEFF, cookie echoed |
| OS-11 | dtlsv1listentest.c: clienthello13_* packets |  |  | skipped | DTLS 1.3 |
| OS-12 | dtlstest.c: test_cookie | 4 | `interop/otp_client_test.exs` | green | Cookie exchange with a real client |
| OS-13 | dtlstest.c: test_cookie_exchange (case 0) | 4 | `interop/otp_client_test.exs` | green |  |
| OS-14 | dtlstest.c: test_cookie_exchange (cases 1-4) |  |  | skipped | DTLS 1.3 HelloRetryRequest cookies |
| OS-15 | dtlstest.c: test_listen | 4 | `interop/otp_client_test.exs` | green |  |
| OS-16 | dtlstest.c: test_just_finished | 4 | `handshake/server_test.exs` | green | Finished as the first message: unexpected_message |
| OS-17 | dtlstest.c: test_dtls_unprocessed | 5 | `scenarios/reorder_test.exs` | green | Records from a future epoch before the keys exist |
| OS-18 | dtlstest.c: test_dtls_drop_records_dtls1 | 5 | `scenarios/lossy_network_test.exs` | green | Drop each handshake record in turn |
| OS-19 | dtlstest.c: test_dtls_duplicate_records | 6 | `scenarios/records_test.exs` | green |  |
| OS-20 | dtlstest.c: test_swap_records_dtls1 (case 0) | 5 | `scenarios/reorder_test.exs` | green | Server receives a next-epoch record early |
| OS-21 | dtlstest.c: test_swap_records_dtls1 (cases 1-3) |  |  | later | Client role |
| OS-22 | dtlstest.c: test_duplicate_app_data_dtls1 | 6 | `scenarios/records_test.exs` | green |  |
| OS-23 | dtlstest.c: test_seq_num_wrap | 6 | `replay_window_test.exs` | green | Only the cases that apply to 48-bit DTLS 1.2 sequence numbers |
| OS-24 | dtlstest.c: test_dtls_server_retransmit | 5 | `scenarios/retransmit_test.exs` | green | Server driven only by timeouts, 256-byte MTU |
| OS-25 | dtlstest.c: test_dtls_client_retransmit, test_dtls_connect_state_after_client_hello |  |  | later | Client role |
| OS-26 | dtlstest.c: test_cookie_ctx_switch, test_dtls_fragment_write_retry |  |  | skipped | OpenSSL API (SSL_CTX switching, BIO write retries) |
| OS-27 | dtlstest.c: all *_dtls13 tests |  |  | skipped | DTLS 1.3 |
| OS-28 | dtls_mtu_test.c: run_mtu_tests | 5 | `flight_test.exs` | green | Every datagram fits the configured size, for each AEAD suite |
| OS-29 | dtls_mtu_test.c: test_server_mtu_larger_than_max_fragment_length |  |  | skipped | max_fragment_length extension is not planned |
| OS-30 | recordlentest.c: test_dtls12_short_aead_record | 6 | `scenarios/records_test.exs` | green | A record too short to hold the AEAD tag is dropped |

## BG: BoringSSL BoGo (`ssl/test/runner`)

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| BG-01 | dtls_tests.go: DTLS-Replay-TLS12 | 5 | `replay_window_test.exs` | green | BoGo's shim is the client here; we run the same traffic against our server |
| BG-02 | dtls_tests.go: DTLS-Replay-LargeGaps-TLS12 | 5 | `replay_window_test.exs` | green |  |
| BG-03 | dtls_tests.go: DTLS-Replay-NonMonotonic-TLS12 | 5 | `replay_window_test.exs` | green | Groups of 64, not 256: our window is 64 records, BoringSSL's 256 |
| BG-04 | dtls_tests.go: DTLS-Retransmit-Server-Basic-TLS12 (and -Short) | 5 | `scenarios/retransmit_test.exs` | green | -Short: initial timeout 250 ms |
| BG-05 | dtls_tests.go: DTLS-Retransmit-PartialProgress-Server-TLS12 (and -Short) | 5 | `scenarios/retransmit_test.exs` | skipped | DTLS 1.3 only (implicit ACK) |
| BG-06 | dtls_tests.go: DTLS-Retransmit-PartialProgress-TLS12 (and -Short) | 5 | `scenarios/retransmit_test.exs` | green | Run with our server |
| BG-07 | dtls_tests.go: DTLS-Retransmit-Timeout-TLS12 (and -Short) | 5 | `scenarios/retransmit_test.exs` | green | Give up after the last timeout: here Heliostat's handshake_timeout. We never give up by ourselves; Heliostat's handshake timeout ends the session |
| BG-08 | dtls_tests.go: DTLS-Retransmit-Fudge-TLS12 (and -Short) | 5 | `scenarios/retransmit_test.exs` | skipped | No clock in HeDTLS: Heliostat's timer decides when handle_timeout/1 runs |
| BG-09 | dtls_tests.go: DTLS-Retransmit-HandleTimeoutInSteps-TLS12 (and -Short) | 5 | `scenarios/retransmit_test.exs` | skipped | No clock in HeDTLS, as BG-08 |
| BG-10 | dtls_tests.go: DTLS-Retransmit-ChangeMTU-TLS12 (and -Short) | 5 | `scenarios/retransmit_test.exs` | later | MTU change between retransmissions. Needs a way to change max_datagram_size on a live conn |
| BG-11 | dtls_tests.go: DTLS-RetransmitFinished-Fragmented | 5 | `scenarios/retransmit_test.exs` | green | Server, DTLS 1.2, every handshake record 2 bytes long. The real BoGo run can't pass it: before the cookie, the ClientHello comes over many datagrams, which a stateless check can't join (listed in config.json) |
| BG-12 | dtls_tests.go: ReorderHandshakeFragments-Small-DTLS-TLS12 | 5 | `scenarios/reorder_test.exs` | green |  |
| BG-13 | dtls_tests.go: ReorderHandshakeFragments-Large-DTLS-TLS12 | 5 | `scenarios/reorder_test.exs` | green |  |
| BG-14 | dtls_tests.go: MixCompleteMessageWithFragments-DTLS-TLS12 | 5 | `scenarios/reorder_test.exs` | green |  |
| BG-15 | dtls_tests.go: DTLS-FragmentWindow-UpperLimit-Discard-Server-TLS12 | 5 | `handshake/reassembly_test.exs` | green | Fragments too far ahead are discarded. The connection only; through the cookie exchange see BG-35 |
| BG-16 | change_cipher_spec_tests.go: KeyChangeWithBufferedMessages-DTLS | 4 | `handshake/server_test.exs` | green | Server. Fails at the early ChangeCipherSpec for now; recheck the buffered-message rule in phase 5. Rechecked in phase 5: an early ChangeCipherSpec is now kept, and the plaintext Finished fails it |
| BG-17 | change_cipher_spec_tests.go: StrayChangeCipherSpec | 6 | `handshake/server_test.exs` | green | Run with our server |
| BG-18 | change_cipher_spec_tests.go: BadChangeCipherSpec-DTLS-1 | 2 | `record_test.exs` | green |  |
| BG-19 | change_cipher_spec_tests.go: BadChangeCipherSpec-DTLS-2 | 2 | `record_test.exs` | green |  |
| BG-20 | version_tests.go: NoSupportedVersions-DTLS | 4 | `handshake/server_test.exs` | green |  |
| BG-21 | version_tests.go: MinorVersionTolerance-DTLS | 4 | `handshake/server_test.exs` | green |  |
| BG-22 | version_tests.go: MajorVersionTolerance-DTLS | 4 | `handshake/server_test.exs` | green |  |
| BG-23 | version_tests.go: VersionTooLow-DTLS | 4 | `handshake/server_test.exs` | green | DTLS 1.0 clients are refused |
| BG-24 | renegotiation_tests.go: Renegotiate-DTLS-Server-Forbidden | 6 | `handshake/server_test.exs` | green | A ClientHello after the handshake is refused. Differs: a no_renegotiation warning, connection kept; BoringSSL's DTLS server fails with unexpected_message |
| BG-25 | basic_tests.go: LargeMessage-DTLS | 5 | `handshake/reassembly_test.exs` | green |  |
| BG-26 | basic_tests.go: LargeMessage-Reject-DTLS | 5 | `handshake/reassembly_test.exs` | green | Handshake messages above our limit are refused. Too-large messages are dropped, not fatal as in BoringSSL |
| BG-27 | dtls_tests.go: DTLS-Retransmit-Client-*, DTLS-Retransmit-PartialProgress-Client*, DTLS-StrayRetransmitFinished-ClientFull, DTLS-FragmentWindow-UpperLimit-Discard-Client-* |  |  | later | Client role |
| BG-28 | dtls_tests.go: DTLS-Retransmit-PartialProgress-Server-SetTimeout |  |  | skipped | Changing the timeout mid-handshake; HeDTLS has no such call |
| BG-29 | dtls_tests.go: DTLS-StrayRetransmitFinished-ServerResume |  |  | later | Session resumption |
| BG-30 | dtls_tests.go: the ACK retransmit tests (lines 638-1502), DTLS-PlaintextAfterHandshake-* |  |  | skipped | DTLS 1.3 |
| BG-31 | renegotiation_tests.go: Renegotiate-DTLS-Client-Forbidden |  |  | later | Client role |
| BG-32 | key_update_tests.go, tls13_tests.go, basic_tests.go DTLS13*, state_machine_tests.go DTLS13-EarlyData |  |  | skipped | DTLS 1.3 |
| BG-33 | state_machine_tests.go, per_message_tests.go, cipher_suite_tests.go, extension_tests.go: their DTLS 1.2 server variants | 8 | `conformance_test.exs` | green | Generated by loops, so listed when ported, or run through the BoGo shim if we build it. Needs the BoGo shim: phase 8b decides. Decided 2026-12-12: build the shim; Diego runs BoGo by hand: agent/blockers.md B2. Shim built: test/support/bogo/, test/external/bogo/. First run 2026-12-15: 58 passed, 94 failed, 1,919 skipped; 82 listed in config.json with reasons, 12 fixed (BG-34, BG-35). Rerun after the fixes: 70 passed, 0 failed (results in test/external/bogo/results/). Done 2026-12-15: 70 passed, 0 failed; the 1,919 skipped are client tests or need features HeDTLS doesn't have (resumption 346, several certificates, OCSP, ECH, PSK, ALPN, exporters). See test/external/bogo/results/README.md |
| BG-34 | state_machine_tests.go: the -PackHandshake server variants (the ClientHello in 2-byte pieces, all in one datagram) | 8 | `cookie_test.exs`, `handshake/server_test.exs` | green | check_hello reads every ClientHello piece in the datagram, up to the cookie, still without state. Found by the BoGo run |
| BG-35 | dtls_tests.go: DTLS-FragmentWindow-UpperLimit-Discard-Server-TLS12, before the cookie | 8 | `cookie_test.exs` | green | check_hello ignores ClientHellos above message_seq 2, as OpenSSL's DTLSv1_listen. Found by the BoGo run |

## MB: Mbed TLS `tests/ssl-opt.sh` (proxy tests)

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| MB-01 | Connection ID, 3D: Cli+Srv enabled, Cli+Srv CID nonempty (drop=5 delay=5 duplicate=5 bad_cid=1) |  |  | later | Connection ID |
| MB-02 | Connection ID, MTU: Cli+Srv enabled, Cli+Srv CID nonempty (mtu=800) |  |  | later | Connection ID |
| MB-03 | Connection ID, 3D+MTU: Cli+Srv enabled, Cli+Srv CID nonempty (mtu=800 drop=5 delay=5 duplicate=5 bad_cid=1) |  |  | later | Connection ID |
| MB-04 | Connection ID, 3D+MTU: Cli+Srv enabled, renegotiate with different CID (mtu=800 drop=5 delay=5 duplicate=5 bad_cid=1) |  |  | later | Connection ID |
| MB-05 | Connection ID, 3D+MTU: Cli+Srv enabled, renegotiate without CID (drop=5 delay=5 duplicate=5 bad_cid=1) |  |  | later | Connection ID |
| MB-06 | Connection ID, 3D+MTU: Cli+Srv enabled, CID on renegotiation (mtu=800 drop=5 delay=5 duplicate=5 bad_cid=1) |  |  | later | Connection ID |
| MB-07 | Connection ID, 3D: Cli+Srv enabled, Cli disables on renegotiation (drop=5 delay=5 duplicate=5 bad_cid=1) |  |  | later | Connection ID |
| MB-08 | Connection ID, 3D: Cli+Srv enabled, Srv disables on renegotiation (drop=5 delay=5 duplicate=5 bad_cid=1) |  |  | later | Connection ID |
| MB-09 | Event-driven I/O, DTLS: session-id resume, UDP packing (pack=50) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-10 | DTLS client reconnect from same port: attacker-injected (inject_clihlo=1) | 4 | `handshake/server_test.exs` | green | An injected ClientHello must not break the existing session |
| MB-11 | DTLS fragmenting: client-initiated, server only (max_frag_len), proxy MTU (mtu=1110) |  |  | skipped | max_fragment_length extension is not planned |
| MB-12 | DTLS fragmenting: client-initiated, both (max_frag_len), proxy MTU (mtu=1110) |  |  | skipped | max_fragment_length extension is not planned |
| MB-13 | DTLS fragmenting: both (MTU=1038) (mtu=1038) | 5 | `flight_test.exs` | green |  |
| MB-14 | DTLS fragmenting: both (MTU=509) (mtu=509) | 5 | `flight_test.exs` | green |  |
| MB-15 | DTLS fragmenting: both (MTU=128) (mtu=128) | 5 | `flight_test.exs` | green |  |
| MB-16 | DTLS fragmenting: both (MTU=107) (mtu=107) | 5 | `flight_test.exs` | green |  |
| MB-17 | DTLS fragmenting: both (MTU=133) (mtu=133) | 5 | `flight_test.exs` | green |  |
| MB-18 | DTLS fragmenting: proxy MTU: auto-reduction (not valgrind) (mtu=508) |  |  | later | Path MTU reduction after loss (v1 uses a fixed max_datagram_size) |
| MB-19 | DTLS fragmenting: proxy MTU: auto-reduction (with valgrind) (mtu=508) |  |  | later | Path MTU reduction after loss (v1 uses a fixed max_datagram_size) |
| MB-20 | DTLS fragmenting: proxy MTU, simple handshake (MTU=1024) (mtu=1024) | 5 | `flight_test.exs` | green |  |
| MB-21 | DTLS fragmenting: proxy MTU, simple handshake (MTU=512) (mtu=512) | 5 | `flight_test.exs` | green |  |
| MB-22 | DTLS fragmenting: proxy MTU, simple handshake, nbio (MTU=1024) (mtu=1024) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-23 | DTLS fragmenting: proxy MTU, simple handshake, nbio (MTU=512) (mtu=512) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-24 | DTLS fragmenting: proxy MTU, resumed handshake (mtu=1450) |  |  | later | Session resumption |
| MB-25 | DTLS fragmenting: proxy MTU, ChachaPoly renego (mtu=512) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-26 | DTLS fragmenting: proxy MTU, AES-GCM renego (mtu=512) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-27 | DTLS fragmenting: proxy MTU, AES-CCM renego (mtu=1024) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-28 | DTLS fragmenting: proxy MTU, AES-CBC EtM renego (mtu=1024) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-29 | DTLS fragmenting: proxy MTU, AES-CBC non-EtM renego (mtu=1024) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-30 | DTLS fragmenting: proxy MTU + 3d (mtu=512 drop=8 delay=8 duplicate=8) | 5 | `flight_test.exs` | green |  |
| MB-31 | DTLS fragmenting: proxy MTU + 3d, nbio (mtu=512 drop=8 delay=8 duplicate=8) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-32 | DTLS fragmenting: 3d, MTU=434, gnutls server, DTLS 1.2 (drop=8 delay=8 duplicate=8) |  |  | later | Client role (this case tests the client) |
| MB-33 | DTLS fragmenting: 3d, MTU=103, gnutls server, DTLS 1.2 (drop=8 delay=8 duplicate=8) |  |  | later | Client role (this case tests the client) |
| MB-34 | DTLS fragmenting: 3d, MTU=614, gnutls client, DTLS 1.2 (drop=8 delay=8 duplicate=8) | 8 | `interop/gnutls_client_test.exs` | green | Interop through LossyPipe, only if gnutls-cli is installed (:interop). Passes with gnutls-cli 3.8.3, 5 seeds |
| MB-35 | DTLS fragmenting: 3d, MTU=116, gnutls client, DTLS 1.2 (drop=8 delay=8 duplicate=8) | 8 | `interop/gnutls_client_test.exs` | green | Interop through LossyPipe, only if gnutls-cli is installed (:interop). Passes with gnutls-cli 3.8.3, 5 seeds |
| MB-36 | DTLS fragmenting: 3d, MTU=541, openssl server, DTLS 1.2 (drop=8 delay=8 duplicate=8) |  |  | later | Client role (this case tests the client) |
| MB-37 | DTLS fragmenting: 3d, MTU=108, openssl server, DTLS 1.2 (drop=8 delay=8 duplicate=8) |  |  | later | Client role (this case tests the client) |
| MB-38 | DTLS fragmenting: 3d, MTU=512, openssl client, DTLS 1.2 (drop=8 delay=8 duplicate=8) | 8 | `interop/openssl_client_test.exs` | green | Interop through LossyPipe (:interop) |
| MB-39 | DTLS proxy: reference (no faults) | 5 | `scenarios/lossy_network_test.exs` | green |  |
| MB-40 | DTLS proxy: duplicate every packet (duplicate=1) | 6 | `scenarios/records_test.exs` | green |  |
| MB-41 | DTLS proxy: duplicate every packet, server anti-replay off (duplicate=1) |  |  | skipped | Replay protection cannot be turned off |
| MB-42 | DTLS proxy: multiple records in same datagram (pack=50) | 6 | `scenarios/records_test.exs` | green |  |
| MB-43 | DTLS proxy: multiple records in same datagram, duplicate every packet (pack=50 duplicate=1) | 6 | `scenarios/records_test.exs` | green |  |
| MB-44 | DTLS proxy: inject invalid AD record, default badmac_limit (bad_ad=1) | 6 | `scenarios/records_test.exs` | green | No bad-MAC counter (phase 1 decision) |
| MB-45 | DTLS proxy: inject invalid AD record, badmac_limit 1 (bad_ad=1) |  |  | skipped | No bad-MAC limit option: bad records are always dropped |
| MB-46 | DTLS proxy: inject invalid AD record, badmac_limit 2 (bad_ad=1) |  |  | skipped | No bad-MAC limit option: bad records are always dropped |
| MB-47 | DTLS proxy: inject invalid AD record, badmac_limit 2, exchanges 2 (bad_ad=1) |  |  | skipped | No bad-MAC limit option: bad records are always dropped |
| MB-48 | DTLS proxy: client: get invalid AD record then reject renego (bad_ad_srv_once=1) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-49 | DTLS proxy: server: get invalid AD record then reject renego (bad_ad_cli_once=1) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-50 | DTLS proxy: client: get invalid AD record then accept renego (bad_ad_srv_once=1) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-51 | DTLS proxy: server: get invalid AD record then accept renego (bad_ad_cli_once=1) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-52 | DTLS proxy: client: get invalid AD record then reject early renego (bad_ad_srv_once=1 delay_encrypted_hs_srv=3) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-53 | DTLS proxy: client: get invalid AD record then accept early renego (bad_ad_srv_once=1 delay_encrypted_hs_srv=3) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-54 | DTLS proxy: delay ChangeCipherSpec (delay_ccs=1) | 5 | `scenarios/reorder_test.exs` | green |  |
| MB-55 | DTLS reordering: Buffer out-of-order handshake message on client (delay_srv=ServerHello) |  |  | later | Client role (this case tests the client) |
| MB-56 | DTLS reordering: Buffer out-of-order handshake message fragment on client (delay_srv=ServerHello) |  |  | later | Client role (this case tests the client) |
| MB-57 | DTLS reordering: Buffer out-of-order hs msg before reassembling next (delay_srv=Certificate delay_srv=Certificate) |  |  | later | Client role (this case tests the client) |
| MB-58 | DTLS reordering: Buffer out-of-order hs msg before reassembling next, free buffered msg (delay_srv=Certificate delay_srv=Certificate) |  |  | later | Client role (this case tests the client) |
| MB-59 | DTLS reordering: Buffer out-of-order handshake message on server (delay_cli=Certificate) | 7 | `scenarios/reorder_test.exs` | green | Delays the client Certificate: phase 7. Back in phase 7: the client's Certificate arriving last |
| MB-60 | DTLS reordering: Buffer out-of-order CCS message on client (delay_srv=NewSessionTicket) |  |  | later | Client role (this case tests the client) |
| MB-61 | DTLS reordering: Buffer out-of-order CCS message on server (delay_cli=ClientKeyExchange) | 5 | `scenarios/reorder_test.exs` | green |  |
| MB-62 | DTLS reordering: Buffer encrypted Finished message (delay_ccs=1) | 5 | `scenarios/reorder_test.exs` | green |  |
| MB-63 | DTLS reordering: Buffer encrypted Finished message, drop for fragmented NewSessionTicket (delay_srv=NewSessionTicket delay_srv=NewSessionTicket delay_ccs=1) |  |  | later | Session resumption |
| MB-64 | DTLS proxy: 3d, FS, client auth (drop=5 delay=5 duplicate=5) | 7 | `scenarios/lossy_network_test.exs` | green |  |
| MB-65 | DTLS proxy: 3d, FS, ticket (drop=5 delay=5 duplicate=5) |  |  | later | Session resumption |
| MB-66 | DTLS proxy: 3d, max handshake (FS, ticket + client auth) (drop=5 delay=5 duplicate=5) |  |  | later | Session resumption |
| MB-67 | DTLS proxy: 3d, max handshake, nbio (drop=5 delay=5 duplicate=5) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-68 | DTLS proxy: 3d, min handshake, resumption (drop=5 delay=5 duplicate=5) |  |  | later | Session resumption |
| MB-69 | DTLS proxy: 3d, min handshake, resumption, nbio (drop=5 delay=5 duplicate=5) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-70 | DTLS proxy: 3d, min handshake, client-initiated renego (drop=5 delay=5 duplicate=5) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-71 | DTLS proxy: 3d, min handshake, client-initiated renego, nbio (drop=5 delay=5 duplicate=5) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-72 | DTLS proxy: 3d, min handshake, server-initiated renego (drop=5 delay=5 duplicate=5) |  |  | skipped | Renegotiation is never supported (refusal is a BoGo row) |
| MB-73 | DTLS proxy: 3d, min handshake, server-initiated renego, nbio (drop=5 delay=5 duplicate=5) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-74 | DTLS proxy: 3d, openssl server (drop=5 delay=5 duplicate=5 protect_hvr=1) |  |  | later | Client role (this case tests the client) |
| MB-75 | DTLS proxy: 3d, openssl server, fragmentation (drop=5 delay=5 duplicate=5 protect_hvr=1) |  |  | later | Client role (this case tests the client) |
| MB-76 | DTLS proxy: 3d, openssl server, fragmentation, nbio (drop=5 delay=5 duplicate=5 protect_hvr=1) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-77 | DTLS proxy: 3d, openssl client (drop=5 delay=5 duplicate=5) | 8 | `interop/openssl_client_test.exs` | green | Interop through LossyPipe (:interop) |
| MB-78 | DTLS proxy: 3d, openssl client, fragmentation (drop=5 delay=5 duplicate=5) | 8 | `interop/openssl_client_test.exs` | green | Interop through LossyPipe (:interop). Fragmentation here: 256-byte datagrams |
| MB-79 | DTLS proxy: 3d, openssl client, fragmentation, nbio (drop=5 delay=5 duplicate=5) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-80 | DTLS proxy: 3d, gnutls server (drop=5 delay=5 duplicate=5) |  |  | later | Client role (this case tests the client) |
| MB-81 | DTLS proxy: 3d, gnutls server, fragmentation (drop=5 delay=5 duplicate=5) |  |  | later | Client role (this case tests the client) |
| MB-82 | DTLS proxy: 3d, gnutls server, fragmentation, nbio (drop=5 delay=5 duplicate=5) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-83 | DTLS proxy: 3d, gnutls client (drop=5 delay=5 duplicate=5) | 8 | `interop/gnutls_client_test.exs` | green | Interop through LossyPipe, only if gnutls-cli is installed (:interop). Passes with gnutls-cli 3.8.3, 5 seeds |
| MB-84 | DTLS proxy: 3d, gnutls client, fragmentation (drop=5 delay=5 duplicate=5) | 8 | `interop/gnutls_client_test.exs` | green | Interop through LossyPipe, only if gnutls-cli is installed (:interop). Passes with gnutls-cli 3.8.3, 5 seeds |
| MB-85 | DTLS proxy: 3d, gnutls client, fragmentation, nbio=2 (drop=5 delay=5 duplicate=5) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, the base case covers it |
| MB-86 | The other 814 ssl-opt.sh tests |  |  | skipped | No unreliable-network proxy; TLS, or options HeDTLS does not have. Interop and option coverage comes from the other sources. MB-87 to MB-91 were taken out of this group on 2026-12-14 |
| MB-87 | DTLS client reconnect from same port: reference (@ 597f393) | 8 | `handshake/server_test.exs` | green | A normal handshake and a resent ClientHello are not a restart |
| MB-88 | DTLS client reconnect from same port: reconnect (reconnect_hard=1, @ 597f393) | 8 | `handshake/server_test.exs`, `interop/otp_client_test.exs` | green | RFC 6347 4.2.8: a new ClientHello with a valid cookie ends the old connection with `{:closed, :peer_restarted}`; found by DTLS-Fuzzer's port reuse (blockers.md B1) |
| MB-89 | DTLS client reconnect from same port: reconnect, nbio, no valgrind (@ 597f393) |  |  | skipped | mbed TLS non-blocking socket mode; HeDTLS has no sockets, MB-88 covers it |
| MB-90 | DTLS client reconnect from same port: reconnect, nbio, valgrind (@ 597f393) |  |  | skipped | mbed TLS non-blocking socket mode under valgrind; MB-88 covers it |
| MB-91 | DTLS client reconnect from same port: no cookies (@ 597f393) |  |  | skipped | HeDTLS always checks cookies: without one, a restart can't be told from a spoofed ClientHello |

## WS: wolfSSL `scripts/dtls.test`

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| WS-01 | scripts/dtls.test: drop the Nth packet, for every packet of the handshake | 5 | `scenarios/lossy_network_test.exs` | green | Idea only, no code copied (GPL) |

## DF: DTLS-Fuzzer

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| DF-01 | examples/tests/servers/ecdhe: happy path | 4 | `handshake/server_test.exs` | green |  |
| DF-02 | examples/tests/servers/ecdhe_cert: with a client certificate, then an empty one | 7 | `client_auth_test.exs` | green |  |
| DF-03 | Client authentication bypass (JSSE, USENIX 2020): Certificate sent, CertificateVerify skipped | 7 | `client_auth_test.exs` | green | Must fail with a fatal alert |
| DF-04 | Application data before the handshake ends is ignored (self-loops in all_cert_req.dot) | 4 | `handshake/server_test.exs` | green |  |
| DF-05 | examples/specifications/servers/all_cert_req.dot: every ECDHE state, every input | 8 | `conformance_test.exs` | green | The ECDHE paths of the expected state machine; anything not in it must fail. 105 cells: 6 states x 15 inputs, plus a connection's first input |
| DF-06 | Learn our state machine with DTLS-Fuzzer and compare it with the specification | 8 | `external/dtls_fuzzer/` | green | Learned on the Mac 2026-12-14/15: 10 states, 22,638 tests, 12.5 h, learning finished. check_model.exs: no bypass. Same model as an independent run in Claude's workspace. Results in test/external/dtls_fuzzer/results/. Found MB-88 (reused ports) and HE-22 (TLS-Attacker short RSA signatures) |
| DF-07 | PSK, RSA, DHE and DTLS 1.3 alphabets, tests and specifications; client examples |  |  | skipped | Not in version 1 (PSK is later) |

## OT: OTP `:ssl` DTLS client (live)

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| OT-01 | Handshake with each cipher suite and curve | 4 | `interop/otp_client_test.exs` | green | :interop |
| OT-02 | Application data both ways, up to 2^14 bytes | 6 | `interop/otp_client_test.exs` | green | :interop |
| OT-03 | close_notify from either side | 6 | `interop/otp_client_test.exs` | green | :interop |
| OT-04 | Client certificate: none, valid, invalid, with verify :optional and :required | 7 | `interop/otp_client_test.exs` | green | :interop |
| OT-05 | Handshake through LossyPipe, many seeds | 5 | `interop/otp_client_test.exs` | green | :interop. Drop 1 in 10: OTP's timer doubles to 60 s, so heavier loss can take minutes |
| OT-06 | OpenSSL s_client handshake and data | 8 | `interop/openssl_client_test.exs` | green | :interop, only if openssl is installed |
| OT-07 | Server and client certificates on P-384 and P-521, with OTP's client | 8 | `interop/otp_client_test.exs` | green | Coverage showed no test reached those curves (Server.curve/1, Signature.ec_type/1). Both handshake and swap data |

## CV: Known CVEs in other DTLS stacks

DTLS bugs found and fixed in other stacks, rebuilt as attacks on HeDTLS. Facts
from NVD and the vendors' advisories, checked 2026-12-16.

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| CV-01 | CVE-2009-1377, OpenSSL: records of a future epoch queued without limit (memory) | 8 | `cve_test.exs` | green | At most 8 epoch 1 records wait; other epochs are dropped. Handshake completes after 150 such records |
| CV-02 | CVE-2009-1378, OpenSSL: fragments with message_seq far ahead kept and never freed | 8 | `cve_test.exs` | green | More than 6 ahead are dropped: 294 such fragments keep nothing |
| CV-03 | CVE-2009-1386, OpenSSL: ChangeCipherSpec before ClientHello crashed the server | 8 | `cve_test.exs` | green | Not a ClientHello to the cookie check; a conn given one first survives |
| CV-04 | CVE-2009-1387, OpenSSL: out-of-sequence handshake messages crashed the server | 8 | `cve_test.exs` | green | The client's flight in reverse order, in one datagram or one per datagram, completes |
| CV-05 | CVE-2014-0195, OpenSSL: a later fragment declaring a longer message overflowed the buffer | 8 | `cve_test.exs` | green | Fragments that disagree on the length or reach past it are refused; the conn drops the record (RFC 6347 4.1.2.7) and the handshake completes |
| CV-06 | CVE-2014-3506 and CVE-2016-6308, OpenSSL: memory allocated by a fragment's declared length | 8 | `cve_test.exs` | green | Messages above 100 KB refused before anything is kept; nothing is allocated by declared length |
| CV-07 | CVE-2014-3507, OpenSSL: zero-length fragments leaked memory | 8 | `cve_test.exs` | green | They add no pieces |
| CV-08 | CVE-2014-8176, OpenSSL: application data between ChangeCipherSpec and Finished caused an invalid free | 8 | `cve_test.exs` | green | Handshake completes; no data comes out before :established |
| CV-09 | CVE-2016-2179, OpenSSL: out-of-order messages buffered during the handshake never freed | 8 | `cve_test.exs` | green | Found the same in HeDTLS (bounded: 6 messages of up to 100 KB, kept for the conn's life). Fixed: Reassembly.clear/1 when the handshake completes |
| CV-10 | CVE-2016-2181, OpenSSL: a future-epoch record with a huge sequence number moved the replay window before its MAC was checked | 8 | `cve_test.exs` | green | A record failing its MAC moves nothing, during or after the handshake |
| CV-11 | CVE-2020-24585, wolfSSL: plaintext application data in epoch 0 handed to the application | 8 | `cve_test.exs` | green | Never, during or after the handshake |
| CV-12 | CVE-2020-12457, wolfSSL (TLS 1.3): ChangeCipherSpecs in a row kept the server in a loop | 8 | `cve_test.exs` | green | 500 in one datagram take bounded time (under 1 s) |
| CV-13 | CVE-2022-35409, Mbed TLS: with client port reuse, a broken ClientHello was read past its end | 8 | `cve_test.exs` | green | Property: truncated and corrupted ClientHellos, to the cookie check and to a conn from the same address, never crash (300 runs) |
| CV-14 | CVE-2013-0169 (Lucky Thirteen) and CVE-2012-2333, OpenSSL: CBC padding and record length attacks | 8 |  | skipped | HeDTLS has no CBC suites (AEAD only), so these can't apply |

## HE: HeDTLS's own decisions

| ID | Case | Phase | Our test | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| HE-01 | Config.new!/1: each option's validation, unknown options raise ArgumentError | 4 | `config_test.exs` | green |  |
| HE-02 | Config.new!/1: cert and key from memory and from files give the same config | 4 | `config_test.exs` | green |  |
| HE-03 | check_hello/3: :not_hello from the first bytes, for any non-ClientHello packet | 4 | `cookie_test.exs` | green |  |
| HE-04 | check_hello/3: cookie from the current and the previous 60-second window accepted, older refused | 4 | `cookie_test.exs` | green |  |
| HE-05 | check_hello/3: cookie bound to IP, port and client random | 4 | `cookie_test.exs` | green |  |
| HE-06 | check_hello/3: generated secret when none is configured | 4 | `cookie_test.exs` | green |  |
| HE-07 | Server picks cipher suite and curve in its own order | 4 | `handshake/server_test.exs` | green |  |
| HE-08 | No shared cipher suite or curve: handshake_failure | 4 | `handshake/server_test.exs` | green |  |
| HE-09 | Extended master secret used when the client offers it | 4 | `handshake/server_test.exs` | green |  |
| HE-10 | Empty renegotiation_info answered; renegotiation refused | 4 | `handshake/server_test.exs` | green |  |
| HE-11 | message_seq after the cookie round-trip | 4 | `handshake/server_test.exs` | green |  |
| HE-12 | send/2: one record per call, :atomics counter shared by copies of the conn | 6 | `he_dtls_test.exs` | green |  |
| HE-13 | send/2: :not_established, :closed, :too_large, :sequence_exhausted | 6 | `he_dtls_test.exs` | green |  |
| HE-14 | send/2 from two processes at once: no sequence number repeats | 6 | `he_dtls_test.exs` | green |  |
| HE-15 | {:closed, reason} is always the last action, after the alert | 6 | `he_dtls_test.exs` | green |  |
| HE-16 | Bad packets return {conn, []} and change nothing | 6 | `scenarios/records_test.exs` | green |  |
| HE-17 | info/1: suite, curve, client certificate | 6 | `he_dtls_test.exs` | green |  |
| HE-18 | Retransmission: 1 s doubling to 60 s, {:timer, ms} and {:timer, :cancel} actions | 5 | `scenarios/retransmit_test.exs` | green |  |
| HE-19 | Every datagram fits max_datagram_size | 5 | `flight_test.exs` | green |  |
| HE-20 | Decode any bytes without crashing: datagram entry point | 4 | `record_test.exs` | green | Property test. Codec half done in phase 2 (record_test.exs); the rest needs handle_datagram/2. handle_datagram/2 half in handshake/server_test.exs |
| HE-21 | Fragment a flight at every byte boundary and reassemble | 5 | `handshake/reassembly_test.exs` | green | Property test |
| HE-22 | An RSA signature one byte short is refused, even if padding it would verify (RFC 8017 8.2.2) | 8 | `crypto/signature_test.exs` | green | Found by DTLS-Fuzzer: TLS-Attacker drops the leading zero of about 1 RSA signature in 256 (blockers.md B1); OpenSSL, BoringSSL and Go refuse these too |
| HE-23 | Our own: what a conn keeps (pieces, early records, the handshake's state) holds no datagram or record beyond its own bytes. A BEAM sub-binary keeps its whole parent alive | 8 | `memory_test.exs` | green | Already safe, by two copies: Record.split builds each record anew, Reassembly's join copies each piece. The tests fail if either goes (checked). Measured with :binary.referenced_byte_size |
| HE-24 | Our own: a forged epoch 0 fragment where the client's Finished goes must not block it. Epoch 0 has no MAC, so anyone who knows the client's address can forge fragments | 8 | `cve_test.exs`, `handshake/reassembly_test.exs` | green | Found writing CV-05. A fragment of epoch 1 or later replaces epoch 0 pieces it disagrees with; the reverse, and two authenticated epochs, stay refused (PI-88) |
| HE-25 | Our own: two epoch 0 fragments of one message that disagree. Neither is authenticated, so keeping the first would let one forged record sent before the real one block it until the handshake times out | 8 | `cve_test.exs`, `handshake/reassembly_test.exs` | green | Diego chose "newest wins" (2026-12-16): the newer fragment replaces the kept epoch 0 pieces, so the client's retransmission beats a forgery. Fragments malformed in themselves are still refused; authenticated epochs that disagree still are too (PI-83 and PI-88 run in epoch 7) |
| HE-26 | Our own: random ("monkey") testing. Random runs of real client datagrams, broken copies, random records and bytes, timeouts, sends, closes and alerts, from a fresh, mid-handshake or established conn. After every call: no exception, only documented actions, {:closed, _} at most once and last, nothing after it, :established at most once, no data before it, datagrams within max_datagram_size, timers in range | 8 | `monkey_test.exs` | green | 3 properties x 150 runs of up to 27 steps. Runs reach every ending (normal, peer close, peer alert, our alert), handshakes and data. Five seeds clean; three injected bugs each caught. Found nothing in HeDTLS |
| HE-27 | Our own: coverage gaps (mix test --cover, 2026-12-16). Tests for each bad Config option and file, Handshake.Server refusing each message before its time, a client Finished of the wrong length (decode_error), and OT-07 | 8 | `config_test.exs`, `handshake/server_test.exs` | green | Coverage 93.7% -> 94.7%; Config 100%. What's left is defensive fallbacks (encode errors for values HeDTLS never produces, path-validation alerts reached only through OTP internals). Dialyzer (OTP's, -Wunmatched_returns -Werror_handling -Wextra_return -Wmissing_return): two warnings, neither a bug, both rewritten; now clean |
| HE-28 | Our own: mutation sweep (agent/scripts/mutate.py, 2026-12-16): one operator changed at a time in 12 modules, the suite run for each. New tests for what survived: a 32-byte session ID in the cookie check, flights at any datagram size (no empty fragments, datagrams full), supported_versions empty or odd, a ClientKeyExchange with no key, the largest record and message, ReplayWindow.new/1's guard, the smallest Config values | 8 | `cookie_test.exs`, `flight_test.exs`, `handshake/server_test.exs`, `record_test.exs`, `replay_window_test.exs`, `handshake/reassembly_test.exs`, `handshake/messages_test.exs`, `config_test.exs` | green | 155 mutants: 123 killed (79%). Of 32 left: 13 equivalent (same behaviour), 14 length limits on encoders of our own messages, 5 hard to reach exactly (a certificate's validity at the exact second; a message length an exact multiple of the fragment size; Reassembly.advance_to at its own seq; Chain's path room, also limited by validate/3 and OTP) |
