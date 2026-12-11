# DTLS-Fuzzer specification and tests

From [assist-project/dtls-fuzzer](https://github.com/assist-project/dtls-fuzzer),
commit `1085a5ac4c0d17ef232b56fe922714b40050eea1`. MIT, see `LICENSE`.

Copied unchanged:

- `all_cert_req.dot` from `examples/specifications/servers/`: the expected
  state machine of a DTLS 1.2 server that requests client certificates. HeDTLS
  uses its ECDHE paths.
- `test_ecdhe` and `test_ecdhe_cert` from `examples/tests/servers/` (renamed
  from `ecdhe` and `ecdhe_cert`): input sequences for a server.
