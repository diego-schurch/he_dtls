defmodule HeDTLS.Test.SupportTest do
  # Checks the test helpers, and that every copied vector file reads as
  # expected, before any HeDTLS test depends on them.
  use ExUnit.Case, async: true

  alias HeDTLS.Test.Vectors

  doctest HeDTLS.Test.Vectors
  doctest HeDTLS.Test.LossyPipe

  @wycheproof ~w(
    aes_gcm_test.json chacha20_poly1305_test.json x25519_test.json
    ecdh_secp256r1_ecpoint_test.json ecdsa_secp256r1_sha256_test.json
    ecdsa_secp384r1_sha384_test.json rsa_signature_2048_sha256_test.json
    rsa_signature_2048_sha384_test.json rsa_pss_2048_sha256_mgf1_32_test.json
    rsa_pss_2048_sha384_mgf1_48_test.json
  )

  describe "Wycheproof vectors" do
    for file <- @wycheproof do
      test "#{file} has every test its header counts" do
        data = Vectors.json!("wycheproof/" <> unquote(file))
        assert length(Vectors.wycheproof!(unquote(file))) == data["numberOfTests"]
      end
    end
  end

  describe "illustrated TLS 1.2 handshake" do
    setup do
      %{vectors: Vectors.json!("illustrated_tls12/handshake.json")}
    end

    test "values have the sizes TLS 1.2 gives them", %{vectors: v} do
      sizes = %{
        "client_random" => 32,
        "server_random" => 32,
        "client_private_key" => 32,
        "server_public_key" => 32,
        "pre_master_secret" => 32,
        "master_secret" => 48,
        "key_block_104" => 104,
        "client_verify_data" => 12,
        "server_verify_data" => 12
      }

      for {key, size} <- sizes do
        assert byte_size(Vectors.hex!(v[key])) == size, key
      end
    end

    test "the client Finished message carries the client verify_data", %{vectors: v} do
      <<20, 12::24, verify_data::binary-size(12)>> = Vectors.hex!(v["client_finished_message"])
      assert verify_data == Vectors.hex!(v["client_verify_data"])
    end
  end

  describe "OpenSSL listener packets" do
    test "nine DTLS 1.2 cases, with their expected outcomes" do
      data = Vectors.json!("openssl/dtlsv1listen.json")

      assert Enum.map(data["cases"], &{&1["name"], &1["expected"]}) == [
               {"clienthello_nocookie", "verify"},
               {"clienthello_nocookie_frag", "verify"},
               {"clienthello_nocookie_short", "drop"},
               {"clienthello_2ndfrag", "drop"},
               {"clienthello_cookie", "good"},
               {"clienthello_cookie_frag", "good"},
               {"clienthello_badcookie", "verify"},
               {"clienthello_cookie_short", "drop"},
               {"record_short", "drop"}
             ]
    end

    test "the record length of the first packet matches its size" do
      [first | _] = Vectors.json!("openssl/dtlsv1listen.json")["cases"]

      <<22, 0xFE, 0xFF, _epoch_seq::binary-size(8), length::16, rest::binary>> =
        Vectors.hex!(first["packet"])

      assert byte_size(rest) == length
    end
  end

  describe "DTLS-Fuzzer specification" do
    test "the ECDHE paths start from wait_ch1 with a HelloVerifyRequest" do
      edges = Vectors.dot_edges!("dtls_fuzzer/all_cert_req.dot")
      assert %{to: "ecdh_send_hvr"} = Enum.find(edges, &(&1.label == "?ECDH_CLIENT_HELLO"))
    end

    test "the client certificate test has two connections" do
      assert [first, second] = Vectors.sequences!("dtls_fuzzer/test_ecdhe_cert")
      assert "CERTIFICATE_VERIFY" in first
      assert "EMPTY_CERTIFICATE" in second
    end
  end
end
