defmodule HeDTLS.Crypto.PRFTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import HeDTLS.Test.Vectors, only: [hex!: 1]

  alias HeDTLS.Crypto.PRF

  doctest HeDTLS.Crypto.PRF

  @vectors HeDTLS.Test.Vectors.json!("illustrated_tls12/handshake.json")

  # From pion/dtls pkg/crypto/prf/prf_test.go @ 105142842912. They are the
  # randoms and master secret of the illustrated TLS 1.2 handshake.
  @pre_master_secret hex!("DF4A291BAA1EB7CFA6934B29B474BAAD2697E29F1F920DCC77C8A0A088447624")
  @client_random hex!("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
  @server_random hex!("707172737475767778797A7B7C7D7E7F808182838485868788898A8B8C8D8E8F")
  @master_secret hex!(
                   "916ABF9DA55973E13614AE0A3F5D3F37B023BA129AEE02CC9134338127CD7049781C8E19FC1EB2A7387AC06AE237344C"
                 )

  describe "Pion's PRF tests" do
    # PI-57: pion/dtls pkg/crypto/prf/prf_test.go @ 105142842912, TestMasterSecret
    test "TestMasterSecret" do
      assert PRF.master_secret(:sha256, @pre_master_secret, @client_random, @server_random) ==
               @master_secret
    end

    # PI-58: pion/dtls prf_test.go @ 105142842912, TestEncryptionKeys
    # (AES-128-GCM sizes: no MAC key, 16-byte keys, 4-byte implicit IVs)
    test "TestEncryptionKeys" do
      assert PRF.keys(:sha256, @master_secret, @client_random, @server_random, 16, 4) == %{
               client_write_key: hex!("1B7D117C7D5F690BC263CAE8EF60AF0F"),
               server_write_key: hex!("1878ACC22AD8BDD8C601A617126F6354"),
               client_write_iv: hex!("0EB20906"),
               server_write_iv: hex!("F781FAD2")
             }
    end

    # PI-59: pion/dtls prf_test.go @ 105142842912, TestVerifyData. Pion's
    # transcript is byte for byte the illustrated handshake's, so it is read
    # from that vector file instead of being copied again.
    test "TestVerifyData" do
      messages = hex!(@vectors["handshake_messages_before_client_finished"])
      hash = :crypto.hash(:sha256, messages)

      assert PRF.verify_data(:sha256, @master_secret, :client, hash) ==
               hex!("CF919626F1360C536AAAD73A")
    end

    # PI-96: pion/dtls internal/flight/handshake_cache_test.go @ 105142842912,
    # TestHandshakeCacheSessionHash, the hash itself. Which messages go into
    # the hash (stopping at ClientKeyExchange, skipping other epochs) is the
    # transcript's job, tested with the server in phase 4.
    test "TestHandshakeCacheSessionHash" do
      assert PRF.session_hash(:sha256, [<<0>>, <<1>>, <<2>>, <<3>>, <<4>>, <<5>>]) ==
               hex!("17E88DB187AFD62C16E5DEBF3E6527CD006BC012BC90B51A810CD80C2D511F43")

      assert PRF.session_hash(:sha256, [<<0>>, <<1>>, <<2>>, <<3>>, <<4>>, <<5>>, <<6>>]) ==
               hex!("57355AC3303C148F11AEF7CB179456B9232CDE33A818DFDA2C2FCB9325749A6B")
    end
  end

  describe "the illustrated TLS 1.2 handshake" do
    # IT-02: syncsynchalt/illustrated-tls @ 02699ad5cc3f, master secret
    test "master secret" do
      master =
        PRF.master_secret(
          :sha256,
          hex!(@vectors["pre_master_secret"]),
          hex!(@vectors["client_random"]),
          hex!(@vectors["server_random"])
        )

      assert master == hex!(@vectors["master_secret"])
    end

    # IT-03: the 104-byte key block of its AES-128-CBC-SHA suite
    test "key block" do
      block =
        PRF.key_block(
          :sha256,
          hex!(@vectors["master_secret"]),
          hex!(@vectors["client_random"]),
          hex!(@vectors["server_random"]),
          104
        )

      assert block == hex!(@vectors["key_block_104"])
    end

    # IT-04: the client Finished
    test "client verify_data" do
      hash = :crypto.hash(:sha256, hex!(@vectors["handshake_messages_before_client_finished"]))

      assert PRF.verify_data(:sha256, hex!(@vectors["master_secret"]), :client, hash) ==
               hex!(@vectors["client_verify_data"])
    end

    # IT-05: the server Finished, whose transcript includes the client Finished
    test "server verify_data" do
      messages =
        hex!(@vectors["handshake_messages_before_client_finished"]) <>
          hex!(@vectors["client_finished_message"])

      hash = :crypto.hash(:sha256, messages)

      assert PRF.verify_data(:sha256, hex!(@vectors["master_secret"]), :server, hash) ==
               hex!(@vectors["server_verify_data"])
    end
  end

  describe "against OTP's own TLS 1.2 PRF" do
    # OTP's :ssl implements the same PRF (tls_v1:prf/5, an internal function
    # used here only as a second opinion). 4 and 5 are its codes for SHA-256
    # and SHA-384.
    property "P_SHA256 and P_SHA384 give OTP's bytes" do
      check all(
              {hash, code} <- member_of([{:sha256, 4}, {:sha384, 5}]),
              secret <- binary(max_length: 64),
              label <- string(:ascii, max_length: 24),
              seed <- binary(max_length: 80),
              length <- integer(0..200)
            ) do
        assert PRF.prf(hash, secret, label, seed, length) ==
                 IO.iodata_to_binary(:tls_v1.prf(code, secret, label, seed, length))
      end
    end

    property "the extended master secret is the PRF over the session hash" do
      check all(
              hash <- member_of([:sha256, :sha384]),
              pre_master <- binary(length: 32),
              messages <- list_of(binary(max_length: 40), max_length: 6)
            ) do
        session_hash = PRF.session_hash(hash, messages)
        code = if hash == :sha256, do: 4, else: 5

        assert PRF.extended_master_secret(hash, pre_master, session_hash) ==
                 IO.iodata_to_binary(
                   :tls_v1.prf(code, pre_master, "extended master secret", session_hash, 48)
                 )
      end
    end
  end

  test "keys come from the key block in RFC 5246 order" do
    block = PRF.key_block(:sha384, @master_secret, @client_random, @server_random, 2 * 32 + 2 * 4)

    <<client_key::binary-32, server_key::binary-32, client_iv::binary-4, server_iv::binary-4>> =
      block

    assert PRF.keys(:sha384, @master_secret, @client_random, @server_random, 32, 4) == %{
             client_write_key: client_key,
             server_write_key: server_key,
             client_write_iv: client_iv,
             server_write_iv: server_iv
           }
  end
end
