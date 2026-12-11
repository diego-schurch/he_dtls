defmodule HeDTLS.Crypto.KeyExchangeTest do
  use ExUnit.Case, async: true

  import HeDTLS.Test.Vectors, only: [hex!: 1, wycheproof!: 1]

  alias HeDTLS.Crypto.KeyExchange

  doctest HeDTLS.Crypto.KeyExchange

  describe "Wycheproof" do
    # WP-03: C2SP/wycheproof testvectors_v1/x25519_test.json @ c0cfeee06548.
    # "valid" cases must give the shared secret. Of the "acceptable" ones, those
    # with an all-zero shared secret must be refused (RFC 8422, section 5.11);
    # the others (twist points, non-canonical keys) must give the secret.
    test "x25519_test.json" do
      for {_group, test} <- wycheproof!("x25519_test.json") do
        private = hex!(test["private"])
        public = hex!(test["public"])
        result = KeyExchange.shared_secret(:x25519, private, public)

        if "ZeroSharedSecret" in test["flags"] do
          assert {:error, :illegal_parameter} = result, "tcId #{test["tcId"]}"
        else
          assert result == {:ok, hex!(test["shared"])}, "tcId #{test["tcId"]}"
        end
      end
    end

    # WP-04: C2SP/wycheproof testvectors_v1/ecdh_secp256r1_ecpoint_test.json @
    # c0cfeee06548. Public keys are points as sent in a ClientKeyExchange.
    # "valid" must give the secret; "invalid" must be refused; compressed points
    # ("acceptable" in Wycheproof) are refused too, since HeDTLS only offers the
    # uncompressed format.
    test "ecdh_secp256r1_ecpoint_test.json" do
      for {_group, test} <- wycheproof!("ecdh_secp256r1_ecpoint_test.json") do
        private = scalar(hex!(test["private"]))
        result = KeyExchange.shared_secret(:secp256r1, private, hex!(test["public"]))

        if test["result"] == "valid" do
          assert result == {:ok, hex!(test["shared"])}, "tcId #{test["tcId"]}"
        else
          assert {:error, :illegal_parameter} = result, "tcId #{test["tcId"]}"
        end
      end
    end
  end

  describe "Pion's key exchange tests" do
    # PI-54: pion/dtls pkg/crypto/prf/prf_test.go @ 105142842912, TestPreMasterSecret
    test "TestPreMasterSecret" do
      private = hex!("202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F")
      public = hex!("9FD7AD6DCFF4298DD3F96D5B1B2AF910A0535B1488D7F8FABB349A982880B615")

      assert {:ok, hex!("DF4A291BAA1EB7CFA6934B29B474BAAD2697E29F1F920DCC77C8A0A088447624")} ==
               KeyExchange.shared_secret(:x25519, private, public)
    end

    # PI-55: pion/dtls prf_test.go @ 105142842912, TestPreMasterSecret_InvalidCurve
    test "TestPreMasterSecret_InvalidCurve" do
      assert {:error, :unsupported_group} = KeyExchange.shared_secret(0, <<>>, <<>>)
      assert {:error, :unsupported_group} = KeyExchange.shared_secret(:secp384r1, <<>>, <<>>)
    end

    # PI-56: pion/dtls prf_test.go @ 105142842912, TestPreMasterSecret_P256_Success_CaseHit
    test "TestPreMasterSecret_P256_Success_CaseHit" do
      {:ok, {alice_public, alice_private}} = KeyExchange.generate(:secp256r1)
      {:ok, {bob_public, bob_private}} = KeyExchange.generate(:secp256r1)

      expected = :crypto.compute_key(:ecdh, bob_public, alice_private, :secp256r1)
      assert {:ok, ^expected} = KeyExchange.shared_secret(:secp256r1, alice_private, bob_public)
      assert {:ok, ^expected} = KeyExchange.shared_secret(:secp256r1, bob_private, alice_public)
      assert byte_size(expected) == 32
    end

    # PI-61: pion/dtls pkg/crypto/elliptic/elliptic_test.go @ 105142842912,
    # TestGenerateKeypair_InvalidCurve
    test "TestGenerateKeypair_InvalidCurve" do
      assert {:error, :unsupported_group} = KeyExchange.generate(0)
      assert {:error, :unsupported_group} = KeyExchange.generate(:x448)
    end

    # PI-62: pion/dtls elliptic_test.go @ 105142842912, TestToECDH_InvalidCurve.
    # Adapted: there is no separate conversion step in HeDTLS, so deriving a
    # public key is what must refuse an unknown group.
    test "TestToECDH_InvalidCurve" do
      assert {:error, :unsupported_group} = KeyExchange.public_key(0, <<1::256>>)
    end
  end

  # IT-01: syncsynchalt/illustrated-tls @ 02699ad5cc3f, x25519 with the
  # capture's fixed keys, from both sides
  test "the illustrated x25519 exchange" do
    vectors = HeDTLS.Test.Vectors.json!("illustrated_tls12/handshake.json")
    pre_master = hex!(vectors["pre_master_secret"])

    assert {:ok, ^pre_master} =
             KeyExchange.shared_secret(
               :x25519,
               hex!(vectors["client_private_key"]),
               hex!(vectors["server_public_key"])
             )

    assert {:ok, ^pre_master} =
             KeyExchange.shared_secret(
               :x25519,
               hex!(vectors["server_private_key"]),
               hex!(vectors["client_public_key"])
             )

    assert {:ok, public} = KeyExchange.public_key(:x25519, hex!(vectors["client_private_key"]))
    assert public == hex!(vectors["client_public_key"])
  end

  test "public keys have the size and format TLS sends" do
    for group <- KeyExchange.groups() do
      {:ok, {public, private}} = KeyExchange.generate(group)
      assert {:ok, ^public} = KeyExchange.public_key(group, private)

      case group do
        :x25519 -> assert byte_size(public) == 32
        :secp256r1 -> assert <<4, _::binary-size(64)>> = public
      end
    end
  end

  test "peer keys of the wrong size are refused" do
    {:ok, {_public, private}} = KeyExchange.generate(:x25519)
    assert {:error, :illegal_parameter} = KeyExchange.shared_secret(:x25519, private, <<9::248>>)
    assert {:error, :illegal_parameter} = KeyExchange.shared_secret(:x25519, private, <<9::264>>)

    {:ok, {public, private}} = KeyExchange.generate(:secp256r1)
    <<4, x::binary-size(32), _y::binary>> = public

    assert {:error, :illegal_parameter} =
             KeyExchange.shared_secret(:secp256r1, private, <<4, x::binary>>)

    assert {:error, :illegal_parameter} = KeyExchange.shared_secret(:secp256r1, private, <<0>>)
    assert {:error, :illegal_parameter} = KeyExchange.shared_secret(:secp256r1, private, <<>>)
  end

  # Wycheproof's P-256 private keys are big-endian integers, sometimes with a
  # leading zero byte or fewer than 32 bytes; this makes them 32 bytes.
  #
  #   scalar(<<0, 1::256>>) #=> <<1::256>>
  #   scalar(<<1>>)         #=> <<1::256>>
  defp scalar(bytes), do: <<:binary.decode_unsigned(bytes)::256>>
end
