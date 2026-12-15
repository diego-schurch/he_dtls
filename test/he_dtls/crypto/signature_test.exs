defmodule HeDTLS.Crypto.SignatureTest do
  use ExUnit.Case, async: true

  import HeDTLS.Test.Vectors, only: [hex!: 1, wycheproof!: 1]

  alias HeDTLS.Crypto.Signature

  doctest HeDTLS.Crypto.Signature

  @client_random hex!("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
  @server_random hex!("707172737475767778797A7B7C7D7E7F808182838485868788898A8B8C8D8E8F")

  # The illustrated server's RSA key, which Pion's signature tests use too
  @rsa_key "illustrated_tls12/server.key"
           |> HeDTLS.Test.Vectors.path!()
           |> File.read!()
           |> :public_key.pem_decode()
           |> hd()
           |> :public_key.pem_entry_decode()

  # The public half, as it comes out of a certificate
  @rsa_public "illustrated_tls12/server.crt"
              |> HeDTLS.Test.Vectors.path!()
              |> File.read!()
              |> Signature.certificate_public_key()

  @short_params Signature.server_params(
                  <<0, 1, 2, 3, 4, 5, 6, 7>>,
                  <<8, 9, 10, 11, 12, 13, 14, 15>>,
                  :x25519,
                  <<0x10, 0x11, 0x12, 0x13>>
                )

  describe "schemes" do
    # PI-63: pion/dtls pkg/crypto/signaturehash/signaturehash_test.go @
    # 105142842912, TestParseSignatureSchemes. Adapted: HeDTLS has no option
    # to list schemes; the cases become which schemes HeDTLS accepts. SHA-1,
    # Ed25519, Ed448, RSA-PSS with PSS keys and unknown codes are refused.
    test "TestParseSignatureSchemes" do
      for scheme <- [
            :ecdsa_secp256r1_sha256,
            :ecdsa_secp384r1_sha384,
            :ecdsa_secp521r1_sha512,
            :rsa_pkcs1_sha256,
            :rsa_pkcs1_sha384,
            :rsa_pkcs1_sha512,
            :rsa_pss_rsae_sha256,
            :rsa_pss_rsae_sha384,
            :rsa_pss_rsae_sha512
          ] do
        assert Signature.supported?(scheme), inspect(scheme)
      end

      for scheme <- [
            :ed25519,
            :ed448,
            0x04FF,
            0x0003,
            :ecdsa_sha1,
            :rsa_pkcs1_sha1,
            :rsa_pss_pss_sha256,
            :rsa_pss_pss_sha384,
            :rsa_pss_pss_sha512
          ] do
        refute Signature.supported?(scheme), inspect(scheme)
      end

      # InsecureHashAlgorithmDenied, MixedPSSAndNonPSS: offered lists keep
      # their order and lose what HeDTLS can't use
      assert Signature.usable([:ecdsa_secp256r1_sha256, :ecdsa_sha1]) == [:ecdsa_secp256r1_sha256]

      assert Signature.usable([:rsa_pss_rsae_sha256, :rsa_pkcs1_sha256, :ecdsa_secp256r1_sha256]) ==
               [:rsa_pss_rsae_sha256, :rsa_pkcs1_sha256, :ecdsa_secp256r1_sha256]

      # OnlyInsecureHashAlgorithm
      assert Signature.usable([:ecdsa_sha1]) == []
    end

    # PI-66: pion/dtls pkg/crypto/signature/signature_test.go @ 105142842912,
    # TestAlgorithms. Adapted to the schemes HeDTLS supports.
    test "TestAlgorithms" do
      schemes = Signature.schemes()
      assert :rsa_pss_rsae_sha256 in schemes
      assert :rsa_pkcs1_sha256 in schemes
      assert :ecdsa_secp256r1_sha256 in schemes
      assert Enum.all?(schemes, &Signature.supported?/1)
    end

    # PI-67: pion/dtls signature_test.go @ 105142842912, TestIsPSS (and the
    # hashes of TestGetPSSHash)
    test "TestIsPSS" do
      for {scheme, pss, hash} <- [
            {:rsa_pss_rsae_sha256, true, :sha256},
            {:rsa_pss_rsae_sha384, true, :sha384},
            {:rsa_pss_rsae_sha512, true, :sha512},
            {:rsa_pss_pss_sha256, true, :sha256},
            {:rsa_pss_pss_sha384, true, :sha384},
            {:rsa_pss_pss_sha512, true, :sha512},
            {:rsa_pkcs1_sha256, false, :sha256},
            {:ecdsa_secp256r1_sha256, false, :sha256},
            {:ed25519, false, nil},
            {:ed448, false, nil}
          ] do
        assert Signature.pss?(scheme) == pss, inspect(scheme)
        assert Signature.hash(scheme) == hash, inspect(scheme)
      end
    end

    test "choosing a scheme for our key from the client's list" do
      {:ok, ec_key} = generate_ec(:secp256r1)

      # The client's order doesn't matter; ours does
      assert {:ok, :rsa_pss_rsae_sha256} =
               Signature.choose([:rsa_pkcs1_sha256, :rsa_pss_rsae_sha256], @rsa_key)

      assert {:ok, :ecdsa_secp256r1_sha256} =
               Signature.choose([:rsa_pss_rsae_sha256, :ecdsa_secp256r1_sha256], ec_key)

      # Nothing for this key type, or only SHA-1
      assert {:error, :handshake_failure} = Signature.choose([:rsa_pkcs1_sha256], ec_key)
      assert {:error, :handshake_failure} = Signature.choose([:rsa_pkcs1_sha1], @rsa_key)
      assert {:error, :handshake_failure} = Signature.choose([], @rsa_key)
    end
  end

  describe "signing" do
    # PI-68: pion/dtls internal/handshakecrypto/crypto_test.go @ 105142842912,
    # TestGenerateKeySignature. Pion passes 33 bytes as the public key (its
    # length byte included), so the signed bytes carry that too.
    test "TestGenerateKeySignature" do
      public_key = hex!("209FD7AD6DCFF4298DD3F96D5B1B2AF910A0535B1488D7F8FABB349A982880B615")
      params = Signature.server_params(@client_random, @server_random, :x25519, public_key)

      assert {:ok, signature} = Signature.sign(:rsa_pkcs1_sha256, @rsa_key, params)

      assert signature ==
               hex!(
                 "6F479785CC765093BDE26A690BC303D1B7E4AB887BA65280DFAA257ADB2932E4D82828B3E8043C3816FC78E9157BC5BD7DFCCD8300574A3C2385756B37D5897273F0448C00701F6EA281D009C52036AB2309401F4D459662BB81B03072AD3A0AAC316340520A27F334DE277DB754FF0F9F5AFE070F4E9F53043462F430748335FCE47EBF5AC452D0EAF9614EF51C0E580271FB1F3455E836703CC1CBC9B7BBB51C449A6D887898D4912EEB98812330733943D5BB7039BA1FDB709F918356C2DEED176D2C3E21EA36B491D831056090FDC674A97B18FC1C6A1C6EECD3C1C00D112548373D4511A231140A669FD8AC74A2CDC879B39EC66625CF2C875E5C367586"
               )
    end

    # PI-69: pion/dtls crypto_test.go @ 105142842912, TestRSAPSSSignatureGeneration
    test "TestRSAPSSSignatureGeneration" do
      {:ok, first} = Signature.sign(:rsa_pss_rsae_sha256, @rsa_key, @short_params)
      {:ok, second} = Signature.sign(:rsa_pss_rsae_sha256, @rsa_key, @short_params)
      # PSS uses a random salt
      assert first != second
    end

    # PI-70: pion/dtls crypto_test.go @ 105142842912, TestRSAPSSSignatureVerification
    test "TestRSAPSSSignatureVerification" do
      {:ok, signature} = Signature.sign(:rsa_pss_rsae_sha256, @rsa_key, @short_params)
      assert :ok = Signature.verify(:rsa_pss_rsae_sha256, @rsa_public, @short_params, signature)

      assert {:error, :decrypt_error} =
               Signature.verify(:rsa_pkcs1_sha256, @rsa_public, @short_params, signature)
    end

    # PI-71: pion/dtls crypto_test.go @ 105142842912, TestRSAPSSVsPKCS1v15
    test "TestRSAPSSVsPKCS1v15" do
      {:ok, pkcs1} = Signature.sign(:rsa_pkcs1_sha256, @rsa_key, @short_params)
      {:ok, pss} = Signature.sign(:rsa_pss_rsae_sha256, @rsa_key, @short_params)

      assert :ok = Signature.verify(:rsa_pkcs1_sha256, @rsa_public, @short_params, pkcs1)
      assert :ok = Signature.verify(:rsa_pss_rsae_sha256, @rsa_public, @short_params, pss)

      assert {:error, :decrypt_error} =
               Signature.verify(:rsa_pss_rsae_sha256, @rsa_public, @short_params, pkcs1)

      assert {:error, :decrypt_error} =
               Signature.verify(:rsa_pkcs1_sha256, @rsa_public, @short_params, pss)
    end

    # PI-72: pion/dtls crypto_test.go @ 105142842912, TestRSAPSSRSAEVariants
    test "TestRSAPSSRSAEVariants" do
      for scheme <- [:rsa_pss_rsae_sha256, :rsa_pss_rsae_sha384, :rsa_pss_rsae_sha512] do
        {:ok, signature} = Signature.sign(scheme, @rsa_key, @short_params)
        assert byte_size(signature) > 0
        assert :ok = Signature.verify(scheme, @rsa_public, @short_params, signature)
        assert Signature.pss?(scheme)
      end
    end

    test "ECDSA signatures verify with the matching public key only" do
      for curve <- [:secp256r1, :secp384r1] do
        {:ok, key} = generate_ec(curve)
        public = Signature.public_key(key)
        {:ok, other} = generate_ec(curve)

        for scheme <- [:ecdsa_secp256r1_sha256, :ecdsa_secp384r1_sha384] do
          {:ok, signature} = Signature.sign(scheme, key, @short_params)
          assert :ok = Signature.verify(scheme, public, @short_params, signature)

          assert {:error, :decrypt_error} =
                   Signature.verify(scheme, Signature.public_key(other), @short_params, signature)
        end
      end
    end

    test "a malformed public key is a failed check, not an exception" do
      # OpenSSL raises on this point (not on the curve); verify/4 must not
      p256 = {:namedCurve, {1, 2, 840, 10045, 3, 1, 7}}
      bad_point = {{:ECPoint, <<4, 1, 2>>}, p256}

      assert {:error, :decrypt_error} =
               Signature.verify(
                 :ecdsa_secp256r1_sha256,
                 bad_point,
                 @short_params,
                 <<0x30, 0x06, 2, 1, 1, 2, 1, 1>>
               )
    end

    test "a scheme for the wrong key type is refused" do
      {:ok, ec_key} = generate_ec(:secp256r1)

      assert {:error, :illegal_parameter} =
               Signature.sign(:rsa_pkcs1_sha256, ec_key, @short_params)

      assert {:error, :illegal_parameter} =
               Signature.sign(:ecdsa_secp256r1_sha256, @rsa_key, @short_params)

      assert {:error, :illegal_parameter} = Signature.sign(:ed25519, @rsa_key, @short_params)

      assert {:error, :illegal_parameter} =
               Signature.verify(:ecdsa_secp256r1_sha256, @rsa_public, @short_params, <<0>>)
    end

    test "garbage signatures are refused, never raised" do
      for signature <- [<<>>, <<0>>, :binary.copy(<<0xFF>>, 256), :binary.copy(<<0>>, 300)],
          scheme <- [:rsa_pkcs1_sha256, :rsa_pss_rsae_sha256] do
        assert {:error, :decrypt_error} =
                 Signature.verify(scheme, @rsa_public, @short_params, signature)
      end

      {:ok, ec_key} = generate_ec(:secp256r1)

      for signature <- [
            <<>>,
            <<0x30, 0x00>>,
            <<0x30, 0x06, 2, 1, 0, 2, 1, 0>>,
            :binary.copy(<<1>>, 72)
          ] do
        assert {:error, :decrypt_error} =
                 Signature.verify(
                   :ecdsa_secp256r1_sha256,
                   Signature.public_key(ec_key),
                   @short_params,
                   signature
                 )
      end
    end
  end

  # The illustrated handshake's real ServerKeyExchange signature, checked with
  # the server certificate's key
  # HE-22: an RSA signature must be exactly as long as the key (RFC 8017,
  # 8.2.2 step 1), as OpenSSL, BoringSSL and Go require. DTLS-Fuzzer's
  # TLS-Attacker drops the leading zero byte of about one signature in 256;
  # padded back it would verify, but it is refused.
  test "an RSA signature one byte short is refused, even if padding it would verify" do
    # A message whose signature starts with a zero byte: about 1 in 256
    {message, signature} =
      Enum.find_value(1..5_000, fn i ->
        message = "message #{i}"

        case Signature.sign(:rsa_pkcs1_sha256, @rsa_key, message) do
          {:ok, <<0, _::binary>> = signature} -> {message, signature}
          _other -> nil
        end
      end)

    <<0, short::binary>> = signature
    assert Signature.verify(:rsa_pkcs1_sha256, @rsa_public, message, signature) == :ok

    assert Signature.verify(:rsa_pkcs1_sha256, @rsa_public, message, short) ==
             {:error, :decrypt_error}
  end

  test "the illustrated ServerKeyExchange signature" do
    vectors = HeDTLS.Test.Vectors.json!("illustrated_tls12/handshake.json")
    <<_::binary-size(9), body::binary>> = hex!(vectors["records"]["serverkeyexchange"])
    {:ok, ske} = HeDTLS.Handshake.Messages.decode(:server_key_exchange, body)

    params =
      Signature.server_params(
        hex!(vectors["client_random"]),
        hex!(vectors["server_random"]),
        ske.group,
        ske.public_key
      )

    assert :ok = Signature.verify(ske.scheme, @rsa_public, params, ske.signature)
    assert {:ok, ske.signature} == Signature.sign(ske.scheme, @rsa_key, params)
  end

  describe "Wycheproof" do
    # WP-05 to WP-10: C2SP/wycheproof testvectors_v1 @ c0cfeee06548, the
    # signature files. Each must verify exactly the "valid" cases; the one
    # "acceptable" RSA case may go either way.
    for {file, scheme} <- [
          {"ecdsa_secp256r1_sha256_test.json", :ecdsa_secp256r1_sha256},
          {"ecdsa_secp384r1_sha384_test.json", :ecdsa_secp384r1_sha384},
          {"rsa_signature_2048_sha256_test.json", :rsa_pkcs1_sha256},
          {"rsa_signature_2048_sha384_test.json", :rsa_pkcs1_sha384},
          {"rsa_pss_2048_sha256_mgf1_32_test.json", :rsa_pss_rsae_sha256},
          {"rsa_pss_2048_sha384_mgf1_48_test.json", :rsa_pss_rsae_sha384}
        ] do
      test file do
        for {group, test} <- wycheproof!(unquote(file)), test["result"] != "acceptable" do
          [entry] = :public_key.pem_decode(group["publicKeyPem"])
          public = :public_key.pem_entry_decode(entry)
          result = Signature.verify(unquote(scheme), public, hex!(test["msg"]), hex!(test["sig"]))

          expected = if test["result"] == "valid", do: :ok, else: {:error, :decrypt_error}
          assert result == expected, "tcId #{test["tcId"]}: #{test["comment"]}"
        end
      end
    end
  end

  # Makes an EC private key on `curve`, as :public_key would read it from a
  # PEM file.
  #
  #   generate_ec(:secp256r1) #=> {:ok, {:ECPrivateKey, 1, <<...>>, {:namedCurve, ...}, <<4, ...>>, :asn1_NOVALUE}}
  defp generate_ec(curve), do: {:ok, :public_key.generate_key({:namedCurve, curve})}
end
