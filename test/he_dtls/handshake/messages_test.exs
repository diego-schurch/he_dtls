defmodule HeDTLS.Handshake.MessagesTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import HeDTLS.Test.Vectors, only: [hex!: 1]

  alias HeDTLS.Handshake
  alias HeDTLS.Handshake.{Extensions, Messages}

  alias HeDTLS.Handshake.{
    Certificate,
    CertificateRequest,
    CertificateVerify,
    ClientHello,
    ClientKeyExchange,
    Finished,
    HelloVerifyRequest,
    ServerHello,
    ServerHelloDone,
    ServerKeyExchange
  }

  doctest HeDTLS.Handshake
  doctest HeDTLS.Handshake.Messages
  doctest HeDTLS.Handshake.Codes

  # Bytes from pion/dtls pkg/protocol/handshake/*_test.go @ 105142842912,
  # extracted with agent/scripts/go_bytes.py
  @handshake_message hex!(
                       "010000290000000000000029FEFDB62FCE5C4254FF86E1244191426215AD16C9158D95718ABB22D747ECD83DDC4B00000000000000"
                     )
  @random hex!("B62FCE5C4254FF86E1244191426215AD16C9158D95718ABB22D747ECD83DDC4B")
  @client_hello hex!(
                  "FEFDB62FCE5C4254FF86E1244191426215AD16C9158D95718ABB22D747ECD83DDC4B0014E6143A1B04EA9E7A14D66C57D00E32857618DED80004C02BC00A01000008000A00040002001D"
                )
  @cookie hex!("E6143A1B04EA9E7A14D66C57D00E32857618DED8")
  @session_id hex!("E0E1E2E3E4E5E6E7E8E9EAEBECEDEEEFF0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF")
  @client_key_exchange hex!("2026784A7870C1F971EA504AB5BB00760205DAF7D03FE3F74E8A146FB7E0C0FF54")
  @certificate_verify hex!(
                        "04030047304502206B6317ADBEB77B0F8673391EBAB3509CCE9CE48BE5130759181FE5A02BCAA6AD022100D3B501BE876C04A1DC28AA5FF71E9CC01E002CE594BB030EF1CB2822332388AD"
                      )
  @server_key_exchange hex!(
                         "03001D41040CB9A3B99071354A0866AFD68858296998F1870FB5A8CD92F62B080CD4165BCC81F258918E62DFC1EC72E847244296B87BEEE70DDC44ECF3976B1B4528AC3F35020300473045022100B20B22953D56576A3F85306F55C3F4241B2107E5DFBA240268951F6E13BD9FAA0220499C9DDF84603327969E586D7213E73AE8DF4375C7B9376E90E53B81D4DA68CD"
                       )
  @certificate hex!(
                 "00018C000189308201853082012B02147D00CF07FCE2B6B83F72EB11361BF639F13C3341300A06082A8648CE3D0403023045310B30090603550406130241553113301106035504080C0A536F6D652D53746174653121301F060355040A0C18496E7465726E6574205769646769747320507479204C7464301E170D3138313032353038353131325A170D3139313032353038353131325A3045310B30090603550406130241553113301106035504080C0A536F6D652D53746174653121301F060355040A0C18496E7465726E6574205769646769747320507479204C74643059301306072A8648CE3D020106082A8648CE3D03010703420004F9B162D607AEC33634F5A3093986E73B59F74A1DF4974F9140561B3D6C5A38101558F5A4CCDFD5F54A35400F9F54B7E9E2AE63836A4CFCC25F78A0BB4654A4DA300A06082A8648CE3D04030203480030450220471A5F582A74336DEDAC3721FA765A4D78681ADD80A4D4B77F7D78B3FBF395FB022100C07330DA2BC00C9EB2250D46B0BC667F7166BF16B38078D00CEFCCF5C1150F58"
               )
  @hello_verify_request hex!("FEFF1425FBEEB37C95CF00EBADE2EFC7FDBBEDF71F6CCD")
  @server_hello hex!(
                  "FEFD21633221810E986C853DA439AF5FD65CCC207F7C78F15F7E1CB7A11ECF63842800C02B000000"
                )
  @finished hex!("0101030405060708090A0B0C0D0E0F")
  @certificate_request hex!("020140000C04030401050305010601020100060004" <> "74657374")

  # Asserts that `bytes` decode as `type` to `message`, and encode back to `bytes`.
  #
  #   round_trip(:finished, <<1, 2>>, %Finished{verify_data: <<1, 2>>})
  defp round_trip(type, bytes, message) do
    assert {:ok, ^message} = Messages.decode(type, bytes)
    assert {:ok, ^bytes} = Messages.encode(message)
  end

  describe "handshake header" do
    # PI-11: pion/dtls pkg/protocol/handshake/handshake_test.go @ 105142842912,
    # TestHandshakeMessage. Our random is the 32 bytes, not Pion's split into
    # a time and 28 bytes.
    test "TestHandshakeMessage" do
      assert {:ok, [fragment]} = Handshake.decode_fragments(@handshake_message)

      assert %Handshake{
               type: :client_hello,
               length: 0x29,
               message_seq: 0,
               fragment_offset: 0,
               fragment: body
             } = fragment

      assert Handshake.complete?(fragment)

      assert {:ok,
              %ClientHello{
                version: 0xFEFD,
                random: @random,
                session_id: "",
                cookie: "",
                cipher_suites: [],
                compression_methods: [],
                extensions: []
              } = hello} = Messages.decode(:client_hello, body)

      assert {:ok, @handshake_message} = Handshake.encode(hello, 0)
      assert Handshake.encode_fragment(fragment) == @handshake_message
    end

    # PI-12: pion/dtls handshake_test.go @ 105142842912,
    # TestHandshakeMessageDispatch, its DTLS 1.2 cases
    test "TestHandshakeMessageDispatch: DTLS12/Certificate" do
      dispatch(%Certificate{certificates: [<<0x01, 0x02>>]})
    end

    test "TestHandshakeMessageDispatch: DTLS12/CertificateRequest" do
      dispatch(%CertificateRequest{
        certificate_types: [:ecdsa_sign],
        schemes: [:ecdsa_secp256r1_sha256],
        authorities: []
      })
    end

    test "fragments carry their offset" do
      bytes = <<20, 0, 0, 12, 0, 3, 0, 0, 4, 0, 0, 2, 0xAA, 0xBB>>

      assert {:ok,
              [%Handshake{type: :finished, length: 12, message_seq: 3, fragment_offset: 4} = f]} =
               Handshake.decode_fragments(bytes)

      assert f.fragment == <<0xAA, 0xBB>>
      refute Handshake.complete?(f)
      assert Handshake.encode_fragment(f) == bytes
    end

    test "several handshake messages in one record" do
      {:ok, done} = Handshake.encode(%ServerHelloDone{}, 4)
      {:ok, finished} = Handshake.encode(%Finished{verify_data: <<1, 2, 3>>}, 5)

      assert {:ok, [%Handshake{type: :server_hello_done}, %Handshake{type: :finished}]} =
               Handshake.decode_fragments(done <> finished)
    end

    test "malformed fragments are decode errors" do
      # Shorter than a header
      assert {:error, :decode_error} = Handshake.decode_fragments(<<1, 0, 0>>)
      # Fragment length beyond the bytes present
      assert {:error, :decode_error} =
               Handshake.decode_fragments(<<20, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 12, 1>>)

      # Offset plus fragment length beyond the message length
      assert {:error, :decode_error} =
               Handshake.decode_fragments(<<20, 0, 0, 2, 0, 0, 0, 0, 1, 0, 0, 2, 1, 2>>)

      # An empty record holds no fragments (Pion's TestEmptyHandshakeRecordIsIgnored, PI-115)
      assert {:ok, []} = Handshake.decode_fragments(<<>>)
    end

    test "unknown handshake types keep their number" do
      bytes = <<99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0>>
      assert {:ok, [%Handshake{type: 99}]} = Handshake.decode_fragments(bytes)
      assert {:error, :unexpected_message} = Messages.decode(99, <<>>)
    end
  end

  describe "ClientHello" do
    # PI-13: pion/dtls message_client_hello_test.go @ 105142842912,
    # TestHandshakeMessageClientHello
    test "TestHandshakeMessageClientHello" do
      hello = %ClientHello{
        version: 0xFEFD,
        random: @random,
        session_id: "",
        cookie: @cookie,
        cipher_suites: [0xC02B, 0xC00A],
        compression_methods: [0],
        extensions: [{:supported_groups, <<0x00, 0x02, 0x00, 0x1D>>}]
      }

      round_trip(:client_hello, @client_hello, hello)
      assert {:ok, [:x25519]} = Extensions.decode(:supported_groups, <<0x00, 0x02, 0x00, 0x1D>>)
    end

    # PI-14: pion/dtls message_client_hello_test.go @ 105142842912,
    # TestHandshakeMessageClientHelloSessionID
    test "TestHandshakeMessageClientHelloSessionID" do
      <<head::binary-size(34), 0, rest::binary>> = @client_hello
      bytes = <<head::binary, 32, @session_id::binary, rest::binary>>

      assert {:ok, %ClientHello{session_id: @session_id} = hello} =
               Messages.decode(:client_hello, bytes)

      assert {:ok, ^bytes} = Messages.encode(hello)
    end

    # PI-15: pion/dtls message_client_hello_test.go @ 105142842912,
    # TestHandshakeMessageClientHello_SessionIDTooLong
    test "TestHandshakeMessageClientHello_SessionIDTooLong" do
      hello = client_hello(session_id: :binary.copy(<<0>>, 256))
      assert {:error, :session_id_too_long} = Messages.encode(hello)
      # RFC 5246: at most 32 bytes
      assert {:error, :session_id_too_long} =
               Messages.encode(client_hello(session_id: :binary.copy(<<0>>, 33)))
    end

    # PI-16: pion/dtls message_client_hello_test.go @ 105142842912,
    # TestHandshakeMessageClientHello_CompressionMethodsTooLong
    test "TestHandshakeMessageClientHello_CompressionMethodsTooLong" do
      hello = client_hello(compression_methods: List.duplicate(0, 256))
      assert {:error, :compression_methods_too_long} = Messages.encode(hello)
    end

    # PI-44: pion/dtls pkg/protocol/compression_method_test.go @ 105142842912,
    # TestDecodeCompressionMethods: nothing left where the methods should be
    test "TestDecodeCompressionMethods" do
      <<up_to_suites::binary-size(62), _rest::binary>> = @client_hello
      assert {:error, :decode_error} = Messages.decode(:client_hello, up_to_suites)
    end

    test "a session ID over 32 bytes, an odd cipher suite list, or trailing bytes are decode errors" do
      <<head::binary-size(34), 0, rest::binary>> = @client_hello
      long_id = <<head::binary, 33, :binary.copy(<<0>>, 33)::binary, rest::binary>>
      assert {:error, :decode_error} = Messages.decode(:client_hello, long_id)

      <<head::binary-size(56), 0x00, 0x04, rest::binary>> = @client_hello
      odd = <<head::binary, 0x00, 0x03, rest::binary>>
      assert {:error, :decode_error} = Messages.decode(:client_hello, odd)

      assert {:error, :decode_error} = Messages.decode(:client_hello, @client_hello <> <<0>>)
    end

    test "a ClientHello without an extensions block has no extensions" do
      <<without::binary-size(byte_size(@client_hello) - 10), _::binary>> = @client_hello
      assert {:ok, %ClientHello{extensions: []}} = Messages.decode(:client_hello, without)
    end

    # IT-06: syncsynchalt/illustrated-tls @ 02699ad5cc3f, the ClientHello.
    # Adapted: it is a TLS ClientHello, so an empty cookie is added after the
    # session ID to make it a DTLS one.
    test "the illustrated ClientHello" do
      vectors = HeDTLS.Test.Vectors.json!("illustrated_tls12/handshake.json")
      <<_record::binary-size(9), body::binary>> = hex!(vectors["records"]["clienthello"])
      <<version::binary-size(2), random::binary-size(32), 0, rest::binary>> = body
      dtls = <<version::binary, random::binary, 0, 0, rest::binary>>

      assert {:ok, %ClientHello{} = hello} = Messages.decode(:client_hello, dtls)
      assert hello.random == hex!(vectors["client_random"])
      assert 0xC013 in hello.cipher_suites
      assert {:ok, ^dtls} = Messages.encode(hello)
    end
  end

  describe "ServerHello" do
    # PI-26: pion/dtls message_server_hello_test.go @ 105142842912,
    # TestHandshakeMessageServerHello
    test "TestHandshakeMessageServerHello" do
      hello = %ServerHello{
        version: 0xFEFD,
        random: hex!("21633221810E986C853DA439AF5FD65CCC207F7C78F15F7E1CB7A11ECF638428"),
        session_id: "",
        cipher_suite: 0xC02B,
        compression_method: 0,
        extensions: []
      }

      round_trip(:server_hello, @server_hello, hello)
    end

    # PI-27: pion/dtls message_server_hello_test.go @ 105142842912,
    # TestHandshakeMessageServerHelloSessionID
    test "TestHandshakeMessageServerHelloSessionID" do
      <<head::binary-size(34), 0, rest::binary>> = @server_hello
      bytes = <<head::binary, 32, @session_id::binary, rest::binary>>

      assert {:ok, %ServerHello{session_id: @session_id} = hello} =
               Messages.decode(:server_hello, bytes)

      assert {:ok, ^bytes} = Messages.encode(hello)
    end

    # PI-28: pion/dtls message_server_hello_test.go @ 105142842912,
    # TestHandshakeMessageServerHello_SessionIDTooLong
    test "TestHandshakeMessageServerHello_SessionIDTooLong" do
      {:ok, hello} = Messages.decode(:server_hello, @server_hello)

      assert {:error, :session_id_too_long} =
               Messages.encode(%{hello | session_id: :binary.copy(<<0>>, 256)})
    end

    # PI-29: pion/dtls message_server_hello_test.go @ 105142842912,
    # TestMessageServerHelloExtensionFramingErrorIsClassified
    test "TestMessageServerHelloExtensionFramingErrorIsClassified" do
      size = byte_size(@server_hello) - 1
      <<head::binary-size(^size), _last>> = @server_hello
      assert {:error, :decode_error} = Messages.decode(:server_hello, <<head::binary, 1>>)
    end

    # PI-30: pion/dtls message_server_hello_test.go @ 105142842912,
    # TestExtensionMessagesRejectMismatchedPayloadSize. Adapted: Pion builds an
    # extension whose declared size is wrong; ours are raw {type, data} pairs,
    # so the mismatch to catch is an extension too large for its length field.
    test "TestExtensionMessagesRejectMismatchedPayloadSize" do
      big = [{:padding, :binary.copy(<<0>>, 0x10000)}]
      assert {:error, :extensions_too_long} = Messages.encode(client_hello(extensions: big))

      {:ok, hello} = Messages.decode(:server_hello, @server_hello)
      assert {:error, :extensions_too_long} = Messages.encode(%{hello | extensions: big})
    end

    # IT-07 (part): syncsynchalt/illustrated-tls @ 02699ad5cc3f, the ServerHello
    test "the illustrated ServerHello" do
      vectors = HeDTLS.Test.Vectors.json!("illustrated_tls12/handshake.json")
      <<_record::binary-size(9), body::binary>> = hex!(vectors["records"]["serverhello"])

      assert {:ok, %ServerHello{cipher_suite: 0xC013} = hello} =
               Messages.decode(:server_hello, body)

      assert hello.random == hex!(vectors["server_random"])
      assert {:ok, ^body} = Messages.encode(hello)
    end
  end

  describe "other messages" do
    # PI-24: pion/dtls message_hello_verify_request_test.go @ 105142842912,
    # TestHandshakeMessageHelloVerifyRequest
    test "TestHandshakeMessageHelloVerifyRequest" do
      round_trip(
        :hello_verify_request,
        @hello_verify_request,
        %HelloVerifyRequest{
          version: 0xFEFF,
          cookie: hex!("25FBEEB37C95CF00EBADE2EFC7FDBBEDF71F6CCD")
        }
      )
    end

    # PI-25: pion/dtls message_server_hello_done_test.go @ 105142842912,
    # TestHandshakeMessageServerHelloDone
    test "TestHandshakeMessageServerHelloDone" do
      round_trip(:server_hello_done, <<>>, %ServerHelloDone{})
      assert {:error, :decode_error} = Messages.decode(:server_hello_done, <<0>>)
    end

    # PI-23: pion/dtls message_finished_test.go @ 105142842912,
    # TestHandshakeMessageFinished
    test "TestHandshakeMessageFinished" do
      round_trip(:finished, @finished, %Finished{verify_data: @finished})
    end

    # PI-17: pion/dtls message_client_key_exchange_test.go @ 105142842912,
    # TestHandshakeMessageClientKeyExchange
    test "TestHandshakeMessageClientKeyExchange" do
      <<_length, key::binary>> = @client_key_exchange
      round_trip(:client_key_exchange, @client_key_exchange, %ClientKeyExchange{public_key: key})

      assert {:error, :decode_error} = Messages.decode(:client_key_exchange, <<>>)
      assert {:error, :decode_error} = Messages.decode(:client_key_exchange, <<5, 1, 2>>)

      assert {:error, :decode_error} =
               Messages.decode(:client_key_exchange, @client_key_exchange <> <<0>>)
    end

    # PI-18: pion/dtls message_client_key_exchange_test.go @ 105142842912,
    # TestHandshakeMessageClientKeyExchange_PublicKeyTooLong
    test "TestHandshakeMessageClientKeyExchange_PublicKeyTooLong" do
      message = %ClientKeyExchange{public_key: :binary.copy(<<0>>, 256)}
      assert {:error, :public_key_too_long} = Messages.encode(message)
    end

    # PI-20: pion/dtls message_certificate_verify_test.go @ 105142842912,
    # TestHandshakeMessageCertificateVerify
    test "TestHandshakeMessageCertificateVerify" do
      <<_scheme::16, _length::16, signature::binary>> = @certificate_verify

      round_trip(
        :certificate_verify,
        @certificate_verify,
        %CertificateVerify{scheme: :ecdsa_secp256r1_sha256, signature: signature}
      )
    end

    # PI-21: pion/dtls message_certificate_verify_test.go @ 105142842912,
    # TestHandshakeMessageCertificateVerifyPSS
    test "TestHandshakeMessageCertificateVerifyPSS" do
      for {scheme, wire} <- [
            rsa_pss_rsae_sha256: 0x04,
            rsa_pss_rsae_sha384: 0x05,
            rsa_pss_rsae_sha512: 0x06,
            rsa_pss_pss_sha256: 0x09,
            rsa_pss_pss_sha384: 0x0A,
            rsa_pss_pss_sha512: 0x0B
          ] do
        round_trip(
          :certificate_verify,
          <<0x08, wire, 0x00, 0x02, 0xAA, 0xBB>>,
          %CertificateVerify{scheme: scheme, signature: <<0xAA, 0xBB>>}
        )
      end
    end

    # PI-22: pion/dtls message_certificate_verify_test.go @ 105142842912,
    # TestHandshakeMessageCertificateVerify_InvalidAlgorithmValue. Adapted: our
    # scheme is one value, so the "PSS hash mismatch" case can't be built; an
    # unknown name and a number over 16 bits stand for the overflow cases.
    test "TestHandshakeMessageCertificateVerify_InvalidAlgorithmValue" do
      for scheme <- [:not_a_scheme, 0x10000, -1] do
        message = %CertificateVerify{scheme: scheme, signature: <<0>>}
        assert {:error, :bad_signature_scheme} = Messages.encode(message)
      end

      # Unknown schemes from a peer keep their number
      assert {:ok, %CertificateVerify{scheme: 0x0702}} =
               Messages.decode(:certificate_verify, <<0x07, 0x02, 0, 1, 0>>)
    end

    # PI-31: pion/dtls message_server_key_exchange_test.go @ 105142842912,
    # TestHandshakeMessageServerKeyExchange
    test "TestHandshakeMessageServerKeyExchange: Hash+Signature" do
      <<_::binary-size(4), key::binary-size(65), _scheme::16, _length::16, signature::binary>> =
        @server_key_exchange

      round_trip(
        :server_key_exchange,
        @server_key_exchange,
        %ServerKeyExchange{
          group: :x25519,
          public_key: key,
          scheme: :ecdsa_sha1,
          signature: signature
        }
      )
    end

    test "TestHandshakeMessageServerKeyExchange: Anonymous" do
      <<anonymous::binary-size(69), _::binary>> = @server_key_exchange
      <<_::binary-size(4), key::binary>> = anonymous

      round_trip(
        :server_key_exchange,
        anonymous,
        %ServerKeyExchange{group: :x25519, public_key: key, scheme: nil, signature: nil}
      )
    end

    # PI-32: pion/dtls message_server_key_exchange_test.go @ 105142842912,
    # TestHandshakeMessageServerKeyExchangeUnmarshalErrors, the ECDHE cases.
    # PSK cases come with PSK (later).
    test "TestHandshakeMessageServerKeyExchangeUnmarshalErrors" do
      cases = [
        {"BufferTooSmall", <<0x00>>, :decode_error},
        {"InvalidEllipticCurveType", <<0x99, 0x00>>, :illegal_parameter},
        {"NamedCurveBufferTooSmall", <<0x03, 0x00>>, :decode_error},
        {"InvalidNamedCurve", <<0x03, 0xFF, 0xFF>>, :illegal_parameter},
        {"PublicKeyLengthBufferTooSmall", <<0x03, 0x00, 0x1D>>, :decode_error},
        {"PublicKeyBufferTooSmall", <<0x03, 0x00, 0x1D, 0x05>>, :decode_error},
        {"InvalidHashAlgorithm", <<0x03, 0x00, 0x1D, 0x00, 0x07, 0x03>>, :decode_error},
        {"SignatureAlgorithmBufferTooSmall", <<0x03, 0x00, 0x1D, 0x00, 0x04>>, :decode_error},
        {"InvalidSignatureAlgorithm", <<0x03, 0x00, 0x1D, 0x00, 0x04, 0x02>>, :decode_error},
        {"SignatureLengthBufferTooSmall", <<0x03, 0x00, 0x1D, 0x00, 0x04, 0x03>>, :decode_error},
        {"SignatureBufferTooSmall", <<0x03, 0x00, 0x1D, 0x00, 0x04, 0x03, 0x00, 0x05>>,
         :decode_error}
      ]

      for {name, bytes, reason} <- cases do
        assert {:error, ^reason} = Messages.decode(:server_key_exchange, bytes), name
      end
    end

    # PI-33: pion/dtls handshake/dtls12/message_certificate_test.go @ 105142842912,
    # TestHandshakeMessageCertificate
    test "TestHandshakeMessageCertificate" do
      <<_::binary-size(6), der::binary>> = @certificate
      round_trip(:certificate, @certificate, %Certificate{certificates: [der]})
      assert {:OTPCertificate, _, _, _} = :public_key.pkix_decode_cert(der, :otp)
    end

    # PI-34: pion/dtls dtls12/message_certificate_test.go @ 105142842912,
    # TestEmptyHandshakeMessageCertificate
    test "TestEmptyHandshakeMessageCertificate" do
      round_trip(:certificate, <<0x00, 0x00, 0x00>>, %Certificate{certificates: []})
    end

    # PI-35: pion/dtls dtls12/message_certificate_request_test.go @ 105142842912,
    # TestHandshakeMessageCertificateRequest
    test "TestHandshakeMessageCertificateRequest" do
      request = %CertificateRequest{
        certificate_types: [:rsa_sign, :ecdsa_sign],
        schemes: [
          :ecdsa_secp256r1_sha256,
          :rsa_pkcs1_sha256,
          :ecdsa_secp384r1_sha384,
          :rsa_pkcs1_sha384,
          :rsa_pkcs1_sha512,
          :rsa_pkcs1_sha1
        ],
        authorities: ["test"]
      }

      round_trip(:certificate_request, @certificate_request, request)

      <<without::binary-size(17), _::binary>> = @certificate_request
      round_trip(:certificate_request, without <> <<0, 0>>, %{request | authorities: []})

      # invalid - casLength CertificateAuthoritiesNames
      assert {:error, :decode_error} = Messages.decode(:certificate_request, without <> <<0x01>>)
    end

    # PI-36: pion/dtls dtls12/message_certificate_request_test.go @ 105142842912,
    # TestHandshakeMessageCertificateRequest_SkipsUnknownAlgorithms. Adapted:
    # unknown schemes don't fail decoding, and keep their number instead of
    # being dropped.
    test "TestHandshakeMessageCertificateRequest_SkipsUnknownAlgorithms" do
      bytes =
        <<0x02, 0x01, 0x40, 0x00, 0x0C, 0x04, 0x03, 0x04, 0x01, 0x04, 0x02, 0x05, 0x02, 0x06,
          0x02, 0x02, 0x02, 0x00, 0x00>>

      assert {:ok, %CertificateRequest{schemes: schemes}} =
               Messages.decode(:certificate_request, bytes)

      assert schemes == [
               :ecdsa_secp256r1_sha256,
               :rsa_pkcs1_sha256,
               0x0402,
               0x0502,
               0x0602,
               0x0202
             ]
    end

    # PI-37: pion/dtls dtls12/message_certificate_request_test.go @ 105142842912,
    # TestHandshakeMessageCertificateRequest_CertificateTypesTooLong
    test "TestHandshakeMessageCertificateRequest_CertificateTypesTooLong" do
      request = %CertificateRequest{
        certificate_types: List.duplicate(:rsa_sign, 256),
        schemes: [],
        authorities: []
      }

      assert {:error, :certificate_types_too_long} = Messages.encode(request)
    end

    # IT-07: syncsynchalt/illustrated-tls @ 02699ad5cc3f, the Certificate,
    # ServerKeyExchange and ClientKeyExchange bodies (the same in TLS and DTLS)
    test "the illustrated Certificate, ServerKeyExchange and ClientKeyExchange" do
      vectors = HeDTLS.Test.Vectors.json!("illustrated_tls12/handshake.json")

      body = fn name ->
        binary_part(
          hex!(vectors["records"][name]),
          9,
          byte_size(hex!(vectors["records"][name])) - 9
        )
      end

      cert = body.("servercert")

      assert {:ok, %Certificate{certificates: [der]} = message} =
               Messages.decode(:certificate, cert)

      assert {:OTPCertificate, _, _, _} = :public_key.pkix_decode_cert(der, :otp)
      assert {:ok, ^cert} = Messages.encode(message)

      ske = body.("serverkeyexchange")

      assert {:ok, %ServerKeyExchange{group: :x25519, scheme: :rsa_pkcs1_sha256} = message} =
               Messages.decode(:server_key_exchange, ske)

      assert message.public_key == hex!(vectors["server_public_key"])
      assert byte_size(message.signature) == 256
      assert {:ok, ^ske} = Messages.encode(message)

      cke = body.("clientkeyexchange")

      assert {:ok, %ClientKeyExchange{public_key: key} = message} =
               Messages.decode(:client_key_exchange, cke)

      assert key == hex!(vectors["client_public_key"])
      assert {:ok, ^cke} = Messages.encode(message)
    end
  end

  describe "fuzzing" do
    @seeds [
      certificate_request: @certificate_request,
      certificate_verify: @certificate_verify,
      client_hello: @client_hello,
      client_key_exchange: @client_key_exchange,
      finished: @finished,
      hello_verify_request: @hello_verify_request,
      server_hello: @server_hello,
      server_key_exchange: @server_key_exchange
    ]

    # PI-38: pion/dtls pkg/protocol/handshake/fuzz_test.go @ 105142842912,
    # FuzzDtlsHandshake: its seeds decode, and any bytes give a result
    test "FuzzDtlsHandshake: seeds" do
      for {type, body} <- @seeds do
        assert {:ok, message} = Messages.decode(type, body), inspect(type)
        assert {:ok, bytes} = Handshake.encode(message, 1)
        assert {:ok, [fragment]} = Handshake.decode_fragments(bytes)
        assert {:ok, ^message} = Messages.decode(fragment.type, fragment.fragment)
      end
    end

    property "FuzzDtlsHandshake: any bytes" do
      check all(data <- one_of([binary(), handshake_like()]), max_runs: 1_000) do
        case Handshake.decode_fragments(data) do
          {:ok, fragments} ->
            for fragment <- fragments do
              result = Messages.decode(fragment.type, fragment.fragment)
              assert match?({:ok, _}, result) or match?({:error, _}, result)
            end

          {:error, :decode_error} ->
            :ok
        end
      end
    end

    property "every type decodes any body to a result, and what decodes re-encodes" do
      check all(
              type <- member_of(Keyword.keys(@seeds) ++ [:certificate, :server_hello_done]),
              body <- one_of([binary(max_length: 64), mutated(type)]),
              max_runs: 2_000
            ) do
        case Messages.decode(type, body) do
          {:ok, message} -> assert {:ok, _} = Messages.encode(message)
          {:error, reason} -> assert reason in [:decode_error, :illegal_parameter]
        end
      end
    end
  end

  # A ClientHello with every field set, changed by `fields`.
  #
  #   client_hello(cookie: "x").cookie #=> "x"
  defp client_hello(fields) do
    struct!(
      %ClientHello{
        version: 0xFEFD,
        random: @random,
        session_id: "",
        cookie: "",
        cipher_suites: [0xC02B],
        compression_methods: [0],
        extensions: []
      },
      fields
    )
  end

  # Encodes `message` as handshake message 7, decodes it again, and checks
  # that nothing changed.
  #
  #   dispatch(%Certificate{certificates: [<<1>>]}) #=> :ok
  defp dispatch(message) do
    {:ok, bytes} = Handshake.encode(message, 7)
    assert {:ok, [%Handshake{message_seq: 7} = fragment]} = Handshake.decode_fragments(bytes)
    assert {:ok, ^message} = Messages.decode(fragment.type, fragment.fragment)
    assert Handshake.encode_fragment(fragment) == bytes
  end

  # Generates bytes shaped like a handshake fragment: a known type and a
  # header whose lengths are near the real size.
  #
  #   Enum.take(handshake_like(), 1) #=> [<<1, 0, 0, 4, ...>>]
  defp handshake_like do
    gen all(
          type <- member_of([1, 2, 3, 11, 12, 13, 14, 15, 16, 20]),
          body <- binary(max_length: 48),
          length <- integer(0..60),
          offset <- integer(0..8),
          seq <- integer(0..3)
        ) do
      <<type, length::24, seq::16, offset::24, byte_size(body)::24, body::binary>>
    end
  end

  # Generates a seed body for `type` with one byte changed or cut short, to
  # reach deeper into each decoder.
  #
  #   Enum.take(mutated(:finished), 1) #=> [<<1, 1, 3, ...>>]
  defp mutated(type) do
    seed = Keyword.get(@seeds, type, @certificate)

    gen all(
          at <- integer(0..max(byte_size(seed) - 1, 0)),
          byte <- integer(0..255),
          cut <- boolean()
        ) do
      <<before::binary-size(^at), _old, rest::binary>> = seed <> <<0>>
      changed = <<before::binary, byte, rest::binary>>
      if cut, do: binary_part(changed, 0, at), else: binary_part(changed, 0, byte_size(seed))
    end
  end

  # HE-28 (mutation sweep): a ClientKeyExchange must carry a key
  test "a ClientKeyExchange with an empty key doesn't decode" do
    assert {:error, _} = HeDTLS.Handshake.Messages.decode(:client_key_exchange, <<0>>)
    assert {:ok, _} = HeDTLS.Handshake.Messages.decode(:client_key_exchange, <<1, 4>>)
  end
end
