defmodule HeDTLS.Handshake.ExtensionsTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias HeDTLS.Handshake.Extensions

  doctest HeDTLS.Handshake.Extensions

  describe "payloads" do
    # PI-45: pion/dtls pkg/protocol/extension/dtls12/extensions_test.go @ 105142842912,
    # TestExtensionPayloads. Adapted for renegotiation_info: Pion keeps only
    # the length byte (wire <<7>> for 7); we read the whole opaque vector of
    # RFC 5746, so an empty one is <<0>>.
    test "TestExtensionPayloads" do
      cases = [
        {:ec_point_formats, [:uncompressed], <<0x01, 0x00>>},
        {:extended_master_secret, true, <<>>},
        {:renegotiation_info, "", <<0>>},
        {:renegotiation_info, <<7>>, <<1, 7>>},
        {:supported_groups, [:x25519, :secp256r1], <<0, 4, 0, 0x1D, 0, 0x17>>},
        {:signature_algorithms, [:ecdsa_secp256r1_sha256, :rsa_pss_rsae_sha256],
         <<0, 4, 4, 3, 8, 4>>}
      ]

      for {type, value, wire} <- cases do
        assert {:ok, ^wire} = Extensions.encode(type, value)
        assert {:ok, ^value} = Extensions.decode(type, wire)
      end
    end

    # PI-46: pion/dtls dtls12/extensions_test.go @ 105142842912,
    # TestExtensionPayloadErrors
    test "TestExtensionPayloadErrors" do
      assert {:error, :decode_error} = Extensions.decode(:ec_point_formats, <<>>)
      assert {:error, :decode_error} = Extensions.decode(:ec_point_formats, <<2, 0>>)
      assert {:error, :decode_error} = Extensions.decode(:extended_master_secret, <<0>>)
      assert {:error, :decode_error} = Extensions.decode(:renegotiation_info, <<>>)

      assert {:error, :too_large} =
               Extensions.encode(:ec_point_formats, List.duplicate(:uncompressed, 256))
    end

    test "lists are checked against their length and size rules" do
      # Empty lists are not allowed by RFC 8422 and RFC 5246
      assert {:error, :decode_error} = Extensions.decode(:supported_groups, <<0, 0>>)
      assert {:error, :decode_error} = Extensions.decode(:signature_algorithms, <<0, 0>>)
      assert {:error, :decode_error} = Extensions.decode(:ec_point_formats, <<0>>)
      # Odd lengths and lengths that don't match
      assert {:error, :decode_error} = Extensions.decode(:supported_groups, <<0, 3, 0, 0x1D, 0>>)
      assert {:error, :decode_error} = Extensions.decode(:supported_groups, <<0, 4, 0, 0x1D>>)
      # Unknown values keep their number, like GREASE (0xFAFA)
      assert {:ok, [0xFAFA, :x25519]} =
               Extensions.decode(:supported_groups, <<0, 4, 0xFA, 0xFA, 0, 0x1D>>)
    end

    test "extensions HeDTLS doesn't read are refused by decode/2" do
      assert {:error, :unsupported} = Extensions.decode(:server_name, <<>>)
      assert {:error, :unsupported} = Extensions.decode(0xFACE, <<>>)
    end

    # PI-47: pion/dtls dtls12/extensions_test.go @ 105142842912,
    # FuzzPayloadUnmarshal
    property "FuzzPayloadUnmarshal" do
      check all(
              data <- one_of([constant(<<>>), constant(<<1, 0>>), binary(max_length: 16)]),
              max_runs: 500
            ) do
        for type <- [:ec_point_formats, :extended_master_secret, :renegotiation_info] do
          case Extensions.decode(type, data) do
            {:ok, value} -> assert {:ok, ^data} = Extensions.encode(type, value)
            {:error, :decode_error} -> :ok
          end
        end
      end
    end
  end

  describe "extension lists" do
    # PI-48: pion/dtls pkg/protocol/extension/raw_test.go @ 105142842912,
    # TestRawListRoundTrip
    test "TestRawListRoundTrip" do
      wire =
        <<0x00, 0x11, 0xFA, 0xCE, 0x00, 0x03, 0x01, 0x02, 0x03, 0xFA, 0xCE, 0x00, 0x00, 0x00,
          0x10, 0x00, 0x02, 0xAA, 0xBB>>

      assert {:ok, [{0xFACE, <<1, 2, 3>>}, {0xFACE, <<>>}, {:alpn, <<0xAA, 0xBB>>}] = list} =
               Extensions.decode_list(wire)

      assert {:ok, ^wire} = Extensions.encode_list(list)
    end

    # PI-49: pion/dtls raw_test.go @ 105142842912, TestParseListErrors
    test "TestParseListErrors" do
      for wire <- [
            <<0x00>>,
            <<0x00, 0x01>>,
            <<0x00, 0x01, 0x00>>,
            <<0x00, 0x04, 0x00, 0x01, 0x00, 0x01>>
          ] do
        assert {:error, :decode_error} = Extensions.decode_list(wire)
      end
    end

    test "finding an extension by type" do
      list = [{:supported_groups, <<0, 2, 0, 0x1D>>}, {:extended_master_secret, <<>>}]
      assert Extensions.find(list, :extended_master_secret) == {:ok, <<>>}
      assert Extensions.find(list, :renegotiation_info) == :error
    end

    test "a list too long for its length field is refused" do
      assert {:error, :too_large} =
               Extensions.encode_list([{:padding, :binary.copy(<<0>>, 0xFFFF)}])
    end
  end

  describe "fuzzing whole extensions" do
    # PI-50, PI-51, PI-52: pion/dtls pkg/protocol/extension/fuzz_test.go @
    # 105142842912, FuzzExtensionSupportedGroupsUnmarshal,
    # FuzzExtensionSupportedPointFormatsUnmarshal and
    # FuzzRenegotiationInfoUnmarshal. Each seed is a whole extension (type,
    # length, data); when its data decodes, it must encode back the same.
    @seeds [
      supported_groups: [
        <<0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D>>,
        <<0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0xFA, 0xFA>>
      ],
      ec_point_formats: [
        <<0x00, 0x0B, 0x00, 0x02, 0x01, 0x00>>,
        <<0x00, 0x0B, 0x00, 0x02, 0x01, 0xFF>>
      ],
      renegotiation_info: [
        <<0xFF, 0x01, 0x00, 0x01, 0x00>>,
        <<0xFF, 0x01, 0x00, 0x03, 0x00, 0xDE, 0xAD>>
      ]
    ]

    for {type, seeds} <- @seeds do
      property "#{type} round-trips whatever decodes" do
        check all(
                wire <-
                  one_of(
                    Enum.map(unquote(Macro.escape(seeds)), &constant/1) ++
                      [binary(max_length: 24)]
                  ),
                max_runs: 500
              ) do
          with <<_type::16, length::16, data::binary-size(length)>> <- wire,
               {:ok, value} <- Extensions.decode(unquote(type), data) do
            assert {:ok, ^data} = Extensions.encode(unquote(type), value)
          end
        end
      end
    end

    test "the seeds decode as expected" do
      assert {:ok, [:x25519]} = Extensions.decode(:supported_groups, <<0x00, 0x02, 0x00, 0x1D>>)
      assert {:ok, [0xFAFA]} = Extensions.decode(:supported_groups, <<0x00, 0x02, 0xFA, 0xFA>>)
      assert {:ok, [:uncompressed]} = Extensions.decode(:ec_point_formats, <<0x01, 0x00>>)
      assert {:ok, [0xFF]} = Extensions.decode(:ec_point_formats, <<0x01, 0xFF>>)
      assert {:ok, ""} = Extensions.decode(:renegotiation_info, <<0x00>>)

      assert {:error, :decode_error} =
               Extensions.decode(:renegotiation_info, <<0x00, 0xDE, 0xAD>>)
    end
  end
end
