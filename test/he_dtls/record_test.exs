defmodule HeDTLS.RecordTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias HeDTLS.{ChangeCipherSpec, Record}

  doctest HeDTLS.Record
  doctest HeDTLS.ChangeCipherSpec

  @max_sequence 0xFFFF_FFFF_FFFF

  describe "encode/1 and decode/1" do
    # PI-01: pion/dtls pkg/protocol/recordlayer/header_test.go @ 105142842912,
    # TestFixedRecordCodec. The Connection ID half is left for the Connection ID
    # feature (later).
    test "TestFixedRecordCodec" do
      record = %Record{
        type: :application_data,
        version: :dtls1_2,
        epoch: 0x1234,
        sequence: 0x010203040506,
        fragment: <<0xAA, 0xBB>>
      }

      want = <<23, 0xFE, 0xFD, 0x12, 0x34, 1, 2, 3, 4, 5, 6, 0, 2, 0xAA, 0xBB>>
      assert {:ok, ^want} = Record.encode(record)
      assert {:ok, ^record} = Record.decode(want)

      # One byte short, and one byte too many
      assert {:error, :truncated} = Record.decode(binary_part(want, 0, byte_size(want) - 1))
      assert {:error, :trailing_bytes} = Record.decode(want <> <<0>>)
    end

    # PI-02: pion/dtls header_test.go @ 105142842912,
    # TestFixedRecordRejectsInvalidInputs. The mutations that set a Connection
    # ID are left for that feature (later).
    test "TestFixedRecordRejectsInvalidInputs" do
      valid = %Record{
        type: :application_data,
        version: :dtls1_2,
        epoch: 0,
        sequence: 0,
        fragment: <<1>>
      }

      assert {:error, :bad_sequence} = Record.encode(%{valid | sequence: @max_sequence + 1})
      assert {:error, :bad_epoch} = Record.encode(%{valid | epoch: 0x10000})
      assert {:error, :bad_version} = Record.encode(%{valid | version: :dtls1_3})
      assert {:error, :bad_content_type} = Record.encode(%{valid | type: 0})
      assert {:error, :bad_content_type} = Record.encode(%{valid | type: 0x20})
      assert {:error, :bad_content_type} = Record.encode(%{valid | type: :tls12_cid})

      assert {:error, :too_large} =
               Record.encode(%{valid | fragment: :binary.copy(<<0>>, 65_536)})
    end

    test "decode/1 rejects records HeDTLS can't read" do
      record = fn type, version, length ->
        <<type, version::binary, 0::16, 0::48, length::16, 0::size(length)-unit(8)>>
      end

      assert {:error, :bad_content_type} = Record.decode(record.(0, <<0xFE, 0xFD>>, 1))
      assert {:error, :bad_content_type} = Record.decode(record.(25, <<0xFE, 0xFD>>, 1))
      assert {:error, :bad_version} = Record.decode(record.(22, <<0xFE, 0xFC>>, 1))
      assert {:error, :bad_version} = Record.decode(record.(22, <<0x03, 0x03>>, 1))

      assert {:error, :record_overflow} =
               Record.decode(record.(23, <<0xFE, 0xFD>>, 16_384 + 2048 + 1))

      assert {:ok, %Record{}} = Record.decode(record.(23, <<0xFE, 0xFD>>, 16_384 + 2048))
    end

    test "the first ClientHello may use the DTLS 1.0 record version" do
      bytes = <<22, 0xFE, 0xFF, 0::16, 0::48, 1::16, 1>>
      assert {:ok, %Record{version: :dtls1_0, type: :handshake}} = Record.decode(bytes)

      assert {:ok, ^bytes} =
               Record.encode(%Record{
                 type: :handshake,
                 version: :dtls1_0,
                 epoch: 0,
                 sequence: 0,
                 fragment: <<1>>
               })
    end

    # PI-03: pion/dtls header_test.go @ 105142842912,
    # FuzzRecordLayer_MarshalScan_RoundTrip
    property "FuzzRecordLayer_MarshalScan_RoundTrip" do
      check all(
              payload <- binary(max_length: 16_384),
              epoch <- integer(0..0xFFFF),
              sequence <-
                one_of([
                  integer(0..@max_sequence),
                  integer((@max_sequence + 1)..(@max_sequence * 4))
                ])
            ) do
        record = %Record{
          type: :application_data,
          version: :dtls1_2,
          epoch: epoch,
          sequence: sequence,
          fragment: payload
        }

        if sequence > @max_sequence do
          assert {:error, :bad_sequence} = Record.encode(record)
        else
          {:ok, bytes} = Record.encode(record)
          assert {:ok, [^bytes]} = Record.split(bytes)
          assert {:ok, ^record} = Record.decode(bytes)
        end
      end
    end
  end

  describe "split/1" do
    # PI-06: pion/dtls pkg/protocol/recordlayer/recordlayer_test.go @ 105142842912,
    # TestUDPDecode
    test "TestUDPDecode: Change Cipher Spec, single packet" do
      data =
        <<0x14, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x00, 0x01, 0x01>>

      assert {:ok, [^data]} = Record.split(data)
    end

    test "TestUDPDecode: Change Cipher Spec, multi packet" do
      first =
        <<0x14, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x00, 0x01, 0x01>>

      second =
        <<0x14, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x00, 0x01, 0x01>>

      assert {:ok, [^first, ^second]} = Record.split(first <> second)
    end

    test "TestUDPDecode: Invalid packet length" do
      assert {:error, :truncated, []} = Record.split(<<0x14, 0xFE>>)
    end

    test "TestUDPDecode: Packet declared invalid length" do
      data =
        <<0x14, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x00, 0xFF, 0x01>>

      assert {:error, :truncated, []} = Record.split(data)
    end

    test "an empty datagram has no records" do
      assert {:ok, []} = Record.split(<<>>)
    end

    # PI-07: pion/dtls recordlayer_test.go @ 105142842912,
    # TestUnpackDatagramMixedFixedRecords. Adapted: HeDTLS 1 has no Connection
    # ID, so a tls12_cid record (type 25) can't be framed; it ends the split
    # and the records before it are kept.
    test "TestUnpackDatagramMixedFixedRecords" do
      ordinary_first =
        <<23, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0xA1>>

      cid_record =
        <<25, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xCA, 0xFE, 0x00, 0x01,
          0xB2>>

      ordinary_last =
        <<21, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0xC3>>

      assert {:ok, [^ordinary_first, ^ordinary_last]} =
               Record.split(ordinary_first <> ordinary_last)

      datagram = ordinary_first <> cid_record <> ordinary_last
      assert {:error, :truncated, [^ordinary_first]} = Record.split(datagram)

      truncated = binary_part(datagram, 0, byte_size(datagram) - 1)
      assert {:error, :truncated, [^ordinary_first]} = Record.split(truncated)
    end

    # PI-08: pion/dtls recordlayer_test.go @ 105142842912,
    # TestUnpackDatagramTargetVersion12RejectsUnified. The DTLS 1.3 record is
    # built by hand: unified header 0x2C (no CID, 2-byte sequence, length
    # present, epoch bits 0), sequence 1, 17 bytes of ciphertext.
    test "TestUnpackDatagramTargetVersion12RejectsUnified" do
      fixed = <<21, 0xFE, 0xFD, 0::16, 0::48, 1::16, 0xA1>>
      unified = <<0x2C, 0x00, 0x01, 17::16, :binary.copy(<<0x5A>>, 17)::binary>>

      assert {:error, :unified_header, [^fixed]} = Record.split(fixed <> unified)
    end

    # PI-04: pion/dtls header_test.go @ 105142842912,
    # FuzzRecordLayer_UnpackDatagram_RoundTrip
    property "FuzzRecordLayer_UnpackDatagram_RoundTrip" do
      check all(payloads <- list_of(binary(max_length: 300), min_length: 1, max_length: 4)) do
        records =
          for {payload, i} <- Enum.with_index(payloads) do
            record = %Record{
              type: :application_data,
              version: :dtls1_2,
              epoch: 0,
              sequence: i,
              fragment: payload
            }

            {:ok, bytes} = Record.encode(record)
            bytes
          end

        datagram = IO.iodata_to_binary(records)
        assert {:ok, ^records} = Record.split(datagram)

        short = binary_part(datagram, 0, byte_size(datagram) - 1)
        assert {:error, :truncated, complete} = Record.split(short)
        assert complete == Enum.drop(records, -1)
      end
    end

    # PI-09: pion/dtls recordlayer_test.go @ 105142842912,
    # FuzzUnpackDatagram_No_Panics, with its seeds
    test "FuzzUnpackDatagram_No_Panics: seeds" do
      single =
        <<0x14, 0xFE, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x00, 0x01, 0x01>>

      multi =
        single <>
          <<0x14, 0xFE, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x00, 0x01, 0x01>>

      assert {:ok, [_]} = Record.split(single)
      assert {:ok, [_, _]} = Record.split(multi)

      assert {:error, :unified_header, []} =
               Record.split(<<0x2C, 0x01>> <> :binary.copy(<<0>>, 32))
    end

    # PI-09 and HE-20: any bytes split and decode to a result, never an
    # exception. (HE-20 covers handle_datagram/2 too once it exists.)
    property "FuzzUnpackDatagram_No_Panics: any bytes" do
      check all(data <- one_of([binary(), record_like()]), max_runs: 1_000) do
        result = Record.split(data)
        assert match?({:ok, _}, result) or match?({:error, _, _}, result)

        records = elem(result, tuple_size(result) - 1)

        for record <- records do
          assert match?({:ok, %Record{}}, Record.decode(record)) or
                   match?({:error, _}, Record.decode(record))
        end
      end
    end
  end

  describe "versions" do
    # PI-42: pion/dtls pkg/protocol/version_test.go @ 105142842912,
    # TestVersionMinorMajor
    test "TestVersionMinorMajor" do
      assert Record.encode_version(:dtls1_0) == <<0xFE, 0xFF>>
      assert Record.encode_version(:dtls1_2) == <<0xFE, 0xFD>>
      assert Record.encode_version(:dtls1_3) == <<0xFE, 0xFC>>
    end

    # PI-43: pion/dtls version_test.go @ 105142842912, TestVersionFromBytes
    test "TestVersionFromBytes" do
      assert Record.decode_version(<<0xFE, 0xFF>>) == {:ok, :dtls1_0}
      assert Record.decode_version(<<0xFE, 0xFD>>) == {:ok, :dtls1_2}
      assert Record.decode_version(<<0xFE, 0xFC>>) == {:ok, :dtls1_3}
      assert Record.decode_version(<<0x03, 0x03>>) == {:error, :bad_version}
    end
  end

  describe "ChangeCipherSpec" do
    # PI-40: pion/dtls pkg/protocol/change_cipher_spec_test.go @ 105142842912,
    # TestChangeCipherSpecRoundTrip
    test "TestChangeCipherSpecRoundTrip" do
      assert :ok = ChangeCipherSpec.decode(ChangeCipherSpec.encode())
    end

    # PI-41: pion/dtls change_cipher_spec_test.go @ 105142842912,
    # TestChangeCipherSpecInvalid
    test "TestChangeCipherSpecInvalid" do
      assert {:error, :bad_change_cipher_spec} = ChangeCipherSpec.decode(<<0x00>>)
    end

    # BG-18: boringssl ssl/test/runner/change_cipher_spec_tests.go @ 8519ca628af2,
    # BadChangeCipherSpec-DTLS-1
    test "BadChangeCipherSpec-DTLS-1" do
      assert {:error, :bad_change_cipher_spec} = ChangeCipherSpec.decode(<<2>>)
    end

    # BG-19: boringssl change_cipher_spec_tests.go @ 8519ca628af2,
    # BadChangeCipherSpec-DTLS-2
    test "BadChangeCipherSpec-DTLS-2" do
      assert {:error, :bad_change_cipher_spec} = ChangeCipherSpec.decode(<<1, 1>>)
    end
  end

  # Generates bytes that start like a DTLS record, so the fuzzing reaches past
  # the first checks: a known content type, a DTLS version, a random length.
  #
  #   Enum.take(record_like(), 1) #=> [<<22, 254, 253, ...>>]
  defp record_like do
    gen all(
          type <- member_of([20, 21, 22, 23, 25, 0x2C]),
          version <- member_of([<<0xFE, 0xFD>>, <<0xFE, 0xFF>>, <<0xFE, 0xFC>>]),
          header <- binary(length: 8),
          length <- integer(0..40),
          body <- binary(max_length: 48),
          rest <- binary(max_length: 32)
        ) do
      <<type, version::binary, header::binary, length::16, body::binary, rest::binary>>
    end
  end

  # HE-28 (mutation sweep): the largest fragment the length field holds
  test "a fragment of exactly 0xFFFF bytes encodes, one more doesn't" do
    record = %HeDTLS.Record{
      type: :application_data,
      version: :dtls1_2,
      epoch: 1,
      sequence: 1,
      fragment: ""
    }

    assert {:ok, _} = HeDTLS.Record.encode(%{record | fragment: :binary.copy(<<1>>, 0xFFFF)})
    assert {:error, _} = HeDTLS.Record.encode(%{record | fragment: :binary.copy(<<1>>, 0x10000)})
  end
end
