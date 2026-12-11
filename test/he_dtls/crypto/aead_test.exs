defmodule HeDTLS.Record.ProtectionTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import HeDTLS.Test.Vectors, only: [hex!: 1, wycheproof!: 1]

  alias HeDTLS.Record
  alias HeDTLS.Record.Protection

  doctest HeDTLS.Record.Protection

  describe "Wycheproof" do
    # WP-01: C2SP/wycheproof testvectors_v1/aes_gcm_test.json @ c0cfeee06548.
    # Only 128- and 256-bit keys with 96-bit IVs: what DTLS uses.
    test "aes_gcm_test.json" do
      run_wycheproof("aes_gcm_test.json", fn group ->
        case group["keySize"] do
          128 -> :aes_128_gcm
          256 -> :aes_256_gcm
          _ -> nil
        end
      end)
    end

    # WP-02: C2SP/wycheproof testvectors_v1/chacha20_poly1305_test.json @ c0cfeee06548
    test "chacha20_poly1305_test.json" do
      run_wycheproof("chacha20_poly1305_test.json", fn _group -> :chacha20_poly1305 end)
    end

    test "key and nonce sizes DTLS never uses are refused, not raised" do
      assert :error = Protection.decrypt(:aes_128_gcm, <<0::192>>, <<0::96>>, "", <<0::128>>)
      assert :error = Protection.decrypt(:aes_128_gcm, <<0::128>>, <<0::64>>, "", <<0::128>>)
      assert :error = Protection.decrypt(:chacha20_poly1305, <<0::256>>, <<0::96>>, "", <<0::64>>)
    end
  end

  describe "Pion's record protection round trips" do
    # PI-76: pion/dtls internal/ciphersuite/record_protection12_fuzz_test.go @
    # 105142842912, FuzzGCM_RoundTrip (keys from a SHA-256 of the seed, as
    # Pion does)
    property "FuzzGCM_RoundTrip" do
      check all({plaintext, seed, sequence, epoch} <- round_trip_input()) do
        protection = protection(:aes_128_gcm, seed)
        assert_round_trip(protection, protection, plaintext, sequence, epoch)
      end
    end

    # PI-77: pion/dtls record_protection12_fuzz_test.go @ 105142842912,
    # FuzzGCM_Bidirectional_RoundTrip: two peers, each with its own write
    # keys, as the key block gives them
    property "FuzzGCM_Bidirectional_RoundTrip" do
      check all(
              {plaintext_a, seed_a, sequence_a, epoch_a} <- round_trip_input(),
              {plaintext_b, seed_b, sequence_b, epoch_b} <- round_trip_input()
            ) do
        assert_bidirectional(
          :aes_256_gcm,
          {plaintext_a, seed_a, sequence_a, epoch_a},
          {plaintext_b, seed_b, sequence_b, epoch_b}
        )
      end
    end

    # PI-78: pion/dtls record_protection12_fuzz_test.go @ 105142842912,
    # FuzzChaCha20Poly1305_RoundTrip
    property "FuzzChaCha20Poly1305_RoundTrip" do
      check all({plaintext, seed, sequence, epoch} <- round_trip_input()) do
        protection = protection(:chacha20_poly1305, seed)
        assert_round_trip(protection, protection, plaintext, sequence, epoch)
      end
    end

    # PI-79: pion/dtls record_protection12_fuzz_test.go @ 105142842912,
    # FuzzChaCha20Poly1305_Bidirectional_RoundTrip
    property "FuzzChaCha20Poly1305_Bidirectional_RoundTrip" do
      check all(
              {plaintext_a, seed_a, sequence_a, epoch_a} <- round_trip_input(),
              {plaintext_b, seed_b, sequence_b, epoch_b} <- round_trip_input()
            ) do
        assert_bidirectional(
          :chacha20_poly1305,
          {plaintext_a, seed_a, sequence_a, epoch_a},
          {plaintext_b, seed_b, sequence_b, epoch_b}
        )
      end
    end

    test "Pion's seeds" do
      for aead <- [:aes_128_gcm, :aes_256_gcm, :chacha20_poly1305],
          {plaintext, seed, sequence, epoch} <- [
            {"", "x", 0, 0},
            {<<7, 8, 9>>, "alpha", 5, 1},
            {:binary.copy(<<0>>, 2048), "left", 0x0A0B0C0D0E0F, 3}
          ] do
        protection = protection(aead, seed)
        assert_round_trip(protection, protection, plaintext, sequence, epoch)
      end
    end
  end

  describe "what a protected record is bound to" do
    property "changing any byte of the protected fragment is refused" do
      check all(
              aead <- member_of([:aes_128_gcm, :aes_256_gcm, :chacha20_poly1305]),
              plaintext <- binary(max_length: 64),
              at <- integer(0..200),
              flip <- integer(1..255)
            ) do
        protection = protection(aead, "tamper")
        {:ok, sealed} = Protection.seal(protection, record(plaintext, 1, 7))
        at = rem(at, byte_size(sealed.fragment))
        <<before::binary-size(^at), byte, rest::binary>> = sealed.fragment

        tampered = %{
          sealed
          | fragment: <<before::binary, Bitwise.bxor(byte, flip), rest::binary>>
        }

        assert {:error, :bad_record_mac} = Protection.open(protection, tampered)
      end
    end

    test "the epoch, sequence number, type and version are authenticated" do
      for aead <- [:aes_128_gcm, :aes_256_gcm, :chacha20_poly1305] do
        protection = protection(aead, "bound")
        {:ok, sealed} = Protection.seal(protection, record("hello", 1, 7))

        assert {:ok, %Record{fragment: "hello"}} = Protection.open(protection, sealed)
        assert {:error, :bad_record_mac} = Protection.open(protection, %{sealed | epoch: 2})
        assert {:error, :bad_record_mac} = Protection.open(protection, %{sealed | sequence: 8})

        assert {:error, :bad_record_mac} =
                 Protection.open(protection, %{sealed | type: :handshake})

        assert {:error, :bad_record_mac} =
                 Protection.open(protection, %{sealed | version: :dtls1_0})
      end
    end

    test "fragments too short for a nonce and tag are refused" do
      for aead <- [:aes_128_gcm, :chacha20_poly1305], size <- [0, 1, 15, 23] do
        protection = protection(aead, "short")
        record = %{record("", 1, 0) | fragment: :binary.copy(<<0>>, size)}
        assert {:error, :bad_record_mac} = Protection.open(protection, record)
      end
    end

    test "the GCM explicit nonce is the epoch and sequence number, so it never repeats" do
      protection = protection(:aes_128_gcm, "nonce")
      {:ok, sealed} = Protection.seal(protection, record("a", 0x0102, 0x030405060708))
      assert <<0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, _::binary>> = sealed.fragment
      assert byte_size(sealed.fragment) == 8 + 1 + 16

      chacha = protection(:chacha20_poly1305, "nonce")
      {:ok, sealed} = Protection.seal(chacha, record("a", 1, 1))
      assert byte_size(sealed.fragment) == 1 + 16
    end

    test "plaintext over 2^14 bytes is refused both ways" do
      protection = protection(:aes_128_gcm, "big")

      assert {:error, :too_large} =
               Protection.seal(protection, record(:binary.copy(<<0>>, 16_385), 1, 0))

      # A peer that seals too much: built by hand with the AEAD function
      plaintext = :binary.copy(<<0>>, 16_385)
      big = record(plaintext, 1, 0)
      nonce = protection.iv <> <<1::16, 0::48>>
      aad = Protection.additional_data(big, byte_size(plaintext))

      fragment =
        <<1::16, 0::48>> <>
          Protection.encrypt(:aes_128_gcm, protection.key, nonce, aad, plaintext)

      assert {:error, :record_overflow} = Protection.open(protection, %{big | fragment: fragment})
    end
  end

  test "new/3 checks key and IV sizes" do
    assert {:ok, %Protection{}} = Protection.new(:aes_128_gcm, <<0::128>>, <<0::32>>)
    assert {:error, :bad_key} = Protection.new(:aes_128_gcm, <<0::256>>, <<0::32>>)
    assert {:error, :bad_key} = Protection.new(:chacha20_poly1305, <<0::256>>, <<0::32>>)
    assert {:error, :bad_key} = Protection.new(:aes_192_gcm, <<0::192>>, <<0::32>>)
  end

  # Runs every in-scope test of a Wycheproof AEAD file: "valid" must encrypt
  # to ct <> tag and decrypt back; "invalid" must fail to decrypt.
  #
  #   run_wycheproof("aes_gcm_test.json", fn _group -> :aes_128_gcm end) #=> :ok
  defp run_wycheproof(file, aead_for) do
    count =
      for {group, test} <- wycheproof!(file),
          aead = aead_for.(group),
          aead != nil and group["ivSize"] == 96,
          reduce: 0 do
        count ->
          [key, nonce, aad, msg, ct, tag] = Enum.map(~w(key iv aad msg ct tag), &hex!(test[&1]))
          result = Protection.decrypt(aead, key, nonce, aad, ct <> tag)

          case test["result"] do
            "valid" ->
              assert Protection.encrypt(aead, key, nonce, aad, msg) == ct <> tag,
                     "tcId #{test["tcId"]}"

              assert result == {:ok, msg}, "tcId #{test["tcId"]}"

            "invalid" ->
              assert result == :error, "tcId #{test["tcId"]}: #{test["comment"]}"
          end

          count + 1
      end

    assert count > 100
  end

  # Builds a Protection the way Pion's fuzz tests do: key and IV from a
  # SHA-256 (or two, for 32-byte keys) of the seed.
  #
  #   protection(:aes_128_gcm, "x") #=> %Protection{aead: :aes_128_gcm, ...}
  defp protection(aead, seed) do
    hash = :crypto.hash(:sha256, seed)
    long = hash <> :crypto.hash(:sha256, hash)

    {key, iv} =
      case aead do
        :aes_128_gcm -> {binary_part(hash, 0, 16), binary_part(hash, 16, 4)}
        :aes_256_gcm -> {hash, binary_part(long, 32, 4)}
        :chacha20_poly1305 -> {hash, binary_part(long, 32, 12)}
      end

    {:ok, protection} = Protection.new(aead, key, iv)
    protection
  end

  # An application data record with this plaintext, epoch and sequence number.
  #
  #   record("hi", 1, 2) #=> %Record{type: :application_data, epoch: 1, sequence: 2, fragment: "hi", ...}
  defp record(plaintext, epoch, sequence) do
    %Record{
      type: :application_data,
      version: :dtls1_2,
      epoch: epoch,
      sequence: sequence,
      fragment: plaintext
    }
  end

  # Pion's fuzz input: plaintext up to 2^14 bytes, a key seed, a sequence
  # number within 48 bits and an epoch.
  #
  #   Enum.take(round_trip_input(), 1) #=> [{"", "a", 0, 0}]
  defp round_trip_input do
    tuple({
      binary(max_length: 300),
      binary(max_length: 8),
      integer(0..Record.max_sequence()),
      integer(0..0xFFFF)
    })
  end

  # Seals with one side and opens with the other, checking the plaintext
  # comes back and nothing is changed in place.
  #
  #   assert_round_trip(p, p, "x", 0, 0) #=> true
  defp assert_round_trip(sender, receiver, plaintext, sequence, epoch) do
    record = record(plaintext, epoch, sequence)
    {:ok, sealed} = Protection.seal(sender, record)
    assert sealed.fragment != plaintext or plaintext == ""
    assert {:ok, ^record} = Protection.open(receiver, sealed)
  end

  # Two peers with their own seeds: each side's writes open with the other
  # side's read keys, in both directions.
  #
  #   assert_bidirectional(:aes_256_gcm, {"a", "s1", 1, 0}, {"b", "s2", 2, 1}) #=> true
  defp assert_bidirectional(
         aead,
         {plaintext_a, seed_a, sequence_a, epoch_a},
         {plaintext_b, seed_b, sequence_b, epoch_b}
       ) do
    a_write = protection(aead, seed_a)
    b_write = protection(aead, seed_b <> "other side")
    assert_round_trip(a_write, a_write, plaintext_a, sequence_a, epoch_a)
    assert_round_trip(b_write, b_write, plaintext_b, sequence_b, epoch_b)

    # A's keys can't open B's records
    {:ok, sealed} = Protection.seal(b_write, record(plaintext_b, epoch_b, sequence_b))
    assert {:error, :bad_record_mac} = Protection.open(a_write, sealed)
  end
end
