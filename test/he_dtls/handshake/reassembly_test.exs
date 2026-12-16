defmodule HeDTLS.Handshake.ReassemblyTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias HeDTLS.Handshake
  alias HeDTLS.Handshake.Reassembly

  doctest HeDTLS.Handshake.Reassembly

  # One fragment's bytes: header and data. `type` is the wire number.
  #
  #   frag(11, 15, 0, 5, <<5, 6, 7, 8, 9>>) #=> <<11, 0, 0, 15, 0, 0, 0, 0, 5, 0, 0, 5, 5, 6, 7, 8, 9>>
  defp frag(type, length, seq, offset, data) do
    <<type, length::24, seq::16, offset::24, byte_size(data)::24, data::binary>>
  end

  # A fragment of zeros, the way Pion's marshalHandshakeContent makes them.
  #
  #   zeros(11, 10, 0, 2, 2) #=> a fragment of 2 zero bytes at offset 2
  defp zeros(type, length, seq, offset, size),
    do: frag(type, length, seq, offset, <<0::size(size * 8)>>)

  # Pushes and expects it to work; returns the new buffer.
  #
  #   push!(buffer, 0, bytes) #=> buffer
  defp push!(buffer, epoch, bytes) do
    assert {:ok, buffer, _retransmit} = Reassembly.push(buffer, epoch, bytes)
    buffer
  end

  # Pops every message that is ready, as wire bytes with their epochs.
  #
  #   pop_all(buffer) #=> [{<<...>>, 0}]
  defp pop_all(buffer) do
    case Reassembly.pop(buffer) do
      {:ok, buffer, message, epoch} ->
        [{Handshake.encode_fragment(message), epoch} | pop_all(buffer)]

      :none ->
        []
    end
  end

  # PI-81: pion/dtls internal/fragmentbuffer/fragment_buffer_test.go
  # @ 105142842912, TestFragmentBuffer
  describe "Pion's TestFragmentBuffer" do
    @single <<3, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0xFE, 0xFF, 0>>
    @whole <<11, 0, 0, 15, 0, 0, 0, 0, 0, 0, 0, 15, 0::8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
             13, 14>>

    # Pion's fragment(offset): five bytes counting up from `offset`
    defp piece(offset),
      do: frag(11, 15, 0, offset, :binary.list_to_bin(Enum.to_list(offset..(offset + 4))))

    for {name, pieces, expected, epoch} <- [
          {"Single Fragment", quote(do: [@single]), quote(do: [@single]), 0},
          {"Single Fragment Epoch 3", quote(do: [@single]), quote(do: [@single]), 3},
          {"Full Width Epoch", quote(do: [piece(0), piece(5), piece(10)]), quote(do: [@whole]),
           2 ** 16 - 1},
          {"Multiple Fragments", quote(do: [piece(0), piece(5), piece(10)]), quote(do: [@whole]),
           0},
          {"Multiple Unordered Fragments", quote(do: [piece(0), piece(10), piece(5)]),
           quote(do: [@whole]), 0}
        ] do
      test name do
        buffer = Enum.reduce(unquote(pieces), Reassembly.new(), &push!(&2, unquote(epoch), &1))
        assert pop_all(buffer) == Enum.map(unquote(expected), &{&1, unquote(epoch)})
      end
    end

    test "Multiple Handshakes in Single Fragment" do
      messages = for seq <- 0..2, do: frag(3, 4, seq, 0, <<0xFE, 0xFF, 1, 1>>)
      buffer = push!(Reassembly.new(), 0, IO.iodata_to_binary(messages))
      assert pop_all(buffer) == Enum.map(messages, &{&1, 0})
    end

    # "Assert that a zero length fragment doesn't cause the fragmentBuffer to
    # enter an infinite loop"
    test "Zero Length Fragment" do
      empty = <<0::96>>
      assert pop_all(push!(Reassembly.new(), 0, empty)) == [{empty, 0}]
    end

    test "Not Aligned Fragments" do
      buffer = push!(Reassembly.new(), 0, frag(11, 15, 0, 0, <<0, 1, 2, 3, 4>>))
      buffer = push!(buffer, 0, frag(11, 15, 0, 10, <<5, 6, 7, 8, 9>>))
      assert pop_all(buffer) == []
    end
  end

  # PI-85: fragment_buffer_test.go @ 105142842912, TestFragmentBuffer_TooSmall
  test "a fragment longer than the bytes left" do
    assert Reassembly.push(
             Reassembly.new(),
             0,
             <<3, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4, 0xFE, 0xFF, 0>>
           ) ==
             {:error, :decode_error}
  end

  # PI-86: fragment_buffer_test.go @ 105142842912,
  # TestFragmentBuffer_UnmarshalInvalidHandshake
  test "part of a header" do
    assert Reassembly.push(Reassembly.new(), 0, <<3>>) == {:error, :decode_error}
  end

  # PI-87: fragment_buffer_test.go @ 105142842912,
  # TestFragmentBuffer_InvalidBatchDoesNotCommit: one bad fragment in a
  # record and none of it is kept
  test "a bad batch keeps nothing" do
    buffer = Reassembly.new()
    assert {:error, :decode_error} = Reassembly.push(buffer, 0, zeros(11, 1, 0, 0, 1) <> <<3>>)
    assert Reassembly.pop(buffer) == :none
  end

  # PI-88: fragment_buffer_test.go @ 105142842912,
  # TestFragmentBuffer_InvalidFragmentDoesNotMutateCache. Pion's "overlap"
  # case (zeros over zeros) is accepted here, because the bytes agree: see
  # the overlap tests below.
  describe "a fragment that doesn't fit what is kept changes nothing" do
    for {name, epoch, bytes} <- [
          {"cross epoch", 8, quote(do: zeros(11, 4, 0, 2, 2))},
          {"type mismatch", 7, quote(do: zeros(1, 4, 0, 2, 2))},
          {"length mismatch", 7, quote(do: zeros(11, 5, 0, 2, 2))},
          {"out of bounds", 7, quote(do: zeros(11, 4, 0, 3, 2))},
          {"conflicting duplicate", 7, quote(do: frag(11, 4, 0, 0, <<0, 1>>))}
        ] do
      test name do
        buffer = push!(Reassembly.new(), 7, zeros(11, 4, 0, 0, 2))
        assert {:error, _reason} = Reassembly.push(buffer, unquote(epoch), unquote(bytes))

        buffer = push!(buffer, 7, zeros(11, 4, 0, 2, 2))
        assert pop_all(buffer) == [{zeros(11, 4, 0, 0, 4), 7}]
      end
    end
  end

  # PI-89: fragment_buffer_test.go @ 105142842912,
  # TestFragmentBuffer_InvalidMetadataWithinBatchDoesNotCommit
  test "two fragments of one message that disagree on the type" do
    buffer = Reassembly.new()

    assert {:error, :illegal_parameter} =
             Reassembly.push(buffer, 7, zeros(11, 4, 0, 0, 2) <> zeros(1, 4, 0, 2, 2))
  end

  # PI-90: fragment_buffer_test.go @ 105142842912,
  # TestFragmentBuffer_OverlapWithinBatchDoesNotCommit. Pion refuses any
  # overlap; RFC 6347 section 4.2.3 expects overlaps (a resend may be cut
  # differently), so we accept them when the bytes agree and refuse them
  # when they don't.
  test "overlapping fragments: kept when the bytes agree, refused when they don't" do
    agree = frag(11, 4, 0, 0, <<1, 2, 3>>) <> frag(11, 4, 0, 2, <<3, 4>>)
    assert pop_all(push!(Reassembly.new(), 7, agree)) == [{frag(11, 4, 0, 0, <<1, 2, 3, 4>>), 7}]

    disagree = frag(11, 4, 0, 0, <<1, 2, 3>>) <> frag(11, 4, 0, 2, <<9, 4>>)
    assert {:error, :illegal_parameter} = Reassembly.push(Reassembly.new(), 7, disagree)
  end

  # PI-84: fragment_buffer_test.go @ 105142842912,
  # TestFragmentBufferCachedNeighbors: fragments put together around the
  # ones already kept. Pion refuses the overlapping ones; with agreeing
  # bytes we take them (see PI-90).
  test "fragments filled in around kept neighbours" do
    buffer = push!(Reassembly.new(), 0, zeros(11, 10, 0, 6, 2) <> zeros(11, 10, 0, 2, 2))
    assert pop_all(buffer) == []

    buffer =
      push!(buffer, 0, zeros(11, 10, 0, 8, 2) <> zeros(11, 10, 0, 0, 2) <> zeros(11, 10, 0, 4, 2))

    assert pop_all(buffer) == [{zeros(11, 10, 0, 0, 10), 0}]
  end

  # PI-83: fragment_buffer_test.go @ 105142842912,
  # TestFragmentBufferDuplicateBatch: a batch sent twice is kept once, and
  # a copy with one byte changed is refused. In epoch 7, as PI-88: in epoch
  # 0 the newer fragment wins instead (HE-25).
  test "a duplicate batch" do
    batch = IO.iodata_to_binary(for offset <- 0..989, do: zeros(11, 1000, 0, offset, 1))
    buffer = push!(Reassembly.new(), 7, batch)
    assert push!(buffer, 7, batch) == buffer

    changed = binary_part(batch, 0, byte_size(batch) - 1) <> <<1>>
    assert {:error, :illegal_parameter} = Reassembly.push(buffer, 7, changed)
  end

  # PI-91: fragment_buffer_test.go @ 105142842912,
  # TestFragmentBuffer_ExactDuplicateDoesNotConsumeResources
  test "an exact duplicate changes nothing" do
    buffer = push!(Reassembly.new(), 7, zeros(11, 0, 0, 0, 0) <> zeros(11, 4, 1, 0, 2))
    assert {:ok, ^buffer, :fresh} = Reassembly.push(buffer, 7, zeros(11, 4, 1, 0, 2))
  end

  # PI-82: fragment_buffer_test.go @ 105142842912, TestFragmentBuffer_Overflow
  # BG-26: boringssl ssl/test/runner/basic_tests.go @ 8519ca6,
  # LargeMessage-Reject-DTLS. A message longer than we accept is refused
  # (BoringSSL fails the handshake; we drop the record, as for any bad
  # record) and what was kept stays.
  test "a message above the size limit" do
    small = zeros(3, 3, 0, 0, 3)
    buffer = push!(Reassembly.new(), 0, small)

    too_long = Reassembly.max_message_length() + 1
    assert {:error, :too_large} = Reassembly.push(buffer, 0, zeros(11, too_long, 1, 0, 10))
    assert pop_all(buffer) == [{small, 0}]
  end

  # BG-25: basic_tests.go @ 8519ca6, LargeMessage-DTLS: a large message (51
  # certificates there; 64 KB here) in many fragments
  test "a large message in many fragments" do
    body = :crypto.strong_rand_bytes(65_536)

    buffer =
      Enum.reduce(0..65_535//1000, Reassembly.new(), fn offset, buffer ->
        push!(
          buffer,
          0,
          frag(11, 65_536, 0, offset, binary_part(body, offset, min(1000, 65_536 - offset)))
        )
      end)

    assert [{<<11, 65_536::24, 0::16, 0::24, 65_536::24, ^body::binary>>, 0}] = pop_all(buffer)
  end

  # PI-92: fragment_buffer_test.go @ 105142842912,
  # TestFragmentBuffer_CountOverflowDoesNotCommit: too many pieces in one
  # message is refused, all of the record
  test "too many separate pieces" do
    limit = Reassembly.max_pieces()
    batch = IO.iodata_to_binary(for i <- 0..limit, do: zeros(11, 100_000, 0, i * 2, 1))
    buffer = Reassembly.new()
    assert {:error, :too_large} = Reassembly.push(buffer, 0, batch)

    fits = IO.iodata_to_binary(for i <- 0..(limit - 1), do: zeros(11, 100_000, 0, i * 2, 1))
    assert {:ok, _buffer, :fresh} = Reassembly.push(buffer, 0, fits)
  end

  # BG-15: boringssl ssl/test/runner/dtls_tests.go @ 8519ca6,
  # DTLS-FragmentWindow-UpperLimit-Discard-Server-TLS12: a fragment 7 or
  # more messages ahead is dropped without an error
  test "fragments too far ahead are dropped" do
    buffer = push!(Reassembly.new(), 0, zeros(11, 2, 7, 0, 2) <> zeros(11, 2, 6, 0, 2))
    buffer = push!(buffer, 0, Enum.map_join(0..5, &zeros(11, 2, &1, 0, 2)))

    assert Enum.map(pop_all(buffer), fn {<<_, _::24, seq::16, _::binary>>, _} -> seq end) == [
             0,
             1,
             2,
             3,
             4,
             5,
             6
           ]
  end

  # PI-94: fragment_buffer_test.go @ 105142842912,
  # TestFragmentBuffer_RetransmitDetection: fragments of messages already
  # delivered are a resend; the first fragment of one says "start"
  describe "resends" do
    for {name, pieces, expected} <- [
          {"old first fragment", [{0, 0, 1, 3}], :retransmit_start},
          {"old middle fragment", [{0, 1, 1, 3}], :retransmit},
          {"old last fragment", [{0, 2, 1, 3}], :retransmit},
          {"old unfragmented message", [{0, 0, 1, 1}], :retransmit_start},
          {"old first followed by old last", [{0, 0, 1, 3}, {0, 2, 1, 3}], :retransmit_start},
          {"old first followed by current", [{0, 0, 1, 3}, {1, 0, 1, 3}], :retransmit_start},
          {"old last followed by current", [{0, 2, 1, 3}, {1, 0, 1, 3}], :retransmit},
          {"current fragment", [{1, 0, 1, 3}], :fresh}
        ] do
      test name do
        bytes =
          Enum.map_join(unquote(Macro.escape(pieces)), fn {seq, offset, size, length} ->
            zeros(11, length, seq, offset, size)
          end)

        buffer = Reassembly.advance_to(Reassembly.new(), 1)
        assert {:ok, _buffer, unquote(expected)} = Reassembly.push(buffer, 0, bytes)
      end
    end

    # PI-119: pion/dtls conn_test.go @ 105142842912,
    # TestFragmentBuffer_Retransmission
    test "the same message again after it was delivered" do
      message = frag(3, 4, 0, 0, <<0xFE, 0xFF, 1, 1>>)
      assert {:ok, buffer, :fresh} = Reassembly.push(Reassembly.new(), 0, message)
      assert {:ok, buffer, _message, 0} = Reassembly.pop(buffer)
      assert {:ok, _buffer, :retransmit_start} = Reassembly.push(buffer, 0, message)
    end
  end

  # PI-98: pion/dtls internal/flight/handshake_cache_test.go
  # @ 105142842912, TestHandshakeCachePullRejectsSequenceOverflow: after
  # message_seq 65535 nothing is new any more; the counter doesn't wrap
  test "message_seq doesn't wrap" do
    buffer = Reassembly.advance_to(Reassembly.new(), 65_535)
    buffer = push!(buffer, 0, zeros(11, 1, 65_535, 0, 1))
    assert {:ok, buffer, _message, 0} = Reassembly.pop(buffer)
    assert {:ok, _buffer, :retransmit_start} = Reassembly.push(buffer, 0, zeros(11, 1, 0, 0, 1))
  end

  # PI-115: pion/dtls conn_test.go @ 105142842912,
  # TestEmptyHandshakeRecordIsIgnored
  test "an empty handshake record changes nothing" do
    buffer = Reassembly.new()
    assert {:ok, ^buffer, :fresh} = Reassembly.push(buffer, 0, <<>>)
  end

  # HE-21: any message, cut at any byte boundaries, sent in any order with
  # duplicates, comes back whole and once
  property "a message cut any way comes back whole" do
    check all(
            body <- binary(min_length: 1, max_length: 300),
            cuts <- list_of(integer(1..max(byte_size(body) - 1, 1)), max_length: 20),
            order_seed <- integer(),
            duplicates <- integer(0..5)
          ) do
      length = byte_size(body)
      points = cuts |> Enum.filter(&(&1 < length)) |> Enum.uniq() |> Enum.sort()
      ranges = Enum.zip([0 | points], points ++ [length])

      pieces =
        for {from, to} <- ranges,
            do: frag(11, length, 0, from, binary_part(body, from, to - from))

      :rand.seed(:exsss, order_seed)
      shuffled = Enum.shuffle(pieces ++ Enum.take(pieces, duplicates))

      buffer = Enum.reduce(shuffled, Reassembly.new(), &push!(&2, 0, &1))
      assert pop_all(buffer) == [{frag(11, length, 0, 0, body), 0}]
    end
  end

  # CV-09 (CVE-2016-2179): once the handshake is done, nothing buffered for
  # it is needed, but the next message_seq still is (a resent Finished,
  # a ClientHello asking to renegotiate).
  test "clear/1 forgets every piece and keeps the next message_seq" do
    buffer =
      Reassembly.new()
      |> push!(0, frag(16, 33, 0, 0, <<1::264>>))
      |> push!(0, frag(16, 100, 3, 0, <<1::80>>))

    {:ok, buffer, _message, 0} = Reassembly.pop(buffer)
    assert buffer.pieces == 1

    cleared = Reassembly.clear(buffer)
    assert cleared.pieces == 0
    assert cleared.messages == %{}
    assert cleared.next == 1

    assert {:ok, _, :retransmit_start} =
             Reassembly.push(cleared, 0, frag(16, 33, 0, 0, <<1::264>>))
  end

  # HE-24: epoch 0 has no MAC, so anyone who knows the client's address can
  # forge its fragments. An epoch 1 fragment is authenticated: it replaces
  # epoch 0 pieces it disagrees with, so one forged record can't block the
  # client's Finished. The other way round stays refused, and so do two
  # authenticated epochs that disagree (PI-88's "cross epoch" case).
  describe "a fragment of a later epoch and pieces of an earlier one" do
    test "the later epoch replaces the earlier pieces" do
      forged = frag(16, 40, 0, 0, <<1::80>>)
      finished = frag(20, 12, 0, 0, <<2::96>>)

      buffer = Reassembly.new() |> push!(0, forged) |> push!(1, finished)
      assert buffer.pieces == 1
      assert pop_all(buffer) == [{finished, 1}]
    end

    test "an earlier epoch doesn't replace a later one" do
      finished = frag(20, 12, 0, 0, <<2::96>>)
      buffer = push!(Reassembly.new(), 1, finished)

      assert {:error, :illegal_parameter} =
               Reassembly.push(buffer, 0, frag(16, 40, 0, 0, <<1::80>>))

      assert pop_all(buffer) == [{finished, 1}]
    end

    test "two authenticated epochs still have to agree" do
      buffer = push!(Reassembly.new(), 1, frag(16, 40, 0, 0, <<1::80>>))

      assert {:error, :illegal_parameter} =
               Reassembly.push(buffer, 1, frag(20, 12, 0, 0, <<2::96>>))
    end
  end

  # HE-25: two epoch 0 fragments that disagree can't both be the client's,
  # and neither is authenticated. Keeping the first would let one forged
  # record, sent before the real one, block it for good; keeping the
  # newest lets the client's next retransmission win. Authenticated epochs
  # that disagree are still refused (PI-88).
  describe "epoch 0 fragments that disagree: the newest wins" do
    test "on the type and length" do
      forged = frag(16, 40, 0, 0, <<1::80>>)
      real = frag(16, 33, 0, 0, <<2::264>>)

      buffer = Reassembly.new() |> push!(0, forged) |> push!(0, real)
      assert buffer.pieces == 1
      assert pop_all(buffer) == [{real, 0}]
    end

    test "on overlapping bytes" do
      forged = frag(16, 33, 0, 0, <<1::80>>)
      real = frag(16, 33, 0, 0, <<2::264>>)

      buffer = Reassembly.new() |> push!(0, forged) |> push!(0, real)
      assert pop_all(buffer) == [{real, 0}]
    end

    test "the replaced pieces no longer count" do
      forged = for offset <- [0, 4, 8], do: frag(16, 40, 0, offset, <<1::16>>)
      buffer = Enum.reduce(forged, Reassembly.new(), &push!(&2, 0, &1))
      assert buffer.pieces == 3

      buffer = push!(buffer, 0, frag(16, 33, 0, 0, <<2::80>>))
      assert buffer.pieces == 1
    end

    test "a fragment that doesn't fit its own message is still refused" do
      buffer = push!(Reassembly.new(), 0, frag(16, 33, 0, 0, <<2::80>>))
      assert {:error, _} = Reassembly.push(buffer, 0, frag(16, 33, 0, 30, <<1::80>>))
      assert buffer.pieces == 1
    end

    test "in an authenticated epoch, a disagreement is still refused" do
      buffer = push!(Reassembly.new(), 1, frag(20, 12, 0, 0, <<2::96>>))

      assert {:error, :illegal_parameter} =
               Reassembly.push(buffer, 1, frag(20, 12, 0, 0, <<3::96>>))
    end
  end

  # HE-28 (mutation sweep): a message of exactly the largest length is
  # kept; one byte more is too large
  test "the largest message length is accepted, one more is not" do
    max = Reassembly.max_message_length()
    assert {:ok, _, :fresh} = Reassembly.push(Reassembly.new(), 0, frag(11, max, 0, 0, <<1>>))

    assert {:error, :too_large} =
             Reassembly.push(Reassembly.new(), 0, frag(11, max + 1, 0, 0, <<1>>))
  end
end
