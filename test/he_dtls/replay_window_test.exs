defmodule HeDTLS.ReplayWindowTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias HeDTLS.ReplayWindow
  alias HeDTLS.Test.{Pair, ScriptedClient}

  doctest HeDTLS.ReplayWindow

  @large 0x100000000000
  @huge 0x1000000000000

  # PT-01: pion/transport replaydetector/replaydetector_test.go @ 3537d36,
  # commonCases: {window size, input, valid, latest}. Pion's maxSeq is
  # 0x0000FFFFFFFFFFFF in every case, the same as DTLS's 48-bit limit.
  @cases %{
    "FullWidthJump" =>
      {64, [10, 9, 2 ** 32 + 10, 2 ** 32 + 9, 2 ** 32 + 9], [true, true, true, true, false],
       [true, false, true, false, false]},
    "PartialWordWindow" =>
      {127, [0, 64, 65, 0, 1, 1], [true, true, true, false, true, false],
       [true, true, true, false, false, false]},
    "ReorderedZero" => {16, [3, 0, 0, 4], [true, true, false, true], [true, false, false, true]},
    "Continuous" => {16, Enum.to_list(0..20), List.duplicate(true, 21), List.duplicate(true, 21)},
    "ValidLargeJump" =>
      {16, Enum.to_list(0..9) ++ [@large, 11, @large + 1, @large + 2, @large + 3],
       List.duplicate(true, 11) ++ [false, true, true, true],
       List.duplicate(true, 11) ++ [false, true, true, true]},
    "InvalidLargeJump" =>
      {16, Enum.to_list(0..9) ++ [@huge, 11, 12, 13, 14, 15],
       List.duplicate(true, 10) ++ [false] ++ List.duplicate(true, 5),
       List.duplicate(true, 10) ++ [false] ++ List.duplicate(true, 5)},
    "DuplicateAfterValidJump" =>
      {196, [0, 1, 2, 129, 0, 1, 2], [true, true, true, true, false, false, false],
       [true, true, true, true, false, false, false]},
    "DuplicateAfterInvalidJump" =>
      {196, [0, 1, 2, @huge, 0, 1, 2], [true, true, true, false, false, false, false],
       [true, true, true, false, false, false, false]},
    "ContinuousOffset" =>
      {16, Enum.to_list(100..114), List.duplicate(true, 15), List.duplicate(true, 15)},
    "Reordered" =>
      {128, [96, 64, 16, 80, 32, 48, 8, 24, 88, 40, 128, 56, 72, 112, 104, 120],
       List.duplicate(true, 16),
       [true] ++ List.duplicate(false, 9) ++ [true] ++ List.duplicate(false, 5)},
    "Old" =>
      {100, [24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 8, 16],
       List.duplicate(true, 14) ++ [false, false], List.duplicate(true, 14) ++ [false, false]},
    "ContinuousReplayed" =>
      {8, Enum.to_list(16..25) ++ Enum.to_list(16..25),
       List.duplicate(true, 10) ++ List.duplicate(false, 10),
       List.duplicate(true, 10) ++ List.duplicate(false, 10)},
    "ReplayedLater" =>
      {128, [16, 32, 48, 64, 80, 96, 112, 128, 16, 32, 48, 64, 80, 96, 112, 128],
       List.duplicate(true, 8) ++ List.duplicate(false, 8),
       List.duplicate(true, 8) ++ List.duplicate(false, 8)},
    "ReplayedQuick" =>
      {128, [16, 16, 32, 32, 48, 48, 64, 64, 80, 80, 96, 96, 112, 112, 128, 128],
       List.flatten(List.duplicate([true, false], 8)),
       List.flatten(List.duplicate([true, false], 8))},
    "Strict" =>
      {0, [1, 3, 2, 4, 5, 6, 7, 8, 9, 10], [true, true, false] ++ List.duplicate(true, 7),
       [true, true, false] ++ List.duplicate(true, 7)},
    "Overflow" =>
      {128, [0x0000FFFFFFFFFFFE, 0x0000FFFFFFFFFFFF, 0x0001000000000000, 0x0001000000000001],
       [true, true, false, false], [true, true, false, false]}
  }

  describe "Pion's replay detector cases" do
    for {name, {size, input, valid, latest}} <- @cases do
      test name do
        steps = Enum.zip([unquote(input), unquote(valid), unquote(latest)])

        Enum.reduce(steps, ReplayWindow.new(unquote(size)), fn {seq, valid, latest}, window ->
          assert ReplayWindow.check(window, seq) == :ok == valid, "check #{seq}"

          if valid do
            {window, newest?} = ReplayWindow.accept(window, seq)
            assert newest? == latest, "latest #{seq}"
            window
          else
            window
          end
        end)
      end
    end
  end

  # PT-02: replaydetector_test.go @ 3537d36, TestCheckSeqDoesNotCommit:
  # checking marks nothing; only accepting does (after the record decrypts)
  test "check doesn't mark a record as seen" do
    window = ReplayWindow.new(16)
    assert ReplayWindow.check(window, 5) == :ok
    assert ReplayWindow.check(window, 5) == :ok
    {window, _newest?} = ReplayWindow.accept(window, 5)
    assert ReplayWindow.check(window, 5) == :replay
  end

  property "a record is accepted once, and anything 64 or more behind the newest is refused" do
    check all(seqs <- list_of(integer(0..300), max_length: 200)) do
      Enum.reduce(seqs, {ReplayWindow.new(), MapSet.new(), nil}, fn seq, {window, seen, newest} ->
        expected =
          cond do
            MapSet.member?(seen, seq) -> :replay
            newest != nil and newest - seq >= 64 -> :replay
            true -> :ok
          end

        assert ReplayWindow.check(window, seq) == expected

        if expected == :ok do
          {window, _} = ReplayWindow.accept(window, seq)
          {window, MapSet.put(seen, seq), max(seq, newest || seq)}
        else
          {window, seen, newest}
        end
      end)
    end
  end

  describe "replays against a connection" do
    # Sends `count` messages, each with the record number `mapping.(i)`, each
    # followed by an exact replay of its datagram: every message arrives
    # once.
    #
    #   replay_run(&(&1 * 1023), 200) #=> :ok
    defp replay_run(mapping, count) do
      pair = Pair.connect(Pair.config())

      Enum.reduce(0..(count - 1), pair, fn i, pair ->
        message = "message #{i}"

        {client, datagram} =
          ScriptedClient.application_data(%{pair.client | record_seq: mapping.(i)}, message)

        pair = Pair.step(%{pair | client: client}, datagram)
        assert pair.actions == [{:data, message}]
        pair = Pair.step(pair, datagram)
        assert pair.actions == [], "replay of #{i} accepted"
        pair
      end)

      :ok
    end

    # BG-01: boringssl ssl/test/runner/dtls_tests.go @ 8519ca6,
    # DTLS-Replay-TLS12: 200 messages, each written twice. The client's
    # Finished was epoch 1 record 0, so messages start at record 1.
    test "every record replayed" do
      replay_run(&(&1 + 1), 200)
    end

    # BG-02: dtls_tests.go @ 8519ca6, DTLS-Replay-LargeGaps-TLS12: record
    # numbers jump by more than the window
    test "large gaps between record numbers" do
      replay_run(&((&1 + 1) * 1023), 200)
    end

    # BG-03: dtls_tests.go @ 8519ca6, DTLS-Replay-NonMonotonic-TLS12:
    # numbers count backwards in groups, then jump forwards. BoringSSL's
    # window is 256 records and its groups are 256 (in ^ 255); ours is 64,
    # so the groups are 64. Group 0 would reuse the Finished's record 0, so
    # it starts at group 1.
    test "record numbers going backwards within the window" do
      replay_run(&Bitwise.bxor(&1 + 64, 63), 500)
    end

    # PI-113: pion/dtls conn_test.go @ 105142842912,
    # TestReplayMarkerUsesReceivedEpoch: each epoch has its own window, so a
    # record number used in epoch 0 is still new in epoch 1
    test "each epoch has its own window" do
      pair = Pair.hello(Pair.config())
      # Epoch 0 records 0 to 3 are taken by the two ClientHellos and the
      # client flight; epoch 1 starts again at 0
      {client, flight} = ScriptedClient.client_flight(pair.client)
      pair = Pair.step(%{pair | client: client}, flight)
      assert :established in pair.actions

      # A replay of the whole client flight changes nothing
      assert Pair.step(pair, flight).actions == []
    end
  end

  # HE-28 (mutation sweep): only a size of 0 or more makes a window
  test "new/1 takes sizes of 0 and up only" do
    assert %HeDTLS.ReplayWindow{size: 0} = HeDTLS.ReplayWindow.new(0)
    assert_raise FunctionClauseError, fn -> HeDTLS.ReplayWindow.new(-1) end
    # Through apply/3: the compiler would flag a literal atom here
    assert_raise FunctionClauseError, fn -> apply(HeDTLS.ReplayWindow, :new, [:big]) end
  end
end
