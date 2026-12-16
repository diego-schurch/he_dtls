defmodule HeDTLS.CVETest do
  # Regression tests for DTLS bugs found in other stacks: the CV rows in
  # test/CATALOG.md. Each test sends what exploited the bug and checks that
  # HeDTLS stays bounded, doesn't crash, and keeps the connection's rules.
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias HeDTLS.Record
  alias HeDTLS.Handshake.Reassembly
  alias HeDTLS.Test.{Pair, ScriptedClient}

  # One handshake fragment, encoded.
  #
  #   fragment(16, 33, 2, 0, <<1, 2>>) #=> <<16, 0, 0, 33, 0, 2, 0, 0, 0, 0, 0, 2, 1, 2>>
  defp fragment(type, length, message_seq, offset, bytes) do
    <<type, length::24, message_seq::16, offset::24, byte_size(bytes)::24, bytes::binary>>
  end

  # A plaintext record of `type` in `epoch`, encoded.
  #
  #   record(:handshake, 0, 7, fragment) #=> <<22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 7, ...>>
  defp record(type, epoch, sequence, fragment) do
    {:ok, bytes} =
      Record.encode(%Record{
        type: type,
        version: :dtls1_2,
        epoch: epoch,
        sequence: sequence,
        fragment: fragment
      })

    IO.iodata_to_binary(bytes)
  end

  # One epoch 0 handshake record holding all the fragments. One record, so
  # the replay window doesn't move past the client's real records.
  #
  #   one_record([fragment(...), fragment(...)]) #=> <<22, 254, 253, 0, 0, ...>>
  defp one_record(fragments), do: record(:handshake, 0, 40, IO.iodata_to_binary(fragments))

  # Whether the actions end the connection.
  #
  #   closed?([{:send, _}, {:closed, :normal}]) #=> true
  defp closed?(actions), do: Enum.any?(actions, &match?({:closed, _}, &1))

  # The client's flight after the server's, as separate records.
  #
  #   flight_records(pair) #=> {client, [cke, ccs, finished]}
  defp flight_records(pair) do
    {client, flight} = ScriptedClient.client_flight(pair.client)
    {:ok, records} = Record.split(IO.iodata_to_binary(flight))
    {client, records}
  end

  # An established pair: the handshake done, from the client's side too.
  #
  #   established() #=> %{conn: established_conn, client: client, ...}
  defp established do
    pair = Pair.connect(Pair.config())
    assert pair.conn.state == :established
    pair
  end

  # CV-01: CVE-2009-1377, OpenSSL. Records of a future epoch were queued
  # without limit. Here: at most 8 epoch 1 records wait, and other epochs
  # are dropped.
  test "CVE-2009-1377: records of future epochs wait in a bounded queue" do
    pair = Pair.hello(Pair.config())

    future =
      for epoch <- [1, 2, 7], seq <- 1..50, into: "" do
        record(:application_data, epoch, seq, :binary.copy(<<0xAB>>, 40))
      end

    pair = Pair.step(pair, future)
    assert length(pair.conn.early) <= 8
    refute closed?(pair.actions)

    {client, records} = flight_records(pair)
    pair = Pair.step(%{pair | client: client}, records)
    assert :established in pair.actions
  end

  # CV-02: CVE-2009-1378, OpenSSL. Fragments with message_seq far ahead
  # were kept and never freed. Here: more than 6 ahead are dropped.
  test "CVE-2009-1378: fragments far ahead are not kept" do
    pair = Pair.hello(Pair.config())
    next = pair.conn.incoming.next

    ahead =
      one_record(for seq <- (next + 7)..(next + 300), do: fragment(16, 33, seq, 0, <<1::264>>))

    pair = Pair.step(pair, ahead)
    assert pair.conn.incoming.pieces == 0

    {client, records} = flight_records(pair)
    pair = Pair.step(%{pair | client: client}, records)
    assert :established in pair.actions
  end

  # CV-03: CVE-2009-1386, OpenSSL. A ChangeCipherSpec before the
  # ClientHello crashed the server. Here: the cookie check doesn't take it
  # for a ClientHello, and a conn given one first survives.
  test "CVE-2009-1386: a ChangeCipherSpec before the ClientHello" do
    ccs = record(:change_cipher_spec, 0, 0, <<1>>)
    assert HeDTLS.check_hello(ccs, Pair.peer(), Pair.config()) in [:not_hello, :drop]

    conn = HeDTLS.new_server(Pair.config(), Pair.peer())
    {conn, actions} = HeDTLS.handle_datagram(conn, ccs)
    refute :established in actions
    assert HeDTLS.info(conn).state != :established
  end

  # CV-04: CVE-2009-1387, OpenSSL. Out-of-sequence handshake messages
  # crashed the server. Here: the client's flight in reverse order, in one
  # datagram or one record per datagram, still completes.
  test "CVE-2009-1387: the client's flight in reverse order" do
    for together? <- [true, false] do
      pair = Pair.hello(Pair.config())
      {client, records} = flight_records(pair)
      pair = %{pair | client: client}
      reversed = Enum.reverse(records)

      pair =
        if together?,
          do: Pair.step(pair, reversed),
          else: Enum.reduce(reversed, pair, &Pair.step(&2, &1))

      established? = :established in pair.actions or pair.conn.state == :established
      assert established?, "together: #{together?}"
    end
  end

  # CV-05: CVE-2014-0195, OpenSSL. A later fragment of a message declaring
  # a longer message than the first overflowed the buffer. Here: fragments
  # that disagree on the length are never merged. Between authenticated
  # epochs the newer is refused; in epoch 0, which has no MAC, it replaces
  # the older (HE-25). A fragment reaching past its own length is refused,
  # and a connection drops its record (RFC 6347 4.1.2.7).
  describe "CVE-2014-0195: fragments that disagree on the message length" do
    test "in the buffer" do
      longer = fragment(16, 5_000, 0, 10, :binary.copy(<<2>>, 4_000))
      first = fragment(16, 33, 0, 0, <<1::80>>)

      {:ok, buffer, :fresh} = Reassembly.push(Reassembly.new(), 1, first)
      assert {:error, :illegal_parameter} = Reassembly.push(buffer, 1, longer)

      {:ok, buffer, :fresh} = Reassembly.push(Reassembly.new(), 0, first)
      {:ok, replaced, :fresh} = Reassembly.push(buffer, 0, longer)
      assert replaced.pieces == 1
      assert %{length: 5_000, pieces: [{10, _}]} = replaced.messages[0]

      assert {:error, _} = Reassembly.push(buffer, 0, fragment(16, 33, 0, 30, <<3::80>>))
    end

    test "in a connection: dropped, and the real flight still completes" do
      pair = Pair.hello(Pair.config())
      next = pair.conn.incoming.next
      first = record(:handshake, 0, 10, fragment(16, 40, next + 4, 0, <<1::80>>))
      longer = record(:handshake, 0, 11, fragment(16, 5_000, next + 4, 10, <<2::32_000>>))

      pair = Pair.step(pair, first <> longer)
      refute closed?(pair.actions)
      assert pair.conn.incoming.pieces == 1

      {client, records} = flight_records(pair)
      pair = Pair.step(%{pair | client: client}, records)
      assert :established in pair.actions
    end
  end

  # CV-06: CVE-2014-3506 and CVE-2016-6308, OpenSSL. A fragment declaring
  # a huge message made the server allocate for it. Here: messages above
  # 100 KB are refused before anything is kept (nothing is allocated by
  # declared length), and a connection drops the record.
  test "CVE-2014-3506, CVE-2016-6308: a fragment declaring a huge message" do
    assert {:error, :too_large} =
             Reassembly.push(Reassembly.new(), 0, fragment(11, 0xFFFFFF, 0, 0, <<1::80>>))

    pair = Pair.hello(Pair.config())
    next = pair.conn.incoming.next
    huge = record(:handshake, 0, 10, fragment(11, 0xFFFFFF, next, 0, <<1::80>>))
    pair = Pair.step(pair, huge)
    refute closed?(pair.actions)
    assert pair.conn.incoming.pieces == 0

    {client, records} = flight_records(pair)
    pair = Pair.step(%{pair | client: client}, records)
    assert :established in pair.actions
  end

  # CV-07: CVE-2014-3507, OpenSSL. Zero-length fragments leaked memory.
  # Here: they add no pieces.
  test "CVE-2014-3507: zero-length fragments keep nothing" do
    pair = Pair.hello(Pair.config())
    next = pair.conn.incoming.next

    empties = one_record(for offset <- 0..33, do: fragment(16, 33, next, offset, ""))

    pair = Pair.step(pair, empties)
    assert pair.conn.incoming.pieces <= 1

    {client, records} = flight_records(pair)
    pair = Pair.step(%{pair | client: client}, records)
    assert :established in pair.actions
  end

  # CV-08: CVE-2014-8176, OpenSSL. Application data between the client's
  # ChangeCipherSpec and Finished caused an invalid free. Here: the
  # handshake completes, and no data comes out before :established.
  test "CVE-2014-8176: application data between ChangeCipherSpec and Finished" do
    pair = Pair.hello(Pair.config())
    {client, [cke, ccs, finished]} = flight_records(pair)
    {client, data} = ScriptedClient.application_data(client, "between")

    pair = Pair.step(%{pair | client: client}, [cke, ccs, data, finished])
    assert :established in pair.actions

    data_at = Enum.find_index(pair.actions, &match?({:data, _}, &1))
    established_at = Enum.find_index(pair.actions, &(&1 == :established))
    assert data_at == nil or data_at > established_at
  end

  # CV-09: CVE-2016-2179, OpenSSL. Out-of-order messages buffered during
  # the handshake were never freed. Here: whatever is buffered is gone once
  # the handshake is done.
  test "CVE-2016-2179: messages buffered during the handshake are freed" do
    pair = Pair.hello(Pair.config())
    next = pair.conn.incoming.next

    # Pieces of messages 3 to 6 ahead: within the window, so kept for now
    buffered =
      one_record(for seq <- (next + 3)..(next + 6), do: fragment(16, 100, seq, 0, <<1::560>>))

    pair = Pair.step(pair, buffered)
    assert pair.conn.incoming.pieces > 0

    {client, records} = flight_records(pair)
    pair = Pair.step(%{pair | client: client}, records)
    assert :established in pair.actions
    assert pair.conn.incoming.pieces == 0
    assert pair.conn.early == []
  end

  # CV-10: CVE-2016-2181, OpenSSL. A record of a future epoch with a huge
  # sequence number moved the replay window before its MAC was checked,
  # so the real records after it were dropped as replays. Here: a record
  # that fails its MAC moves nothing.
  describe "CVE-2016-2181: a forged record with a huge sequence number" do
    test "after the handshake" do
      pair = established()
      forged = record(:application_data, 1, 0xFFFF_FFFF_FFFE, :binary.copy(<<0xAB>>, 40))
      pair = Pair.step(pair, forged)
      refute closed?(pair.actions)

      {client, data} = ScriptedClient.application_data(pair.client, "still here")
      pair = Pair.step(%{pair | client: client}, data)
      assert {:data, "still here"} in pair.actions
    end

    test "during the handshake" do
      pair = Pair.hello(Pair.config())
      forged = record(:handshake, 1, 0xFFFF_FFFF_FFFE, :binary.copy(<<0xAB>>, 40))
      pair = Pair.step(pair, forged)

      {client, records} = flight_records(pair)
      pair = Pair.step(%{pair | client: client}, records)
      assert :established in pair.actions
    end
  end

  # CV-11: CVE-2020-24585, wolfSSL. Plaintext application data in epoch 0
  # was handed to the application. Here: never, during or after the
  # handshake.
  test "CVE-2020-24585: plaintext application data in epoch 0" do
    plain = record(:application_data, 0, 50, "plaintext")

    pair = Pair.hello(Pair.config())
    pair = Pair.step(pair, plain)
    refute Enum.any?(pair.actions, &match?({:data, _}, &1))

    pair = established()
    pair = Pair.step(pair, record(:application_data, 0, 60, "plaintext"))
    refute Enum.any?(pair.actions, &match?({:data, _}, &1))
  end

  # CV-12: CVE-2020-12457, wolfSSL (TLS 1.3). ChangeCipherSpecs in a row
  # kept the server in a loop. Here: 500 in one datagram take bounded time.
  test "CVE-2020-12457: many ChangeCipherSpecs in a row" do
    pair = Pair.hello(Pair.config())
    many = for seq <- 1..500, into: "", do: record(:change_cipher_spec, 0, seq, <<1>>)

    {microseconds, _pair} = :timer.tc(fn -> Pair.step(pair, many) end)
    assert microseconds < 1_000_000
  end

  # CV-13: CVE-2022-35409, Mbed TLS. With client port reuse on, a broken
  # ClientHello from an address with a connection was read past its end.
  # Here: broken ClientHellos, to the cookie check and to a connection
  # from the same address, never crash.
  property "CVE-2022-35409: broken ClientHellos from a peer with a connection" do
    pair = established()
    {client, _first} = ScriptedClient.client_hello(ScriptedClient.new())
    {_client, hello} = ScriptedClient.client_hello(client, :binary.copy(<<7>>, 32))
    hello = IO.iodata_to_binary(hello)

    check all(
            cut <- integer(1..byte_size(hello)),
            flip <- integer(0..(byte_size(hello) - 1)),
            bits <- integer(1..255),
            max_runs: 300
          ) do
      <<before::binary-size(^flip), byte, rest::binary>> = hello
      broken = binary_part(<<before::binary, Bitwise.bxor(byte, bits), rest::binary>>, 0, cut)

      assert HeDTLS.check_hello(broken, Pair.peer(), Pair.config()) in [
               :new,
               :not_hello,
               :drop
             ] or match?({:reply, _}, HeDTLS.check_hello(broken, Pair.peer(), Pair.config()))

      assert {%HeDTLS.Connection{}, actions} = HeDTLS.handle_datagram(pair.conn, broken)
      assert is_list(actions)
    end
  end

  # HE-24 end to end: a forged epoch 0 fragment claiming the client's
  # Finished's message_seq, sent before the flight. The real Finished
  # comes in epoch 1, replaces it, and the handshake completes.
  test "HE-24: a forged piece where the client's Finished goes doesn't block it" do
    pair = Pair.hello(Pair.config())
    next = pair.conn.incoming.next
    forged = record(:handshake, 0, 10, fragment(16, 40, next + 1, 0, <<1::80>>))

    pair = Pair.step(pair, forged)
    assert pair.conn.incoming.pieces == 1

    {client, records} = flight_records(pair)
    pair = Pair.step(%{pair | client: client}, records)
    assert :established in pair.actions
  end

  # HE-25 end to end: a forged epoch 0 piece where the client's
  # ClientKeyExchange goes, sent before the flight. The real one comes
  # after it, in epoch 0 too, and replaces it.
  test "HE-25: a forged epoch 0 piece where the ClientKeyExchange goes doesn't block it" do
    pair = Pair.hello(Pair.config())
    next = pair.conn.incoming.next
    forged = record(:handshake, 0, 10, fragment(16, 40, next, 0, <<1::80>>))

    pair = Pair.step(pair, forged)
    assert pair.conn.incoming.pieces == 1

    {client, records} = flight_records(pair)
    pair = Pair.step(%{pair | client: client}, records)
    assert :established in pair.actions
  end
end
