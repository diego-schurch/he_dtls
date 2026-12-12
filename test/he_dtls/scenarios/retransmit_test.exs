defmodule HeDTLS.Scenarios.RetransmitTest do
  use ExUnit.Case, async: true

  alias HeDTLS.Handshake.{Finished, ServerHello}
  alias HeDTLS.Test.{Pair, ScriptedClient}

  # The datagrams in a list of actions.
  #
  #   sends([{:send, "a"}, {:timer, 1000}]) #=> ["a"]
  defp sends(actions), do: for({:send, datagram} <- actions, do: IO.iodata_to_binary(datagram))

  # The handshake messages a fresh client reads from some datagrams, by
  # type: what a resend holds.
  #
  #   message_types(datagrams) #=> [:server_hello, :certificate, ...]
  defp message_types(datagrams) do
    client = ScriptedClient.new()
    {_client, items} = Pair.deliver(client, Enum.map(datagrams, &{:send, &1}))
    for {:handshake, _seq, message} <- items, do: HeDTLS.Handshake.Messages.type(message)
  end

  # The record numbers of the records in some datagrams, by epoch.
  #
  #   record_numbers(datagrams) #=> [{0, 1}, {0, 2}, ...]
  defp record_numbers(datagrams) do
    for datagram <- datagrams,
        {:ok, records} = HeDTLS.Record.split(datagram),
        <<_type, _version::16, epoch::16, sequence::48, _::binary>> <- records,
        do: {epoch, sequence}
  end

  # Fires the timer `count` times; returns the conn and each firing's actions.
  #
  #   fire(conn, 3) #=> {conn, [[{:send, _}, {:timer, 2000}], ...]}
  defp fire(conn, count) do
    Enum.map_reduce(1..count//1, conn, fn _, conn ->
      {conn, actions} = HeDTLS.handle_timeout(conn)
      {actions, conn}
    end)
    |> then(fn {all, conn} -> {conn, all} end)
  end

  @flight [:server_hello, :certificate, :server_key_exchange, :server_hello_done]

  describe "the timer" do
    # HE-18: 1 s, doubling to 60 s; every firing resends the whole flight in
    # new records
    test "doubles from 1 s to 60 s, resending the flight each time" do
      pair = Pair.hello(Pair.config())
      assert List.last(pair.actions) == {:timer, 1_000}
      first = sends(pair.actions)

      {_conn, firings} = fire(pair.conn, 9)
      timers = for actions <- firings, do: List.last(actions)
      assert timers == Enum.map([2, 4, 8, 16, 32, 60, 60, 60, 60], &{:timer, &1 * 1_000})

      for actions <- firings do
        assert message_types(sends(actions)) == @flight
      end

      # New record numbers every time
      numbers = record_numbers(first) ++ Enum.flat_map(firings, &record_numbers(sends(&1)))
      assert numbers == Enum.uniq(numbers)
    end

    test "the times come from the config" do
      pair = Pair.hello(Pair.config(retransmit: [initial: 250, max: 1_000]))
      assert List.last(pair.actions) == {:timer, 250}
      {_conn, firings} = fire(pair.conn, 4)

      assert Enum.map(firings, &List.last/1) == [
               {:timer, 500},
               {:timer, 1_000},
               {:timer, 1_000},
               {:timer, 1_000}
             ]
    end

    # PI-102: pion/dtls internal/handshake/fsm_test.go @ 105142842912,
    # TestHandshakeFSMRetransmitTimeout, "cap": 45 s doubles to the 60 s cap
    test "the cap" do
      pair = Pair.hello(Pair.config(retransmit: [initial: 45_000, max: 60_000]))
      {_conn, [actions]} = fire(pair.conn, 1)
      assert List.last(actions) == {:timer, 60_000}
    end

    # BG-04: boringssl ssl/test/runner/dtls_tests.go @ 8519ca6,
    # DTLS-Retransmit-Server-Basic-TLS12 (writeFlightBasic): every timeout
    # but the last fires, then the client's flight arrives. The handshake
    # finishes and the timer is cancelled.
    test "many timeouts, then the client's flight" do
      pair = Pair.hello(Pair.config())
      {conn, _firings} = fire(pair.conn, 12)

      {client, flight} = ScriptedClient.client_flight(pair.client)
      pair = Pair.step(%{pair | conn: conn, client: client}, flight)
      assert [{:send, _}, {:timer, :cancel}, :established] = pair.actions
      assert pair.client.server_finished == :ok
    end

    # BG-07: dtls_tests.go @ 8519ca6, DTLS-Retransmit-Timeout-TLS12.
    # BoringSSL gives up after 13 timeouts; HeDTLS keeps going at the cap,
    # and Heliostat's handshake timeout ends the session instead.
    test "the server doesn't give up by itself" do
      pair = Pair.hello(Pair.config())
      {_conn, firings} = fire(pair.conn, 30)
      assert List.last(List.last(firings)) == {:timer, 60_000}
      assert message_types(sends(List.last(firings))) == @flight
    end

    test "no timer before the first flight, nor after the handshake" do
      conn = HeDTLS.new_server(Pair.config(), Pair.peer())
      assert HeDTLS.handle_timeout(conn) == {conn, []}

      pair = Pair.connect(Pair.config())
      assert HeDTLS.handle_timeout(pair.conn) == {pair.conn, []}
    end

    test "failing or closing cancels the timer" do
      pair = Pair.hello(Pair.config())
      {_conn, actions} = HeDTLS.close(pair.conn)
      assert [{:send, _}, {:timer, :cancel}, {:closed, :normal}] = actions

      pair = Pair.connect(Pair.config(), [], verify_data: <<0::96>>)
      assert [{:send, _}, {:timer, :cancel}, {:closed, {:alert, :decrypt_error}}] = pair.actions
    end
  end

  describe "partial progress" do
    # BG-06: dtls_tests.go @ 8519ca6, DTLS-Retransmit-PartialProgress-TLS12
    # ("in DTLS 1.2, receiving a part of the next flight should not stop the
    # retransmission timer"), run against our server: half of the first
    # message arrives, the timer still resends, then the rest arrives and is
    # put together with the half kept
    test "half a ClientKeyExchange doesn't stop the timer" do
      pair = Pair.hello(Pair.config())
      {client, flight} = ScriptedClient.client_flight(pair.client)
      {:ok, [exchange | rest]} = HeDTLS.Record.split(flight)

      <<header::binary-size(13), 16, length::24, seq::16, 0::24, length::24, body::binary>> =
        exchange

      half = div(length, 2)
      first = binary_part(body, 0, half)
      second = binary_part(body, half, length - half)

      record = fn offset, piece, record_seq ->
        fragment = <<16, length::24, seq::16, offset::24, byte_size(piece)::24, piece::binary>>
        <<22, 0xFE, 0xFD, 0::16, record_seq::48, byte_size(fragment)::16, fragment::binary>>
      end

      <<22, _::16, 0::16, exchange_seq::48, _::binary>> = header
      pair = Pair.step(%{pair | client: client}, record.(0, first, exchange_seq))
      assert pair.actions == []

      {conn, [actions]} = fire(pair.conn, 1)
      assert message_types(sends(actions)) == @flight

      pair = Pair.step(%{pair | conn: conn}, [record.(half, second, exchange_seq + 10) | rest])
      assert [{:send, _}, {:timer, :cancel}, :established] = pair.actions
      assert pair.client.server_finished == :ok
    end
  end

  describe "the client resending" do
    # PI-95: pion/dtls internal/flight/handshake_cache_test.go
    # @ 105142842912, TestClientHelloRetransmit, from the server's side: the
    # ClientHello again means our flight was lost, so it is sent again, the
    # same messages (same ServerHello random)
    test "a resent ClientHello gets the flight again" do
      pair = Pair.hello(Pair.config())
      [%ServerHello{random: random} | _] = for {:handshake, _, m} <- pair.items, do: m

      {client, again} = ScriptedClient.resend_flight(pair.client)
      resent = Pair.step(%{pair | client: client}, again)
      assert message_types(sends(resent.actions)) == @flight

      [%ServerHello{random: ^random} | _] =
        for {:handshake, _, m} <-
              ScriptedClient.receive(ScriptedClient.new(), sends(resent.actions) |> Enum.join())
              |> elem(1),
            do: m

      {client, flight} = ScriptedClient.client_flight(resent.client)
      assert Pair.step(%{resent | client: client}, flight).client.server_finished == :ok
    end

    # ackFlightBasic in dtls_tests.go @ 8519ca6, DTLS 1.2: "the final flight
    # is retransmitted on receipt of the previous flight. Test the peer is
    # willing to retransmit it several times."
    test "the client's last flight again gets our last flight again, every time" do
      pair = Pair.connect(Pair.config())

      Enum.reduce(1..5, pair, fn _, pair ->
        {client, again} = ScriptedClient.resend_flight(pair.client)
        pair = Pair.step(%{pair | client: client}, again)
        assert [{:send, _}] = pair.actions
        assert [:change_cipher_spec, {:handshake, _, %Finished{}}] = pair.items
        pair
      end)
    end

    # BG-11: dtls_tests.go @ 8519ca6, DTLS-RetransmitFinished-Fragmented:
    # the client's flight again with every handshake record 2 bytes long
    # gets our last flight once, not once per piece
    test "a resent flight in 2-byte pieces gets one resend" do
      pair = Pair.connect(Pair.config())
      {client, again} = ScriptedClient.resend_flight(pair.client, fragment_size: 2)
      pair = Pair.step(%{pair | client: client}, again)
      assert [{:send, _}] = pair.actions
    end

    test "a plaintext copy of the client's Finished doesn't make us resend" do
      pair = Pair.connect(Pair.config())
      seq = pair.client.message_seq - 1
      fragment = <<20, 12::24, seq::16, 0::24, 12::24, 0::96>>
      forged = <<22, 0xFE, 0xFD, 0::16, 90::48, byte_size(fragment)::16, fragment::binary>>
      assert Pair.step(pair, forged).actions == []
    end

    test "only the last message of the client's previous flight counts" do
      pair = Pair.hello(Pair.config())

      # The first ClientHello (message_seq 0, answered by the cookie
      # exchange) again
      {_client, first} =
        ScriptedClient.client_hello(%{pair.client | message_seq: 0, record_seq: 40})

      assert Pair.step(pair, first).actions == []

      # The start of that old message with a middle piece of the
      # ClientHello that counts
      start = <<1, 4::24, 0::16, 0::24, 2::24, 0::16>>
      middle = <<1, 4::24, 1::16, 2::24, 2::24, 0::16>>

      record =
        <<22, 0xFE, 0xFD, 0::16, 41::48, byte_size(start <> middle)::16, start::binary,
          middle::binary>>

      assert Pair.step(pair, record).actions == []
    end

    test "a resent ClientHello after the handshake gets nothing" do
      pair = Pair.connect(Pair.config())

      {_client, hello} =
        ScriptedClient.client_hello(
          %{pair.client | message_seq: 1, epoch: 0, record_seq: 50},
          pair.client.cookie
        )

      assert Pair.step(pair, hello).actions == []
    end
  end

  # OS-24: openssl test/dtlstest.c @ da41929ba000,
  # test_dtls_server_retransmit: a server driven only by timeouts, with a
  # 256-byte datagram limit, still completes once the client's flight comes
  test "driven only by timeouts with 256-byte datagrams" do
    pair = Pair.hello(Pair.config(key_type: :rsa, max_datagram_size: 256))
    {conn, firings} = fire(pair.conn, 3)

    for actions <- firings, datagram <- sends(actions) do
      assert byte_size(datagram) <= 256
    end

    {client, flight} = ScriptedClient.client_flight(pair.client)
    pair = Pair.step(%{pair | conn: conn, client: client}, flight)
    assert pair.client.server_finished == :ok
  end
end
