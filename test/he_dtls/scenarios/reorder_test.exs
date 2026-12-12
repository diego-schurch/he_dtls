defmodule HeDTLS.Scenarios.ReorderTest do
  use ExUnit.Case, async: true

  alias HeDTLS.Record
  alias HeDTLS.Test.{Pair, ScriptedClient}

  # The records in a datagram.
  #
  #   records(datagram) #=> [<<22, ...>>, <<20, ...>>]
  defp records(datagram) do
    {:ok, records} = Record.split(datagram)
    records
  end

  # Gives the server each datagram in turn; returns the pair and all the
  # actions.
  #
  #   steps(pair, [d1, d2]) #=> {pair, actions}
  defp steps(pair, datagrams) do
    Enum.reduce(datagrams, {pair, []}, fn datagram, {pair, actions} ->
      pair = Pair.step(pair, datagram)
      {pair, actions ++ pair.actions}
    end)
  end

  # The client's flight (ClientKeyExchange, ChangeCipherSpec, Finished) cut
  # into records of `fragment_size` handshake bytes, as separate records.
  #
  #   flight_records(pair, 3) #=> {pair, [record, ...]}
  defp flight_records(pair, fragment_size) do
    {client, flight} = ScriptedClient.client_flight(pair.client, fragment_size: fragment_size)
    {%{pair | client: client}, records(flight)}
  end

  # The established action, wherever it is.
  #
  #   established?(actions) #=> true
  defp established?(actions), do: :established in actions

  # OS-20: openssl test/dtlstest.c @ da41929ba000, test_swap_records_dtls1,
  # case 0: the Finished before the ChangeCipherSpec in the same datagram.
  # The early epoch 1 record is kept and read once the keys change, so the
  # handshake ends at once.
  test "Finished before ChangeCipherSpec in one datagram" do
    pair = Pair.hello(Pair.config())
    {client, flight} = ScriptedClient.client_flight(pair.client)
    [exchange, change, finished] = records(flight)

    pair = Pair.step(%{pair | client: client}, exchange <> finished <> change)
    assert established?(pair.actions)
    assert pair.client.server_finished == :ok
  end

  # MB-54: mbed TLS tests/ssl-opt.sh @ ae4c2b2532fe, "DTLS proxy: delay
  # ChangeCipherSpec"; MB-62: "DTLS reordering: Buffer encrypted Finished
  # message" (delay_ccs=1): the ChangeCipherSpec arrives last, in its own
  # datagram
  test "ChangeCipherSpec delayed to the end" do
    pair = Pair.hello(Pair.config())
    {client, flight} = ScriptedClient.client_flight(pair.client)
    [exchange, change, finished] = records(flight)

    {pair, actions} = steps(%{pair | client: client}, [exchange, finished, change])
    assert established?(actions)
    assert pair.client.server_finished == :ok
  end

  # MB-61: ssl-opt.sh @ ae4c2b2532fe, "DTLS reordering: Buffer out-of-order
  # CCS message on server" (delay_cli=ClientKeyExchange): the
  # ChangeCipherSpec, and here the Finished too, come before the
  # ClientKeyExchange
  test "ClientKeyExchange delayed to the end" do
    pair = Pair.hello(Pair.config())
    {client, flight} = ScriptedClient.client_flight(pair.client)
    [exchange, change, finished] = records(flight)

    for order <- [
          [change, finished, exchange],
          [finished, change, exchange],
          [change, exchange, finished]
        ] do
      {pair, actions} = steps(%{pair | client: client}, order)
      assert established?(actions), "order #{inspect(Enum.map(order, &binary_part(&1, 0, 1)))}"
      assert pair.client.server_finished == :ok
    end
  end

  # OS-17: openssl test/dtlstest.c @ da41929ba000, test_dtls_unprocessed: a
  # record from the next epoch, before its keys exist, that will never
  # decrypt. It is kept, fails, and is dropped; the handshake goes on.
  for record_seq <- [1, 0xFF_FFFF_FFFF] do
    test "a bogus early epoch 1 record (record number #{record_seq})" do
      pair = Pair.hello(Pair.config())
      bogus = <<22, 0xFE, 0xFD, 1::16, unquote(record_seq)::48, 40::16, 0::320>>
      pair = Pair.step(pair, bogus)
      assert pair.actions == []

      {client, flight} = ScriptedClient.client_flight(pair.client)
      pair = Pair.step(%{pair | client: client}, flight)
      assert established?(pair.actions)
    end
  end

  test "only a few early epoch 1 records are kept" do
    pair = Pair.hello(Pair.config())
    {client, flight} = ScriptedClient.client_flight(pair.client)
    [exchange, change, finished] = records(flight)

    # Twenty bogus records first fill the buffer, so the real Finished is
    # not kept; the client's resend gets the handshake through
    bogus = for n <- 1..20, do: <<22, 0xFE, 0xFD, 1::16, 100 + n::48, 40::16, 0::320>>
    {pair, _} = steps(%{pair | client: client}, bogus ++ [finished, exchange, change])
    refute established?(pair.actions)

    {client, again} = ScriptedClient.resend_flight(pair.client)
    assert established?(Pair.step(%{pair | client: client}, again).actions)
  end

  # BG-12: boringssl ssl/test/runner/dtls_tests.go @ 8519ca6,
  # ReorderHandshakeFragments-Small-DTLS-TLS12; BG-13: -Large-: the
  # client's messages cut into small (here 3-byte) or larger (64-byte)
  # pieces, each record on its own, in shuffled order
  for size <- [3, 64], seed <- 1..10 do
    test "the client flight in #{size}-byte pieces, shuffled (seed #{seed})" do
      pair = Pair.hello(Pair.config())
      {pair, pieces} = flight_records(pair, unquote(size))
      :rand.seed(:exsss, unquote(seed))

      {pair, actions} = steps(pair, Enum.shuffle(pieces))
      assert established?(actions)
      assert pair.client.server_finished == :ok
    end
  end

  # BG-14: dtls_tests.go @ 8519ca6, MixCompleteMessageWithFragments-DTLS-
  # TLS12: every message sent both whole and in pieces, all mixed up.
  # Overlapping pieces agree, so they are put together.
  for seed <- 1..10 do
    test "whole messages and pieces of them, mixed (seed #{seed})" do
      pair = Pair.hello(Pair.config())
      {client, whole} = ScriptedClient.client_flight(pair.client)
      {client, pieces} = ScriptedClient.resend_flight(client, fragment_size: 5)
      :rand.seed(:exsss, unquote(seed))

      {pair, actions} =
        steps(%{pair | client: client}, Enum.shuffle(records(whole) ++ records(pieces)))

      assert established?(actions)
      assert pair.client.server_finished == :ok
    end
  end

  test "a fragmented ClientHello" do
    config = Pair.config()
    client = ScriptedClient.new()
    {client, first} = ScriptedClient.client_hello(client)
    {:reply, reply} = HeDTLS.check_hello(first, Pair.peer(), config)
    {client, [{:handshake, _, %{cookie: cookie}}]} = ScriptedClient.receive(client, reply)

    hello = %HeDTLS.Handshake.ClientHello{
      version: 0xFEFD,
      random: client.random,
      session_id: "",
      cookie: cookie,
      cipher_suites: client.cipher_suites,
      compression_methods: [0],
      extensions: client.extensions
    }

    {client, pieces} =
      ScriptedClient.handshake(%{client | transcript: []}, hello, fragment_size: 80)

    [head | rest] = records(pieces)

    # The first piece is enough for check_hello/3 to see the cookie; the
    # later pieces go to the connection it makes (OpenSSL's client cuts its
    # ClientHello like this at small datagram sizes)
    assert :new = HeDTLS.check_hello(head, Pair.peer(), config)

    for piece <- rest do
      assert :not_hello = HeDTLS.check_hello(piece, Pair.peer(), config)
    end

    pair = %{conn: HeDTLS.new_server(config, Pair.peer()), client: client, actions: [], items: []}
    {pair, actions} = steps(pair, Enum.reverse(rest) ++ [head])
    assert [{:send, _} | _] = actions

    {client, flight} = ScriptedClient.client_flight(pair.client)
    assert Pair.step(%{pair | client: client}, flight).client.server_finished == :ok
  end
end
