defmodule HeDTLS.MemoryTest do
  # HE-23: what a connection keeps must not hold on to whole datagrams.
  # On the BEAM a piece cut from a binary (a sub-binary) keeps the whole
  # binary alive; only pieces of up to 64 bytes are copied. A conn that
  # kept 65-byte pieces of 64 KB datagrams could be made to hold 64 MB
  # (1000 pieces), so each datagram here carries 30 KB of records the conn
  # drops, and the conn's state must not grow by them.
  use ExUnit.Case, async: true

  alias HeDTLS.Record
  alias HeDTLS.Test.{Certs, Pair, ScriptedClient}

  # The most a conn may hold beyond the bytes it uses.
  @slack 2_048

  # Bytes a term holds on to beyond what it uses: for each binary in it,
  # how much bigger the binary it points into is.
  #
  #   big = :binary.copy(<<0>>, 1000)
  #   wasted(%{a: binary_part(big, 0, 1)}) #=> 999
  defp wasted(term) when is_binary(term),
    do: :binary.referenced_byte_size(term) - byte_size(term)

  defp wasted(term) when is_map(term),
    do: term |> Map.to_list() |> wasted()

  defp wasted(term) when is_tuple(term),
    do: term |> Tuple.to_list() |> wasted()

  defp wasted([head | tail]), do: wasted(head) + wasted(tail)
  defp wasted(_term), do: 0

  # 30 KB of epoch 9 records, which the conn drops, to append to a datagram.
  #
  #   padding() #=> <<23, 254, 253, 0, 9, ...>> (30 KB)
  defp padding do
    for i <- 1..2, into: "" do
      {:ok, record} =
        Record.encode(%Record{
          type: :application_data,
          version: :dtls1_2,
          epoch: 9,
          sequence: i,
          fragment: :binary.copy(<<0xEE>>, 15_000)
        })

      IO.iodata_to_binary(record)
    end
  end

  # The datagram with the padding after it.
  #
  #   padded(datagram) #=> datagram <> padding()
  defp padded(datagram), do: IO.iodata_to_binary([datagram, padding()])

  test "the padding is dropped: a padded handshake completes" do
    pair = padded_handshake()
    assert :established in pair.actions
  end

  test "after a handshake of padded datagrams, the conn holds no datagram" do
    pair = padded_handshake()
    assert wasted(pair.conn) < @slack
  end

  test "pieces of a message kept for later hold no datagram" do
    certificate = Certs.client_chain()
    pair = Pair.hello(Pair.config(verify: :required, cacerts: certificate.cacerts))

    {client, flight} =
      ScriptedClient.client_flight(pair.client,
        certificate: {certificate.chain, certificate.key},
        fragment_size: 70
      )

    {:ok, records} = Record.split(IO.iodata_to_binary(flight))

    # Every other 70-byte piece of the client's Certificate, so they stay
    # apart, one per datagram, each with 30 KB after it
    pieces =
      for <<22, _::binary-size(12), 11, _::binary>> = record <- records,
          do: record

    assert length(pieces) > 6

    pair =
      pieces
      |> Enum.take_every(2)
      |> Enum.reduce(%{pair | client: client}, &Pair.step(&2, padded(&1)))

    assert pair.conn.incoming.pieces > 2
    assert wasted(pair.conn) < @slack
  end

  # Record.split copies each record out of the datagram, so what's left to
  # hold on to is the record: a kept piece must not keep the dropped
  # fragments that came in the same record.
  test "a kept piece holds none of the dropped fragments in its record" do
    certificate = Certs.client_chain()
    pair = Pair.hello(Pair.config(verify: :required, cacerts: certificate.cacerts))

    {client, flight} =
      ScriptedClient.client_flight(pair.client,
        certificate: {certificate.chain, certificate.key},
        fragment_size: 70
      )

    {:ok, records} = Record.split(IO.iodata_to_binary(flight))

    # A message far ahead of the window, which is dropped: 15 KB
    ahead =
      HeDTLS.Handshake.encode_fragment(%HeDTLS.Handshake{
        type: :certificate,
        length: 15_000,
        message_seq: 60,
        fragment_offset: 0,
        fragment: :binary.copy(<<0xEE>>, 15_000)
      })

    stuffed =
      for <<22, _::binary-size(12), 11, _::binary>> = record <- records do
        {:ok, decoded} = Record.decode(record)
        fragment = IO.iodata_to_binary([decoded.fragment, ahead])
        {:ok, bytes} = Record.encode(%{decoded | fragment: fragment})
        IO.iodata_to_binary(bytes)
      end

    pair =
      stuffed
      |> Enum.take_every(2)
      |> Enum.reduce(%{pair | client: client}, &Pair.step(&2, &1))

    assert pair.conn.incoming.pieces > 2
    assert wasted(pair.conn) < @slack
  end

  test "epoch 1 records that come early hold no datagram" do
    pair = Pair.hello(Pair.config())
    {client, flight} = ScriptedClient.client_flight(pair.client)
    {client, data} = ScriptedClient.application_data(client, :binary.copy("x", 1_000))

    pair = Pair.step(%{pair | client: client}, padded(data))
    assert wasted(pair.conn) < @slack

    {:ok, records} = Record.split(IO.iodata_to_binary(flight))
    {early, plain} = Enum.split_with(records, &match?(<<_, _::16, 1::16, _::binary>>, &1))
    pair = Pair.step(pair, padded(early))
    assert wasted(pair.conn) < @slack

    pair = Pair.step(pair, plain)
    assert :established in pair.actions
  end

  # A whole handshake, with a client certificate, where every client
  # datagram has the padding.
  #
  #   padded_handshake() #=> %{conn: established_conn, actions: [..., :established, ...]}
  defp padded_handshake do
    certificate = Certs.client_chain()
    config = Pair.config(verify: :required, cacerts: certificate.cacerts)
    {client, first} = ScriptedClient.client_hello(ScriptedClient.new())
    {:reply, reply} = HeDTLS.check_hello(padded(first), Pair.peer(), config)
    {client, [{:handshake, _, %{cookie: cookie}}]} = ScriptedClient.receive(client, reply)

    {client, second} = ScriptedClient.client_hello(client, cookie)
    :new = HeDTLS.check_hello(padded(second), Pair.peer(), config)
    conn = HeDTLS.new_server(config, Pair.peer())
    pair = Pair.step(%{conn: conn, client: client, actions: [], items: []}, padded(second))

    {client, flight} =
      ScriptedClient.client_flight(pair.client, certificate: {certificate.chain, certificate.key})

    Pair.step(%{pair | client: client}, padded(flight))
  end
end
