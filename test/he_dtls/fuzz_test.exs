defmodule HeDTLS.FuzzTest do
  @moduledoc """
  Fuzzing the datagram entry point: a real client's datagrams (cookie
  exchange, ClientHello, client flight, data, close_notify), mutated and
  given to a server conn the way Heliostat routes them.

  Whatever comes in, `handle_datagram/2` and `handle_timeout/1` must not
  raise, every action must be well formed, every datagram we send must fit
  `max_datagram_size`, and nothing may follow `{:closed, reason}`.

  Runs 300 cases by default; set `FUZZ_RUNS` for a longer run:

      FUZZ_RUNS=100000 mix test test/he_dtls/fuzz_test.exs
  """

  use ExUnit.Case, async: true
  use ExUnitProperties

  import Bitwise

  alias HeDTLS.Test.{Certs, Pair, ScriptedClient}

  @runs String.to_integer(System.get_env("FUZZ_RUNS", "300"))
  @size 400

  setup_all do
    certificate = Certs.client_chain()

    config =
      Pair.config(verify: :optional, cacerts: certificate.cacerts, max_datagram_size: @size)

    {conn, datagrams} = datagrams(config, certificate)
    {:ok, config: config, conn: conn, datagrams: datagrams}
  end

  # A real client's datagrams, in order, from a handshake with a client
  # certificate: both ClientHellos, the flight cut into small pieces, a
  # resent flight, data, and close_notify. Also the server conn they were
  # made for, just after its first flight: a new conn would pick another
  # random and key, and the client's flight wouldn't fit it.
  #
  #   datagrams(config, certificate) #=> {conn, [<<22, ...>>, ...]}
  defp datagrams(config, certificate) do
    {client, first} = ScriptedClient.client_hello(ScriptedClient.new())
    {:reply, reply} = HeDTLS.check_hello(first, Pair.peer(), config)
    {client, [{:handshake, _, %{cookie: cookie}}]} = ScriptedClient.receive(client, reply)
    {client, second} = ScriptedClient.client_hello(client, cookie)

    conn = HeDTLS.new_server(config, Pair.peer())
    {conn, actions} = HeDTLS.handle_datagram(conn, second)
    {client, _items} = Pair.deliver(client, actions)

    {client, flight} =
      ScriptedClient.client_flight(client,
        certificate: {certificate.chain, certificate.key},
        fragment_size: 60
      )

    {:ok, records} = HeDTLS.Record.split(flight)
    {client, again} = ScriptedClient.resend_flight(client)
    {client, data} = ScriptedClient.application_data(client, "some data")
    {_client, close} = ScriptedClient.alert(client, :warning, :close_notify)

    # Check the unmutated stream works, so mutations start from a good one
    stream = [first, second] ++ records ++ [again, data, close]
    {_conn, all} = run(config, stream, conn)
    true = :established in all
    {conn, stream}
  end

  # Gives a stream of datagrams to a server, routed as Heliostat routes
  # them, firing the timer after every datagram, starting from `conn` (or
  # none). A ClientHello with a valid cookie after the conn closed starts a
  # new one, as a new Heliostat session would. Checks every action, and
  # that nothing follows {:closed, _} within one conn. Returns the last
  # conn and all its actions.
  #
  #   run(config, datagrams, conn) #=> {conn, actions}
  defp run(config, datagrams, conn) do
    Enum.reduce(datagrams, {conn, []}, fn datagram, {conn, actions} ->
      {conn, actions, new} =
        case {HeDTLS.check_hello(datagram, Pair.peer(), config), conn} do
          {:new, nil} -> fresh(config, datagram)
          {:new, %{state: :closed}} -> fresh(config, datagram)
          {:new, conn} -> handle(conn, actions, datagram)
          {:not_hello, nil} -> {nil, actions, []}
          {:not_hello, conn} -> handle(conn, actions, datagram)
          {{:reply, reply}, conn} -> reply(conn, actions, reply)
          {:drop, conn} -> {conn, actions, []}
        end

      {conn, timeout} = if conn, do: HeDTLS.handle_timeout(conn), else: {conn, []}
      check_actions!(new ++ timeout)
      check_closed_last!(actions ++ new ++ timeout)
      {conn, actions ++ new ++ timeout}
    end)
  end

  # A cookie reply: no conn involved, but the datagram is checked too.
  #
  #   reply(conn, actions, hello_verify_request) #=> {conn, actions, []}
  defp reply(conn, actions, datagram) do
    check_actions!([{:send, datagram}])
    {conn, actions, []}
  end

  # A new conn for a ClientHello; its actions start over.
  #
  #   fresh(config, hello) #=> {conn, [], actions}
  defp fresh(config, datagram) do
    {conn, new} = HeDTLS.handle_datagram(HeDTLS.new_server(config, Pair.peer()), datagram)
    {conn, [], new}
  end

  # A datagram for the existing conn.
  #
  #   handle(conn, actions, datagram) #=> {conn, actions, new}
  defp handle(conn, actions, datagram) do
    {conn, new} = HeDTLS.handle_datagram(conn, datagram)
    {conn, actions, new}
  end

  # Every action has a known shape, and every datagram fits.
  #
  #   check_actions!([{:send, <<22, ...>>}]) #=> :ok
  defp check_actions!(actions) do
    for action <- actions do
      case action do
        {:send, datagram} ->
          assert IO.iodata_length(datagram) <= @size

        {:data, data} ->
          assert is_binary(data)

        :established ->
          :ok

        {:timer, ms} ->
          assert ms == :cancel or (is_integer(ms) and ms > 0)

        {:closed, reason} ->
          assert reason in [:normal, :peer_closed] or
                   match?({kind, _} when kind in [:alert, :peer_alert], reason)
      end
    end

    true
  end

  # Nothing follows {:closed, reason}, across one conn's actions.
  #
  #   check_closed_last!([{:send, d}, {:closed, :normal}]) #=> :ok
  defp check_closed_last!(actions) do
    case Enum.find_index(actions, &match?({:closed, _}, &1)) do
      nil ->
        :ok

      index ->
        assert index == length(actions) - 1,
               "actions after {:closed, _}: #{inspect(Enum.drop(actions, index + 1))}"
    end
  end

  # One mutation of a stream of datagrams.
  #
  #   mutation(datagrams) #=> generator of a mutated stream
  defp mutation(datagrams) do
    count = length(datagrams)

    one_of([
      # Flip some bits in one datagram
      tuple(
        {constant(:flip), integer(0..(count - 1)),
         list_of(integer(0..4_000), min_length: 1, max_length: 8)}
      ),
      # Cut a datagram short
      tuple({constant(:truncate), integer(0..(count - 1)), integer(0..400)}),
      # Overwrite bytes with random ones
      tuple(
        {constant(:overwrite), integer(0..(count - 1)), integer(0..400),
         binary(min_length: 1, max_length: 16)}
      ),
      # Send a datagram twice, somewhere else
      tuple({constant(:duplicate), integer(0..(count - 1)), integer(0..count)}),
      # Swap two datagrams
      tuple({constant(:swap), integer(0..(count - 1)), integer(0..(count - 1))}),
      # Drop a datagram
      tuple({constant(:drop), integer(0..(count - 1))}),
      # Put the records of two datagrams into one
      tuple({constant(:join), integer(0..(count - 1)), integer(0..(count - 1))}),
      # Random bytes inserted as a datagram
      tuple({constant(:insert), integer(0..count), binary(max_length: 200)})
    ])
  end

  # Applies a mutation. Indexes were picked for the stream before earlier
  # mutations changed its length, so they wrap around the current one.
  #
  #   mutate(datagrams, {:drop, 0}) #=> tl(datagrams)
  defp mutate([], {:insert, _at, bytes}), do: [bytes]
  defp mutate([], _mutation), do: []

  defp mutate(datagrams, mutation) when is_tuple(mutation) do
    count = length(datagrams)
    [kind | args] = Tuple.to_list(mutation)

    args =
      case kind do
        k when k in [:duplicate, :insert] ->
          [rem(hd(args), count) | tl(args)] |> wrap_last(kind, count)

        k when k in [:swap, :join] ->
          Enum.map(args, &rem(&1, count))

        _ ->
          [rem(hd(args), count) | tl(args)]
      end

    apply_mutation(datagrams, List.to_tuple([kind | args]))
  end

  # The insert position of :duplicate may be one past the end.
  #
  #   wrap_last([0, 9], :duplicate, 3) #=> [0, 3]
  defp wrap_last([index, at], :duplicate, count), do: [index, rem(at, count + 1)]
  defp wrap_last(args, _kind, _count), do: args

  # Applies a mutation whose indexes fit the stream.
  #
  #   apply_mutation(datagrams, {:drop, 0}) #=> tl(datagrams)
  defp apply_mutation(datagrams, {:flip, index, bits}) do
    List.update_at(datagrams, index, fn
      "" -> ""
      datagram -> flip(datagram, bits)
    end)
  end

  defp apply_mutation(datagrams, {:truncate, index, at}),
    do: List.update_at(datagrams, index, &binary_part(&1, 0, min(at, byte_size(&1))))

  defp apply_mutation(datagrams, {:overwrite, index, at, bytes}) do
    List.update_at(datagrams, index, fn datagram ->
      at = min(at, byte_size(datagram))
      keep = byte_size(datagram) - at - byte_size(bytes)
      tail = if keep > 0, do: binary_part(datagram, at + byte_size(bytes), keep), else: ""
      binary_part(datagram, 0, at) <> bytes <> tail
    end)
  end

  defp apply_mutation(datagrams, {:duplicate, index, at}),
    do: List.insert_at(datagrams, at, Enum.at(datagrams, index))

  defp apply_mutation(datagrams, {:swap, a, b}) do
    datagrams
    |> List.replace_at(a, Enum.at(datagrams, b))
    |> List.replace_at(b, Enum.at(datagrams, a))
  end

  defp apply_mutation(datagrams, {:drop, index}), do: List.delete_at(datagrams, index)

  defp apply_mutation(datagrams, {:join, a, b}),
    do: List.replace_at(datagrams, a, Enum.at(datagrams, a) <> Enum.at(datagrams, b))

  defp apply_mutation(datagrams, {:insert, at, bytes}), do: List.insert_at(datagrams, at, bytes)

  # Flips bits of a datagram, wrapping around its length.
  #
  #   flip(<<0>>, [7]) #=> <<1>>
  defp flip(datagram, bits) do
    (fn datagram ->
       size = byte_size(datagram) * 8

       Enum.reduce(bits, datagram, fn bit, acc ->
         bit = rem(bit, max(size, 1))
         <<head::bitstring-size(^bit), b::1, tail::bitstring>> = acc
         <<head::bitstring, bxor(b, 1)::1, tail::bitstring>>
       end)
     end).(datagram)
  end

  property "mutated client traffic never breaks the server", %{
    config: config,
    conn: conn,
    datagrams: datagrams
  } do
    check all(
            mutations <- list_of(mutation(datagrams), min_length: 1, max_length: 6),
            max_runs: @runs
          ) do
      stream = Enum.reduce(mutations, datagrams, &mutate(&2, &1))
      run(config, stream, conn)
    end
  end

  property "mutated ClientHellos to new conns", %{config: config, datagrams: [first, second | _]} do
    check all(
            mutations <- list_of(mutation([first, second]), min_length: 1, max_length: 4),
            max_runs: @runs
          ) do
      stream = Enum.reduce(mutations, [first, second], &mutate(&2, &1))
      run(config, stream, nil)
    end
  end

  property "mutated datagrams to an established conn", %{
    config: config,
    conn: conn,
    datagrams: datagrams
  } do
    {conn, _actions} = run(config, Enum.drop(datagrams, -1), conn)
    assert conn.state == :established

    check all(mutation <- mutation(datagrams), max_runs: @runs) do
      for datagram <- mutate(datagrams, mutation) do
        {_conn, actions} = HeDTLS.handle_datagram(conn, datagram)
        check_actions!(actions)
        check_closed_last!(actions)
      end
    end
  end
end
