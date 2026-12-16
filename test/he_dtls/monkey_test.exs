defmodule HeDTLS.MonkeyTest do
  # HE-26: random ("monkey") testing. A connection gets random sequences of
  # real client datagrams, broken copies of them, random records and bytes,
  # timeouts, sends and closes, starting fresh, mid-handshake or
  # established. Whatever comes, these must hold after every call:
  #
  #   * no exception, and only the documented actions
  #   * {:closed, _} at most once, and last in its list
  #   * after it, nothing: no actions, and send/2 says :closed
  #   * :established at most once, and no {:data, _} before it
  #   * every datagram sent fits max_datagram_size
  #   * timers are :cancel or between 1 ms and the configured maximum
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias HeDTLS.Test.{Pair, ScriptedClient}

  @max_timer 60_000

  # The connection to start from, with the client datagrams that fit it:
  # each a function of the client, returning the client and a datagram.
  #
  #   start(:established) #=> {pair, established?: true}
  defp start(:fresh) do
    config = Pair.config()
    {client, first} = ScriptedClient.client_hello(ScriptedClient.new())
    {:reply, reply} = HeDTLS.check_hello(first, Pair.peer(), config)
    {client, [{:handshake, _, %{cookie: cookie}}]} = ScriptedClient.receive(client, reply)
    {client, hello} = ScriptedClient.client_hello(client, cookie)
    conn = HeDTLS.new_server(config, Pair.peer())
    {%{conn: conn, client: client, actions: [], items: [], hello: hello}, false}
  end

  defp start(:handshake) do
    pair = Pair.hello(Pair.config())
    {Map.put(pair, :hello, nil), false}
  end

  defp start(:established) do
    pair = Pair.connect(Pair.config())
    {Map.put(pair, :hello, nil), true}
  end

  # One random step.
  #
  #   step() #=> a generator of {:flight}, {:bytes, binary}, :timeout, ...
  defp step do
    one_of([
      constant(:hello),
      constant(:flight),
      constant(:data),
      constant(:close_notify),
      constant(:fatal_alert),
      constant(:wrong_message),
      constant(:ccs),
      constant(:repeat),
      constant(:timeout),
      constant(:close),
      map(binary(max_length: 200), &{:send, &1}),
      map(binary(max_length: 300), &{:bytes, &1}),
      map(
        tuple(
          {member_of([20, 21, 22, 23, 24, 25]), integer(0..3), integer(0..200),
           binary(max_length: 120)}
        ),
        &{:record, &1}
      ),
      map(tuple({integer(0..2_000), integer(1..255), integer(1..400)}), &{:broken, &1})
    ])
  end

  # The datagram a step sends, if it sends one, and the client after it.
  #
  #   datagram(:flight, pair) #=> {pair, <<22, 254, 253, ...>>}
  #   datagram(:timeout, pair) #=> {pair, nil}
  defp datagram(:hello, %{hello: hello} = pair) when hello != nil,
    do: {pair, IO.iodata_to_binary(hello)}

  defp datagram(:hello, pair) do
    {_client, hello} = ScriptedClient.client_hello(ScriptedClient.new())
    {pair, IO.iodata_to_binary(hello)}
  end

  defp datagram(:flight, pair) do
    try do
      {client, flight} = ScriptedClient.client_flight(pair.client)
      {%{pair | client: client}, IO.iodata_to_binary(flight)}
    rescue
      # The client hasn't seen the server's flight yet
      _ -> {pair, nil}
    end
  end

  defp datagram(:data, pair), do: client_record(pair, &ScriptedClient.application_data(&1, "hi"))

  defp datagram(:close_notify, pair),
    do: client_record(pair, &ScriptedClient.alert(&1, :warning, :close_notify))

  defp datagram(:ccs, pair), do: client_record(pair, &ScriptedClient.change_cipher_spec/1)

  defp datagram(:fatal_alert, pair),
    do: client_record(pair, &ScriptedClient.alert(&1, :fatal, :handshake_failure))

  # A plaintext Finished where the next message goes: never right in
  # epoch 0, so the conn fails the handshake (or ignores it once done)
  defp datagram(:wrong_message, pair) do
    seq = pair.conn.incoming.next
    finished = <<20, 12::24, seq::16, 0::24, 12::24, 0::96>>
    {pair, <<22, 254, 253, 0::16, 900 + seq::48, byte_size(finished)::16, finished::binary>>}
  end

  defp datagram(:repeat, %{last: last} = pair), do: {pair, last}
  defp datagram(:repeat, pair), do: {pair, nil}
  defp datagram({:bytes, bytes}, pair), do: {pair, bytes}

  # Built by hand: Record.encode refuses the types HeDTLS doesn't know
  defp datagram({:record, {type, epoch, sequence, fragment}}, pair) do
    header = <<type, 254, 253, epoch::16, sequence::48, byte_size(fragment)::16>>
    {pair, header <> fragment}
  end

  # A real datagram with one byte changed and cut short
  defp datagram({:broken, {at, bits, keep}}, %{last: last} = pair) when byte_size(last) > 0 do
    at = rem(at, byte_size(last))
    <<before::binary-size(^at), byte, rest::binary>> = last
    broken = <<before::binary, Bitwise.bxor(byte, bits), rest::binary>>
    {pair, binary_part(broken, 0, min(keep, byte_size(broken)))}
  end

  defp datagram({:broken, _}, pair), do: {pair, nil}
  defp datagram(_step, pair), do: {pair, nil}

  # A datagram the client makes, if its state allows it.
  #
  #   client_record(pair, &ScriptedClient.change_cipher_spec/1) #=> {pair, <<20, ...>>}
  defp client_record(pair, make) do
    try do
      {client, bytes} = make.(pair.client)
      {%{pair | client: client}, IO.iodata_to_binary(bytes)}
    rescue
      _ -> {pair, nil}
    end
  end

  # Runs one step against the conn.
  #
  #   run(pair, :timeout) #=> {pair, actions}
  defp run(pair, :timeout), do: HeDTLS.handle_timeout(pair.conn) |> with_conn(pair)
  defp run(pair, :close), do: HeDTLS.close(pair.conn) |> with_conn(pair)

  defp run(pair, {:send, data}) do
    result = HeDTLS.send(pair.conn, data)
    assert match?({:ok, [_]}, result) or match?({:error, _}, result)
    {pair, {:send_result, result}}
  end

  defp run(pair, step) do
    case datagram(step, pair) do
      {pair, nil} ->
        {pair, []}

      {pair, bytes} ->
        pair = Map.put(pair, :last, bytes)
        HeDTLS.handle_datagram(pair.conn, bytes) |> with_conn(pair)
    end
  end

  # Puts the new conn into the pair, and gives the client what the conn
  # sent, so the handshake can go on from a fresh start. The scripted
  # client can choke on a server answer to random input; it then stays as
  # it was.
  #
  #   with_conn({conn, actions}, pair) #=> {%{pair | conn: conn, client: client}, actions}
  defp with_conn({conn, actions}, pair) do
    client =
      try do
        {client, _items} = Pair.deliver(pair.client, actions)
        client
      rescue
        _ -> pair.client
      end

    {%{pair | conn: conn, client: client}, actions}
  end

  # Checks one call's actions against what came before; returns the new
  # {established?, closed?}.
  #
  #   check_actions([:established], {false, false}) #=> {true, false}
  defp check_actions({:send_result, result}, {established?, closed?}) do
    if closed?, do: assert(result == {:error, :closed})
    if not established? and not closed?, do: assert(result == {:error, :not_established})
    {established?, closed?}
  end

  defp check_actions(actions, {established?, closed?}) do
    assert is_list(actions)
    if closed?, do: assert(actions == [], "actions after {:closed, _}: #{inspect(actions)}")

    Enum.each(actions, fn
      {:send, bytes} ->
        assert IO.iodata_length(bytes) <= Pair.config().max_datagram_size

      {:data, bytes} ->
        assert is_binary(bytes)

      :established ->
        :ok

      {:timer, :cancel} ->
        :ok

      {:timer, ms} ->
        assert is_integer(ms) and ms >= 1 and ms <= @max_timer

      {:closed, _reason} ->
        :ok

      other ->
        flunk("unknown action #{inspect(other)}")
    end)

    closes = Enum.count(actions, &match?({:closed, _}, &1))
    assert closes <= 1
    if closes == 1, do: assert(match?({:closed, _}, List.last(actions)))

    established_at = Enum.find_index(actions, &(&1 == :established))
    if established?, do: assert(established_at == nil, ":established twice")

    data_at = Enum.find_index(actions, &match?({:data, _}, &1))

    if data_at != nil and not established?,
      do: assert(established_at != nil and established_at < data_at, "data before :established")

    {established? or established_at != nil, closed? or closes == 1}
  end

  for from <- [:fresh, :handshake, :established] do
    property "random steps from #{from}: the rules always hold" do
      check all(steps <- list_of(step(), max_length: 25), max_runs: 150) do
        {pair, established?} = start(unquote(from))

        Enum.reduce(steps, {pair, {established?, false}}, fn step, {pair, seen} ->
          {pair, actions} = run(pair, step)
          {pair, check_actions(actions, seen)}
        end)
      end
    end
  end
end
