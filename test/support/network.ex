defmodule HeDTLS.Test.Network do
  @moduledoc """
  A whole handshake over a simulated unreliable network, with a virtual
  clock.

  The client is a `HeDTLS.Test.ScriptedClient` that behaves like a real one:
  it answers the cookie, sends its flight once the server's is complete, and
  resends its last flight when its own timer fires (1 s, doubling to 8 s).
  The server side routes each datagram the way Heliostat will
  (`HeDTLS.check_hello/3`, then the conn) and carries out the conn's
  actions, timers included. Each direction goes through a
  `HeDTLS.Test.LossyPipe`.

  Time only moves when nothing is in flight: then any delayed datagrams are
  let out, and if there are none, the clock jumps to the next timer.

      {:ok, network} = Network.run(config, c2s: [drop: 5, seed: 1])
  """

  alias HeDTLS.Test.{LossyPipe, ScriptedClient}

  @peer {{192, 0, 2, 1}, 4433}

  defstruct config: nil,
            flight: [],
            conn: nil,
            client: nil,
            phase: :hello,
            client_timer: nil,
            client_interval: 1_000,
            server_timer: nil,
            now: 0,
            c2s: nil,
            s2c: nil,
            to_server: [],
            to_client: [],
            established: false,
            server_sent: [],
            log: []

  @type t() :: %__MODULE__{}

  @doc """
  Runs one handshake. Options:

    * `:c2s`, `:s2c` - `HeDTLS.Test.LossyPipe.new/1` options for each
      direction (default: a perfect network)
    * `:client` - `HeDTLS.Test.ScriptedClient.new/1` options
    * `:flight` - `HeDTLS.Test.ScriptedClient.client_flight/2` options, such
      as a client certificate
    * `:max_time` - virtual milliseconds before giving up (default 10 min)

  Returns `{:ok, network}` when the server says `:established` and the
  client has checked the server's Finished, or `{:error, reason, network}`.

  ## Examples

      iex> {:ok, network} = HeDTLS.Test.Network.run(HeDTLS.Test.Pair.config())
      iex> {network.established, network.client.server_finished, network.now}
      {true, :ok, 0}

  """
  @spec run(HeDTLS.Config.t(), keyword()) :: {:ok, t()} | {:error, term(), t()}
  def run(config, options \\ []) do
    {client, hello} =
      ScriptedClient.client_hello(ScriptedClient.new(Keyword.get(options, :client, [])))

    network = %__MODULE__{
      flight: Keyword.get(options, :flight, []),
      config: config,
      client: client,
      c2s: LossyPipe.new(Keyword.get(options, :c2s, [])),
      s2c: LossyPipe.new(Keyword.get(options, :s2c, [])),
      client_timer: 1_000
    }

    network |> to_server(hello) |> loop(Keyword.get(options, :max_time, 600_000))
  end

  @doc """
  What the pipes did to each datagram, by direction, for failure messages.

  ## Examples

      iex> {:ok, network} = HeDTLS.Test.Network.run(HeDTLS.Test.Pair.config())
      iex> %{c2s: [{0, :passed} | _]} = HeDTLS.Test.Network.events(network)

  """
  @spec events(t()) :: %{c2s: list(), s2c: list()}
  def events(network),
    do: %{c2s: LossyPipe.events(network.c2s), s2c: LossyPipe.events(network.s2c)}

  # Runs until done, stuck, or out of time.
  #
  #   loop(network, 600_000) #=> {:ok, network}
  defp loop(network, max_time) do
    cond do
      network.established and network.phase == :done ->
        {:ok, network}

      network.conn != nil and network.conn.state == :closed ->
        {:error, {:server_closed, network.log}, network}

      network.now > max_time ->
        {:error, :out_of_time, network}

      network.to_server != [] ->
        [datagram | rest] = network.to_server
        loop(server_receives(%{network | to_server: rest}, datagram), max_time)

      network.to_client != [] ->
        [datagram | rest] = network.to_client
        loop(client_receives(%{network | to_client: rest}, datagram), max_time)

      network.c2s.delayed != [] or network.s2c.delayed != [] ->
        {c2s, up} = LossyPipe.flush(network.c2s)
        {s2c, down} = LossyPipe.flush(network.s2c)
        loop(%{network | c2s: c2s, s2c: s2c, to_server: up, to_client: down}, max_time)

      true ->
        case next_timer(network) do
          nil -> {:error, :stuck, network}
          {at, who} -> loop(fire(%{network | now: at}, who), max_time)
        end
    end
  end

  # The earliest timer, if any.
  #
  #   next_timer(%{server_timer: 2000, client_timer: 1000}) #=> {1000, :client}
  defp next_timer(network) do
    [{network.server_timer, :server}, {network.client_timer, :client}]
    |> Enum.reject(fn {at, _} -> at == nil end)
    |> Enum.min_by(&elem(&1, 0), fn -> nil end)
  end

  # Fires a timer.
  #
  #   fire(network, :server) #=> network after handle_timeout/1
  defp fire(network, :server) do
    {conn, actions} = HeDTLS.handle_timeout(network.conn)
    carry_out(%{network | conn: conn, server_timer: nil}, actions)
  end

  defp fire(network, :client) do
    interval = min(network.client_interval * 2, 8_000)
    {client, datagram} = ScriptedClient.resend_flight(network.client)

    network = %{
      network
      | client: client,
        client_interval: interval,
        client_timer: network.now + interval
    }

    to_server(network, datagram)
  end

  # The server side gets a datagram: routed as Heliostat will route it.
  #
  #   server_receives(network, datagram) #=> network
  defp server_receives(network, datagram) do
    case {HeDTLS.check_hello(datagram, @peer, network.config), network.conn} do
      {:new, nil} -> handle(network, HeDTLS.new_server(network.config, @peer), datagram)
      {:new, conn} -> handle(network, conn, datagram)
      {:not_hello, nil} -> network
      {:not_hello, conn} -> handle(network, conn, datagram)
      {{:reply, reply}, _conn} -> to_client(network, IO.iodata_to_binary(reply))
      {:drop, _conn} -> network
    end
  end

  # Gives the conn a datagram and carries out its actions.
  #
  #   handle(network, conn, datagram) #=> network
  defp handle(network, conn, datagram) do
    {conn, actions} = HeDTLS.handle_datagram(conn, datagram)
    carry_out(%{network | conn: conn}, actions)
  end

  # Carries out the conn's actions.
  #
  #   carry_out(network, [{:send, d}, {:timer, 1000}]) #=> network
  defp carry_out(network, actions) do
    Enum.reduce(actions, network, fn
      {:send, datagram}, network ->
        datagram = IO.iodata_to_binary(datagram)
        to_client(%{network | server_sent: [datagram | network.server_sent]}, datagram)

      {:timer, :cancel}, network ->
        %{network | server_timer: nil}

      {:timer, ms}, network ->
        %{network | server_timer: network.now + ms}

      :established, network ->
        %{network | established: true}

      other, network ->
        %{network | log: [other | network.log]}
    end)
  end

  # The client gets a datagram and moves on when it has what it waits for.
  #
  #   client_receives(network, hello_verify_request) #=> network with the ClientHello sent again
  defp client_receives(network, datagram) do
    {client, items} = ScriptedClient.receive(network.client, datagram)
    network = %{network | client: client}

    case network.phase do
      :hello ->
        case for({:handshake, _, %{cookie: cookie}} <- items, do: cookie) do
          [cookie | _] -> send_client(network, :flight, &ScriptedClient.client_hello(&1, cookie))
          [] -> network
        end

      :flight ->
        if Enum.all?(
             [:server_hello, :certificate, :server_key_exchange, :server_hello_done],
             &Map.has_key?(client.server, &1)
           ),
           do: send_client(network, :finished, &ScriptedClient.client_flight(&1, network.flight)),
           else: network

      :finished ->
        if client.server_finished == :ok,
          do: %{network | phase: :done, client_timer: nil},
          else: network

      :done ->
        network
    end
  end

  # The client sends a new flight and restarts its timer.
  #
  #   send_client(network, :finished, &ScriptedClient.client_flight/1) #=> network
  defp send_client(network, phase, build) do
    {client, datagram} = build.(network.client)

    network = %{
      network
      | client: client,
        phase: phase,
        client_interval: 1_000,
        client_timer: network.now + 1_000
    }

    to_server(network, datagram)
  end

  # Puts a datagram into the client-to-server pipe; what comes out goes in
  # the server's inbox.
  #
  #   to_server(network, datagram) #=> network
  defp to_server(network, datagram) do
    {pipe, out} = LossyPipe.push(network.c2s, datagram)
    %{network | c2s: pipe, to_server: network.to_server ++ out}
  end

  # Puts a datagram into the server-to-client pipe; what comes out goes in
  # the client's inbox.
  #
  #   to_client(network, datagram) #=> network
  defp to_client(network, datagram) do
    {pipe, out} = LossyPipe.push(network.s2c, datagram)
    %{network | s2c: pipe, to_client: network.to_client ++ out}
  end
end
