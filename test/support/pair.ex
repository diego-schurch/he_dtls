defmodule HeDTLS.Test.Pair do
  @moduledoc """
  Runs a handshake between a `HeDTLS.Test.ScriptedClient` and a HeDTLS
  server connection, in memory, with nothing lost.

  `hello/2` stops after the server's first flight, so a test can send a
  broken client flight; `connect/2` runs the whole handshake.
  """

  alias HeDTLS.Test.{Certs, ScriptedClient}

  @peer {{192, 0, 2, 1}, 4433}

  @typedoc "Where a handshake got to: the server conn, the client, and the server's actions."
  @type t() :: %{conn: term(), client: ScriptedClient.t(), actions: list(), items: list()}

  @doc """
  The address tests use for the client.

  ## Examples

      iex> HeDTLS.Test.Pair.peer()
      {{192, 0, 2, 1}, 4433}

  """
  @spec peer() :: {:inet.ip_address(), :inet.port_number()}
  def peer, do: @peer

  @doc """
  A server config with the test certificate of a key type (`:ecdsa` by
  default) and any other options.

  ## Examples

      iex> HeDTLS.Test.Pair.config(groups: [:secp256r1]).groups
      [:secp256r1]

  """
  @spec config(keyword()) :: HeDTLS.Config.t()
  def config(options \\ []) do
    {type, options} = Keyword.pop(options, :key_type, :ecdsa)
    server = Certs.get(type).server
    HeDTLS.Config.new!([cert: server.cert, key: server.key] ++ options)
  end

  @doc """
  Runs the cookie exchange and gives the ClientHello with the cookie to a
  new server conn. `client_options` go to `ScriptedClient.new/1`.

  Returns the conn, the client (which has read the server's flight), the
  server's actions, and what the client read.

  ## Examples

      iex> %{items: items} = HeDTLS.Test.Pair.hello(HeDTLS.Test.Pair.config())
      iex> for {:handshake, _seq, message} <- items, do: message.__struct__
      [HeDTLS.Handshake.ServerHello, HeDTLS.Handshake.Certificate, HeDTLS.Handshake.ServerKeyExchange, HeDTLS.Handshake.ServerHelloDone]

  """
  @spec hello(HeDTLS.Config.t(), keyword()) :: t()
  def hello(config, client_options \\ []) do
    {client, first} = ScriptedClient.client_hello(ScriptedClient.new(client_options))
    {:reply, reply} = HeDTLS.check_hello(first, @peer, config)
    {client, [{:handshake, _, %{cookie: cookie}}]} = ScriptedClient.receive(client, reply)

    {client, second} = ScriptedClient.client_hello(client, cookie)
    :new = HeDTLS.check_hello(second, @peer, config)

    conn = HeDTLS.new_server(config, @peer)
    step(%{conn: conn, client: client, actions: [], items: []}, second)
  end

  @doc """
  Runs a whole handshake. `flight_options` go to
  `ScriptedClient.client_flight/2`.

  ## Examples

      iex> %{actions: actions, client: client} = HeDTLS.Test.Pair.connect(HeDTLS.Test.Pair.config())
      iex> {:established in actions, client.server_finished}
      {true, :ok}

  """
  @spec connect(HeDTLS.Config.t(), keyword(), keyword()) :: t()
  def connect(config, client_options \\ [], flight_options \\ []) do
    pair = hello(config, client_options)
    {client, flight} = ScriptedClient.client_flight(pair.client, flight_options)
    step(%{pair | client: client}, flight)
  end

  @doc """
  Gives one datagram to the server conn, and every datagram it sends to the
  client. The actions and items are this step's only.

  ## Examples

      iex> pair = HeDTLS.Test.Pair.connect(HeDTLS.Test.Pair.config())
      iex> {client, datagram} = HeDTLS.Test.ScriptedClient.application_data(pair.client, "ping")
      iex> HeDTLS.Test.Pair.step(%{pair | client: client}, datagram).actions
      [{:data, "ping"}]

  """
  @spec step(t(), iodata()) :: t()
  def step(pair, datagram) do
    {conn, actions} = HeDTLS.handle_datagram(pair.conn, IO.iodata_to_binary(datagram))
    {client, items} = deliver(pair.client, actions)
    %{pair | conn: conn, client: client, actions: actions, items: items}
  end

  @doc """
  Gives the client every `{:send, datagram}` in a list of actions.

  ## Examples

      iex> client = HeDTLS.Test.ScriptedClient.new()
      iex> {_client, items} = HeDTLS.Test.Pair.deliver(client, [{:send, <<21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 10>>}])
      iex> items
      [{:alert, :fatal, :unexpected_message}]

  """
  @spec deliver(ScriptedClient.t(), list()) :: {ScriptedClient.t(), list()}
  def deliver(client, actions) do
    Enum.reduce(actions, {client, []}, fn
      {:send, datagram}, {client, items} ->
        {client, new} = ScriptedClient.receive(client, datagram)
        {client, items ++ new}

      _action, acc ->
        acc
    end)
  end
end
