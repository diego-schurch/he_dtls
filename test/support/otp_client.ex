defmodule HeDTLS.Test.OtpClient do
  @moduledoc """
  Runs OTP's own DTLS client (`:ssl` with `protocol: :dtls`) against a
  HeDTLS server, over real UDP on 127.0.0.1.

  The server side is a small process that does what Heliostat will do:
  `HeDTLS.check_hello/3` for every datagram, one conn per client address,
  and the conn's actions carried out. Everything but `{:send, _}` is sent
  to the test process as `{:he_dtls, action}`, plus
  `{:he_dtls, :hello_verify_request}` for each cookie reply.

      {:ok, server, port} = OtpClient.start_server(config)
      {:ok, socket} = OtpClient.connect(port, cacerts: [...])
  """

  @doc """
  Starts the server process for `config`, linked to the caller, which gets
  the events. Returns its pid and UDP port.

  ## Examples

      iex> {:ok, server, port} = HeDTLS.Test.OtpClient.start_server(HeDTLS.Test.Pair.config())
      iex> {is_pid(server), port > 0}
      {true, true}

  """
  @spec start_server(HeDTLS.Config.t()) :: {:ok, pid(), :inet.port_number()}
  def start_server(config) do
    owner = self()
    server = spawn_link(fn -> init(config, owner) end)

    receive do
      {:port, ^server, port} -> {:ok, server, port}
    end
  end

  @doc """
  Connects OTP's DTLS 1.2 client to the server on `port`. `options` are
  added to the client's `:ssl` options (`cacerts`, `ciphers`, `eccs`...).
  The socket is passive: read with `:ssl.recv/3`.

  ## Examples

      iex> HeDTLS.Test.OtpClient.connect(1, [cacerts: HeDTLS.Test.Certs.get(:ecdsa).client.cacerts], 100)
      {:error, :timeout}

  """
  @spec connect(:inet.port_number(), keyword(), timeout()) ::
          {:ok, :ssl.sslsocket()} | {:error, term()}
  def connect(port, options, timeout \\ 5_000) do
    base = [
      protocol: :dtls,
      versions: [:"dtlsv1.2"],
      active: false,
      mode: :binary,
      verify: :verify_peer,
      server_name_indication: :disable
    ]

    :ssl.connect({127, 0, 0, 1}, port, Keyword.merge(base, options), timeout)
  end

  @doc """
  Asks the server to send `data` to its one client with `HeDTLS.send/2`.

  ## Examples

      iex> {:ok, server, _port} = HeDTLS.Test.OtpClient.start_server(HeDTLS.Test.Pair.config())
      iex> HeDTLS.Test.OtpClient.send_data(server, "hi")
      {:error, :no_client}

  """
  @spec send_data(pid(), binary()) :: :ok | {:error, term()}
  def send_data(server, data) do
    ref = make_ref()
    send(server, {:send_data, self(), ref, data})

    receive do
      {^ref, result} -> result
    end
  end

  # Opens the socket, tells the owner the port, and starts the loop.
  #
  #   init(config, owner) #=> loops forever
  defp init(config, owner) do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: true, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(socket)
    send(owner, {:port, self(), port})
    loop(%{config: config, owner: owner, socket: socket, conns: %{}})
  end

  # Handles datagrams from clients and send requests from the test.
  #
  #   loop(state) #=> loops forever
  defp loop(state) do
    receive do
      {:udp, _socket, ip, port, datagram} ->
        loop(datagram(state, {ip, port}, datagram))

      {:send_data, from, ref, data} ->
        send(from, {ref, send_data_now(state, data)})
        loop(state)
    end
  end

  # Routes one datagram the way Heliostat's route/3 will.
  #
  #   datagram(state, {{127, 0, 0, 1}, 5000}, client_hello) #=> state with a new conn
  defp datagram(state, peer, datagram) do
    case {HeDTLS.check_hello(datagram, peer, state.config), Map.fetch(state.conns, peer)} do
      {:new, {:ok, conn}} -> handle(state, peer, conn, datagram)
      {:new, :error} -> handle(state, peer, HeDTLS.new_server(state.config, peer), datagram)
      {:not_hello, {:ok, conn}} -> handle(state, peer, conn, datagram)
      {{:reply, reply}, _conn} -> reply(state, peer, reply)
      _drop -> state
    end
  end

  # Sends a HelloVerifyRequest and tells the owner.
  #
  #   reply(state, peer, hvr) #=> state
  defp reply(state, {ip, port}, datagram) do
    :ok = :gen_udp.send(state.socket, ip, port, datagram)
    send(state.owner, {:he_dtls, :hello_verify_request})
    state
  end

  # Gives a datagram to a conn and carries out its actions.
  #
  #   handle(state, peer, conn, datagram) #=> %{state | conns: %{peer => conn}}
  defp handle(state, {ip, port} = peer, conn, datagram) do
    {conn, actions} = HeDTLS.handle_datagram(conn, datagram)

    for action <- actions do
      case action do
        {:send, bytes} -> :ok = :gen_udp.send(state.socket, ip, port, bytes)
        other -> send(state.owner, {:he_dtls, other})
      end
    end

    %{state | conns: Map.put(state.conns, peer, conn)}
  end

  # Sends application data to the only client.
  #
  #   send_data_now(%{conns: %{}}, "hi") #=> {:error, :no_client}
  defp send_data_now(state, data) do
    case Map.to_list(state.conns) do
      [{{ip, port}, conn}] ->
        with {:ok, datagrams} <- HeDTLS.send(conn, data) do
          Enum.each(datagrams, &(:ok = :gen_udp.send(state.socket, ip, port, &1)))
        end

      _ ->
        {:error, :no_client}
    end
  end
end
