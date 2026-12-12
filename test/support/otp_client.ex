defmodule HeDTLS.Test.OtpClient do
  @moduledoc """
  Runs OTP's own DTLS client (`:ssl` with `protocol: :dtls`) against a
  HeDTLS server, over real UDP on 127.0.0.1.

  The server side is a small process that does what Heliostat will do:
  `HeDTLS.check_hello/3` for every datagram, one conn per client address,
  and the conn's actions carried out, timers included. Everything but
  `{:send, _}` and `{:timer, _}` is sent to the test process as
  `{:he_dtls, action}`, plus `{:he_dtls, :hello_verify_request}` for each
  cookie reply.

      {:ok, server, port} = OtpClient.start_server(config)
      {:ok, socket} = OtpClient.connect(port, cacerts: [...])
  """

  @doc """
  Starts the server process for `config`, linked to the caller, which gets
  the events. Returns its pid and UDP port. It listens on 127.0.0.1, on a
  free port unless `options` has `port:` (DTLS-Fuzzer needs a fixed one).

  ## Examples

      iex> {:ok, server, port} = HeDTLS.Test.OtpClient.start_server(HeDTLS.Test.Pair.config())
      iex> {is_pid(server), port > 0}
      {true, true}

  """
  @spec start_server(HeDTLS.Config.t(), keyword()) :: {:ok, pid(), :inet.port_number()}
  def start_server(config, options \\ []) do
    owner = self()
    server = spawn_link(fn -> init(config, owner, Keyword.get(options, :port, 0)) end)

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
      server_name_indication: :disable,
      # Room for a whole 16 KB record in one datagram
      recbuf: 65_536,
      buffer: 65_536
    ]

    :ssl.connect({127, 0, 0, 1}, port, Keyword.merge(base, options), timeout)
  end

  @doc """
  Starts a UDP proxy in front of the server on `server_port`, with a
  `HeDTLS.Test.LossyPipe` each way (`:c2s` and `:s2c` options). Connect
  the client to the port it returns. Datagrams a pipe holds back are let
  out every 20 ms.

  ## Examples

      iex> {:ok, _server, port} = HeDTLS.Test.OtpClient.start_server(HeDTLS.Test.Pair.config())
      iex> {:ok, proxy_port} = HeDTLS.Test.OtpClient.start_proxy(port, c2s: [drop: 5])
      iex> proxy_port != port
      true

  """
  @spec start_proxy(:inet.port_number(), keyword()) :: {:ok, :inet.port_number()}
  def start_proxy(server_port, options) do
    owner = self()
    proxy = spawn_link(fn -> proxy_init(server_port, options, owner) end)

    receive do
      {:proxy_port, ^proxy, port} -> {:ok, port}
    end
  end

  @doc """
  Asks the server to close its one client's connection with
  `HeDTLS.close/1`.

  ## Examples

      iex> {:ok, server, _port} = HeDTLS.Test.OtpClient.start_server(HeDTLS.Test.Pair.config())
      iex> HeDTLS.Test.OtpClient.close(server)
      {:error, :no_client}

  """
  @spec close(pid()) :: :ok | {:error, :no_client}
  def close(server) do
    ref = make_ref()
    send(server, {:close, self(), ref})

    receive do
      {^ref, result} -> result
    end
  end

  @doc """
  The server's conns by client address, for failure messages.

  ## Examples

      iex> {:ok, server, _port} = HeDTLS.Test.OtpClient.start_server(HeDTLS.Test.Pair.config())
      iex> HeDTLS.Test.OtpClient.conns(server)
      %{}

  """
  @spec conns(pid()) :: %{term() => HeDTLS.Connection.t()}
  def conns(server) do
    ref = make_ref()
    send(server, {:conns, self(), ref})

    receive do
      {^ref, conns} -> conns
    end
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

  # Opens the proxy's two sockets (one facing the client, one facing the
  # server) and starts its loop.
  #
  #   proxy_init(4433, [c2s: [drop: 5]], owner) #=> loops forever
  defp proxy_init(server_port, options, owner) do
    {:ok, front} =
      :gen_udp.open(0, [:binary, active: true, ip: {127, 0, 0, 1}, recbuf: 65_536, buffer: 65_536])

    {:ok, back} =
      :gen_udp.open(0, [:binary, active: true, ip: {127, 0, 0, 1}, recbuf: 65_536, buffer: 65_536])

    {:ok, port} = :inet.port(front)
    send(owner, {:proxy_port, self(), port})
    Process.send_after(self(), :flush, 20)

    proxy_loop(%{
      front: front,
      back: back,
      server: server_port,
      client: nil,
      c2s: HeDTLS.Test.LossyPipe.new(Keyword.get(options, :c2s, [])),
      s2c: HeDTLS.Test.LossyPipe.new(Keyword.get(options, :s2c, []))
    })
  end

  # Moves datagrams through the pipes: client to server on `front`, server
  # to client on `back`.
  #
  #   proxy_loop(state) #=> loops forever
  defp proxy_loop(state) do
    receive do
      {:udp, socket, ip, port, datagram} when socket == state.front ->
        {pipe, out} = HeDTLS.Test.LossyPipe.push(state.c2s, datagram)
        state = %{state | c2s: pipe, client: {ip, port}}
        Enum.each(out, &:gen_udp.send(state.back, {127, 0, 0, 1}, state.server, &1))
        proxy_loop(state)

      {:udp, socket, _ip, _port, datagram} when socket == state.back ->
        {pipe, out} = HeDTLS.Test.LossyPipe.push(state.s2c, datagram)
        to_client(state, out)
        proxy_loop(%{state | s2c: pipe})

      :flush ->
        {c2s, up} = HeDTLS.Test.LossyPipe.flush(state.c2s)
        {s2c, down} = HeDTLS.Test.LossyPipe.flush(state.s2c)
        Enum.each(up, &:gen_udp.send(state.back, {127, 0, 0, 1}, state.server, &1))
        to_client(state, down)
        Process.send_after(self(), :flush, 20)
        proxy_loop(%{state | c2s: c2s, s2c: s2c})
    end
  end

  # Sends datagrams to the client, once its address is known.
  #
  #   to_client(%{client: {ip, port}} = state, [datagram]) #=> :ok
  defp to_client(%{client: nil}, _datagrams), do: :ok

  defp to_client(%{client: {ip, port}} = state, datagrams),
    do: Enum.each(datagrams, &:gen_udp.send(state.front, ip, port, &1))

  # Opens the socket, tells the owner the port, and starts the loop.
  #
  #   init(config, owner, 0) #=> loops forever
  defp init(config, owner, port) do
    {:ok, socket} =
      :gen_udp.open(port, [
        :binary,
        active: true,
        ip: {127, 0, 0, 1},
        recbuf: 65_536,
        buffer: 65_536
      ])

    {:ok, port} = :inet.port(socket)
    send(owner, {:port, self(), port})
    loop(%{config: config, owner: owner, socket: socket, conns: %{}, timers: %{}})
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

      {:timeout, peer, ref} ->
        loop(timeout(state, peer, ref))

      {:conns, from, ref} ->
        send(from, {ref, state.conns})
        loop(state)

      {:close, from, ref} ->
        case Map.to_list(state.conns) do
          [{peer, conn}] ->
            {conn, actions} = HeDTLS.close(conn)
            send(from, {ref, :ok})
            loop(carry_out(%{state | conns: Map.put(state.conns, peer, conn)}, peer, actions))

          _ ->
            send(from, {ref, {:error, :no_client}})
            loop(state)
        end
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
  defp handle(state, peer, conn, datagram) do
    {conn, actions} = HeDTLS.handle_datagram(conn, datagram)
    carry_out(%{state | conns: Map.put(state.conns, peer, conn)}, peer, actions)
  end

  # The conn's timer fired: if it is still the current one, tell the conn.
  #
  #   timeout(state, peer, ref) #=> state
  defp timeout(state, peer, ref) do
    with %{^peer => ^ref} <- state.timers, {:ok, conn} <- Map.fetch(state.conns, peer) do
      {conn, actions} = HeDTLS.handle_timeout(conn)

      state = %{
        state
        | conns: Map.put(state.conns, peer, conn),
          timers: Map.delete(state.timers, peer)
      }

      carry_out(state, peer, actions)
    else
      _ -> state
    end
  end

  # Carries out a conn's actions: datagrams go out, timers are set or
  # cancelled (a newer timer replaces an older one), the rest goes to the
  # owner.
  #
  #   carry_out(state, peer, [{:send, d}, {:timer, 1000}]) #=> state
  defp carry_out(state, {ip, port} = peer, actions) do
    Enum.reduce(actions, state, fn
      {:send, bytes}, state ->
        :ok = :gen_udp.send(state.socket, ip, port, bytes)
        state

      {:timer, :cancel}, state ->
        %{state | timers: Map.delete(state.timers, peer)}

      {:timer, ms}, state ->
        ref = make_ref()
        Process.send_after(self(), {:timeout, peer, ref}, ms)
        %{state | timers: Map.put(state.timers, peer, ref)}

      other, state ->
        send(state.owner, {:he_dtls, other})
        state
    end)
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
