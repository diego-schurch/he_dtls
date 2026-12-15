# A DTLS echo server on :gen_udp, in one process: everything HeDTLS needs
# from the code that owns the socket. (Heliostat does the same, with a
# process per client: see Heliostat.Transports.DTLS.)
#
#   mix run examples/echo_server.exs
#   mix run examples/echo_server.exs --port 4433 --certfile cert.pem --keyfile key.pem
#
# Without files it makes a self-signed P-256 certificate. Try it with:
#
#   openssl s_client -dtls1_2 -connect 127.0.0.1:4433
#   gnutls-cli --udp --insecure --port 4433 127.0.0.1

defmodule EchoServer do
  # Opens the socket and serves forever.
  #
  #   run(port: 4433) #=> never returns
  def run(options) do
    config = HeDTLS.Config.new!(certificate(options))
    port = Keyword.get(options, :port, 4433)
    {:ok, socket} = :gen_udp.open(port, [:binary, active: true, ip: {127, 0, 0, 1}])
    IO.puts("DTLS echo server on 127.0.0.1:#{port}")
    loop(%{socket: socket, config: config, conns: %{}, timers: %{}})
  end

  # The certificate options: the files given, or a new self-signed one.
  #
  #   certificate(certfile: "c.pem", keyfile: "k.pem") #=> [certfile: "c.pem", keyfile: "k.pem"]
  #   certificate([]) #=> [cert: <<48, ...>>, key: {:ECPrivateKey, ...}]
  defp certificate(options) do
    case Keyword.take(options, [:certfile, :keyfile]) do
      [] ->
        key = :public_key.generate_key({:namedCurve, :secp256r1})
        %{cert: cert} = :public_key.pkix_test_root_cert(~c"HeDTLS echo", key: key)
        [cert: cert, key: key]

      files ->
        files
    end
  end

  # Waits for a datagram or a timer, and handles it.
  #
  #   loop(state) #=> never returns
  defp loop(state) do
    receive do
      {:udp, _socket, ip, port, datagram} ->
        state |> datagram({ip, port}, datagram) |> loop()

      {:retransmit, peer, ref} ->
        state |> retransmit(peer, ref) |> loop()
    end
  end

  # A datagram from a client. Before any state, check_hello/3 answers new
  # clients with a cookie (a HelloVerifyRequest), so a spoofed address
  # never gets a connection; only a ClientHello with a valid cookie starts
  # one.
  #
  #   datagram(state, {{127, 0, 0, 1}, 50123}, client_hello) #=> state
  defp datagram(state, peer, datagram) do
    case HeDTLS.check_hello(datagram, peer, state.config) do
      {:reply, hello_verify_request} ->
        send_to(state, peer, hello_verify_request)
        state

      :new ->
        conn = Map.get_lazy(state.conns, peer, fn -> HeDTLS.new_server(state.config, peer) end)

        {_conn, actions} = result = HeDTLS.handle_datagram(conn, datagram)
        state = handle(state, peer, result)

        # The client started over from the same address and port (RFC 6347,
        # 4.2.8): its old connection is done, and a new one takes this
        # ClientHello
        if List.last(actions) == {:closed, :peer_restarted} do
          new = HeDTLS.new_server(state.config, peer)
          handle(state, peer, HeDTLS.handle_datagram(new, datagram))
        else
          state
        end

      :not_hello ->
        case state.conns do
          %{^peer => conn} -> handle(state, peer, HeDTLS.handle_datagram(conn, datagram))
          _no_conn -> state
        end

      :drop ->
        state
    end
  end

  # The retransmission timer fired, unless it was replaced since.
  #
  #   retransmit(state, peer, ref) #=> state
  defp retransmit(state, peer, ref) do
    case {state.timers, state.conns} do
      {%{^peer => ^ref}, %{^peer => conn}} ->
        state = %{state | timers: Map.delete(state.timers, peer)}
        handle(state, peer, HeDTLS.handle_timeout(conn))

      _stale ->
        state
    end
  end

  # Keeps the new conn and carries out its actions, in order.
  #
  #   handle(state, peer, {conn, [{:send, datagram}, {:timer, 1000}]}) #=> state
  defp handle(state, peer, {conn, actions}) do
    state = %{state | conns: Map.put(state.conns, peer, conn)}
    Enum.reduce(actions, state, &action(&2, peer, &1))
  end

  # One action from HeDTLS.
  #
  #   action(state, peer, {:send, datagram}) #=> state, after sending it
  defp action(state, peer, {:send, datagram}) do
    send_to(state, peer, datagram)
    state
  end

  defp action(state, peer, {:timer, :cancel}),
    do: %{state | timers: Map.delete(state.timers, peer)}

  defp action(state, peer, {:timer, ms}) do
    # A new ref makes an older timer's message stale
    ref = make_ref()
    Process.send_after(self(), {:retransmit, peer, ref}, ms)
    %{state | timers: Map.put(state.timers, peer, ref)}
  end

  defp action(state, peer, :established) do
    IO.puts("#{inspect(peer)}: #{inspect(HeDTLS.info(state.conns[peer]))}")
    state
  end

  defp action(state, peer, {:data, data}) do
    # The echo: one record back for each record received
    {:ok, datagrams} = HeDTLS.send(state.conns[peer], data)
    Enum.each(datagrams, &send_to(state, peer, &1))
    state
  end

  defp action(state, peer, {:closed, reason}) do
    IO.puts("#{inspect(peer)}: closed, #{inspect(reason)}")
    %{state | conns: Map.delete(state.conns, peer), timers: Map.delete(state.timers, peer)}
  end

  # Sends a datagram to a client.
  #
  #   send_to(state, {{127, 0, 0, 1}, 50123}, datagram) #=> :ok
  defp send_to(state, {ip, port}, datagram), do: :gen_udp.send(state.socket, ip, port, datagram)
end

{options, _rest} =
  OptionParser.parse!(System.argv(),
    strict: [port: :integer, certfile: :string, keyfile: :string]
  )

EchoServer.run(options)
