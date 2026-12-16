defmodule HeDTLS.BogoShimTest do
  # The BoGo shim (BG-33), against a fake runner: a TCP listener that speaks
  # the runner's framing (P datagrams, T/t timeouts, E, M) and drives a
  # ScriptedClient. BoringSSL's real runner is run by hand: agent/blockers.md
  # B2.
  use ExUnit.Case, async: true

  alias HeDTLS.Test.Bogo.{Flags, Shim}
  alias HeDTLS.Test.{Certs, ScriptedClient}

  doctest Flags
  doctest Shim, except: [main: 1]

  @moduletag :tmp_dir

  # Writes the server's certificate and key for the shim; returns the flags
  # that point at them.
  #
  #   cert_flags(dir, :ecdsa) #=> ["-cert-file", ".../cert.pem", "-key-file", ".../key.pem"]
  defp cert_flags(dir, type \\ :ecdsa) do
    {cert, key} = Certs.write_pem!(Certs.get(type).server, Path.join(dir, "server"))
    ["-cert-file", cert, "-key-file", key]
  end

  # Starts a fake runner and the shim (in a task) with `flags`; returns the
  # runner's socket once the shim has sent its ID, and the task.
  #
  #   start(flags) #=> {socket, task}
  defp start(flags) do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, packet: :raw, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listen)
    argv = ~w(-server -dtls -port #{port} -shim-id 42) ++ flags
    task = Task.async(fn -> ExUnit.CaptureIO.with_io(:stderr, fn -> Shim.run(argv) end) end)
    {:ok, socket} = :gen_tcp.accept(listen, 5_000)
    assert {:ok, <<42::little-64>>} = :gen_tcp.recv(socket, 8, 5_000)
    {socket, task}
  end

  # The shim's exit code and what it printed on stderr.
  #
  #   result(task) #=> {0, ""}
  defp result(task) do
    {code, stderr} = Task.await(task, 10_000)
    {code, stderr}
  end

  # Sends a datagram to the shim.
  #
  #   packet(socket, datagram) #=> :ok
  defp packet(socket, datagram) do
    datagram = IO.iodata_to_binary(datagram)
    :ok = :gen_tcp.send(socket, [?P, <<byte_size(datagram)::32>>, datagram])
  end

  # Reads the shim's datagrams until it goes quiet, or the timeout ack.
  #
  #   frames(socket) #=> [datagram, ...]
  defp frames(socket, acc \\ []) do
    case :gen_tcp.recv(socket, 1, 300) do
      {:ok, "P"} ->
        {:ok, <<length::32>>} = :gen_tcp.recv(socket, 4, 1_000)
        {:ok, datagram} = :gen_tcp.recv(socket, length, 1_000)
        frames(socket, [datagram | acc])

      {:ok, "t"} ->
        frames(socket, [:timeout_ack | acc])

      {:error, _} ->
        Enum.reverse(acc)
    end
  end

  # Gives the client every datagram; returns the client and the items read.
  #
  #   read(client, [datagram]) #=> {client, [{:handshake, 1, %ServerHello{}}, ...]}
  defp read(client, datagrams) do
    Enum.reduce(datagrams, {client, []}, fn
      :timeout_ack, acc ->
        acc

      datagram, {client, items} ->
        {client, new} = ScriptedClient.receive(client, datagram)
        {client, items ++ new}
    end)
  end

  # Runs the handshake up to the server's first flight: ClientHello, the
  # cookie, ClientHello again. Returns the client, which has read the flight.
  #
  #   hello(socket) #=> client
  defp hello(socket, client \\ ScriptedClient.new()) do
    {client, first} = ScriptedClient.client_hello(client)
    packet(socket, first)
    {client, [{:handshake, _, %{cookie: cookie}}]} = read(client, frames(socket))
    {client, second} = ScriptedClient.client_hello(client, cookie)
    packet(socket, second)
    {client, _flight} = read(client, frames(socket))
    client
  end

  # A whole handshake: returns the client, which has checked the server's
  # Finished.
  #
  #   handshake(socket) #=> client
  defp handshake(socket, flight_options \\ []) do
    client = hello(socket)
    {client, flight} = ScriptedClient.client_flight(client, flight_options)
    packet(socket, flight)
    {client, _items} = read(client, frames(socket))
    assert client.server_finished == :ok
    client
  end

  test "handshake, then each record echoed XORed with 0xff, then the runner closes", %{
    tmp_dir: dir
  } do
    {socket, task} = start(cert_flags(dir))
    client = handshake(socket)

    {client, data} = ScriptedClient.application_data(client, <<0, 1, 2, 255>>)
    packet(socket, data)
    {_client, items} = read(client, frames(socket))
    assert {:application_data, <<255, 254, 253, 0>>} in items

    :gen_tcp.close(socket)
    assert {0, ""} = result(task)
  end

  test "an RSA certificate in a file that lists the root first", %{tmp_dir: dir} do
    chain = Certs.client_chain(key_type: :rsa, intermediates: 1)
    path = Path.join(dir, "chain.pem")

    File.write!(
      path,
      :public_key.pem_encode(
        for der <- Enum.reverse(chain.chain), do: {:Certificate, der, :not_encrypted}
      )
    )

    {_cert, key} = Certs.write_pem!(%{cert: hd(chain.chain), key: chain.key}, dir)
    {socket, task} = start(["-cert-file", path, "-key-file", key])
    client = hello(socket)
    assert client.server.certificate.certificates == chain.chain
    :gen_tcp.close(socket)
    assert {1, _} = result(task)
  end

  test "the runner's clock: T moves time, the flight is resent, E checks the timer", %{
    tmp_dir: dir
  } do
    {socket, task} = start(cert_flags(dir))
    client = hello(socket)

    # Nothing is due before a second has gone by
    :ok = :gen_tcp.send(socket, [?E, <<1_000_000_000::64>>])
    :ok = :gen_tcp.send(socket, [?T, <<999_000_000::64>>])
    assert [:timeout_ack] = frames(socket)

    # Then the flight comes again, after the ack, and the timer doubles
    :ok = :gen_tcp.send(socket, [?T, <<1_000_000::64>>])
    assert [:timeout_ack | resent] = frames(socket)
    {_client, items} = read(client, resent)
    assert Enum.any?(items, &match?({:handshake, _, %HeDTLS.Handshake.ServerHelloDone{}}, &1))
    :ok = :gen_tcp.send(socket, [?E, <<2_000_000_000::64>>])

    # A wrong expectation fails the test
    :ok = :gen_tcp.send(socket, [?E, <<5_000_000_000::64>>])
    assert {1, stderr} = result(task)
    assert stderr =~ "expected a timeout in 5000000 us, got 2000000 us"
  end

  test "E with all ones: no timer once the handshake is done", %{tmp_dir: dir} do
    {socket, task} = start(cert_flags(dir))
    _client = handshake(socket)
    :ok = :gen_tcp.send(socket, [?E, <<0xFFFF_FFFF_FFFF_FFFF::64>>])
    :gen_tcp.close(socket)
    assert {0, ""} = result(task)
  end

  test "M before the conn sets the datagram size; after it, unimplemented", %{tmp_dir: dir} do
    {socket, task} = start(cert_flags(dir))
    :ok = :gen_tcp.send(socket, [?M, <<200::32>>])
    {client, first} = ScriptedClient.client_hello(ScriptedClient.new())
    packet(socket, first)
    {client, [{:handshake, _, %{cookie: cookie}}]} = read(client, frames(socket))
    {_client, second} = ScriptedClient.client_hello(client, cookie)
    packet(socket, second)
    flight = frames(socket)
    assert length(flight) > 3
    assert Enum.all?(flight, &(byte_size(&1) <= 200))

    :ok = :gen_tcp.send(socket, [?M, <<300::32>>])
    assert {89, stderr} = result(task)
    assert stderr =~ "BG-10"
  end

  test "-shim-writes-first: hello right after the handshake", %{tmp_dir: dir} do
    {socket, task} = start(cert_flags(dir) ++ ["-shim-writes-first"])
    client = hello(socket)
    {client, flight} = ScriptedClient.client_flight(client)
    packet(socket, flight)
    {_client, items} = read(client, frames(socket))
    assert {:application_data, "hello"} in items
    :gen_tcp.close(socket)
    assert {0, _} = result(task)
  end

  test "-shim-shuts-down: a close_notify right after the handshake", %{tmp_dir: dir} do
    {socket, task} = start(cert_flags(dir) ++ ["-shim-shuts-down"])
    client = hello(socket)
    {client, flight} = ScriptedClient.client_flight(client)
    packet(socket, flight)
    {_client, items} = read(client, frames(socket))
    assert {:alert, :warning, :close_notify} in items
    assert {0, _} = result(task)
  end

  test "-curves and -expect-curve-id", %{tmp_dir: dir} do
    {socket, task} = start(cert_flags(dir) ++ ~w(-curves 23 -expect-curve-id 23))
    _client = handshake(socket)
    :gen_tcp.close(socket)
    assert {0, _} = result(task)

    # x25519 is chosen when the client offers it first, so expecting P-256 fails
    {socket, task} = start(cert_flags(dir) ++ ~w(-expect-curve-id 23))
    client = hello(socket)
    {client, flight} = ScriptedClient.client_flight(client)
    packet(socket, flight)
    _ = read(client, frames(socket))
    assert {1, stderr} = result(task)
    assert stderr =~ "expected curve 23, got 29"
  end

  test "a curve HeDTLS doesn't have, or an older version: unimplemented", %{tmp_dir: dir} do
    flags = ~w(-server -dtls -port 1) ++ cert_flags(dir)
    run = fn extra -> ExUnit.CaptureIO.with_io(:stderr, fn -> Shim.run(flags ++ extra) end) end

    assert {89, "UNIMPLEMENTED: -curves 24\n"} = run.(~w(-curves 24))
    assert {89, "UNIMPLEMENTED: -max-version 65279\n"} = run.(~w(-max-version 65279))
    assert {89, "UNIMPLEMENTED: -min-version 65276\n"} = run.(~w(-min-version 65276))

    no_server = fn ->
      ExUnit.CaptureIO.with_io(:stderr, fn -> Shim.run(~w(-dtls -port 1) ++ cert_flags(dir)) end)
    end

    assert {89, "UNIMPLEMENTED: client tests (no -server)\n"} = no_server.()
  end

  test "client certificates: required, checked against -trust-cert", %{tmp_dir: dir} do
    certificate = Certs.client_chain()
    {cert, _key} = Certs.write_pem!(%{cert: hd(certificate.chain), key: certificate.key}, dir)
    roots = Path.join(dir, "roots.pem")

    File.write!(
      roots,
      :public_key.pem_encode(
        for der <- certificate.cacerts, do: {:Certificate, der, :not_encrypted}
      )
    )

    flags =
      cert_flags(dir) ++
        ["-require-any-client-certificate", "-trust-cert", roots, "-expect-peer-cert-file", cert]

    {socket, task} = start(flags)
    _client = handshake(socket, certificate: {certificate.chain, certificate.key})
    :gen_tcp.close(socket)
    assert {0, ""} = result(task)

    # Without a certificate the handshake fails
    {socket, task} = start(flags)
    client = hello(socket)
    {client, flight} = ScriptedClient.client_flight(client)
    packet(socket, flight)
    {_client, items} = read(client, frames(socket))
    assert [{:alert, :fatal, :handshake_failure}] = items
    assert {1, stderr} = result(task)
    assert stderr =~ "closed: {:alert, :handshake_failure}"
  end

  test "the runner closing before the handshake is a failure", %{tmp_dir: dir} do
    {socket, task} = start(cert_flags(dir))
    :gen_tcp.close(socket)
    assert {1, stderr} = result(task)
    assert stderr =~ "before the handshake"
  end

  # For the BoGo runs: which flags make the shim skip tests (agent/blockers.md
  # B2). Each skip adds a line, the reason and then all the flags.
  test "with a skip log, each skip writes its reason and the flags", %{tmp_dir: dir} do
    log = Path.join(dir, "skips.txt")
    alpn = ~w(-server -dtls -select-alpn foo)
    client = ~w(-dtls -key-file k.pem)

    assert {89, _} = ExUnit.CaptureIO.with_io(:stderr, fn -> Shim.run(alpn, log) end)
    assert {89, _} = ExUnit.CaptureIO.with_io(:stderr, fn -> Shim.run(client, log) end)

    assert File.read!(log) ==
             "-select-alpn\t-server -dtls -select-alpn foo\n" <>
               "client tests (no -server)\t-dtls -key-file k.pem\n"
  end

  test "without a skip log, nothing is written", %{tmp_dir: dir} do
    assert {89, _} =
             ExUnit.CaptureIO.with_io(:stderr, fn ->
               Shim.run(~w(-server -dtls -select-alpn foo), nil)
             end)

    assert File.ls!(dir) == []
  end

  test "-is-handshaker-supported answers No" do
    assert ExUnit.CaptureIO.capture_io(fn ->
             assert Shim.run(["-is-handshaker-supported"]) == 0
           end) ==
             "No\n"
  end
end
