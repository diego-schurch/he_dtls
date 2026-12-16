defmodule HeDTLS.Test.Bogo.Shim do
  @moduledoc """
  A BoGo shim for HeDTLS: the program BoringSSL's test runner starts for
  each test (see agent/blockers.md, B2). It runs DTLS 1.2 server tests
  only.

  For each test the runner gives a port and a shim ID. The shim connects to
  the runner over TCP (also for DTLS, also as a server), sends the ID as a
  64-bit little-endian integer, and then reads opcodes:

    * `P` + 4-byte length + bytes: a datagram from the runner's client. The
      shim routes it the way Heliostat will: `HeDTLS.check_hello/3` before
      there is a conn (so the runner gets a HelloVerifyRequest first), then
      `HeDTLS.handle_datagram/2`. Datagrams the conn sends go back as `P`.
    * `T` + 8-byte nanoseconds: the runner's clock moved. The shim answers
      `t` at once, moves its own clock, and calls `HeDTLS.handle_timeout/1`
      if the conn's timer is due. There is no real waiting.
    * `E` + 8-byte nanoseconds: the conn's next timeout must be exactly
      that far away (all ones: no timer at all).
    * `M` + 4-byte MTU and `U` + 4-byte milliseconds: change the datagram
      size or the initial timeout. HeDTLS can only take these before the
      conn exists (BG-10); later, the shim exits with 89.

  After the handshake, the shim echoes each record back with every byte
  XORed with 0xff, until the runner closes the connection. Exit codes: 0
  passed, 1 failed (the reason on stderr), 89 unimplemented (skipped).

  Run through `test/external/bogo/he_dtls_shim`; `run/2` is the same
  without halting, for tests.

  With `HEDTLS_BOGO_SKIPS` set to a file, each skipped test adds a line to
  it: the reason, a tab, and all its flags. That shows which flags the shim
  should learn next.
  """

  alias HeDTLS.Test.Bogo.Flags

  @peer {{127, 0, 0, 1}, 1}
  @dtls1_2 [0xFEFD, 0x0303]
  @no_timeout 0xFFFF_FFFF_FFFF_FFFF
  @groups %{29 => :x25519, 23 => :secp256r1}
  @group_ids %{x25519: 29, secp256r1: 23}

  @doc """
  Runs one test and halts the VM with its exit code.

  ## Examples

      # Halts, so not run as a doctest
      iex> HeDTLS.Test.Bogo.Shim.main(~w(-is-handshaker-supported))
      No

  """
  @spec main([String.t()]) :: no_return()
  def main(argv) do
    code = run(argv, System.get_env("HEDTLS_BOGO_SKIPS"))
    System.halt(code)
  end

  @doc """
  Runs one test: parses the flags, connects to the runner, serves the
  connection. Returns the exit code (0, 1 or 89); failures are explained on
  stderr. With `skip_log` (a file path), a skip also adds a line there: the
  reason, a tab and the flags.

  ## Examples

      iex> ExUnit.CaptureIO.with_io(:stderr, fn ->
      ...>   HeDTLS.Test.Bogo.Shim.run(~w(-server -dtls -select-alpn foo))
      ...> end)
      {89, "UNIMPLEMENTED: -select-alpn\\n"}

  """
  @spec run([String.t()], Path.t() | nil) :: 0 | 1 | 89
  def run(argv, skip_log \\ nil) do
    case Flags.parse(argv) do
      {:ok, %Flags{handshaker_query: true}} ->
        # The runner asks whether -Hints tests can run: they need BoringSSL's
        # split handshaker
        IO.puts("No")
        0

      {:ok, flags} ->
        with {:ok, config} <- config(flags) do
          serve(flags, config)
        end
        |> log_skip(argv, skip_log)
        |> finish()

      other ->
        other |> log_skip(argv, skip_log) |> finish()
    end
  end

  # Adds a skipped test's reason and flags to the skip log, if there is
  # one. Returns the result unchanged.
  #
  #   log_skip({:unimplemented, "-select-alpn"}, argv, "skips.txt")
  #   #=> {:unimplemented, "-select-alpn"}, with "-select-alpn\t<flags>\n" added
  #   log_skip(:ok, argv, "skips.txt") #=> :ok
  defp log_skip({:unimplemented, why} = result, argv, log) when is_binary(log) do
    File.write!(log, [why, ?\t, Enum.join(argv, " "), ?\n], [:append])
    result
  end

  defp log_skip(result, _argv, _log), do: result

  # Turns a result into the exit code, explaining failures on stderr.
  #
  #   finish(:ok) #=> 0
  #   finish({:unimplemented, "-cipher"}) #=> 89, after printing why
  defp finish(:ok), do: 0

  defp finish({:unimplemented, why}) do
    IO.puts(:stderr, "UNIMPLEMENTED: #{why}")
    89
  end

  defp finish({:error, why}) do
    IO.puts(:stderr, "FAILED: #{why}")
    1
  end

  # Builds the HeDTLS config the flags ask for, or says why we can't.
  #
  #   config(%Flags{server: true, dtls: true, cert_file: "c.pem", key_file: "k.pem"})
  #   #=> {:ok, %HeDTLS.Config{}}
  defp config(%Flags{server: false}), do: {:unimplemented, "client tests (no -server)"}
  defp config(%Flags{dtls: false}), do: {:unimplemented, "TLS tests (no -dtls)"}
  defp config(%Flags{cert_file: nil}), do: {:unimplemented, "no -cert-file (PSK only?)"}

  defp config(flags) do
    with :ok <- versions(flags),
         {:ok, groups} <- groups(flags.curves),
         {:ok, cacerts} <- cacerts(flags) do
      options =
        [cert: chain(read_certs(flags.cert_file)), key: read_key(flags.key_file)] ++
          if(groups, do: [groups: groups], else: []) ++
          if(flags.mtu, do: [max_datagram_size: flags.mtu], else: []) ++
          retransmit(flags.initial_timeout_ms) ++
          if(flags.verify == :none, do: [], else: [verify: flags.verify, cacerts: cacerts])

      try do
        {:ok, HeDTLS.Config.new!(options)}
      rescue
        error -> {:unimplemented, "config: " <> Exception.message(error)}
      end
    end
  end

  # Whether the version range asked for includes DTLS 1.2. Versions come as
  # DTLS or TLS wire numbers; DTLS numbers go down as versions go up.
  #
  #   versions(%Flags{max_version: 0xFEFF}) #=> {:unimplemented, "-max-version 65279"}
  defp versions(flags) do
    cond do
      flags.min_version && rank(flags.min_version) > 2 ->
        {:unimplemented, "-min-version #{flags.min_version}"}

      flags.max_version && rank(flags.max_version) < 2 ->
        {:unimplemented, "-max-version #{flags.max_version}"}

      true ->
        :ok
    end
  end

  # A version's place: 1 before 1.2, 2 for 1.2, 3 after.
  #
  #   rank(0xFEFD) #=> 2
  #   rank(0x0304) #=> 3
  defp rank(version) when version in @dtls1_2, do: 2
  defp rank(version) when version in [0xFEFF, 0x0301, 0x0302], do: 1
  defp rank(_version), do: 3

  # The HeDTLS groups for -curves IDs, nil for the default; any curve we
  # don't have is unimplemented.
  #
  #   groups([29, 23]) #=> {:ok, [:x25519, :secp256r1]}
  #   groups([24]) #=> {:unimplemented, "-curves 24"}
  defp groups(nil), do: {:ok, nil}

  defp groups(ids) do
    case Enum.reject(ids, &Map.has_key?(@groups, &1)) do
      [] -> {:ok, Enum.map(ids, &@groups[&1])}
      [id | _] -> {:unimplemented, "-curves #{id}"}
    end
  end

  # The CA certificates for client certificates, from -trust-cert.
  #
  #   cacerts(%Flags{verify: :none}) #=> {:ok, []}
  defp cacerts(%Flags{verify: :none}), do: {:ok, []}

  defp cacerts(%Flags{trust_cert: nil}),
    do: {:unimplemented, "client certificates without -trust-cert"}

  defp cacerts(flags), do: {:ok, read_certs(flags.trust_cert)}

  # The :retransmit option for -initial-timeout-duration-ms.
  #
  #   retransmit(400) #=> [retransmit: [initial: 400, max: 60_000]]
  #   retransmit(nil) #=> []
  defp retransmit(nil), do: []
  defp retransmit(ms), do: [retransmit: [initial: ms, max: max(ms, 60_000)]]

  # The DER certificates in a PEM file.
  #
  #   read_certs("chain.pem") #=> [<<48, ...>>, <<48, ...>>]
  defp read_certs(path) do
    for {:Certificate, der, _} <- path |> File.read!() |> :public_key.pem_decode(), do: der
  end

  # The decoded private key in a PEM file.
  #
  #   read_key("key.pem") #=> {:RSAPrivateKey, ...}
  defp read_key(path) do
    [entry | _] = path |> File.read!() |> :public_key.pem_decode()
    :public_key.pem_entry_decode(entry)
  end

  # Puts certificates in chain order, leaf first: the leaf is the one that
  # issued none of the others (the runner's files may list the root first).
  #
  #   chain([root, leaf]) #=> [leaf, root]
  defp chain([cert]), do: [cert]

  defp chain(certs) do
    leaf = Enum.find(certs, fn c -> not Enum.any?(certs, &(&1 != c and issued?(&1, c))) end)
    up(leaf, List.delete(certs, leaf))
  end

  # The chain from `cert` up through the certificates that issued it.
  #
  #   up(leaf, [root]) #=> [leaf, root]
  defp up(cert, rest) do
    case Enum.find(rest, &issued?(cert, &1)) do
      nil -> [cert]
      issuer -> [cert | up(issuer, List.delete(rest, issuer))]
    end
  end

  # Whether `issuer` issued `cert` (by name).
  #
  #   issued?(leaf, root) #=> true
  defp issued?(cert, issuer), do: :public_key.pkix_is_issuer(cert, issuer)

  # Connects to the runner, sends the shim ID and serves the test.
  #
  #   serve(flags, config) #=> :ok | {:error, why} | {:unimplemented, why}
  defp serve(flags, config) do
    address = if flags.ipv6, do: {0, 0, 0, 0, 0, 0, 0, 1}, else: {127, 0, 0, 1}
    options = [:binary, packet: :raw, active: false, nodelay: true]

    case :gen_tcp.connect(address, flags.port, options) do
      {:ok, socket} ->
        :ok = :gen_tcp.send(socket, <<flags.shim_id::little-64>>)

        loop(%{
          socket: socket,
          flags: flags,
          config: config,
          conn: nil,
          now: 0,
          deadline: nil,
          established: false
        })

      {:error, reason} ->
        {:error, "can't connect to the runner: #{inspect(reason)}"}
    end
  end

  # Reads one opcode at a time from the runner until the test ends.
  #
  #   loop(state) #=> :ok | {:error, why} | {:unimplemented, why}
  defp loop(state) do
    case recv(state.socket, 1) do
      {:ok, <<opcode>>} ->
        case opcode(opcode, state) do
          {:cont, state} -> loop(state)
          done -> done
        end

      {:error, :closed} ->
        runner_closed(state)
    end
  end

  # Handles one opcode from the runner.
  #
  #   opcode(?P, state) #=> {:cont, state}, after reading the datagram
  defp opcode(?P, state) do
    with {:ok, <<length::32>>} <- recv(state.socket, 4),
         {:ok, datagram} <- recv(state.socket, length) do
      datagram(state, datagram)
    else
      {:error, :closed} -> runner_closed(state)
    end
  end

  defp opcode(?T, state) do
    {:ok, <<nanoseconds::64>>} = recv(state.socket, 8)
    :ok = :gen_tcp.send(state.socket, "t")
    state = %{state | now: state.now + nanoseconds}

    if state.conn && state.deadline && state.now >= state.deadline do
      {conn, actions} = HeDTLS.handle_timeout(state.conn)
      act(%{state | conn: conn, deadline: nil}, actions)
    else
      {:cont, state}
    end
  end

  defp opcode(?E, state) do
    {:ok, <<expected::64>>} = recv(state.socket, 8)

    case {expected, state.deadline} do
      {@no_timeout, nil} ->
        {:cont, state}

      {@no_timeout, deadline} ->
        {:error, "expected no timeout, but one is due in #{deadline - state.now} ns"}

      {_expected, nil} ->
        {:error, "expected a timeout in #{expected} ns, but there is none"}

      {_expected, deadline} ->
        # BoringSSL compares microseconds; a timer already due reads as 0
        got = div(max(deadline - state.now, 0), 1000)

        if got == div(expected, 1000),
          do: {:cont, state},
          else: {:error, "expected a timeout in #{div(expected, 1000)} us, got #{got} us"}
    end
  end

  defp opcode(?M, state) do
    {:ok, <<mtu::32>>} = recv(state.socket, 4)

    if state.conn,
      do: {:unimplemented, "MTU change on a live conn (BG-10)"},
      else: reconfigure(state, max_datagram_size: mtu)
  end

  defp opcode(?U, state) do
    {:ok, <<ms::32>>} = recv(state.socket, 4)

    if state.conn,
      do: {:unimplemented, "initial timeout change on a live conn"},
      else: reconfigure(state, retransmit(ms))
  end

  defp opcode(other, _state), do: {:error, "unknown opcode #{other}"}

  # Changes the config before the conn exists.
  #
  #   reconfigure(state, max_datagram_size: 512) #=> {:cont, state}
  defp reconfigure(state, options) do
    config = state.config |> Map.from_struct() |> Map.to_list()
    cert = state.config.certificates
    options = Keyword.merge(Keyword.drop(config, [:certificates, :key_type]), options)

    try do
      {:cont, %{state | config: HeDTLS.Config.new!([cert: cert] ++ options)}}
    rescue
      error -> {:unimplemented, "config: " <> Exception.message(error)}
    end
  end

  # Routes a datagram from the runner: the cookie check until there is a
  # conn, then the conn.
  #
  #   datagram(state, client_hello) #=> {:cont, state} (a HelloVerifyRequest sent)
  defp datagram(%{conn: nil} = state, datagram) do
    case HeDTLS.check_hello(datagram, @peer, state.config) do
      :new ->
        handle(%{state | conn: HeDTLS.new_server(state.config, @peer)}, datagram)

      {:reply, reply} ->
        send_datagram(state, reply)
        {:cont, state}

      _drop ->
        {:cont, state}
    end
  end

  defp datagram(state, datagram), do: handle(state, datagram)

  # Gives a datagram to the conn and carries out its actions.
  #
  #   handle(state, datagram) #=> {:cont, state}
  defp handle(state, datagram) do
    {conn, actions} = HeDTLS.handle_datagram(state.conn, datagram)
    act(%{state | conn: conn}, actions)
  end

  # Carries out the conn's actions in order. Stops at {:closed, _} or at a
  # failed expectation.
  #
  #   act(state, [{:send, datagram}, {:timer, 1000}]) #=> {:cont, state}
  defp act(state, []), do: {:cont, state}

  defp act(state, [action | rest]) do
    case action(state, action) do
      {:cont, state} -> act(state, rest)
      {:more, state, actions} -> act(state, actions ++ rest)
      done -> done
    end
  end

  # Carries out one action.
  #
  #   action(state, {:timer, 1000}) #=> {:cont, %{state | deadline: state.now + 1_000_000_000}}
  defp action(state, {:send, datagram}) do
    send_datagram(state, datagram)
    {:cont, state}
  end

  defp action(state, {:timer, :cancel}), do: {:cont, %{state | deadline: nil}}

  defp action(state, {:timer, ms}),
    do: {:cont, %{state | deadline: state.now + ms * 1_000_000}}

  defp action(state, :established) do
    with :ok <- expectations(state) do
      after_handshake(%{state | established: true})
    end
  end

  defp action(state, {:data, data}) do
    echo = for <<byte <- data>>, into: <<>>, do: <<Bitwise.bxor(byte, 0xFF)>>
    write(state, echo)
  end

  defp action(%{established: true}, {:closed, reason}) when reason in [:normal, :peer_closed],
    do: :ok

  defp action(_state, {:closed, reason}), do: {:error, "closed: #{inspect(reason)}"}

  # What the shim does once the handshake is done: write first, or close
  # first, if asked.
  #
  #   after_handshake(state) #=> {:cont, state}
  defp after_handshake(%{flags: %Flags{shim_shuts_down: true}} = state) do
    {conn, actions} = HeDTLS.close(state.conn)
    {:more, %{state | conn: conn}, actions}
  end

  defp after_handshake(%{flags: %Flags{shim_writes_first: true}} = state),
    do: write(state, state.flags.shim_initial_write)

  defp after_handshake(state), do: {:cont, state}

  # Sends application data on the conn.
  #
  #   write(state, "hello") #=> {:cont, state}
  defp write(state, data) do
    case HeDTLS.send(state.conn, data) do
      {:ok, datagrams} ->
        Enum.each(datagrams, &send_datagram(state, &1))
        {:cont, state}

      {:error, reason} ->
        {:error, "send failed: #{inspect(reason)}"}
    end
  end

  # Checks what the flags expect of the finished handshake.
  #
  #   expectations(state) #=> :ok | {:error, "expected curve 23, got 29"}
  defp expectations(state) do
    info = HeDTLS.info(state.conn)
    flags = state.flags

    cond do
      flags.expect_version && flags.expect_version not in @dtls1_2 ->
        {:error, "expected version #{flags.expect_version}, got DTLS 1.2"}

      flags.expect_curve_id && flags.expect_curve_id != @group_ids[info.group] ->
        {:error, "expected curve #{flags.expect_curve_id}, got #{@group_ids[info.group]}"}

      flags.expect_peer_cert_file &&
          hd(chain(read_certs(flags.expect_peer_cert_file))) != info.client_certificate ->
        {:error, "the client certificate isn't the expected one"}

      true ->
        :ok
    end
  end

  # The runner closed the TCP connection: fine once the handshake is done
  # (the shim closes too), a failure before.
  #
  #   runner_closed(%{established: true} = state) #=> :ok
  defp runner_closed(%{established: true, conn: conn} = state) do
    {_conn, actions} = HeDTLS.close(conn)
    for {:send, datagram} <- actions, do: send_datagram(state, datagram)
    :ok
  end

  defp runner_closed(_state),
    do: {:error, "the runner closed the connection before the handshake"}

  # Sends a datagram to the runner, framed as P + length + bytes. Errors are
  # ignored: the runner may have closed already.
  #
  #   send_datagram(state, <<22, 254, 253, ...>>) #=> :ok
  defp send_datagram(state, datagram) do
    _ = :gen_tcp.send(state.socket, [?P, <<IO.iodata_length(datagram)::32>>, datagram])
    :ok
  end

  # Reads exactly `length` bytes from the runner (none for 0).
  #
  #   recv(socket, 4) #=> {:ok, <<0, 0, 0, 12>>}
  defp recv(_socket, 0), do: {:ok, <<>>}
  defp recv(socket, length), do: :gen_tcp.recv(socket, length)
end
