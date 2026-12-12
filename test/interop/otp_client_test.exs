defmodule HeDTLS.Interop.OtpClientTest do
  use ExUnit.Case, async: true

  alias HeDTLS.Test.{Certs, OtpClient, Pair}

  @moduletag :interop

  doctest HeDTLS.Test.OtpClient

  # Runs a handshake with OTP's client and swaps one message each way.
  # Returns the events the server reported, in order.
  #
  #   round_trip(config, cacerts: roots) #=> [:hello_verify_request, :established, {:data, "ping"}]
  defp round_trip(config, client_options) do
    {:ok, server, port} = OtpClient.start_server(config)
    assert {:ok, socket} = OtpClient.connect(port, client_options)

    :ok = :ssl.send(socket, "ping")
    assert_receive {:he_dtls, {:data, "ping"}}, 2_000

    :ok = OtpClient.send_data(server, "pong")
    assert {:ok, "pong"} = :ssl.recv(socket, 0, 2_000)

    {:ok, info} = :ssl.connection_information(socket, [:protocol, :selected_cipher_suite])
    :ssl.close(socket)
    {info, events()}
  end

  # The events the server has sent so far.
  #
  #   events() #=> [:hello_verify_request, :established, ...]
  defp events do
    receive do
      {:he_dtls, event} -> [event | events()]
    after
      0 -> []
    end
  end

  # OS-12: openssl test/dtlstest.c @ da41929ba000, test_cookie; OS-13:
  # test_cookie_exchange, case 0 (DTLS 1.2); OS-15: test_listen. A real
  # client goes through the stateless cookie exchange and then the
  # handshake: here the cookie reply comes from check_hello/3 before any
  # conn exists, as with OpenSSL's DTLSv1_listen.
  test "the cookie exchange, then the handshake" do
    roots = Certs.get(:ecdsa).client.cacerts
    {info, events} = round_trip(Pair.config(), cacerts: roots)

    assert info[:protocol] == :"dtlsv1.2"
    assert [:hello_verify_request | rest] = events
    assert [:established | _] = Enum.drop_while(rest, &(&1 == :hello_verify_request))
  end

  # OT-01: every suite with every curve, for both kinds of key
  for {type, suite} <- [
        {:ecdsa, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
        {:ecdsa, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
        {:ecdsa, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"},
        {:rsa, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
        {:rsa, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
        {:rsa, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"}
      ],
      group <- [:x25519, :secp256r1] do
    # With an ECDSA certificate the client must also list its curve,
    # P-256 (RFC 8422): it goes second, so the ECDHE group is still the one
    # under test
    @curves if(type == :ecdsa and group == :x25519, do: [:x25519, :secp256r1], else: [group])
    test "#{suite} with #{group}" do
      roots = Certs.get(unquote(type)).client.cacerts
      cipher = :ssl.str_to_suite(~c"#{unquote(suite)}")

      {info, events} =
        round_trip(Pair.config(key_type: unquote(type)),
          cacerts: roots,
          ciphers: [cipher],
          eccs: @curves
        )

      assert info[:selected_cipher_suite] == cipher
      assert :established in events
    end
  end

  test "an RSA flight cut into small datagrams" do
    roots = Certs.get(:rsa).client.cacerts

    {_info, events} =
      round_trip(Pair.config(key_type: :rsa, max_datagram_size: 400), cacerts: roots)

    assert :established in events
  end

  # OT-05: OTP's client through a proxy that drops, delays and duplicates
  # datagrams both ways, for many seeds. Only the handshake is checked:
  # DTLS doesn't resend application data. OTP's own timer doubles from 1 s
  # and never resets within a handshake, so heavy loss (1 in 5) can make a
  # handshake wait for minutes; 1 in 10 keeps each run under a minute.
  @tag timeout: 900_000
  test "handshakes through a lossy proxy" do
    roots = Certs.get(:ecdsa).client.cacerts
    faults = [drop: 10, delay: 5, duplicate: 5]

    for seed <- 1..20 do
      {:ok, server, port} = OtpClient.start_server(Pair.config())

      {:ok, proxy} =
        OtpClient.start_proxy(port, c2s: [seed: seed] ++ faults, s2c: [seed: -seed] ++ faults)

      case OtpClient.connect(proxy, [cacerts: roots], 60_000) do
        {:ok, socket} ->
          assert_receive {:he_dtls, :established}, 5_000
          :ssl.close(socket)

        other ->
          states = for {_peer, conn} <- OtpClient.conns(server), do: conn.state
          flunk("seed #{seed}: #{inspect(other)}, server conns #{inspect(states)}")
      end

      _ = events()
    end
  end

  # OT-04: client certificates with OTP's client: none, a valid one, and
  # one from a CA the server doesn't trust, with :optional and :required
  for verify <- [:optional, :required], client <- [:none, :valid, :stranger] do
    test "client certificate #{client}, #{verify}" do
      trusted = Certs.client_chain()
      stranger = Certs.client_chain()
      config = Pair.config(verify: unquote(verify), cacerts: trusted.cacerts)
      {:ok, server, port} = OtpClient.start_server(config)

      certificate =
        case unquote(client) do
          :none ->
            []

          :valid ->
            [
              cert: hd(trusted.chain),
              key: {:ECPrivateKey, :public_key.der_encode(:ECPrivateKey, trusted.key)}
            ]

          :stranger ->
            [
              cert: hd(stranger.chain),
              key: {:ECPrivateKey, :public_key.der_encode(:ECPrivateKey, stranger.key)}
            ]
        end

      result = OtpClient.connect(port, [cacerts: Certs.get(:ecdsa).client.cacerts] ++ certificate)

      case {unquote(client), unquote(verify)} do
        {:none, :optional} ->
          assert {:ok, _socket} = result

          assert [nil] =
                   for(
                     {_peer, conn} <- OtpClient.conns(server),
                     do: HeDTLS.info(conn).client_certificate
                   )

        {:none, :required} ->
          assert {:error, {:tls_alert, {:handshake_failure, _}}} = result

        {:valid, _} ->
          assert {:ok, _socket} = result
          leaf = hd(trusted.chain)

          assert [^leaf] =
                   for(
                     {_peer, conn} <- OtpClient.conns(server),
                     do: HeDTLS.info(conn).client_certificate
                   )

        {:stranger, _} ->
          assert {:error, {:tls_alert, {:unknown_ca, _}}} = result
      end
    end
  end

  # OT-02: application data both ways, up to 2^14 bytes
  test "application data of every size, both ways" do
    {:ok, server, port} = OtpClient.start_server(Pair.config())
    {:ok, socket} = OtpClient.connect(port, cacerts: Certs.get(:ecdsa).client.cacerts)
    assert_receive {:he_dtls, :established}, 2_000

    for size <- [1, 100, 1_000, 8_000, 16_384] do
      bytes = :crypto.strong_rand_bytes(size)
      :ok = :ssl.send(socket, bytes)
      assert_receive {:he_dtls, {:data, ^bytes}}, 2_000

      :ok = OtpClient.send_data(server, bytes)
      assert {:ok, ^bytes} = :ssl.recv(socket, 0, 2_000)
    end

    :ssl.close(socket)
  end

  # OT-03: close_notify from our side: OTP's client sees the connection end
  test "the server closing" do
    {:ok, server, port} = OtpClient.start_server(Pair.config())
    {:ok, socket} = OtpClient.connect(port, cacerts: Certs.get(:ecdsa).client.cacerts)
    assert_receive {:he_dtls, :established}, 2_000

    :ok = OtpClient.close(server)
    assert_receive {:he_dtls, {:closed, :normal}}, 2_000
    assert {:error, :closed} = :ssl.recv(socket, 0, 2_000)
  end

  # OT-03: close_notify from the client
  test "the client closing" do
    {:ok, _server, port} = OtpClient.start_server(Pair.config())
    {:ok, socket} = OtpClient.connect(port, cacerts: Certs.get(:ecdsa).client.cacerts)
    :ok = :ssl.close(socket)
    assert_receive {:he_dtls, {:closed, :peer_closed}}, 2_000
  end
end
