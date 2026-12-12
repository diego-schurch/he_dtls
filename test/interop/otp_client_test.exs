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
    test "#{suite} with #{group}" do
      roots = Certs.get(unquote(type)).client.cacerts
      cipher = :ssl.str_to_suite(~c"#{unquote(suite)}")

      {info, events} =
        round_trip(Pair.config(key_type: unquote(type)),
          cacerts: roots,
          ciphers: [cipher],
          eccs: [unquote(group)]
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

  test "the client closing" do
    {:ok, _server, port} = OtpClient.start_server(Pair.config())
    {:ok, socket} = OtpClient.connect(port, cacerts: Certs.get(:ecdsa).client.cacerts)
    :ok = :ssl.close(socket)
    assert_receive {:he_dtls, {:closed, :peer_closed}}, 2_000
  end
end
