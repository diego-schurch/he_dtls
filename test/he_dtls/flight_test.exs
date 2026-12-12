defmodule HeDTLS.FlightTest do
  use ExUnit.Case, async: true

  alias HeDTLS.Test.{Pair, ScriptedClient}

  # Every datagram the server sends in a whole handshake (with one
  # timeout and one resent client flight, so resends are measured too) and
  # in a reply of application data.
  #
  #   all_sends(config) #=> [<<22, ...>>, ...]
  defp all_sends(config) do
    pair = Pair.hello(config)
    {conn, resend} = HeDTLS.handle_timeout(pair.conn)

    {client, flight} = ScriptedClient.client_flight(pair.client)
    done = Pair.step(%{pair | conn: conn, client: client}, flight)
    assert done.client.server_finished == :ok, "handshake failed"

    {client, again} = ScriptedClient.resend_flight(done.client)
    last = Pair.step(%{done | client: client}, again)
    {:ok, data} = HeDTLS.send(last.conn, "small reply")
    data = Enum.map(data, &{:send, &1})
    {_conn, close} = HeDTLS.close(last.conn)

    for {:send, datagram} <-
          pair.actions ++ resend ++ done.actions ++ last.actions ++ data ++ close,
        do: IO.iodata_to_binary(datagram)
  end

  # HE-19: every datagram fits max_datagram_size
  # OS-28: openssl test/dtls_mtu_test.c @ da41929ba000, run_mtu_tests:
  # every datagram fits, for each AEAD suite
  # MB-13 to MB-17, MB-20, MB-21: mbed TLS tests/ssl-opt.sh @ ae4c2b2532fe,
  # "DTLS fragmenting: both (MTU=1038/509/128/107/133)" and "proxy MTU,
  # simple handshake (MTU=1024/512)"
  for {type, aead} <- [
        {:ecdsa, :aes_128_gcm},
        {:ecdsa, :aes_256_gcm},
        {:ecdsa, :chacha20_poly1305},
        {:rsa, :aes_128_gcm},
        {:rsa, :chacha20_poly1305}
      ],
      size <- [1038, 1024, 512, 509, 256, 133, 128, 107, 100] do
    test "#{type} #{aead}, datagrams of at most #{size} bytes" do
      config =
        Pair.config(
          key_type: unquote(type),
          cipher_suites: [unquote(aead)],
          max_datagram_size: unquote(size)
        )

      datagrams = all_sends(config)
      assert datagrams != []

      for datagram <- datagrams do
        assert byte_size(datagram) <= unquote(size)
      end
    end
  end

  test "small datagrams mean more of them" do
    big = length(all_sends(Pair.config(key_type: :rsa)))
    small = length(all_sends(Pair.config(key_type: :rsa, max_datagram_size: 256)))
    assert small > big
  end
end
