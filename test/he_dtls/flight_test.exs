defmodule HeDTLS.FlightTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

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

  # HE-28 (mutation sweep): at any max_datagram_size, the server's flight
  # has no empty fragment (only a message of length 0 is empty), and its
  # datagrams are packed as full as the records allow: the first record of
  # each datagram wouldn't have fit in the one before.
  property "flights at any datagram size: no empty fragments, datagrams full" do
    check all(size <- integer(100..1_500), type <- member_of([:ecdsa, :rsa]), max_runs: 60) do
      pair = Pair.hello(Pair.config(key_type: type, max_datagram_size: size))
      datagrams = for {:send, d} <- pair.actions, do: IO.iodata_to_binary(d)
      records = Enum.map(datagrams, &elem(HeDTLS.Record.split(&1), 1))

      for record <- List.flatten(records) do
        {:ok, %{type: :handshake, fragment: bytes}} = HeDTLS.Record.decode(record)
        {:ok, fragments} = HeDTLS.Handshake.decode_fragments(bytes)
        for f <- fragments, do: assert(f.fragment != "" or f.length == 0)
      end

      for [before, [first | _]] <- Enum.chunk_every(records, 2, 1, :discard) do
        used = before |> Enum.map(&byte_size/1) |> Enum.sum()
        assert used + byte_size(first) > size
      end
    end
  end
end
