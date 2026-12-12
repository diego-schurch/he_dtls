defmodule HeDTLS.Scenarios.LossyNetworkTest do
  use ExUnit.Case, async: true

  alias HeDTLS.Test.{Network, Pair}

  doctest HeDTLS.Test.Network

  # Runs a handshake and fails with what the pipes did if it doesn't finish.
  #
  #   handshake!(config, c2s: [drop_nth: [0]]) #=> network
  defp handshake!(config, options) do
    case Network.run(config, options) do
      {:ok, network} ->
        network

      {:error, reason, network} ->
        flunk("#{inspect(reason)} with #{inspect(options)}: #{inspect(Network.events(network))}")
    end
  end

  # MB-39: mbed TLS tests/ssl-opt.sh @ ae4c2b2532fe, "DTLS proxy: reference
  # (no faults)": nothing lost, nothing resent
  test "a perfect network" do
    network = handshake!(Pair.config(), [])
    assert network.now == 0
  end

  # WS-01: the idea of wolfSSL's scripts/dtls.test (no code copied: GPL),
  # "drop the Nth packet, for every packet of the handshake"
  # OS-18: openssl test/dtlstest.c @ da41929ba000,
  # test_dtls_drop_records_dtls1: drop each handshake record in turn. With
  # 256-byte datagrams most records travel alone, so dropping each datagram
  # drops each record.
  for {name, config_options} <- [
        {"default datagrams", []},
        {"256-byte datagrams, RSA", [key_type: :rsa, max_datagram_size: 256]}
      ] do
    test "dropping any one datagram, either way, with #{name}" do
      config = Pair.config(unquote(config_options))
      reference = handshake!(config, [])
      up = reference.c2s.count
      down = reference.s2c.count
      assert up >= 3 and down >= 2

      for n <- 0..(up - 1) do
        handshake!(config, c2s: [drop_nth: [n]])
      end

      for n <- 0..(down - 1) do
        handshake!(config, s2c: [drop_nth: [n]])
      end
    end
  end

  # MB-30: ssl-opt.sh @ ae4c2b2532fe, "DTLS fragmenting: proxy MTU + 3d"
  # (mtu=512 drop=8 delay=8 duplicate=8), both ways
  test "512-byte datagrams with drops, delays and duplicates" do
    config = Pair.config(key_type: :rsa, max_datagram_size: 512)
    faults = [drop: 8, delay: 8, duplicate: 8, mtu: 512]

    for seed <- 1..50 do
      handshake!(config, c2s: [seed: seed] ++ faults, s2c: [seed: seed + 1_000] ++ faults)
    end
  end

  # The phase's goal: handshakes complete through pipes that drop,
  # duplicate and reorder, for 1,000 seeds
  @tag timeout: 300_000
  test "1,000 seeds of a bad network" do
    config = Pair.config()
    faults = [drop: 4, delay: 4, duplicate: 4]

    networks =
      for seed <- 1..1_000 do
        handshake!(config, c2s: [seed: seed] ++ faults, s2c: [seed: -seed] ++ faults)
      end

    # The faults really happened: datagrams were lost, held back and
    # doubled, and many handshakes needed resends (virtual time moved)
    events = Enum.flat_map(networks, &(Network.events(&1) |> Map.values() |> List.flatten()))
    counts = Enum.frequencies_by(events, &elem(&1, 1))
    assert counts.dropped > 500 and counts.delayed > 500 and counts.duplicated > 500
    assert Enum.count(networks, &(&1.now > 0)) > 500
  end

  test "a network that loses nearly everything still gets there" do
    handshake!(Pair.config(),
      c2s: [drop: 2, seed: 7],
      s2c: [drop: 2, seed: 8],
      max_time: 3_600_000
    )
  end
end
