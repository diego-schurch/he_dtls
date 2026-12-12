defmodule HeDTLS.Interop.OpensslClientTest do
  use ExUnit.Case, async: true

  alias HeDTLS.Test.{Certs, OpensslClient, OtpClient, Pair}

  @moduletag :interop

  doctest HeDTLS.Test.OpensslClient

  setup do
    if OpensslClient.available?(), do: :ok, else: {:skip, "openssl isn't installed"}
  end

  # Waits for an event from the server, skipping cookie replies.
  #
  #   await(:established, 5_000) #=> :ok
  defp await(event, timeout) do
    receive do
      {:he_dtls, :hello_verify_request} -> await(event, timeout)
      {:he_dtls, ^event} -> :ok
      {:he_dtls, other} -> {:other, other}
    after
      timeout -> :timeout
    end
  end

  # OT-06: OpenSSL's s_client: handshake, then data both ways, then our
  # close_notify ends it
  for {type, cipher} <- [
        {:ecdsa, "ECDHE-ECDSA-AES128-GCM-SHA256"},
        {:ecdsa, "ECDHE-ECDSA-AES256-GCM-SHA384"},
        {:ecdsa, "ECDHE-ECDSA-CHACHA20-POLY1305"},
        {:rsa, "ECDHE-RSA-AES128-GCM-SHA256"},
        {:rsa, "ECDHE-RSA-CHACHA20-POLY1305"}
      ],
      curve <- ["X25519", "P-256"] do
    # With an ECDSA certificate the client must also list its curve
    # (P-256), so X25519 comes first and P-256 second
    @curves if(type == :ecdsa and curve == "X25519", do: "X25519:P-256", else: curve)
    test "#{cipher} with #{curve}" do
      {:ok, server, port} = OtpClient.start_server(Pair.config(key_type: unquote(type)))
      roots = Certs.get(unquote(type)).client.cacerts

      {:ok, client} =
        OpensslClient.start(port, roots, ["-cipher", unquote(cipher), "-curves", @curves])

      try do
        assert await(:established, 5_000) == :ok

        OpensslClient.write(client, "hello from openssl")
        assert await({:data, "hello from openssl"}, 5_000) == :ok

        :ok = OtpClient.send_data(server, "hello from hedtls\n")
        assert {:ok, _} = OpensslClient.read_until(client, "hello from hedtls", 5_000)

        [{_peer, conn}] = Map.to_list(OtpClient.conns(server))

        assert HeDTLS.info(conn).group ==
                 if(unquote(curve) == "X25519", do: :x25519, else: :secp256r1)

        :ok = OtpClient.close(server)

        assert {:exit, _status, _output} =
                 OpensslClient.read_until(client, "never printed", 5_000)
      after
        OpensslClient.stop(client)
      end
    end
  end

  test "s_client with a client certificate" do
    certificate = Certs.client_chain()
    config = Pair.config(verify: :required, cacerts: certificate.cacerts)
    {:ok, server, port} = OtpClient.start_server(config)

    {certfile, keyfile} =
      Certs.write_pem!(
        %{cert: hd(certificate.chain), key: certificate.key},
        Path.join(System.tmp_dir!(), "he_dtls_openssl_client")
      )

    {:ok, client} =
      OpensslClient.start(port, Certs.get(:ecdsa).client.cacerts, [
        "-cert",
        certfile,
        "-key",
        keyfile
      ])

    try do
      assert await(:established, 5_000) == :ok
      [{_peer, conn}] = Map.to_list(OtpClient.conns(server))
      assert HeDTLS.info(conn).client_certificate == hd(certificate.chain)
    after
      OpensslClient.stop(client)
    end
  end

  # MB-38: mbed TLS tests/ssl-opt.sh @ ae4c2b2532fe, "DTLS fragmenting: 3d,
  # MTU=512, openssl client, DTLS 1.2" (drop=8 delay=8 duplicate=8)
  # MB-77: "DTLS proxy: 3d, openssl client" (drop=5 delay=5 duplicate=5);
  # MB-78: the same with fragmentation (here 256-byte datagrams)
  for {name, faults, size} <- [
        {"MTU 512, 1 in 8", [drop: 8, delay: 8, duplicate: 8], 512},
        {"1 in 5", [drop: 5, delay: 5, duplicate: 5], 1200},
        {"1 in 5, 256-byte datagrams", [drop: 5, delay: 5, duplicate: 5], 256}
      ] do
    @tag timeout: 600_000
    test "s_client through a lossy proxy: #{name}" do
      for seed <- 1..5 do
        config = Pair.config(key_type: :rsa, max_datagram_size: unquote(size))
        {:ok, _server, port} = OtpClient.start_server(config)
        options = unquote(faults) ++ [mtu: unquote(size)]

        {:ok, proxy} =
          OtpClient.start_proxy(port, c2s: [seed: seed] ++ options, s2c: [seed: -seed] ++ options)

        {:ok, client} =
          OpensslClient.start(proxy, Certs.get(:rsa).client.cacerts, ["-mtu", "#{unquote(size)}"])

        try do
          assert await(:established, 90_000) == :ok, "seed #{seed}"
        after
          OpensslClient.stop(client)
        end
      end
    end
  end
end
