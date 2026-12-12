defmodule HeDTLS.Interop.GnutlsClientTest do
  use ExUnit.Case, async: true

  alias HeDTLS.Test.{Certs, GnutlsClient, OtpClient, Pair}

  @moduletag :interop

  doctest HeDTLS.Test.GnutlsClient

  setup do
    if GnutlsClient.available?(), do: :ok, else: {:skip, "gnutls-cli isn't installed"}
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

  # gnutls-cli: handshake, then data both ways, then our close_notify ends it
  for {type, cipher} <- [
        {:ecdsa, "AES-128-GCM"},
        {:ecdsa, "AES-256-GCM"},
        {:ecdsa, "CHACHA20-POLY1305"},
        {:rsa, "AES-128-GCM"},
        {:rsa, "CHACHA20-POLY1305"}
      ],
      curve <- ["X25519", "SECP256R1"] do
    # With an ECDSA certificate the client must also list its curve
    # (P-256), so X25519 comes first and P-256 second
    @groups if(type == :ecdsa and curve == "X25519",
              do: "+GROUP-X25519:+GROUP-SECP256R1",
              else: "+GROUP-#{curve}"
            )
    test "#{type} certificate, #{cipher} with #{curve}" do
      {:ok, server, port} = OtpClient.start_server(Pair.config(key_type: unquote(type)))
      roots = Certs.get(unquote(type)).client.cacerts

      {:ok, client} =
        GnutlsClient.start(port, roots,
          priority: "-CIPHER-ALL:+#{unquote(cipher)}:-GROUP-ALL:#{@groups}"
        )

      try do
        assert await(:established, 5_000) == :ok

        GnutlsClient.write(client, "hello from gnutls\n")
        assert await({:data, "hello from gnutls\n"}, 5_000) == :ok

        :ok = OtpClient.send_data(server, "hello from hedtls\n")
        assert {:ok, _} = GnutlsClient.read_until(client, "hello from hedtls", 5_000)

        [{_peer, conn}] = Map.to_list(OtpClient.conns(server))
        info = HeDTLS.info(conn)
        assert info.group == if(unquote(curve) == "X25519", do: :x25519, else: :secp256r1)

        :ok = OtpClient.close(server)

        assert {:exit, _status, output} =
                 GnutlsClient.read_until(client, "never printed", 5_000)

        assert output =~ "Peer has closed the GnuTLS connection"
      after
        GnutlsClient.stop(client)
      end
    end
  end

  test "gnutls-cli with a client certificate" do
    certificate = Certs.client_chain()
    config = Pair.config(verify: :required, cacerts: certificate.cacerts)
    {:ok, server, port} = OtpClient.start_server(config)

    files =
      Certs.write_pem!(
        %{cert: hd(certificate.chain), key: certificate.key},
        Path.join(System.tmp_dir!(), "he_dtls_gnutls_client")
      )

    {:ok, client} = GnutlsClient.start(port, Certs.get(:ecdsa).client.cacerts, cert: files)

    try do
      assert await(:established, 5_000) == :ok
      [{_peer, conn}] = Map.to_list(OtpClient.conns(server))
      assert HeDTLS.info(conn).client_certificate == hd(certificate.chain)
    after
      GnutlsClient.stop(client)
    end
  end

  # MB-34: mbed TLS tests/ssl-opt.sh @ ae4c2b2532fe, "DTLS fragmenting: 3d,
  # MTU=614, gnutls client, DTLS 1.2" (drop=8 delay=8 duplicate=8);
  # MB-35: the same with MTU=116
  # MB-83: "DTLS proxy: 3d, gnutls client" (drop=5 delay=5 duplicate=5);
  # MB-84: the same with fragmentation (here 256-byte datagrams)
  for {name, faults, size} <- [
        {"MTU 614, 1 in 8", [drop: 8, delay: 8, duplicate: 8], 614},
        {"MTU 116, 1 in 8", [drop: 8, delay: 8, duplicate: 8], 116},
        {"1 in 5", [drop: 5, delay: 5, duplicate: 5], 1200},
        {"1 in 5, 256-byte datagrams", [drop: 5, delay: 5, duplicate: 5], 256}
      ] do
    @tag timeout: 600_000
    test "gnutls-cli through a lossy proxy: #{name}" do
      for seed <- 1..5 do
        config = Pair.config(key_type: :rsa, max_datagram_size: unquote(size))
        {:ok, _server, port} = OtpClient.start_server(config)
        options = unquote(faults) ++ [mtu: unquote(size)]

        {:ok, proxy} =
          OtpClient.start_proxy(port, c2s: [seed: seed] ++ options, s2c: [seed: -seed] ++ options)

        {:ok, client} =
          GnutlsClient.start(proxy, Certs.get(:rsa).client.cacerts, mtu: unquote(size))

        try do
          assert await(:established, 90_000) == :ok, "seed #{seed}"
        after
          GnutlsClient.stop(client)
        end
      end
    end
  end
end
