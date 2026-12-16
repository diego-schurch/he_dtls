defmodule HeDTLS.Handshake.ServerTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias HeDTLS.Handshake.{Extensions, Finished, ServerHello}
  alias HeDTLS.Test.{Pair, ScriptedClient}

  doctest HeDTLS.Handshake.Server

  # The ServerHello in what the client read.
  #
  #   server_hello(items) #=> %ServerHello{...}
  defp server_hello(items) do
    Enum.find_value(items, fn
      {:handshake, _seq, %ServerHello{} = hello} -> hello
      _ -> nil
    end)
  end

  # A supported_groups or signature_algorithms extension for a client.
  #
  #   extension(:supported_groups, [:x25519]) #=> {:supported_groups, <<0, 2, 0, 29>>}
  defp extension(type, value) do
    {:ok, data} = Extensions.encode(type, value)
    {type, data}
  end

  # The scripted client's usual extensions, with some replaced or removed.
  #
  #   extensions(supported_groups: [:secp256r1], renegotiation_info: :drop)
  defp extensions(changes) do
    base = ScriptedClient.new().extensions

    Enum.reduce(changes, base, fn
      {type, :drop}, acc -> List.keydelete(acc, type, 0)
      {type, {:raw, data}}, acc -> List.keystore(acc, type, 0, {type, data})
      {type, value}, acc -> List.keystore(acc, type, 0, extension(type, value))
    end)
  end

  # Runs the ClientHello part with these client options and returns the
  # server's alert and close reason, or :no_alert.
  #
  #   refused(client_options) #=> {:handshake_failure, {:closed, {:alert, :handshake_failure}}}
  defp refused(config \\ Pair.config(), client_options) do
    pair = Pair.hello(config, client_options)

    case pair.items do
      [{:alert, :fatal, description}] -> {description, List.last(pair.actions)}
      items -> {:no_alert, items}
    end
  end

  describe "a full handshake" do
    # DF-01: dtls-fuzzer examples/tests/servers/ecdhe @ 1085a5ac4c0d, the
    # happy path: ClientHello, ClientKeyExchange, ChangeCipherSpec, Finished,
    # then application data
    # PI-106: pion/dtls handshaker_test.go @ 105142842912, TestHandshaker:
    # a whole handshake in memory, here against the scripted client
    test "ECDHE-ECDSA with the defaults" do
      pair = Pair.connect(Pair.config())

      assert pair.client.server_finished == :ok
      assert [{:send, _flight}, {:timer, :cancel}, :established] = pair.actions
      assert [:change_cipher_spec, {:handshake, _, %Finished{}}] = pair.items

      info = HeDTLS.info(pair.conn)
      assert info.cipher_suite == "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
      assert info.group == :x25519
      assert info.client_certificate == nil

      {client, datagram} = ScriptedClient.application_data(pair.client, "hello")
      pair = Pair.step(%{pair | client: client}, datagram)
      assert pair.actions == [{:data, "hello"}]

      assert {:ok, [reply]} = HeDTLS.send(pair.conn, "world")

      assert {_client, [{:application_data, "world"}]} =
               ScriptedClient.receive(pair.client, reply)
    end

    # HE-07 and OT-01's scripted half: every suite with every curve, for
    # both kinds of key
    for {type, suite, aead} <- [
          {:ecdsa, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", :aes_128_gcm},
          {:ecdsa, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", :aes_256_gcm},
          {:ecdsa, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", :chacha20_poly1305},
          {:rsa, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", :aes_128_gcm},
          {:rsa, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", :aes_256_gcm},
          {:rsa, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", :chacha20_poly1305}
        ],
        group <- [:x25519, :secp256r1] do
      test "#{suite} with #{group}" do
        config =
          Pair.config(
            key_type: unquote(type),
            cipher_suites: [unquote(aead)],
            groups: [unquote(group)]
          )

        pair = Pair.connect(config)

        assert pair.client.server_finished == :ok
        assert :established in pair.actions
        assert %{cipher_suite: unquote(suite), group: unquote(group)} = HeDTLS.info(pair.conn)

        {client, datagram} = ScriptedClient.application_data(pair.client, "ping")
        assert Pair.step(%{pair | client: client}, datagram).actions == [{:data, "ping"}]
      end
    end

    test "an RSA certificate flight is cut to fit max_datagram_size" do
      config = Pair.config(key_type: :rsa, max_datagram_size: 500)
      pair = Pair.hello(config)

      sends = for {:send, datagram} <- pair.actions, do: IO.iodata_to_binary(datagram)
      assert length(sends) > 1
      assert Enum.all?(sends, &(byte_size(&1) <= 500))

      {client, flight} = ScriptedClient.client_flight(pair.client)
      pair = Pair.step(%{pair | client: client}, flight)
      assert pair.client.server_finished == :ok
    end
  end

  describe "negotiation" do
    # HE-07: the server's order wins, for suites and for curves
    test "the server picks the suite and curve in its own order" do
      config =
        Pair.config(
          cipher_suites: [:chacha20_poly1305, :aes_128_gcm],
          groups: [:secp256r1, :x25519]
        )

      pair = Pair.hello(config, extensions: extensions(supported_groups: [:x25519, :secp256r1]))

      hello = server_hello(pair.items)
      assert hello.cipher_suite == 0xCCA9
      assert pair.client.server.server_key_exchange.group == :secp256r1
    end

    # PI-100: pion/dtls internal/flight/flight12/curves_test.go
    # @ 105142842912, TestServerSelectsClassicalCurveFromClientGroups: groups
    # the server doesn't know (X25519MLKEM768, 0x11EC) are skipped
    test "unknown groups are skipped" do
      groups = {:raw, <<0, 4, 0x11EC::16, 23::16>>}
      pair = Pair.connect(Pair.config(), extensions: extensions(supported_groups: groups))
      assert HeDTLS.info(pair.conn).group == :secp256r1

      assert {:handshake_failure, {:closed, {:alert, :handshake_failure}}} =
               refused(extensions: extensions(supported_groups: {:raw, <<0, 2, 0x11EC::16>>}))
    end

    # RFC 8422, 5.1.1: an ECDSA certificate's curve must be in the
    # client's supported_groups too (OpenSSL with -curves X25519 refuses a
    # P-256 certificate otherwise)
    test "an ECDSA certificate on a curve the client didn't list" do
      assert {:handshake_failure, _} =
               refused(extensions: extensions(supported_groups: [:x25519]))

      pair =
        Pair.connect(Pair.config(),
          extensions: extensions(supported_groups: [:x25519, :secp256r1])
        )

      assert HeDTLS.info(pair.conn).group == :x25519

      pair =
        Pair.connect(Pair.config(key_type: :rsa),
          extensions: extensions(supported_groups: [:x25519])
        )

      assert pair.client.server_finished == :ok
    end

    test "no supported_groups extension: the server's first curve" do
      pair = Pair.connect(Pair.config(), extensions: extensions(supported_groups: :drop))
      assert HeDTLS.info(pair.conn).group == :x25519
    end

    # HE-08: no shared suite or curve
    test "no shared cipher suite or curve is a handshake_failure" do
      assert {:handshake_failure, _} = refused(cipher_suites: [0xC02F])

      assert {:handshake_failure, _} =
               refused(Pair.config(groups: [:secp256r1]),
                 extensions: extensions(supported_groups: [:x25519])
               )

      assert {:handshake_failure, _} =
               refused(Pair.config(cipher_suites: [:aes_256_gcm]), cipher_suites: [0xC02B])
    end

    test "no signature_algorithms extension is a handshake_failure" do
      assert {:handshake_failure, _} =
               refused(extensions: extensions(signature_algorithms: :drop))
    end

    # PI-64: pion/dtls pkg/crypto/signaturehash/signaturehash_test.go
    # @ 105142842912, TestSelectSignatureScheme_VersionAware, the DTLS 1.2
    # cases. "DTLS 1.2 preserves flexible ECDSA hashes": a P-256 key may sign
    # with SHA-384. Pion refuses RSA-PSS in DTLS 1.2; we allow it, as RFC 8446
    # section 4.2.3 does, so those two cases differ.
    test "signature schemes" do
      pair =
        Pair.connect(Pair.config(),
          extensions: extensions(signature_algorithms: [:ecdsa_secp384r1_sha384])
        )

      assert pair.client.server_finished == :ok
      exchange = pair.client.server.server_key_exchange
      assert exchange.scheme == :ecdsa_secp384r1_sha384

      pair =
        Pair.connect(Pair.config(key_type: :rsa),
          extensions: extensions(signature_algorithms: [:rsa_pss_rsae_sha256])
        )

      assert pair.client.server_finished == :ok

      pair =
        Pair.connect(Pair.config(key_type: :rsa),
          extensions: extensions(signature_algorithms: [:rsa_pkcs1_sha256])
        )

      assert pair.client.server.server_key_exchange.scheme == :rsa_pkcs1_sha256

      assert {:handshake_failure, _} =
               refused(Pair.config(key_type: :rsa),
                 extensions: extensions(signature_algorithms: [:ecdsa_secp256r1_sha256])
               )
    end

    # HE-09: extended master secret when the client offers it, and the
    # handshake still works without it
    test "extended master secret" do
      pair = Pair.connect(Pair.config())

      assert List.keymember?(
               pair.client.server.server_hello.extensions,
               :extended_master_secret,
               0
             )

      pair = Pair.connect(Pair.config(), extensions: extensions(extended_master_secret: :drop))

      refute List.keymember?(
               pair.client.server.server_hello.extensions,
               :extended_master_secret,
               0
             )

      assert pair.client.server_finished == :ok
    end

    # HE-10: renegotiation_info (RFC 5746). An empty one, or the SCSV, is
    # answered with an empty one; a non-empty one on a first handshake is
    # refused.
    test "renegotiation_info" do
      hello = server_hello(Pair.hello(Pair.config()).items)
      assert {:ok, <<0>>} = Extensions.find(hello.extensions, :renegotiation_info)

      scsv = [0xC02B, 0x00FF]

      hello =
        server_hello(
          Pair.hello(Pair.config(),
            cipher_suites: scsv,
            extensions: extensions(renegotiation_info: :drop)
          ).items
        )

      assert {:ok, <<0>>} = Extensions.find(hello.extensions, :renegotiation_info)

      hello =
        server_hello(
          Pair.hello(Pair.config(), extensions: extensions(renegotiation_info: :drop)).items
        )

      assert :error = Extensions.find(hello.extensions, :renegotiation_info)

      assert {:handshake_failure, _} =
               refused(extensions: extensions(renegotiation_info: {:raw, <<3, 1, 2, 3>>}))
    end

    test "ec_point_formats is answered, and must allow uncompressed points" do
      hello = server_hello(Pair.hello(Pair.config()).items)
      assert {:ok, <<1, 0>>} = Extensions.find(hello.extensions, :ec_point_formats)

      assert {:illegal_parameter, _} =
               refused(extensions: extensions(ec_point_formats: {:raw, <<1, 1>>}))
    end

    test "the null compression method is required" do
      config = Pair.config()
      client = ScriptedClient.new()
      {client, first} = ScriptedClient.client_hello(client)
      {:reply, reply} = HeDTLS.check_hello(first, Pair.peer(), config)
      {client, [{:handshake, _, %{cookie: cookie}}]} = ScriptedClient.receive(client, reply)

      hello = %HeDTLS.Handshake.ClientHello{
        version: 0xFEFD,
        random: client.random,
        session_id: "",
        cookie: cookie,
        cipher_suites: client.cipher_suites,
        compression_methods: [1],
        extensions: client.extensions
      }

      {client, datagram} = ScriptedClient.handshake(%{client | transcript: []}, hello)

      pair =
        Pair.step(
          %{conn: HeDTLS.new_server(config, Pair.peer()), client: client, actions: [], items: []},
          datagram
        )

      assert [{:alert, :fatal, :illegal_parameter}] = pair.items
    end

    test "duplicate extensions are refused" do
      [first | _] = ScriptedClient.new().extensions

      assert {:illegal_parameter, _} =
               refused(extensions: ScriptedClient.new().extensions ++ [first])
    end
  end

  describe "versions" do
    # BG-21: boringssl ssl/test/runner/version_tests.go @ 8519ca628af2,
    # MinorVersionTolerance-DTLS (0xfe00); BG-22: MajorVersionTolerance-DTLS
    # (0xfdff). A version above DTLS 1.2 means DTLS 1.2.
    for version <- [0xFE00, 0xFDFF] do
      test "client version #{Integer.to_string(version, 16)} gets DTLS 1.2" do
        pair = Pair.connect(Pair.config(), client_version: unquote(version))
        assert pair.client.server.server_hello.version == 0xFEFD
        assert pair.client.server_finished == :ok
      end
    end

    # BG-23: version_tests.go @ 8519ca628af2, VersionTooLow-DTLS (0xffff),
    # and DTLS 1.0 (0xfeff): refused
    for version <- [0xFFFF, 0xFEFF] do
      test "client version #{Integer.to_string(version, 16)} is refused" do
        assert {:protocol_version, {:closed, {:alert, :protocol_version}}} =
                 refused(client_version: unquote(version))
      end
    end

    # BG-20: version_tests.go @ 8519ca628af2, NoSupportedVersions-DTLS: a
    # supported_versions extension without DTLS 1.2 is refused
    test "supported_versions without DTLS 1.2 is refused" do
      assert {:protocol_version, _} =
               refused(extensions: extensions(supported_versions: {:raw, <<2, 0x11, 0x11>>}))

      pair =
        Pair.connect(Pair.config(),
          extensions: extensions(supported_versions: {:raw, <<4, 0xFE, 0xFC, 0xFE, 0xFD>>})
        )

      assert pair.client.server_finished == :ok
    end

    # HE-28 (mutation sweep): a supported_versions list that is empty or
    # has an odd length doesn't parse
    test "supported_versions empty or of odd length is a decode_error" do
      for raw <- [<<0>>, <<3, 0xFE, 0xFD, 0xFE>>] do
        assert {:decode_error, _} =
                 refused(extensions: extensions(supported_versions: {:raw, raw}))
      end
    end
  end

  describe "message order" do
    # HE-11: after the cookie exchange the client's ClientHello has
    # message_seq 1; the server answers with message_seq 1 and counts on
    # from there, and starts its records at the ClientHello's record number
    test "message_seq and record numbers after the cookie exchange" do
      pair = Pair.hello(Pair.config())
      assert [1, 2, 3, 4] = for({:handshake, seq, _} <- pair.items, do: seq)

      [{:send, flight} | _] = pair.actions
      assert <<22, 0xFE, 0xFD, 0::16, 1::48, _::binary>> = IO.iodata_to_binary(flight)

      {client, datagram} = ScriptedClient.client_flight(pair.client)
      pair = Pair.step(%{pair | client: client}, datagram)
      assert [:change_cipher_spec, {:handshake, 5, %Finished{}}] = pair.items
    end

    # OS-16: openssl test/dtlstest.c @ da41929ba000, test_just_finished: a
    # Finished as the very first message fails the handshake
    # PI-105: pion/dtls internal/negotiation/negotiation_test.go
    # @ 105142842912, TestRecordWireRejectsWrongHandshakeType: a ServerHello
    # where a ClientHello must be. Pion sends decode_error; we send
    # unexpected_message, as OpenSSL does for OS-16.
    for message <- [
          %Finished{verify_data: <<0::160>>},
          %ServerHello{version: 0xFEFD, random: <<0::256>>, session_id: "", cipher_suite: 0xC02B}
        ] do
      test "#{inspect(message.__struct__)} as the first message" do
        {_client, datagram} =
          ScriptedClient.handshake(ScriptedClient.new(), unquote(Macro.escape(message)))

        conn = HeDTLS.new_server(Pair.config(), Pair.peer())
        {_conn, actions} = HeDTLS.handle_datagram(conn, datagram)

        assert [{:send, alert}, {:closed, {:alert, :unexpected_message}}] = actions

        assert [{:alert, :fatal, :unexpected_message}] =
                 ScriptedClient.read(IO.iodata_to_binary(alert))
      end
    end

    # PI-97: pion/dtls internal/flight/handshake_cache_test.go
    # @ 105142842912, TestHandshakeCachePullRejectsUnexpectedMessageAtRequiredSequence:
    # the wrong message type at the expected message_seq
    test "a Finished where ClientKeyExchange must be" do
      pair = Pair.hello(Pair.config())

      {client, datagram} =
        ScriptedClient.handshake(pair.client, %Finished{verify_data: <<0::96>>})

      pair = Pair.step(%{pair | client: client}, datagram)
      assert [{:alert, :fatal, :unexpected_message}] = pair.items
      assert List.last(pair.actions) == {:closed, {:alert, :unexpected_message}}
    end

    # BG-16: boringssl ssl/test/runner/change_cipher_spec_tests.go
    # @ 8519ca628af2, KeyChangeWithBufferedMessages-DTLS: the client flight
    # backwards and all in epoch 0 (Finished, ChangeCipherSpec,
    # ClientKeyExchange). BoringSSL fails with EXCESS_HANDSHAKE_DATA because
    # Finished is buffered at the key change; we fail at the
    # ChangeCipherSpec that comes before ClientKeyExchange.
    test "the client flight backwards, all in epoch 0" do
      pair = Pair.hello(Pair.config())
      client = pair.client

      {client, finished} =
        ScriptedClient.handshake(%{client | message_seq: client.message_seq + 1}, %Finished{
          verify_data: <<0::96>>
        })

      {client, change} = ScriptedClient.change_cipher_spec(client)

      {client, exchange} =
        ScriptedClient.handshake(%{client | message_seq: 2}, %HeDTLS.Handshake.ClientKeyExchange{
          public_key: <<9::256>>
        })

      pair = Pair.step(%{pair | client: client}, finished <> change <> exchange)
      assert List.last(pair.actions) == {:closed, {:alert, :unexpected_message}}
    end

    test "a wrong Finished is a decrypt_error, in plaintext: the client can't read our epoch 1 yet" do
      pair = Pair.connect(Pair.config(), [], verify_data: <<0::96>>)
      assert [{:alert, :fatal, :decrypt_error}] = pair.items
      assert [{:send, <<21, 0xFE, 0xFD, 0::16, _::binary>>} | _] = pair.actions
      assert List.last(pair.actions) == {:closed, {:alert, :decrypt_error}}
    end

    test "a bad ECDHE key is an illegal_parameter" do
      pair = Pair.connect(Pair.config(), [], public_key: <<0::256>>)
      assert [{:alert, :fatal, :illegal_parameter}] = pair.items
    end

    # DF-04: dtls-fuzzer, the self-loops on application data in
    # all_cert_req.dot @ 1085a5ac4c0d: application data before the handshake
    # ends is ignored
    test "application data before the handshake ends is ignored" do
      pair = Pair.hello(Pair.config())

      {:ok, early} =
        HeDTLS.Record.encode(%HeDTLS.Record{
          type: :application_data,
          version: :dtls1_2,
          epoch: 0,
          sequence: 9,
          fragment: "early"
        })

      assert Pair.step(pair, early).actions == []

      {client, datagram} = ScriptedClient.client_flight(pair.client)
      pair = Pair.step(%{pair | client: client}, datagram)
      assert pair.client.server_finished == :ok
    end

    # PI-104: pion/dtls internal/negotiation/negotiation_test.go
    # @ 105142842912, TestRecordWirePreservesExactClientHello: the transcript
    # holds the ClientHello as it arrived, odd point formats and compression
    # methods included
    test "the transcript holds the ClientHello bytes as they arrived" do
      formats = {:raw, <<2, 0, 1>>}
      pair = Pair.connect(Pair.config(), extensions: extensions(ec_point_formats: formats))
      assert pair.client.server_finished == :ok

      {:ok, body} =
        HeDTLS.Handshake.Messages.encode(%HeDTLS.Handshake.ClientHello{
          version: 0xFEFD,
          random: <<7::256>>,
          session_id: "",
          cookie: "",
          cipher_suites: [0xC02B],
          compression_methods: [0, 0xFE],
          extensions: extensions(ec_point_formats: formats)
        })

      {:ok, server, _flight} = HeDTLS.Handshake.Server.client_hello(Pair.config(), 1, body)

      assert [<<1, _length::24, 1::16, 0::24, _::24, ^body::binary>> | _] =
               HeDTLS.Handshake.Server.transcript(server)
    end
  end

  describe "the connection's own checks" do
    test "a ClientHello without a valid cookie gets a HelloVerifyRequest, and nothing else changes" do
      {client, hello} = ScriptedClient.client_hello(ScriptedClient.new())
      conn = HeDTLS.new_server(Pair.config(), Pair.peer())
      {conn, [{:send, reply}]} = HeDTLS.handle_datagram(conn, hello)

      assert [{:handshake, 0, %HeDTLS.Handshake.HelloVerifyRequest{cookie: cookie}}] =
               ScriptedClient.read(IO.iodata_to_binary(reply))

      assert HeDTLS.info(conn).state == :wait_client_hello

      {_client, again} = ScriptedClient.client_hello(client, cookie)
      {conn, [{:send, _flight}, {:timer, 1_000}]} = HeDTLS.handle_datagram(conn, again)
      assert HeDTLS.info(conn).state == :wait_client_key_exchange
    end

    test "a resent ClientHello while waiting for the client flight is not an error" do
      pair = Pair.hello(Pair.config())
      {_client, again} = ScriptedClient.client_hello(%{pair.client | message_seq: 1})
      assert [{:send, _} | _] = Pair.step(pair, again).actions

      {client, datagram} = ScriptedClient.client_flight(pair.client)
      assert Pair.step(%{pair | client: client}, datagram).client.server_finished == :ok
    end

    test "an alert before the flight uses the ClientHello's record number" do
      pair = Pair.hello(Pair.config(), cipher_suites: [0xC02F])
      assert [{:send, <<21, 0xFE, 0xFD, 0::16, 1::48, _::binary>>} | _] = pair.actions
    end
  end

  # BG-17: boringssl ssl/test/runner/change_cipher_spec_tests.go
  # @ 8519ca6, StrayChangeCipherSpec: a ChangeCipherSpec before each of the
  # client's flights changes nothing
  test "a stray ChangeCipherSpec before each client flight" do
    config = Pair.config()
    stray = <<20, 0xFE, 0xFD, 0::16, 999::48, 1::16, 1>>
    assert HeDTLS.check_hello(stray, Pair.peer(), config) == :not_hello

    pair = Pair.hello(config)
    {client, flight} = ScriptedClient.client_flight(pair.client)
    {_client, change} = ScriptedClient.change_cipher_spec(%{pair.client | record_seq: 50})

    pair = Pair.step(pair, change)
    assert pair.actions == []
    pair = Pair.step(%{pair | client: client}, flight)
    assert :established in pair.actions
    assert pair.client.server_finished == :ok
  end

  # A client at the test address, from its first ClientHello: the
  # ClientHello it sends back with the cookie `check_hello/3` gave it (made
  # for `cookie_peer`). Returns the client and that datagram.
  #
  #   hello_with_cookie(config, <<7::256>>) #=> {client, client_hello}
  defp hello_with_cookie(config, random, cookie_peer \\ Pair.peer()) do
    {client, first} = ScriptedClient.client_hello(ScriptedClient.new(random: random))
    {:reply, reply} = HeDTLS.check_hello(first, cookie_peer, config)
    {client, [{:handshake, _, %{cookie: cookie}}]} = ScriptedClient.receive(client, reply)
    {client, hello} = ScriptedClient.client_hello(client, cookie)
    {client, IO.iodata_to_binary(hello)}
  end

  # BG-34 end to end (BoGo's -PackHandshake variants): the ClientHello with
  # the cookie arrives in 2-byte pieces, all in one datagram. check_hello
  # reads the cookie from the pieces, and the new connection puts the
  # whole ClientHello back together and answers.
  test "a ClientHello in 2-byte pieces in one datagram: :new, and the handshake completes" do
    config = Pair.config()
    {client, _hello} = hello_with_cookie(config, <<9::256>>)
    {client, pieces} = ScriptedClient.resend_flight(client, fragment_size: 2)
    assert HeDTLS.check_hello(pieces, Pair.peer(), config) == :new

    pair = %{conn: HeDTLS.new_server(config, Pair.peer()), client: client, actions: [], items: []}
    pair = Pair.step(pair, pieces)
    assert %ServerHello{} = server_hello(pair.items)

    {client, flight} = ScriptedClient.client_flight(pair.client, fragment_size: 2)
    pair = Pair.step(%{pair | client: client}, flight)
    assert :established in pair.actions
  end

  # RFC 6347, section 4.2.8: a client that starts over from the same address
  # and port (a reboot, a NAT reusing the port) gets a new connection once a
  # cookie shows it is really there. The old connection ends, sending
  # nothing (its client is gone), and the caller starts a new one.
  #
  # MB-88: mbed TLS tests/ssl-opt.sh @ 597f393, "DTLS client reconnect from
  # same port: reconnect" (reconnect_hard=1); MB-87, "...: reference": a
  # resend is not a new client
  describe "a client starting over from the same address" do
    test "ends an established connection with :peer_restarted, sending nothing" do
      config = Pair.config()
      pair = Pair.connect(config)
      {client, hello} = hello_with_cookie(config, <<7::256>>)
      assert HeDTLS.check_hello(hello, Pair.peer(), config) == :new

      {old, actions} = HeDTLS.handle_datagram(pair.conn, hello)
      assert actions == [{:closed, :peer_restarted}]
      assert HeDTLS.info(old).state == :closed

      # A new connection takes the same datagram and the handshake completes
      new = %{
        conn: HeDTLS.new_server(config, Pair.peer()),
        client: client,
        actions: [],
        items: []
      }

      new = Pair.step(new, hello)
      {client, flight} = ScriptedClient.client_flight(new.client)
      new = Pair.step(%{new | client: client}, flight)
      assert :established in new.actions
    end

    test "ends a connection in the middle of its handshake" do
      config = Pair.config()
      pair = Pair.hello(config)
      {_client, hello} = hello_with_cookie(config, <<7::256>>)

      assert {_old, [{:timer, :cancel}, {:closed, :peer_restarted}]} =
               HeDTLS.handle_datagram(pair.conn, hello)
    end

    test "a resend of the ClientHello that started the connection is not a restart" do
      config = Pair.config()
      {client, hello} = hello_with_cookie(config, <<7::256>>)

      pair =
        Pair.step(
          %{conn: HeDTLS.new_server(config, Pair.peer()), client: client, actions: [], items: []},
          hello
        )

      # Same random: not a new client (these exact bytes are then a replayed
      # record, so nothing is sent)
      pair = Pair.step(pair, hello)
      refute {:closed, :peer_restarted} in pair.actions
      assert HeDTLS.info(pair.conn).state == :wait_client_key_exchange
    end

    test "needs a cookie that is valid for this address" do
      config = Pair.config()
      pair = Pair.connect(config)

      # A cookie made for another address
      {_client, elsewhere} = hello_with_cookie(config, <<7::256>>, {{192, 0, 2, 99}, 4433})
      assert HeDTLS.handle_datagram(pair.conn, elsewhere) == {pair.conn, []}

      # No cookie
      {_client, no_cookie} = ScriptedClient.client_hello(ScriptedClient.new(random: <<8::256>>))
      assert HeDTLS.handle_datagram(pair.conn, IO.iodata_to_binary(no_cookie)) == {pair.conn, []}
    end

    test "a ClientHello that isn't a datagram's first record is not a restart" do
      # check_hello/3 reads only the first record, so the connection checks
      # the cookie itself: a spoofed datagram can't end a live session
      config = Pair.config()
      pair = Pair.connect(config)
      {_client, hello} = hello_with_cookie(config, <<7::256>>)
      {client, data} = ScriptedClient.application_data(pair.client, "still here")

      pair = Pair.step(%{pair | client: client}, [data, hello])
      assert pair.actions == [{:data, "still here"}]
      assert HeDTLS.info(pair.conn).state == :established
    end
  end

  describe "after the handshake" do
    # MB-10: mbed TLS tests/ssl-opt.sh @ ae4c2b2532fe, "DTLS client reconnect
    # from same port: attacker-injected": a ClientHello injected from the
    # client's address doesn't break the connection
    test "an injected ClientHello is ignored" do
      pair = Pair.connect(Pair.config())
      {_other, injected} = ScriptedClient.client_hello(ScriptedClient.new(random: <<5::256>>))
      pair = Pair.step(pair, injected)
      assert pair.actions == []

      {client, datagram} = ScriptedClient.application_data(pair.client, "still here")
      assert Pair.step(%{pair | client: client}, datagram).actions == [{:data, "still here"}]
    end

    # HE-10: renegotiation is refused with a no_renegotiation warning
    # BG-24: boringssl ssl/test/runner/renegotiation_tests.go @ 8519ca6,
    # Renegotiate-DTLS-Server-Forbidden. BoringSSL's DTLS server fails the
    # connection with unexpected_message; we refuse with the warning RFC 5746
    # allows and keep the connection, as BoringSSL's TLS server does
    # (Renegotiate-Server-Forbidden).
    test "an encrypted ClientHello gets a no_renegotiation warning" do
      pair = Pair.connect(Pair.config())
      {client, renegotiate} = ScriptedClient.client_hello(pair.client)
      pair = Pair.step(%{pair | client: client}, renegotiate)
      assert [{:alert, :warning, :no_renegotiation}] = pair.items
      assert [{:send, _}] = pair.actions
    end

    test "close_notify from the client closes the connection" do
      pair = Pair.connect(Pair.config())
      {client, datagram} = ScriptedClient.alert(pair.client, :warning, :close_notify)
      pair = Pair.step(%{pair | client: client}, datagram)
      assert List.last(pair.actions) == {:closed, :peer_closed}
      assert HeDTLS.send(pair.conn, "x") == {:error, :closed}
    end

    test "close/1 sends close_notify" do
      pair = Pair.connect(Pair.config())
      {conn, [{:send, datagram}, {:closed, :normal}]} = HeDTLS.close(pair.conn)

      assert {_client, [{:alert, :warning, :close_notify}]} =
               ScriptedClient.receive(pair.client, datagram)

      assert HeDTLS.close(conn) == {conn, []}
      assert HeDTLS.handle_datagram(conn, datagram) == {conn, []}
    end

    test "send before the handshake ends, and too much data" do
      pair = Pair.hello(Pair.config())
      assert HeDTLS.send(pair.conn, "x") == {:error, :not_established}

      pair = Pair.connect(Pair.config())
      assert HeDTLS.send(pair.conn, :binary.copy(<<0>>, 16_385)) == {:error, :too_large}
      assert {:ok, [_]} = HeDTLS.send(pair.conn, :binary.copy(<<0>>, 16_384))
    end

    test "every send uses a new record number, even from a copy of the conn" do
      pair = Pair.connect(Pair.config())
      copy = pair.conn
      {:ok, [first]} = HeDTLS.send(pair.conn, "a")
      {:ok, [second]} = HeDTLS.send(copy, "b")

      # The server's Finished was epoch 1 record 0
      assert <<23, 0xFE, 0xFD, 1::16, 1::48, _::binary>> = IO.iodata_to_binary(first)
      assert <<23, 0xFE, 0xFD, 1::16, 2::48, _::binary>> = IO.iodata_to_binary(second)
    end

    test "a tampered record is dropped" do
      pair = Pair.connect(Pair.config())
      {client, datagram} = ScriptedClient.application_data(pair.client, "hello")
      tampered = :binary.part(datagram, 0, byte_size(datagram) - 1) <> <<0>>
      assert Pair.step(%{pair | client: client}, tampered).actions == []
    end

    test "a fatal alert from the client closes the connection" do
      pair = Pair.connect(Pair.config())
      {client, datagram} = ScriptedClient.alert(pair.client, :fatal, :internal_error)
      pair = Pair.step(%{pair | client: client}, datagram)
      assert pair.actions == [{:closed, {:peer_alert, :internal_error}}]
    end

    test "handle_timeout/1 does nothing yet" do
      conn = HeDTLS.new_server(Pair.config(), Pair.peer())
      assert HeDTLS.handle_timeout(conn) == {conn, []}
    end
  end

  describe "any input" do
    # HE-20: no bytes crash handle_datagram/2, before or after the handshake
    property "random datagrams never crash" do
      established = Pair.connect(Pair.config()).conn
      fresh = HeDTLS.new_server(Pair.config(), Pair.peer())

      check all(datagram <- binary(max_length: 200), max_runs: 500) do
        for conn <- [fresh, established] do
          assert {%HeDTLS.Connection{}, actions} = HeDTLS.handle_datagram(conn, datagram)
          assert is_list(actions)
        end
      end
    end

    property "records with random bodies never crash" do
      established = Pair.connect(Pair.config()).conn
      fresh = HeDTLS.new_server(Pair.config(), Pair.peer())

      check all(
              type <- member_of([20, 21, 22, 23]),
              epoch <- integer(0..2),
              handshake_type <- member_of([1, 2, 11, 12, 14, 15, 16, 20, 99]),
              body <- binary(max_length: 120),
              max_runs: 500
            ) do
        fragment =
          <<handshake_type, byte_size(body)::24, 0::16, 0::24, byte_size(body)::24, body::binary>>

        fragment = if type == 22, do: fragment, else: body

        datagram =
          <<type, 0xFE, 0xFD, epoch::16, 3::48, byte_size(fragment)::16, fragment::binary>>

        for conn <- [fresh, established] do
          assert {%HeDTLS.Connection{}, _actions} = HeDTLS.handle_datagram(conn, datagram)
        end
      end
    end
  end

  # HE-27: what coverage showed untested in Handshake.Server.
  describe "messages the server isn't ready for" do
    # A server state that has seen nothing past the hello: no client
    # certificate asked for, no keys yet.
    #
    #   bare() #=> %HeDTLS.Handshake.Server{private_key: nil, ...}
    defp bare do
      %HeDTLS.Handshake.Server{
        client_random: <<0::256>>,
        server_random: <<0::256>>,
        suite: nil,
        group: nil,
        private_key: nil,
        ems?: false
      }
    end

    test "each step refuses its message before its time" do
      server = bare()

      assert {:error, :unexpected_message} =
               HeDTLS.Handshake.Server.client_certificate(server, "")

      assert {:error, :unexpected_message} =
               HeDTLS.Handshake.Server.certificate_verify(server, "")

      assert {:error, :unexpected_message} =
               HeDTLS.Handshake.Server.client_key_exchange(server, "")

      assert {:error, :unexpected_message} = HeDTLS.Handshake.Server.client_finished(server, "")
    end
  end

  # HE-27 (as BoGo's TrailingMessageData-ClientFinished-DTLS): a Finished
  # of the wrong length is a decode_error.
  test "a client Finished of the wrong length" do
    pair = Pair.hello(Pair.config())
    {client, flight} = ScriptedClient.client_flight(pair.client, verify_data: <<0::104>>)
    pair = Pair.step(%{pair | client: client}, flight)
    assert List.last(pair.actions) == {:closed, {:alert, :decode_error}}
  end
end
