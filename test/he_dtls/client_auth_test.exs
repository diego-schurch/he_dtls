defmodule HeDTLS.ClientAuthTest do
  use ExUnit.Case, async: true

  alias HeDTLS.Handshake.CertificateRequest
  alias HeDTLS.Test.{Certs, Network, Pair, ScriptedClient}

  doctest HeDTLS.Crypto.Chain

  @server_auth {1, 3, 6, 1, 5, 5, 7, 3, 1}
  @client_auth {1, 3, 6, 1, 5, 5, 7, 3, 2}

  # A server config asking for client certificates, trusting `cacerts`.
  #
  #   config(:required, chain.cacerts) #=> %HeDTLS.Config{verify: :required}
  defp config(verify, cacerts, options \\ []),
    do: Pair.config([verify: verify, cacerts: cacerts] ++ options)

  # A client chain and its key, and the roots that trust it.
  #
  #   chain(intermediates: 1) #=> %{chain: [leaf, intermediate], key: key, cacerts: [root]}
  defp chain(options \\ []), do: Certs.client_chain(options)

  # Runs a handshake with a client certificate; returns the pair.
  #
  #   connect(config, chain) #=> pair
  defp connect(config, certificate, flight_options \\ []) do
    flight = if certificate, do: [certificate: {certificate.chain, certificate.key}], else: []
    Pair.connect(config, [], flight ++ flight_options)
  end

  # The fatal alert the client got, or :established.
  #
  #   outcome(pair) #=> :established | {:alert, :unknown_ca}
  defp outcome(pair) do
    cond do
      :established in pair.actions -> :established
      [{:alert, :fatal, description}] = pair.items -> {:alert, description}
    end
  end

  describe "the request" do
    test "no CertificateRequest unless :verify asks for one" do
      items = Pair.hello(Pair.config()).items
      refute Enum.any?(items, &match?({:handshake, _, %CertificateRequest{}}, &1))
    end

    test "the CertificateRequest: types, schemes and the CA names" do
      certificate = chain()
      pair = Pair.hello(config(:optional, certificate.cacerts))

      assert [
               :server_hello,
               :certificate,
               :server_key_exchange,
               :certificate_request,
               :server_hello_done
             ] =
               for({:handshake, _, m} <- pair.items, do: HeDTLS.Handshake.Messages.type(m))

      request = pair.client.server.certificate_request
      assert request.certificate_types == [:rsa_sign, :ecdsa_sign]
      assert request.schemes == HeDTLS.Crypto.Signature.schemes()

      {:Certificate, tbs, _, _} = :public_key.pkix_decode_cert(hd(certificate.cacerts), :plain)
      assert request.authorities == [:public_key.der_encode(:Name, elem(tbs, 6))]
    end
  end

  describe "good certificates" do
    # PI-101: pion/dtls internal/flight/flight12/flight4handler_test.go
    # @ 105142842912, TestFlight4_Process_CertificateVerify: the server takes
    # the client's Certificate and CertificateVerify
    # PI-130: pion/dtls certificate_test.go @ 105142842912,
    # TestClientCertificateSignatureSchemes, from the server's side: ECDSA and
    # RSA client certificates, with PKCS#1 and PSS signatures
    for {type, scheme} <- [
          {:ecdsa, :ecdsa_secp256r1_sha256},
          {:ecdsa, :ecdsa_secp384r1_sha384},
          {:rsa, :rsa_pkcs1_sha256},
          {:rsa, :rsa_pss_rsae_sha256},
          {:rsa, :rsa_pss_rsae_sha512}
        ],
        verify <- [:optional, :required] do
      test "#{type} client certificate signed with #{scheme}, #{verify}" do
        certificate = chain(key_type: unquote(type))

        pair =
          connect(config(unquote(verify), certificate.cacerts), certificate,
            certificate_verify_scheme: unquote(scheme)
          )

        assert outcome(pair) == :established
        assert pair.client.server_finished == :ok
        assert HeDTLS.info(pair.conn).client_certificate == hd(certificate.chain)
      end
    end

    test "a chain with intermediates" do
      certificate = chain(intermediates: 2)
      pair = connect(config(:required, certificate.cacerts), certificate)
      assert outcome(pair) == :established
    end

    # Intermediates after the leaf may come in any order, as OpenSSL and
    # OTP accept and TLS 1.3 allows
    test "intermediates in any order after the leaf" do
      certificate = chain(intermediates: 2)
      [leaf, first, second] = certificate.chain
      shuffled = %{certificate | chain: [leaf, second, first]}
      assert outcome(connect(config(:required, certificate.cacerts), shuffled)) == :established
    end

    test "intermediates the server already trusts need not be sent" do
      certificate = chain(intermediates: 1)
      [leaf, intermediate] = certificate.chain

      pair =
        connect(config(:required, [intermediate | certificate.cacerts]), %{
          certificate
          | chain: [leaf]
        })

      assert outcome(pair) == :established
    end

    test "a leaf allowed for client authentication" do
      certificate =
        chain(extensions: [{:Extension, {2, 5, 29, 37}, false, [@client_auth, @server_auth]}])

      assert outcome(connect(config(:required, certificate.cacerts), certificate)) == :established
    end

    # MB-64: mbed TLS tests/ssl-opt.sh @ ae4c2b2532fe, "DTLS proxy: 3d, FS,
    # client auth" (drop=5 delay=5 duplicate=5)
    test "client authentication over a bad network" do
      certificate = chain()
      config = config(:required, certificate.cacerts)
      faults = [drop: 5, delay: 5, duplicate: 5]

      for seed <- 1..30 do
        assert {:ok, network} =
                 Network.run(config,
                   c2s: [seed: seed] ++ faults,
                   s2c: [seed: -seed] ++ faults,
                   flight: [certificate: {certificate.chain, certificate.key}]
                 )

        assert HeDTLS.info(network.conn).client_certificate == hd(certificate.chain)
      end
    end

    # MB-59: ssl-opt.sh @ ae4c2b2532fe, "DTLS reordering: Buffer
    # out-of-order handshake message on server" (delay_cli=Certificate): the
    # client's Certificate comes last
    test "the client's Certificate arriving last" do
      certificate = chain()
      pair = Pair.hello(config(:required, certificate.cacerts))

      {client, flight} =
        ScriptedClient.client_flight(pair.client,
          certificate: {certificate.chain, certificate.key}
        )

      {:ok, [cert | rest]} = HeDTLS.Record.split(flight)

      pair = Pair.step(%{pair | client: client}, Enum.join(rest) <> cert)
      assert :established in pair.actions
    end
  end

  describe "no certificate" do
    # DF-02: dtls-fuzzer examples/tests/servers/ecdhe_cert @ 1085a5ac4c0d:
    # a handshake with a client certificate, then one with an empty
    # Certificate
    test "an empty Certificate: fine when optional, refused when required" do
      certificate = chain()

      pair = connect(config(:optional, certificate.cacerts), nil)
      assert outcome(pair) == :established
      assert HeDTLS.info(pair.conn).client_certificate == nil

      pair = connect(config(:required, certificate.cacerts), nil)
      assert outcome(pair) == {:alert, :handshake_failure}
    end

    test "a ClientKeyExchange where the Certificate must be" do
      certificate = chain()
      pair = Pair.hello(config(:optional, certificate.cacerts))
      server = Map.delete(pair.client.server, :certificate_request)
      {client, flight} = ScriptedClient.client_flight(%{pair.client | server: server})
      pair = Pair.step(%{pair | client: %{client | server: pair.client.server}}, flight)
      assert [{:alert, :fatal, :unexpected_message}] = pair.items
    end
  end

  # D1 (agent/blockers.md): a client certificate listed in cacerts is
  # trusted on its own, as OpenSSL, GnuTLS and OTP do. DTLS-Fuzzer's client
  # sends such a certificate.
  describe "pinned certificates" do
    test "a self-signed certificate listed in cacerts" do
      certificate = Certs.self_signed()
      pair = connect(config(:required, certificate.cacerts), certificate)

      assert outcome(pair) == :established
      assert HeDTLS.info(pair.conn).client_certificate == hd(certificate.chain)
    end

    test "a self-signed certificate that isn't listed" do
      certificate = Certs.self_signed()
      trusted = chain()

      assert outcome(connect(config(:required, trusted.cacerts), certificate)) ==
               {:alert, :unknown_ca}
    end

    test "a pinned certificate outside its dates" do
      for validity <- [{{2001, 1, 1}, {2002, 1, 1}}, {{2090, 1, 1}, {2091, 1, 1}}] do
        certificate = Certs.self_signed(validity: validity)

        assert outcome(connect(config(:required, certificate.cacerts), certificate)) ==
                 {:alert, :certificate_expired}
      end
    end

    test "a CA-issued leaf pinned on its own, its CA not trusted" do
      certificate = chain(intermediates: 1)
      [leaf | _] = certificate.chain

      assert outcome(connect(config(:required, [leaf]), certificate)) == :established

      assert outcome(connect(config(:required, [leaf]), %{certificate | chain: [leaf]})) ==
               :established
    end

    test "a pinned leaf only allowed for server authentication" do
      certificate = chain(extensions: [{:Extension, {2, 5, 29, 37}, false, [@server_auth]}])
      [leaf | _] = certificate.chain

      assert outcome(connect(config(:required, [leaf]), certificate)) ==
               {:alert, :unsupported_certificate}
    end
  end

  describe "bad certificates" do
    test "a certificate from a CA the server doesn't trust" do
      trusted = chain()
      stranger = chain()

      assert outcome(connect(config(:optional, trusted.cacerts), stranger)) ==
               {:alert, :unknown_ca}

      assert outcome(connect(config(:required, trusted.cacerts), stranger)) ==
               {:alert, :unknown_ca}
    end

    test "an expired certificate" do
      certificate = chain(validity: {{2001, 1, 1}, {2002, 1, 1}})

      assert outcome(connect(config(:required, certificate.cacerts), certificate)) ==
               {:alert, :certificate_expired}
    end

    test "a certificate not valid yet" do
      certificate = chain(validity: {{2090, 1, 1}, {2091, 1, 1}})

      assert outcome(connect(config(:required, certificate.cacerts), certificate)) ==
               {:alert, :certificate_expired}
    end

    test "a chain longer than :verify_depth" do
      certificate = chain(intermediates: 3)
      config = config(:required, certificate.cacerts, verify_depth: 2)
      assert {:alert, _bad} = outcome(connect(config, certificate))

      assert outcome(
               connect(config(:required, certificate.cacerts, verify_depth: 3), certificate)
             ) == :established
    end

    test "a leaf only allowed for server authentication" do
      certificate = chain(extensions: [{:Extension, {2, 5, 29, 37}, false, [@server_auth]}])

      assert outcome(connect(config(:required, certificate.cacerts), certificate)) ==
               {:alert, :unsupported_certificate}
    end

    test "a leaf whose key may not sign" do
      certificate = chain(extensions: [{:Extension, {2, 5, 29, 15}, true, [:keyEncipherment]}])

      assert outcome(connect(config(:required, certificate.cacerts), certificate)) ==
               {:alert, :unsupported_certificate}
    end

    test "garbage instead of a certificate" do
      certificate = chain()
      junk = %{certificate | chain: [<<48, 3, 1, 2, 3>>]}

      assert outcome(connect(config(:required, certificate.cacerts), junk)) ==
               {:alert, :bad_certificate}
    end

    # Found by test/he_dtls/fuzz_test.exs: a certificate that decodes but
    # names a signature algorithm :public_key doesn't know made
    # pkix_verify raise
    test "a certificate signed with an algorithm nobody knows" do
      certificate = chain()

      {:Certificate, tbs, _algorithm, signature} =
        :public_key.pkix_decode_cert(hd(certificate.chain), :plain)

      unknown = {:AlgorithmIdentifier, {1, 2, 3, 4, 5}, :asn1_NOVALUE}
      tbs = put_elem(tbs, 3, unknown)
      odd = :public_key.der_encode(:Certificate, {:Certificate, tbs, unknown, signature})

      assert outcome(
               connect(config(:required, certificate.cacerts), %{certificate | chain: [odd]})
             ) ==
               {:alert, :bad_certificate}
    end

    # Security review: a long chain is refused before any signature check,
    # so it can't make the server do much work
    test "a chain far longer than :verify_depth is refused at once" do
      certificate = chain()
      long = List.duplicate(hd(certificate.chain), 200)

      {time, result} =
        :timer.tc(fn -> HeDTLS.Crypto.Chain.validate(long, certificate.cacerts, 4) end)

      assert result == {:error, :unknown_ca}
      assert time < 5_000

      # The longest chain allowed: leaf, 4 intermediates, and the root; one
      # more is refused
      assert HeDTLS.Crypto.Chain.validate(
               List.duplicate(hd(certificate.chain), 6),
               certificate.cacerts,
               4
             ) == :ok

      assert HeDTLS.Crypto.Chain.validate(
               List.duplicate(hd(certificate.chain), 7),
               certificate.cacerts,
               4
             ) ==
               {:error, :unknown_ca}
    end

    test "a chain whose leaf isn't first" do
      certificate = chain(intermediates: 1)
      [leaf, intermediate] = certificate.chain
      swapped = %{certificate | chain: [intermediate, leaf]}
      assert {:alert, _} = outcome(connect(config(:required, certificate.cacerts), swapped))
    end
  end

  describe "CertificateVerify" do
    # DF-03: the client authentication bypass found in JSSE by
    # Fiterău-Broştean et al., USENIX Security 2020: a Certificate, and then
    # no CertificateVerify. The client's Finished takes CertificateVerify's
    # message_seq; the handshake fails with a fatal alert.
    test "skipped: the bypass fails" do
      certificate = chain()

      pair =
        connect(config(:required, certificate.cacerts), certificate,
          skip_certificate_verify: true
        )

      assert outcome(pair) == {:alert, :unexpected_message}
      refute :established in pair.actions
    end

    test "signed by another key" do
      certificate = chain()
      other = :public_key.generate_key({:namedCurve, :secp256r1})

      pair =
        connect(config(:required, certificate.cacerts), certificate,
          certificate_verify_key: other
        )

      assert outcome(pair) == {:alert, :decrypt_error}
    end

    # PI-75: pion/dtls internal/handshakecrypto/crypto_test.go
    # @ 105142842912, TestCertificateOIDValidation: the scheme must fit the
    # certificate's key (an ECDSA scheme for an RSA certificate, an RSA
    # scheme for an ECDSA one)
    test "a scheme that doesn't fit the certificate's key" do
      ecdsa = chain(key_type: :ecdsa)
      rsa_key = Certs.get(:rsa).client.key

      pair =
        connect(config(:required, ecdsa.cacerts), ecdsa,
          certificate_verify_scheme: :rsa_pkcs1_sha256,
          certificate_verify_key: rsa_key
        )

      assert {:alert, _} = outcome(pair)
    end

    # PI-73: crypto_test.go @ 105142842912, TestCertificateVerifyVersionSchemes,
    # the DTLS 1.2 cases: an ECDSA key may sign CertificateVerify with any
    # hash we offer (SHA-256, 384, 512). Pion also takes SHA-224 and SHA-1;
    # we don't offer them, so they are refused.
    test "hashes: the ones we offer, and not SHA-1" do
      certificate = chain()

      for scheme <- [:ecdsa_secp256r1_sha256, :ecdsa_secp384r1_sha384, :ecdsa_secp521r1_sha512] do
        pair =
          connect(config(:required, certificate.cacerts), certificate,
            certificate_verify_scheme: scheme
          )

        assert outcome(pair) == :established, "#{scheme}"
      end
    end

    test "a scheme we didn't offer" do
      certificate = chain()
      pair = Pair.hello(config(:required, certificate.cacerts))

      {client, flight} =
        ScriptedClient.client_flight(pair.client,
          certificate: {certificate.chain, certificate.key}
        )

      assert :established in Pair.step(%{pair | client: client}, flight).actions

      # The same flight, but CertificateVerify claiming ecdsa_sha1 (0x0203)
      pair = Pair.hello(config(:required, certificate.cacerts))

      {client, flight} =
        ScriptedClient.client_flight(pair.client,
          certificate: {certificate.chain, certificate.key},
          certificate_verify_scheme: 0x0203
        )

      assert [{:alert, :fatal, :illegal_parameter}] =
               Pair.step(%{pair | client: client}, flight).items
    end
  end
end
