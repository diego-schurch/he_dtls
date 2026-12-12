defmodule HeDTLS.Handshake.Server do
  @moduledoc """
  The server side of a DTLS 1.2 handshake, as pure steps. Each takes the
  body of one client message and returns what to send, or the alert to
  fail with:

    1. `client_hello/3`: checks the ClientHello, picks the version, cipher
       suite, curve and signature scheme, and builds the server's flight
       (ServerHello, Certificate, ServerKeyExchange, CertificateRequest when
       the config asks for client certificates, ServerHelloDone).
    2. `client_certificate/2`, when a certificate was asked for: checks the
       client's chain.
    3. `client_key_exchange/2`: finishes ECDHE and makes the master secret
       and the keys of epoch 1.
    4. `certificate_verify/2`, after a non-empty client Certificate: checks
       that the client holds the certificate's key.
    5. `client_finished/2`: checks the client's Finished and builds the
       server's.

  It also keeps the transcript: every handshake message from the ClientHello
  that carried the cookie on, as one unfragmented message each (RFC 6347,
  section 4.2.6). The ClientHello is kept exactly as it arrived.

  Records, epochs and message order belong to `HeDTLS.Connection`, which
  calls these steps in order.
  """

  alias HeDTLS.CipherSuites
  alias HeDTLS.Crypto.{Chain, KeyExchange, PRF, Signature}
  alias HeDTLS.Handshake

  alias HeDTLS.Handshake.{
    Certificate,
    CertificateRequest,
    Extensions,
    Messages,
    ServerHello,
    ServerHelloDone,
    ServerKeyExchange
  }

  alias HeDTLS.Record.Protection

  @dtls1_2 0xFEFD

  # TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746, section 3.3)
  @renegotiation_scsv 0x00FF

  @enforce_keys [:client_random, :server_random, :suite, :group, :private_key, :ems?]
  defstruct @enforce_keys ++
              [
                transcript: [],
                master_secret: nil,
                receive_seq: 0,
                send_seq: 0,
                client_auth: nil,
                client_certificate: nil,
                client_key: nil
              ]

  @type t() :: %__MODULE__{
          client_random: <<_::256>>,
          server_random: <<_::256>>,
          suite: CipherSuites.suite(),
          group: KeyExchange.group(),
          private_key: binary() | nil,
          ems?: boolean(),
          transcript: [binary()],
          master_secret: binary() | nil,
          receive_seq: non_neg_integer(),
          send_seq: non_neg_integer(),
          client_auth:
            nil | %{verify: :optional | :required, cacerts: [binary()], depth: non_neg_integer()},
          client_certificate: binary() | nil,
          client_key: term()
        }

  @doc """
  Handles the ClientHello that carried a valid cookie. `message_seq` is its
  message_seq; the server's messages continue from it, and the next client
  message must have `message_seq + 1`.

  Returns the server's flight as whole messages, or the alert to send:

    * `:decode_error` - the ClientHello or one of its extensions is malformed
    * `:protocol_version` - the client can't do DTLS 1.2
    * `:handshake_failure` - no shared cipher suite, curve or signature
      scheme, no signature_algorithms, renegotiation_info that isn't empty,
      or an ECDSA certificate on a curve the client didn't list
    * `:illegal_parameter` - no null compression, no uncompressed points, or
      an extension sent twice

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> config = HeDTLS.Config.new!(cert: cert, key: key)
      iex> hello = %HeDTLS.Handshake.ClientHello{version: 0xFEFD, random: <<1::256>>, session_id: "", cookie: "", cipher_suites: [0xC02B], extensions: [{:signature_algorithms, <<0, 2, 4, 3>>}]}
      iex> {:ok, body} = HeDTLS.Handshake.Messages.encode(hello)
      iex> {:ok, _server, flight} = HeDTLS.Handshake.Server.client_hello(config, 1, body)
      iex> for fragment <- flight, do: {fragment.type, fragment.message_seq}
      [server_hello: 1, certificate: 2, server_key_exchange: 3, server_hello_done: 4]
      iex> dtls1_0 = <<0xFE, 0xFF>> <> binary_part(body, 2, byte_size(body) - 2)
      iex> HeDTLS.Handshake.Server.client_hello(config, 1, dtls1_0)
      {:error, :protocol_version}

  """
  @spec client_hello(HeDTLS.Config.t(), non_neg_integer(), binary()) ::
          {:ok, t(), [Handshake.t()]} | {:error, atom()}
  def client_hello(config, message_seq, body) do
    with {:ok, hello} <- Messages.decode(:client_hello, body),
         :ok <- check_version(hello),
         :ok <- check_unique(hello.extensions),
         :ok <- check(0 in hello.compression_methods, :illegal_parameter),
         {:ok, renegotiation?} <- renegotiation(hello),
         {:ok, schemes} <- required(hello.extensions, :signature_algorithms),
         {:ok, point_formats?} <- check_point_formats(hello.extensions),
         {:ok, suite} <-
           CipherSuites.choose(hello.cipher_suites, config.cipher_suites, config.key_type),
         {:ok, group} <- choose_group(hello.extensions, config.groups),
         :ok <- check_certificate_curve(hello.extensions, config.key),
         {:ok, scheme} <- Signature.choose(schemes, config.key),
         {:ok, {public_key, private_key}} <- KeyExchange.generate(group) do
      server = %__MODULE__{
        client_random: hello.random,
        server_random: :crypto.strong_rand_bytes(32),
        suite: suite,
        group: group,
        private_key: private_key,
        ems?: List.keymember?(hello.extensions, :extended_master_secret, 0),
        receive_seq: message_seq + 1,
        send_seq: message_seq,
        client_auth: client_auth(config)
      }

      params =
        Signature.server_params(server.client_random, server.server_random, group, public_key)

      {:ok, signature} = Signature.sign(scheme, config.key, params)

      messages = [
        %ServerHello{
          version: @dtls1_2,
          random: server.server_random,
          session_id: "",
          cipher_suite: suite.code,
          extensions: server_extensions(renegotiation?, server.ems?, point_formats?)
        },
        %Certificate{certificates: config.certificates},
        %ServerKeyExchange{
          group: group,
          public_key: public_key,
          scheme: scheme,
          signature: signature
        }
      ]

      messages = messages ++ certificate_request(server.client_auth) ++ [%ServerHelloDone{}]

      server = add(server, whole(:client_hello, message_seq, body))
      {flight, server} = Enum.map_reduce(messages, server, &swap(outgoing(&2, &1)))
      {:ok, server, flight}
    end
  end

  @doc """
  Handles the client's Certificate, after a CertificateRequest. An empty
  one is fine when client certificates are `:optional` and a
  `:handshake_failure` when they are `:required`. A chain is checked
  against the configured CA certificates (see `HeDTLS.Crypto.Chain` for
  the alerts); an invalid chain fails either way.

  ## Examples

      iex> server = %HeDTLS.Handshake.Server{client_random: <<1::256>>, server_random: <<2::256>>, suite: nil, group: :x25519, private_key: <<3::256>>, ems?: true, client_auth: %{verify: :required, cacerts: [], depth: 4}}
      iex> HeDTLS.Handshake.Server.client_certificate(server, <<0, 0, 0>>)
      {:error, :handshake_failure}
      iex> {:ok, server} = HeDTLS.Handshake.Server.client_certificate(%{server | client_auth: %{verify: :optional, cacerts: [], depth: 4}}, <<0, 0, 0>>)
      iex> {server.client_certificate, server.receive_seq}
      {nil, 1}

  """
  @spec client_certificate(t(), binary()) :: {:ok, t()} | {:error, atom()}
  def client_certificate(%__MODULE__{client_auth: %{} = auth} = server, body) do
    with {:ok, %Certificate{certificates: chain}} <- Messages.decode(:certificate, body),
         {:ok, certificate, key} <- check_chain(chain, auth) do
      server = add(server, whole(:certificate, server.receive_seq, body))

      {:ok,
       %{
         server
         | client_certificate: certificate,
           client_key: key,
           receive_seq: server.receive_seq + 1
       }}
    end
  end

  def client_certificate(%__MODULE__{}, _body), do: {:error, :unexpected_message}

  @doc """
  Handles CertificateVerify: the client's signature over the transcript
  so far, with the key of the certificate it sent. The scheme must be one
  we offered; a wrong signature is a `:decrypt_error`.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> server = %HeDTLS.Handshake.Server{client_random: <<1::256>>, server_random: <<2::256>>, suite: nil, group: :x25519, private_key: nil, ems?: true, transcript: [<<"earlier messages">>], client_key: HeDTLS.Crypto.Signature.public_key(key)}
      iex> {:ok, signature} = HeDTLS.Crypto.Signature.sign(:ecdsa_secp256r1_sha256, key, "earlier messages")
      iex> body = <<4, 3, byte_size(signature)::16, signature::binary>>
      iex> {:ok, _server} = HeDTLS.Handshake.Server.certificate_verify(server, body)
      iex> HeDTLS.Handshake.Server.certificate_verify(server, <<4, 3, 0, 1, 0>>)
      {:error, :decrypt_error}

  """
  @spec certificate_verify(t(), binary()) :: {:ok, t()} | {:error, atom()}
  def certificate_verify(%__MODULE__{client_key: key} = server, body) when key != nil do
    with {:ok, verify} <- Messages.decode(:certificate_verify, body),
         :ok <- check(verify.scheme in Signature.schemes(), :illegal_parameter),
         :ok <-
           Signature.verify(
             verify.scheme,
             key,
             IO.iodata_to_binary(transcript(server)),
             verify.signature
           ) do
      server = add(server, whole(:certificate_verify, server.receive_seq, body))
      {:ok, %{server | receive_seq: server.receive_seq + 1}}
    end
  end

  def certificate_verify(%__MODULE__{}, _body), do: {:error, :unexpected_message}

  @doc """
  Handles ClientKeyExchange: computes the ECDHE secret and the master
  secret (the extended one when both sides agreed on it), and returns the
  record protection for epoch 1, `{read, write}` from the server's side. A
  bad public key is `{:error, :illegal_parameter}`.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> config = HeDTLS.Config.new!(cert: cert, key: key)
      iex> hello = %HeDTLS.Handshake.ClientHello{version: 0xFEFD, random: <<1::256>>, session_id: "", cookie: "", cipher_suites: [0xC02B], extensions: [{:signature_algorithms, <<0, 2, 4, 3>>}]}
      iex> {:ok, body} = HeDTLS.Handshake.Messages.encode(hello)
      iex> {:ok, server, _flight} = HeDTLS.Handshake.Server.client_hello(config, 1, body)
      iex> {client_public, _} = :crypto.generate_key(:ecdh, :x25519)
      iex> HeDTLS.Handshake.Server.client_key_exchange(server, <<32, 0::256>>)
      {:error, :illegal_parameter}
      iex> {:ok, server, {read, _write}} = HeDTLS.Handshake.Server.client_key_exchange(server, <<32, client_public::binary>>)
      iex> {read.aead, byte_size(server.master_secret)}
      {:aes_128_gcm, 48}

  """
  @spec client_key_exchange(t(), binary()) ::
          {:ok, t(), {Protection.t(), Protection.t()}} | {:error, atom()}
  def client_key_exchange(%__MODULE__{private_key: private_key} = server, body)
      when is_binary(private_key) do
    with {:ok, exchange} <- Messages.decode(:client_key_exchange, body),
         {:ok, pre_master} <-
           KeyExchange.shared_secret(server.group, private_key, exchange.public_key) do
      server = add(server, whole(:client_key_exchange, server.receive_seq, body))
      %{prf: hash} = suite = server.suite

      master =
        if server.ems?,
          do:
            PRF.extended_master_secret(
              hash,
              pre_master,
              PRF.session_hash(hash, transcript(server))
            ),
          else: PRF.master_secret(hash, pre_master, server.client_random, server.server_random)

      keys =
        PRF.keys(
          hash,
          master,
          server.client_random,
          server.server_random,
          suite.key_length,
          suite.iv_length
        )

      {:ok, read} = Protection.new(suite.aead, keys.client_write_key, keys.client_write_iv)
      {:ok, write} = Protection.new(suite.aead, keys.server_write_key, keys.server_write_iv)

      server = %{
        server
        | master_secret: master,
          private_key: nil,
          receive_seq: server.receive_seq + 1
      }

      {:ok, server, {read, write}}
    else
      {:error, :unsupported_group} -> {:error, :internal_error}
      {:error, reason} -> {:error, reason}
    end
  end

  def client_key_exchange(%__MODULE__{}, _body), do: {:error, :unexpected_message}

  @doc """
  Handles the client's Finished: checks its verify_data against the
  transcript (`{:error, :decrypt_error}` if wrong) and returns the server's
  Finished, as a whole message.

  ## Examples

      iex> server = %HeDTLS.Handshake.Server{client_random: <<1::256>>, server_random: <<2::256>>, suite: elem(HeDTLS.CipherSuites.fetch(0xC02B), 1), group: :x25519, private_key: nil, ems?: true, master_secret: <<3::384>>, receive_seq: 3, send_seq: 5}
      iex> good = HeDTLS.Crypto.PRF.verify_data(:sha256, <<3::384>>, :client, :crypto.hash(:sha256, []))
      iex> {:ok, server, finished} = HeDTLS.Handshake.Server.client_finished(server, good)
      iex> {finished.type, finished.message_seq, server.send_seq}
      {:finished, 5, 6}
      iex> HeDTLS.Handshake.Server.client_finished(server, <<0::96>>)
      {:error, :decrypt_error}

  """
  @spec client_finished(t(), binary()) :: {:ok, t(), Handshake.t()} | {:error, atom()}
  def client_finished(%__MODULE__{master_secret: master} = server, body) when is_binary(master) do
    hash = server.suite.prf
    expected = PRF.verify_data(hash, master, :client, :crypto.hash(hash, transcript(server)))

    cond do
      byte_size(body) != byte_size(expected) ->
        {:error, :decode_error}

      not :crypto.hash_equals(body, expected) ->
        {:error, :decrypt_error}

      true ->
        server = add(server, whole(:finished, server.receive_seq, body))
        server = %{server | receive_seq: server.receive_seq + 1}

        verify_data =
          PRF.verify_data(hash, master, :server, :crypto.hash(hash, transcript(server)))

        {server, finished} =
          outgoing(server, %HeDTLS.Handshake.Finished{verify_data: verify_data})

        {:ok, server, finished}
    end
  end

  def client_finished(%__MODULE__{}, _body), do: {:error, :unexpected_message}

  @doc """
  The transcript, oldest message first: each message with a 12-byte header
  that says it is whole (fragment offset 0, fragment length = length).

  ## Examples

      iex> server = %HeDTLS.Handshake.Server{client_random: <<1::256>>, server_random: <<2::256>>, suite: nil, group: :x25519, private_key: nil, ems?: false, transcript: [<<2>>, <<1>>]}
      iex> HeDTLS.Handshake.Server.transcript(server)
      [<<1>>, <<2>>]

  """
  @spec transcript(t()) :: [binary()]
  def transcript(%__MODULE__{transcript: transcript}), do: Enum.reverse(transcript)

  # What the config says about client certificates: nil when none are
  # asked for.
  #
  #   client_auth(%Config{verify: :none}) #=> nil
  #   client_auth(%Config{verify: :required, cacerts: [root]}) #=> %{verify: :required, cacerts: [root], depth: 4}
  defp client_auth(%{verify: :none}), do: nil

  defp client_auth(config),
    do: %{verify: config.verify, cacerts: config.cacerts, depth: config.verify_depth}

  # The CertificateRequest, when client certificates are asked for: RSA and
  # ECDSA certificates, the schemes we verify, and the names of the CAs we
  # trust.
  #
  #   certificate_request(nil) #=> []
  #   certificate_request(%{cacerts: [root]}) #=> [%CertificateRequest{...}]
  defp certificate_request(nil), do: []

  defp certificate_request(%{cacerts: cacerts}) do
    authorities =
      for der <- cacerts do
        {:Certificate, tbs, _algorithm, _signature} = :public_key.pkix_decode_cert(der, :plain)
        :public_key.der_encode(:Name, elem(tbs, 6))
      end

    [
      %CertificateRequest{
        certificate_types: [:rsa_sign, :ecdsa_sign],
        schemes: Signature.schemes(),
        authorities: authorities
      }
    ]
  end

  # Checks a client chain: none at all, or a valid one with its leaf and
  # public key.
  #
  #   check_chain([], %{verify: :optional}) #=> {:ok, nil, nil}
  #   check_chain([leaf], auth)             #=> {:ok, leaf, public_key}
  defp check_chain([], %{verify: :optional}), do: {:ok, nil, nil}
  defp check_chain([], %{verify: :required}), do: {:error, :handshake_failure}

  defp check_chain([leaf | _] = chain, auth) do
    with :ok <- Chain.validate(chain, auth.cacerts, auth.depth),
         {:ok, key} <- public_key(leaf) do
      {:ok, leaf, key}
    end
  end

  # The public key of a checked certificate; a key :public_key can't read
  # (or one we can't sign with) is an unsupported certificate.
  #
  #   public_key(leaf) #=> {:ok, key}
  defp public_key(leaf) do
    {:ok, Signature.certificate_public_key(leaf)}
  rescue
    _ -> {:error, :unsupported_certificate}
  end

  # Refuses clients that can't do DTLS 1.2. In DTLS, a numerically lower
  # version is newer, so any client_version up to 0xFEFD allows DTLS 1.2
  # (BoringSSL's version tolerance tests). A supported_versions extension,
  # if sent, must list DTLS 1.2.
  #
  #   check_version(%ClientHello{version: 0xFEFD}) #=> :ok
  #   check_version(%ClientHello{version: 0xFEFF}) #=> {:error, :protocol_version}
  defp check_version(hello) do
    with :ok <- check(hello.version <= @dtls1_2, :protocol_version) do
      case Extensions.find(hello.extensions, :supported_versions) do
        {:ok, <<length, list::binary-size(length)>>} when rem(length, 2) == 0 and length > 0 ->
          check(@dtls1_2 in for(<<version::16 <- list>>, do: version), :protocol_version)

        {:ok, _data} ->
          {:error, :decode_error}

        :error ->
          :ok
      end
    end
  end

  # Refuses a hello with the same extension twice (RFC 5246, 7.4.1.4).
  #
  #   check_unique([{:a, ""}, {:a, ""}]) #=> {:error, :illegal_parameter}
  defp check_unique(extensions) do
    types = Enum.map(extensions, &elem(&1, 0))
    check(length(Enum.uniq(types)) == length(types), :illegal_parameter)
  end

  # Whether to send renegotiation_info back (RFC 5746): yes for an empty one
  # or for the SCSV. A non-empty one claims an earlier connection that this
  # first handshake doesn't have.
  #
  #   renegotiation(%ClientHello{extensions: [{:renegotiation_info, <<0>>}]}) #=> {:ok, true}
  #   renegotiation(%ClientHello{cipher_suites: [0xC02B], extensions: []})     #=> {:ok, false}
  defp renegotiation(hello) do
    case Extensions.find(hello.extensions, :renegotiation_info) do
      {:ok, data} ->
        case Extensions.decode(:renegotiation_info, data) do
          {:ok, ""} -> {:ok, true}
          {:ok, _connection} -> {:error, :handshake_failure}
          {:error, _reason} -> {:error, :decode_error}
        end

      :error ->
        {:ok, @renegotiation_scsv in hello.cipher_suites}
    end
  end

  # Reads an extension that must be there; missing is a handshake_failure.
  #
  #   required([{:signature_algorithms, <<0, 2, 4, 3>>}], :signature_algorithms) #=> {:ok, [:ecdsa_secp256r1_sha256]}
  #   required([], :signature_algorithms) #=> {:error, :handshake_failure}
  defp required(extensions, type) do
    case Extensions.find(extensions, type) do
      {:ok, data} -> decode(type, data)
      :error -> {:error, :handshake_failure}
    end
  end

  # ec_point_formats, if sent, must allow uncompressed points (RFC 8422,
  # 5.1.2). Returns whether it was sent, so the ServerHello answers it.
  #
  #   check_point_formats([{:ec_point_formats, <<1, 0>>}]) #=> {:ok, true}
  #   check_point_formats([])                            #=> {:ok, false}
  defp check_point_formats(extensions) do
    case Extensions.find(extensions, :ec_point_formats) do
      {:ok, data} ->
        with {:ok, formats} <- decode(:ec_point_formats, data),
             :ok <- check(:uncompressed in formats, :illegal_parameter),
             do: {:ok, true}

      :error ->
        {:ok, false}
    end
  end

  # The first of our curves that the client listed; with no
  # supported_groups at all, our first (RFC 8422, 4).
  #
  #   choose_group([{:supported_groups, <<0, 2, 0, 23>>}], [:x25519, :secp256r1]) #=> {:ok, :secp256r1}
  #   choose_group([], [:x25519, :secp256r1]) #=> {:ok, :x25519}
  defp choose_group(extensions, ours) do
    case Extensions.find(extensions, :supported_groups) do
      {:ok, data} ->
        with {:ok, theirs} <- decode(:supported_groups, data) do
          case Enum.find(ours, &(&1 in theirs)) do
            nil -> {:error, :handshake_failure}
            group -> {:ok, group}
          end
        end

      :error ->
        {:ok, hd(ours)}
    end
  end

  # With an ECDSA certificate, the client's supported_groups (if sent)
  # must list the certificate's curve too: in TLS 1.2 the list covers
  # certificates as well, and RFC 8422 (5.1.1) says not to choose a suite
  # the client can't complete. RSA certificates have no curve.
  #
  #   check_certificate_curve([{:supported_groups, <<0, 2, 0, 29>>}], p256_key) #=> {:error, :handshake_failure}
  #   check_certificate_curve([], p256_key)                                     #=> :ok
  defp check_certificate_curve(
         extensions,
         {:ECPrivateKey, _version, _private, {:namedCurve, oid}, _public, _attributes}
       ) do
    with {:ok, data} <- Extensions.find(extensions, :supported_groups),
         {:ok, theirs} <- decode(:supported_groups, data) do
      check(curve(oid) in theirs, :handshake_failure)
    else
      :error -> :ok
      {:error, alert} -> {:error, alert}
    end
  end

  defp check_certificate_curve(_extensions, _rsa_key), do: :ok

  # The group name of an EC certificate curve.
  #
  #   curve({1, 2, 840, 10045, 3, 1, 7}) #=> :secp256r1
  defp curve({1, 2, 840, 10045, 3, 1, 7}), do: :secp256r1
  defp curve({1, 3, 132, 0, 34}), do: :secp384r1
  defp curve({1, 3, 132, 0, 35}), do: :secp521r1
  defp curve(oid), do: oid

  # Decodes extension data; malformed data is a decode_error.
  #
  #   decode(:supported_groups, <<0, 2, 0, 29>>) #=> {:ok, [:x25519]}
  #   decode(:supported_groups, <<0>>)           #=> {:error, :decode_error}
  defp decode(type, data) do
    case Extensions.decode(type, data) do
      {:ok, value} -> {:ok, value}
      {:error, _reason} -> {:error, :decode_error}
    end
  end

  # The ServerHello's extensions: only answers to what the client sent.
  #
  #   server_extensions(true, true, false) #=> [{:renegotiation_info, <<0>>}, {:extended_master_secret, ""}]
  defp server_extensions(renegotiation?, ems?, point_formats?) do
    [
      renegotiation? && {:renegotiation_info, <<0>>},
      ems? && {:extended_master_secret, ""},
      point_formats? && {:ec_point_formats, <<1, 0>>}
    ]
    |> Enum.filter(& &1)
  end

  # Turns a server message into a whole fragment with the next message_seq,
  # and adds it to the transcript.
  #
  #   outgoing(%{server | send_seq: 4}, %ServerHelloDone{}) #=> {%{server | send_seq: 5}, %Handshake{message_seq: 4, ...}}
  defp outgoing(server, message) do
    {:ok, body} = Messages.encode(message)

    fragment = %Handshake{
      type: Messages.type(message),
      length: byte_size(body),
      message_seq: server.send_seq,
      fragment_offset: 0,
      fragment: body
    }

    server = add(server, Handshake.encode_fragment(fragment))
    {%{server | send_seq: server.send_seq + 1}, fragment}
  end

  # A message as the transcript keeps it: one fragment holding all of it.
  #
  #   whole(:finished, 3, <<0::96>>) #=> <<20, 0, 0, 12, 0, 3, 0, 0, 0, 0, 0, 12, 0::96>>
  defp whole(type, message_seq, body) do
    Handshake.encode_fragment(%Handshake{
      type: type,
      length: byte_size(body),
      message_seq: message_seq,
      fragment_offset: 0,
      fragment: body
    })
  end

  # Adds a whole message to the transcript.
  #
  #   add(%{server | transcript: []}, <<1>>) #=> %{server | transcript: [<<1>>]}
  defp add(server, message), do: %{server | transcript: [message | server.transcript]}

  # Turns `{server, x}` into `{x, server}` for Enum.map_reduce/3.
  #
  #   swap({server, fragment}) #=> {fragment, server}
  defp swap({server, value}), do: {value, server}

  # :ok when a condition holds, otherwise the alert.
  #
  #   check(true, :illegal_parameter)  #=> :ok
  #   check(false, :illegal_parameter) #=> {:error, :illegal_parameter}
  defp check(true, _alert), do: :ok
  defp check(false, alert), do: {:error, alert}
end
