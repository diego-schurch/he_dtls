defmodule HeDTLS.Test.ScriptedClient do
  @moduledoc """
  A DTLS client driven by hand, for tests: it builds exactly the records a
  test asks for, and reads what comes back.

  It keeps the counters a real client keeps (handshake message_seq and
  record sequence number), so a test only says what to send:

      client = ScriptedClient.new()
      {client, datagram} = ScriptedClient.client_hello(client)
      # ...give `datagram` to the server, then read its reply:
      ScriptedClient.read(reply)

  It can also do a real client's crypto: `receive/2` keeps the server's
  messages and the transcript, `client_flight/2` sends ClientKeyExchange,
  ChangeCipherSpec and an encrypted Finished, and later records are
  encrypted and decrypted with the keys of epoch 1.
  """

  alias HeDTLS.{Alert, ChangeCipherSpec, CipherSuites, Handshake, Record}
  alias HeDTLS.Crypto.{KeyExchange, PRF, Signature}

  alias HeDTLS.Handshake.{
    Certificate,
    CertificateVerify,
    ClientHello,
    ClientKeyExchange,
    Extensions,
    Finished,
    Messages
  }

  alias HeDTLS.Record.Protection

  defstruct random: nil,
            cipher_suites: nil,
            extensions: nil,
            record_version: :dtls1_2,
            client_version: 0xFEFD,
            epoch: 0,
            record_seq: 0,
            message_seq: 0,
            transcript: [],
            server: %{},
            pieces: %{},
            seen: MapSet.new(),
            write: nil,
            read: nil,
            master_secret: nil,
            server_finished: nil,
            cookie: "",
            last_flight: [],
            epoch_seqs: %{}

  @type t() :: %__MODULE__{
          random: <<_::256>>,
          cipher_suites: [0..0xFFFF],
          extensions: [Extensions.extension()],
          record_version: :dtls1_0 | :dtls1_2,
          client_version: 0..0xFFFF,
          epoch: non_neg_integer(),
          record_seq: non_neg_integer(),
          message_seq: non_neg_integer(),
          transcript: [{:client, binary()} | {:server, non_neg_integer(), binary()}],
          server: %{optional(atom()) => Messages.message()},
          pieces: map(),
          seen: MapSet.t(),
          write: Protection.t() | nil,
          read: Protection.t() | nil,
          master_secret: binary() | nil,
          server_finished: nil | :ok | :bad,
          cookie: binary(),
          last_flight: [
            {non_neg_integer(), :change_cipher_spec | {Messages.message(), non_neg_integer()}}
          ],
          epoch_seqs: %{optional(non_neg_integer()) => non_neg_integer()}
        }

  @typedoc "What `read/1` finds in a datagram, in order."
  @type item() ::
          {:handshake, non_neg_integer(), Messages.message()}
          | {:fragment, Handshake.t()}
          | {:alert, Alert.level(), Alert.description()}
          | :change_cipher_spec
          | {:application_data, binary()}
          | {:bad_record, term()}

  # ECDHE with AES-GCM and ChaCha20-Poly1305, ECDSA and RSA (RFC 5289, RFC 7905)
  @cipher_suites [0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030]

  @doc """
  Creates a client. Options: `:random` (32 bytes, fixed by default so tests
  read the same every run), `:cipher_suites`, `:extensions` (raw
  `{type, data}` pairs; by default the ones a modern client sends),
  `:record_version` for its records and `:client_version` for its
  ClientHello (DTLS 1.2 by default).

  ## Examples

      iex> client = HeDTLS.Test.ScriptedClient.new()
      iex> {byte_size(client.random), hd(client.cipher_suites)}
      {32, 0xC02B}

  """
  @spec new(keyword()) :: t()
  def new(options \\ []) do
    %__MODULE__{
      random: Keyword.get(options, :random, :crypto.hash(:sha256, "HeDTLS scripted client")),
      cipher_suites: Keyword.get(options, :cipher_suites, @cipher_suites),
      extensions: Keyword.get_lazy(options, :extensions, &default_extensions/0),
      record_version: Keyword.get(options, :record_version, :dtls1_2),
      client_version: Keyword.get(options, :client_version, 0xFEFD)
    }
  end

  @doc """
  Sends a ClientHello, with the cookie from a HelloVerifyRequest if there is
  one. Returns the client and the datagram.

  ## Examples

      iex> client = HeDTLS.Test.ScriptedClient.new()
      iex> {client, datagram} = HeDTLS.Test.ScriptedClient.client_hello(client)
      iex> [{:handshake, 0, %HeDTLS.Handshake.ClientHello{cookie: ""}}] = HeDTLS.Test.ScriptedClient.read(datagram)
      iex> {client.message_seq, client.record_seq}
      {1, 1}

  """
  @spec client_hello(t(), binary()) :: {t(), binary()}
  def client_hello(%__MODULE__{} = client, cookie \\ "") do
    hello = %ClientHello{
      version: client.client_version,
      random: client.random,
      session_id: "",
      cookie: cookie,
      cipher_suites: client.cipher_suites,
      compression_methods: [0],
      extensions: client.extensions
    }

    # Only the last ClientHello counts in the transcript (RFC 6347, 4.2.1)
    client = %{
      client
      | transcript: [],
        cookie: cookie,
        last_flight: [{0, {hello, client.message_seq}}]
    }

    handshake(client, hello)
  end

  @doc """
  Sends the client's last flight again, the way a client does when its
  retransmit timer fires: the same messages with the same message_seq, in
  new records (each epoch's record numbers carry on). `fragment_size: n`
  cuts every message into pieces of at most `n` bytes.

  ## Examples

      iex> client = HeDTLS.Test.ScriptedClient.new()
      iex> {client, first} = HeDTLS.Test.ScriptedClient.client_hello(client)
      iex> {_client, again} = HeDTLS.Test.ScriptedClient.resend_flight(client)
      iex> <<_::binary-size(11), rest::binary>> = first
      iex> <<22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 1, ^rest::binary>> = again

  """
  @spec resend_flight(t(), keyword()) :: {t(), binary()}
  def resend_flight(%__MODULE__{last_flight: flight} = client, options \\ []) do
    {datagrams, client} =
      Enum.map_reduce(flight, client, fn {epoch, item}, client ->
        at_epoch(client, epoch, fn client ->
          case item do
            :change_cipher_spec ->
              swap(record(client, :change_cipher_spec, ChangeCipherSpec.encode()))

            {message, seq} ->
              swap(fragments(client, message, seq, options))
          end
        end)
      end)

    {client, IO.iodata_to_binary(datagrams)}
  end

  @doc """
  Sends any handshake message. With `fragment_size: n`, the message is cut
  into fragments of at most `n` bytes, each in its own record, all in one
  datagram.

  ## Examples

      iex> client = HeDTLS.Test.ScriptedClient.new()
      iex> finished = %HeDTLS.Handshake.Finished{verify_data: <<1, 2, 3, 4, 5>>}
      iex> {_client, datagram} = HeDTLS.Test.ScriptedClient.handshake(client, finished, fragment_size: 2)
      iex> for {:fragment, f} <- HeDTLS.Test.ScriptedClient.read(datagram), do: {f.fragment_offset, f.fragment}
      [{0, <<1, 2>>}, {2, <<3, 4>>}, {4, <<5>>}]

  """
  @spec handshake(t(), Messages.message(), keyword()) :: {t(), binary()}
  def handshake(%__MODULE__{} = client, message, options \\ []) do
    {:ok, body} = Messages.encode(message)
    {client, records} = fragments(client, message, client.message_seq, options)
    whole = whole_message(Messages.type(message), client.message_seq, body)

    {%{
       client
       | message_seq: client.message_seq + 1,
         transcript: [{:client, whole} | client.transcript]
     }, records}
  end

  # Encodes a message with a given message_seq into records, cut by
  # `:fragment_size`, without touching the transcript or message counter.
  #
  #   fragments(client, %Finished{...}, 3, []) #=> {client, <<22, ...>>}
  defp fragments(client, message, seq, options) do
    {:ok, body} = Messages.encode(message)

    pieces =
      for {offset, chunk} <- chunks(body, Keyword.get(options, :fragment_size)) do
        Handshake.encode_fragment(%Handshake{
          type: Messages.type(message),
          length: byte_size(body),
          message_seq: seq,
          fragment_offset: offset,
          fragment: chunk
        })
      end

    {records, client} = Enum.map_reduce(pieces, client, &swap(record(&2, :handshake, &1)))
    {client, IO.iodata_to_binary(records)}
  end

  # Runs `fun` with the client writing in `epoch`, keeping each epoch's
  # record counter. `fun` returns {result, client}.
  #
  #   at_epoch(%{client | epoch: 1}, 0, fun) #=> {result, client} with epoch 1 again
  defp at_epoch(%{epoch: epoch} = client, epoch, fun), do: fun.(client)

  defp at_epoch(client, epoch, fun) do
    saved = Map.put(client.epoch_seqs, client.epoch, client.record_seq)
    switched = %{client | epoch: epoch, record_seq: Map.get(saved, epoch, 0)}
    {result, done} = fun.(switched)
    seqs = Map.put(saved, epoch, done.record_seq)

    {result,
     %{done | epoch: client.epoch, record_seq: Map.fetch!(seqs, client.epoch), epoch_seqs: seqs}}
  end

  @doc """
  Reads a datagram from the server the way a real client does: decrypts
  epoch 1 records once `client_flight/2` has made the keys, puts handshake
  fragments back together, and keeps each new server message (for the
  transcript, and in `client.server` by type). A server Finished is checked
  against the transcript; `client.server_finished` becomes `:ok` or `:bad`.

  Returns the client and the items, as `read/1` gives them, with
  reassembled messages as `{:handshake, seq, message}`.

  ## Examples

      iex> client = HeDTLS.Test.ScriptedClient.new()
      iex> {client, items} = HeDTLS.Test.ScriptedClient.receive(client, <<21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40>>)
      iex> {items, client.transcript}
      {[{:alert, :fatal, :handshake_failure}], []}

  """
  @spec receive(t(), iodata()) :: {t(), [item()]}
  def receive(%__MODULE__{} = client, datagram) do
    {records, tail} =
      case Record.split(IO.iodata_to_binary(datagram)) do
        {:ok, records} -> {records, []}
        {:error, reason, records} -> {records, [{:bad_record, reason}]}
      end

    {items, client} =
      Enum.flat_map_reduce(records, client, fn bytes, client ->
        with {:ok, record} <- Record.decode(bytes),
             {:ok, record} <- unprotect(client, record) do
          record |> read_content() |> Enum.flat_map_reduce(client, &keep/2)
        else
          {:error, reason} -> {[{:bad_record, reason}], client}
        end
      end)

    {client, items ++ tail}
  end

  @doc """
  Sends the client's second flight once the server's has been received:
  ClientKeyExchange, ChangeCipherSpec and an encrypted Finished, in one
  datagram. Checks the ServerKeyExchange signature against the server
  certificate first (raises if it's wrong), and makes the keys of epoch 1.

  When the server asked for a certificate, the flight starts with one:
  `certificate: {chain, key}` sends `chain` and a CertificateVerify signed
  with `key`; without it the Certificate is empty.

  Options, to break the flight on purpose: `:public_key` (the ECDHE key
  sent), `:verify_data` (the Finished sent), `skip_certificate_verify: true`
  (a certificate but no CertificateVerify), `:certificate_verify_scheme`,
  and `:certificate_verify_key` (sign with another key). `:fragment_size`
  cuts the messages into pieces.

  ## Examples

      # See HeDTLS.Test.Pair.connect/2, which runs a whole handshake.
      iex> is_function(&HeDTLS.Test.ScriptedClient.client_flight/2)
      true

  """
  @spec client_flight(t(), keyword()) :: {t(), binary()}
  def client_flight(%__MODULE__{server: server} = client, options \\ []) do
    %{server_hello: hello, certificate: certificate, server_key_exchange: exchange} = server
    {:ok, suite} = CipherSuites.fetch(hello.cipher_suite)

    params =
      Signature.server_params(client.random, hello.random, exchange.group, exchange.public_key)

    public_key = Signature.certificate_public_key(hd(certificate.certificates))
    :ok = Signature.verify(exchange.scheme, public_key, params, exchange.signature)

    {:ok, {ours, private}} = KeyExchange.generate(exchange.group)
    {:ok, pre_master} = KeyExchange.shared_secret(exchange.group, private, exchange.public_key)

    {client, certificate, certificate_items} = certificate(client, server, options)

    sent_key = Keyword.get(options, :public_key, ours)
    exchange_message = %ClientKeyExchange{public_key: sent_key}
    exchange_seq = client.message_seq
    {client, key_exchange} = handshake(client, exchange_message, options)

    master =
      if List.keymember?(hello.extensions, :extended_master_secret, 0),
        do:
          PRF.extended_master_secret(
            suite.prf,
            pre_master,
            PRF.session_hash(suite.prf, transcript(client))
          ),
        else: PRF.master_secret(suite.prf, pre_master, client.random, hello.random)

    keys =
      PRF.keys(suite.prf, master, client.random, hello.random, suite.key_length, suite.iv_length)

    {:ok, write} = Protection.new(suite.aead, keys.client_write_key, keys.client_write_iv)
    {:ok, read} = Protection.new(suite.aead, keys.server_write_key, keys.server_write_iv)

    # After the master secret: the extended master secret's session hash
    # ends at ClientKeyExchange (RFC 7627)
    {client, verify, verify_items} = certificate_verify(client, server, options)
    {client, change} = change_cipher_spec(client)

    client = %{
      client
      | epoch: 1,
        record_seq: 0,
        write: write,
        read: read,
        master_secret: master,
        epoch_seqs: Map.put(client.epoch_seqs, 0, client.record_seq)
    }

    verify_data =
      Keyword.get_lazy(options, :verify_data, fn ->
        PRF.verify_data(suite.prf, master, :client, :crypto.hash(suite.prf, transcript(client)))
      end)

    finished_message = %Finished{verify_data: verify_data}
    finished_seq = client.message_seq
    {client, finished} = handshake(client, finished_message, options)

    flight =
      certificate_items ++
        [{0, {exchange_message, exchange_seq}}] ++
        verify_items ++ [{0, :change_cipher_spec}, {1, {finished_message, finished_seq}}]

    {%{client | last_flight: flight}, certificate <> key_exchange <> verify <> change <> finished}
  end

  # The Certificate message, when the server asked for one: the chain from
  # `certificate: {chain, key}`, or none.
  #
  #   certificate(client, %{certificate_request: _}, certificate: {chain, key}) #=> {client, bytes, [item]}
  defp certificate(client, %{certificate_request: _}, options) do
    chain =
      case Keyword.get(options, :certificate) do
        {chain, _key} -> chain
        nil -> []
      end

    message = %Certificate{certificates: chain}
    seq = client.message_seq
    {client, bytes} = handshake(client, message, options)
    {client, bytes, [{0, {message, seq}}]}
  end

  defp certificate(client, _server, _options), do: {client, <<>>, []}

  # The CertificateVerify, after a non-empty Certificate: a signature over
  # the transcript so far.
  #
  #   certificate_verify(client, server, certificate: {chain, key}) #=> {client, bytes, [item]}
  defp certificate_verify(client, %{certificate_request: request}, options) do
    case {Keyword.get(options, :certificate),
          Keyword.get(options, :skip_certificate_verify, false)} do
      {{[_ | _], key}, false} ->
        signing_key = Keyword.get(options, :certificate_verify_key, key)

        scheme =
          Keyword.get_lazy(options, :certificate_verify_scheme, fn ->
            {:ok, scheme} = Signature.choose(request.schemes, key)
            scheme
          end)

        # A scheme we can't sign with (to test refusals) is only claimed:
        # the signature itself uses one we can
        {:ok, usable} =
          if Signature.supported?(scheme),
            do: {:ok, scheme},
            else: Signature.choose(request.schemes, key)

        {:ok, signature} =
          Signature.sign(usable, signing_key, IO.iodata_to_binary(transcript(client)))

        message = %CertificateVerify{scheme: scheme, signature: signature}
        seq = client.message_seq
        {client, bytes} = handshake(client, message, options)
        {client, bytes, [{0, {message, seq}}]}

      _ ->
        {client, <<>>, []}
    end
  end

  defp certificate_verify(client, _server, _options), do: {client, <<>>, []}

  @doc """
  Sends application data, encrypted with the keys of epoch 1.

  ## Examples

      # Needs keys: see HeDTLS.Test.Pair.connect/2.
      iex> is_function(&HeDTLS.Test.ScriptedClient.application_data/2)
      true

  """
  @spec application_data(t(), binary()) :: {t(), binary()}
  def application_data(%__MODULE__{write: %Protection{}} = client, data),
    do: record(client, :application_data, data)

  @doc """
  The transcript so far, oldest message first: the bytes the Finished
  messages and the extended master secret are computed over.

  ## Examples

      iex> {client, _} = HeDTLS.Test.ScriptedClient.client_hello(HeDTLS.Test.ScriptedClient.new())
      iex> [<<1, _::binary>>] = HeDTLS.Test.ScriptedClient.transcript(client)

  """
  @spec transcript(t()) :: [binary()]
  def transcript(%__MODULE__{transcript: transcript}),
    do: transcript |> Enum.reverse() |> Enum.map(&elem(&1, tuple_size(&1) - 1))

  @doc """
  Sends a ChangeCipherSpec record.

  ## Examples

      iex> {_client, datagram} = HeDTLS.Test.ScriptedClient.change_cipher_spec(HeDTLS.Test.ScriptedClient.new())
      iex> HeDTLS.Test.ScriptedClient.read(datagram)
      [:change_cipher_spec]

  """
  @spec change_cipher_spec(t()) :: {t(), binary()}
  def change_cipher_spec(%__MODULE__{} = client),
    do: record(client, :change_cipher_spec, ChangeCipherSpec.encode())

  @doc """
  Sends an alert.

  ## Examples

      iex> {_client, datagram} = HeDTLS.Test.ScriptedClient.alert(HeDTLS.Test.ScriptedClient.new(), :warning, :close_notify)
      iex> HeDTLS.Test.ScriptedClient.read(datagram)
      [{:alert, :warning, :close_notify}]

  """
  @spec alert(t(), Alert.level(), Alert.description()) :: {t(), binary()}
  def alert(%__MODULE__{} = client, level, description),
    do: record(client, :alert, Alert.encode(level, description))

  @doc """
  Reads a plaintext datagram from the server: every record, and every
  handshake fragment in them. Whole messages are decoded; pieces of a larger
  message are returned as fragments.

  ## Examples

      iex> HeDTLS.Test.ScriptedClient.read(<<21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40>>)
      [{:alert, :fatal, :handshake_failure}]

      iex> HeDTLS.Test.ScriptedClient.read(<<21, 254>>)
      [{:bad_record, :truncated}]

  """
  @spec read(binary()) :: [item()]
  def read(datagram) do
    {records, tail} =
      case Record.split(datagram) do
        {:ok, records} -> {records, []}
        {:error, reason, records} -> {records, [{:bad_record, reason}]}
      end

    Enum.flat_map(records, &read_record/1) ++ tail
  end

  # The extensions a modern DTLS 1.2 client sends.
  #
  #   default_extensions() #=> [{:supported_groups, <<0, 4, 0, 29, 0, 23>>}, ...]
  defp default_extensions do
    for {type, value} <- [
          supported_groups: [:x25519, :secp256r1],
          ec_point_formats: [:uncompressed],
          signature_algorithms: [:ecdsa_secp256r1_sha256, :rsa_pss_rsae_sha256, :rsa_pkcs1_sha256],
          extended_master_secret: true,
          renegotiation_info: ""
        ] do
      {:ok, data} = Extensions.encode(type, value)
      {type, data}
    end
  end

  # Wraps `fragment` in the next record and moves the record counter on.
  # From epoch 1 the record is encrypted.
  #
  #   record(%{client | record_seq: 4}, :alert, <<1, 0>>) #=> {%{client | record_seq: 5}, <<21, ...>>}
  defp record(client, type, fragment) do
    record = %Record{
      type: type,
      version: client.record_version,
      epoch: client.epoch,
      sequence: client.record_seq,
      fragment: fragment
    }

    {:ok, record} =
      if client.epoch > 0, do: Protection.seal(client.write, record), else: {:ok, record}

    {:ok, bytes} = Record.encode(record)
    {%{client | record_seq: client.record_seq + 1}, bytes}
  end

  # Decrypts a record of epoch 1 or later; epoch 0 is plaintext.
  #
  #   unprotect(client, %Record{epoch: 0} = r) #=> {:ok, r}
  #   unprotect(%{read: nil}, %Record{epoch: 1}) #=> {:error, :no_keys}
  defp unprotect(_client, %Record{epoch: 0} = record), do: {:ok, record}
  defp unprotect(%{read: nil}, _record), do: {:error, :no_keys}
  defp unprotect(%{read: read}, record), do: Protection.open(read, record)

  # Keeps one item read from the server: puts fragments together, adds new
  # whole messages to the transcript and checks a Finished.
  #
  #   keep({:fragment, f}, client) #=> {[], client} until the message is whole
  defp keep({:fragment, %Handshake{} = fragment}, client) do
    key = fragment.message_seq
    {type, length, parts} = Map.get(client.pieces, key, {fragment.type, fragment.length, %{}})
    parts = Map.put(parts, fragment.fragment_offset, fragment.fragment)
    body = join(parts, 0, [])

    if byte_size(body) == length do
      client = %{client | pieces: Map.delete(client.pieces, key)}

      case Messages.decode(type, body) do
        {:ok, message} -> keep({:handshake, key, message}, client)
        {:error, reason} -> {[{:bad_record, reason}], client}
      end
    else
      {[], %{client | pieces: Map.put(client.pieces, key, {type, length, parts})}}
    end
  end

  defp keep({:handshake, seq, message} = item, client) do
    cond do
      MapSet.member?(client.seen, seq) ->
        {[item], client}

      match?(%HeDTLS.Handshake.HelloVerifyRequest{}, message) ->
        {[item], client}

      true ->
        client = check_finished(client, message)
        {:ok, body} = Messages.encode(message)
        whole = whole_message(Messages.type(message), seq, body)

        {[item],
         %{
           client
           | transcript: add_server(client.transcript, seq, whole),
             seen: MapSet.put(client.seen, seq),
             server: Map.put(client.server, Messages.type(message), message)
         }}
    end
  end

  defp keep(item, client), do: {[item], client}

  # Puts the parts of a message together, from `offset` for as long as they
  # follow on from each other.
  #
  #   join(%{0 => <<1>>, 1 => <<2>>}, 0, []) #=> <<1, 2>>
  #   join(%{0 => <<1>>, 5 => <<2>>}, 0, []) #=> <<1>>
  defp join(parts, offset, acc) do
    case Map.fetch(parts, offset) do
      {:ok, part} when part != "" -> join(parts, offset + byte_size(part), [acc, part])
      _ -> IO.iodata_to_binary(acc)
    end
  end

  # Checks the server's Finished against the transcript before it.
  #
  #   check_finished(client, %Finished{verify_data: good}) #=> %{client | server_finished: :ok}
  defp check_finished(%{master_secret: master} = client, %Finished{verify_data: verify_data})
       when is_binary(master) do
    {:ok, suite} = CipherSuites.fetch(client.server.server_hello.cipher_suite)

    expected =
      PRF.verify_data(suite.prf, master, :server, :crypto.hash(suite.prf, transcript(client)))

    %{client | server_finished: if(expected == verify_data, do: :ok, else: :bad)}
  end

  defp check_finished(client, _message), do: client

  # Adds a server message to the transcript (newest first) in message_seq
  # order: a lost and resent message can complete after later ones of the
  # same flight, but the transcript must list them in order.
  #
  #   add_server([{:server, 3, c}], 2, b) #=> [{:server, 3, c}, {:server, 2, b}]
  defp add_server(transcript, seq, whole) do
    {newer, rest} =
      Enum.split_while(transcript, &match?({:server, later, _} when later > seq, &1))

    newer ++ [{:server, seq, whole} | rest]
  end

  # A message as the transcript keeps it: one fragment holding all of it.
  #
  #   whole_message(:server_hello_done, 2, "") #=> <<14, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0>>
  defp whole_message(type, seq, body) do
    Handshake.encode_fragment(%Handshake{
      type: type,
      length: byte_size(body),
      message_seq: seq,
      fragment_offset: 0,
      fragment: body
    })
  end

  # Turns `{client, bytes}` into `{bytes, client}` for Enum.map_reduce/3.
  #
  #   swap({client, <<1>>}) #=> {<<1>>, client}
  defp swap({client, bytes}), do: {bytes, client}

  # Cuts `body` into `{offset, chunk}` pieces of at most `size` bytes; `nil`
  # means one piece. An empty body is one empty piece.
  #
  #   chunks(<<1, 2, 3>>, 2)   #=> [{0, <<1, 2>>}, {2, <<3>>}]
  #   chunks(<<1, 2, 3>>, nil) #=> [{0, <<1, 2, 3>>}]
  defp chunks(body, nil), do: [{0, body}]
  defp chunks(<<>>, _size), do: [{0, <<>>}]

  defp chunks(body, size) do
    for offset <- 0..(byte_size(body) - 1)//size do
      {offset, binary_part(body, offset, min(size, byte_size(body) - offset))}
    end
  end

  # Reads one record into the items it holds.
  #
  #   read_record(<<20, 254, 253, ..., 1>>) #=> [:change_cipher_spec]
  defp read_record(bytes) do
    with {:ok, record} <- Record.decode(bytes) do
      read_content(record)
    else
      {:error, reason} -> [{:bad_record, reason}]
    end
  end

  # Reads the content of a decoded record by its type.
  #
  #   read_content(%Record{type: :alert, fragment: <<1, 0>>}) #=> [{:alert, :warning, :close_notify}]
  defp read_content(%Record{type: :handshake, fragment: fragment}) do
    case Handshake.decode_fragments(fragment) do
      {:ok, fragments} -> Enum.map(fragments, &read_fragment/1)
      {:error, reason} -> [{:bad_record, reason}]
    end
  end

  defp read_content(%Record{type: :alert, fragment: fragment}) do
    case Alert.decode(fragment) do
      {:ok, {level, description}} -> [{:alert, level, description}]
      {:error, reason} -> [{:bad_record, reason}]
    end
  end

  defp read_content(%Record{type: :change_cipher_spec, fragment: fragment}) do
    case ChangeCipherSpec.decode(fragment) do
      :ok -> [:change_cipher_spec]
      {:error, reason} -> [{:bad_record, reason}]
    end
  end

  defp read_content(%Record{type: :application_data, fragment: fragment}),
    do: [{:application_data, fragment}]

  # Decodes a whole message, or returns the piece as it is.
  #
  #   read_fragment(%Handshake{type: :server_hello_done, length: 0, ...}) #=> {:handshake, 1, %ServerHelloDone{}}
  defp read_fragment(fragment) do
    with true <- Handshake.complete?(fragment),
         {:ok, message} <- Messages.decode(fragment.type, fragment.fragment) do
      {:handshake, fragment.message_seq, message}
    else
      false -> {:fragment, fragment}
      {:error, reason} -> {:bad_record, reason}
    end
  end
end
