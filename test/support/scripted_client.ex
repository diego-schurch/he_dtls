defmodule HeDTLS.Test.ScriptedClient do
  @moduledoc """
  A DTLS client driven by hand, for tests: it builds exactly the records a
  test asks for, in plaintext, and reads what comes back.

  It keeps the counters a real client keeps (handshake message_seq and
  record sequence number), so a test only says what to send:

      client = ScriptedClient.new()
      {client, datagram} = ScriptedClient.client_hello(client)
      # ...give `datagram` to the server, then read its reply:
      ScriptedClient.read(reply)

  Record protection comes in phase 3; until then everything is epoch 0.
  """

  alias HeDTLS.{Alert, ChangeCipherSpec, Handshake, Record}
  alias HeDTLS.Handshake.{ClientHello, Extensions, Messages}

  defstruct random: nil,
            cipher_suites: nil,
            extensions: nil,
            record_version: :dtls1_2,
            epoch: 0,
            record_seq: 0,
            message_seq: 0

  @type t() :: %__MODULE__{
          random: <<_::256>>,
          cipher_suites: [0..0xFFFF],
          extensions: [Extensions.extension()],
          record_version: :dtls1_0 | :dtls1_2,
          epoch: non_neg_integer(),
          record_seq: non_neg_integer(),
          message_seq: non_neg_integer()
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
  `{type, data}` pairs; by default the ones a modern client sends) and
  `:record_version` for its records.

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
      record_version: Keyword.get(options, :record_version, :dtls1_2)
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
      version: 0xFEFD,
      random: client.random,
      session_id: "",
      cookie: cookie,
      cipher_suites: client.cipher_suites,
      compression_methods: [0],
      extensions: client.extensions
    }

    handshake(client, hello)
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

    fragments =
      for {offset, chunk} <- chunks(body, Keyword.get(options, :fragment_size)) do
        Handshake.encode_fragment(%Handshake{
          type: Messages.type(message),
          length: byte_size(body),
          message_seq: client.message_seq,
          fragment_offset: offset,
          fragment: chunk
        })
      end

    {records, client} = Enum.map_reduce(fragments, client, &swap(record(&2, :handshake, &1)))
    {%{client | message_seq: client.message_seq + 1}, IO.iodata_to_binary(records)}
  end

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
  #
  #   record(%{client | record_seq: 4}, :alert, <<1, 0>>) #=> {%{client | record_seq: 5}, <<21, ...>>}
  defp record(client, type, fragment) do
    {:ok, bytes} =
      Record.encode(%Record{
        type: type,
        version: client.record_version,
        epoch: client.epoch,
        sequence: client.record_seq,
        fragment: fragment
      })

    {%{client | record_seq: client.record_seq + 1}, bytes}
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
