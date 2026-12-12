defmodule HeDTLS.Connection do
  @moduledoc """
  One server connection: the record layer around `HeDTLS.Handshake.Server`.

  It splits datagrams into records, decrypts epoch 1, passes handshake
  messages to the handshake in order, and turns what comes back into
  actions (see `HeDTLS`). Use it through the functions in `HeDTLS`.

  States, in order: `:wait_client_hello`, `:wait_client_key_exchange`,
  `:wait_change_cipher_spec`, `:wait_finished`, `:established`, and
  `:closed` from any of them.

  Bad records are dropped without a word (RFC 6347, section 4.1.2.7): ones
  that fail to decrypt, come from an epoch we can't read, or don't decode.
  A well-formed message that breaks the handshake fails the connection
  with a fatal alert.

  Not here yet: putting fragmented messages back together, retransmission
  and the replay window (phase 5), and client certificates (phase 7).
  """

  alias HeDTLS.{Alert, ChangeCipherSpec, Cookie, Handshake, Record}
  alias HeDTLS.Handshake.{Messages, Server}
  alias HeDTLS.Record.Protection

  # A record header is 13 bytes and a handshake header 12
  @record_header 13
  @handshake_header 12
  @max_plaintext 16_384

  @enforce_keys [:config, :peer]
  defstruct @enforce_keys ++
              [
                state: :wait_client_hello,
                handshake: nil,
                write_seq: 0,
                read_epoch: 0,
                read: nil,
                pending: nil,
                write: nil
              ]

  @type state() ::
          :wait_client_hello
          | :wait_client_key_exchange
          | :wait_change_cipher_spec
          | :wait_finished
          | :established
          | :closed

  @typedoc """
  * `handshake` - the handshake state, kept after it ends for `info/1`
  * `write_seq` - the next record number in epoch 0
  * `read` - the client's epoch 1 protection, once its ChangeCipherSpec came
  * `pending` - both epoch 1 protections, between ClientKeyExchange and use
  * `write` - our epoch 1 protection and its shared record counter
  """
  @type t() :: %__MODULE__{
          config: HeDTLS.Config.t(),
          peer: term(),
          state: state(),
          handshake: Server.t() | nil,
          write_seq: non_neg_integer(),
          read_epoch: 0 | 1,
          read: Protection.t() | nil,
          pending: {Protection.t(), Protection.t()} | nil,
          write: %{protection: Protection.t(), counter: :atomics.atomics_ref()} | nil
        }

  @doc """
  A new connection, waiting for the ClientHello with the cookie.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> HeDTLS.Connection.new(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000}).state
      :wait_client_hello

  """
  @spec new(HeDTLS.Config.t(), term()) :: t()
  def new(%HeDTLS.Config{} = config, peer), do: %__MODULE__{config: config, peer: peer}

  @doc """
  Handles one datagram from the client. See `HeDTLS.handle_datagram/2`.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> conn = HeDTLS.Connection.new(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000})
      iex> HeDTLS.Connection.handle_datagram(conn, <<1, 2, 3>>)
      {conn, []}

  """
  @spec handle_datagram(t(), binary()) :: {t(), [HeDTLS.action()]}
  def handle_datagram(%__MODULE__{state: :closed} = conn, _datagram), do: {conn, []}

  def handle_datagram(%__MODULE__{} = conn, datagram) when is_binary(datagram) do
    records =
      case Record.split(datagram) do
        {:ok, records} -> records
        {:error, _reason, records} -> records
      end

    {conn, actions} =
      Enum.reduce(records, {conn, []}, fn
        _bytes, {%{state: :closed}, _actions} = done -> done
        bytes, {conn, actions} -> collect(record(conn, bytes), actions)
      end)

    {conn, Enum.reverse(actions)}
  end

  @doc """
  Encrypts one record of application data. See `HeDTLS.send/2`.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> conn = HeDTLS.Connection.new(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000})
      iex> HeDTLS.Connection.send(conn, "hello")
      {:error, :not_established}

  """
  @spec send(t(), iodata()) ::
          {:ok, [iodata()]}
          | {:error, :not_established | :closed | :too_large | :sequence_exhausted}
  def send(%__MODULE__{state: :established, write: write}, data) do
    data = IO.iodata_to_binary(data)

    if byte_size(data) > @max_plaintext do
      {:error, :too_large}
    else
      with {:ok, bytes} <- sealed(write, :application_data, data), do: {:ok, [bytes]}
    end
  end

  def send(%__MODULE__{state: :closed}, _data), do: {:error, :closed}
  def send(%__MODULE__{}, _data), do: {:error, :not_established}

  @doc """
  Closes the connection: sends close_notify (encrypted once established)
  and ends with `{:closed, :normal}`. See `HeDTLS.close/1`.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> conn = HeDTLS.Connection.new(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000})
      iex> {conn, [{:send, _alert}, {:closed, :normal}]} = HeDTLS.Connection.close(conn)
      iex> conn.state
      :closed

  """
  @spec close(t()) :: {t(), [HeDTLS.action()]}
  def close(%__MODULE__{state: :closed} = conn), do: {conn, []}

  def close(%__MODULE__{} = conn) do
    {conn, bytes} = alert(conn, :warning, :close_notify)
    {%{conn | state: :closed}, [{:send, bytes}, {:closed, :normal}]}
  end

  @doc """
  What was negotiated, as far as the handshake got. See `HeDTLS.info/1`.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> conn = HeDTLS.Connection.new(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000})
      iex> HeDTLS.Connection.info(conn)
      %{version: :dtls1_2, cipher_suite: nil, group: nil, client_certificate: nil, state: :wait_client_hello}

  """
  @spec info(t()) :: map()
  def info(%__MODULE__{handshake: handshake, state: state}) do
    %{
      version: :dtls1_2,
      cipher_suite: handshake && handshake.suite.name,
      group: handshake && handshake.group,
      client_certificate: nil,
      state: state
    }
  end

  # Adds one record's actions (newest first) to the ones so far.
  #
  #   collect({conn, [:a, :b]}, [:x]) #=> {conn, [:b, :a, :x]}
  defp collect({conn, new}, actions), do: {conn, Enum.reverse(new, actions)}

  # Handles one record: decode, check the epoch, decrypt, then by type.
  # Anything that doesn't decode or decrypt is dropped.
  #
  #   record(conn, <<23, 254, 253, 0, 1, ...>>) #=> {conn, [{:data, "hi"}]}
  defp record(conn, bytes) do
    with {:ok, record} <- Record.decode(bytes),
         {:ok, record} <- unprotect(conn, record) do
      content(conn, record)
    else
      _ -> {conn, []}
    end
  end

  # Epoch 0 is plaintext; epoch 1 is readable once the client's
  # ChangeCipherSpec came. Anything else can't be read.
  #
  #   unprotect(%{read_epoch: 0}, %Record{epoch: 1}) #=> :drop
  defp unprotect(_conn, %Record{epoch: 0} = record), do: {:ok, record}

  defp unprotect(%{read_epoch: 1, read: %Protection{} = read}, %Record{epoch: 1} = record),
    do: Protection.open(read, record)

  defp unprotect(_conn, _record), do: :drop

  # Handles a readable record by its content type.
  #
  #   content(conn, %Record{type: :application_data, epoch: 1, fragment: "hi"}) #=> {conn, [{:data, "hi"}]}
  defp content(conn, %Record{type: :handshake} = record) do
    case Handshake.decode_fragments(record.fragment) do
      {:ok, fragments} ->
        {conn, actions} =
          Enum.reduce(fragments, {conn, []}, fn
            _fragment, {%{state: :closed}, _actions} = done -> done
            fragment, {conn, actions} -> collect(message(conn, record, fragment), actions)
          end)

        {conn, Enum.reverse(actions)}

      {:error, _reason} ->
        {conn, []}
    end
  end

  defp content(conn, %Record{type: :change_cipher_spec, epoch: 0, fragment: fragment}) do
    case {ChangeCipherSpec.decode(fragment), conn.state} do
      {:ok, :wait_change_cipher_spec} ->
        {read, _write} = conn.pending
        {%{conn | state: :wait_finished, read_epoch: 1, read: read}, []}

      {:ok, :wait_client_key_exchange} ->
        fail(conn, :unexpected_message)

      _ ->
        {conn, []}
    end
  end

  defp content(%{read_epoch: epoch} = conn, %Record{
         type: :alert,
         epoch: epoch,
         fragment: fragment
       }) do
    case Alert.decode(fragment) do
      {:ok, {_level, :close_notify}} ->
        {%{conn | state: :closed}, [{:closed, :peer_closed}]}

      {:ok, {:fatal, description}} ->
        {%{conn | state: :closed}, [{:closed, {:peer_alert, description}}]}

      _ ->
        {conn, []}
    end
  end

  defp content(%{state: :established} = conn, %Record{
         type: :application_data,
         epoch: 1,
         fragment: data
       }),
       do: {conn, [{:data, data}]}

  defp content(conn, _record), do: {conn, []}

  # Handles one handshake fragment. Only whole messages are used for now;
  # pieces wait for reassembly in phase 5.
  #
  #   message(conn, record, %Handshake{type: :client_hello, ...}) #=> {conn, [{:send, flight}]}
  defp message(conn, record, fragment) do
    if Handshake.complete?(fragment), do: step(conn, record, fragment), else: {conn, []}
  end

  # The handshake by state. `record` is the record the message came in.
  #
  #   step(%{state: :wait_client_hello} = conn, record, client_hello) #=> {conn, [{:send, flight}, ...]}
  defp step(
         %{state: :wait_client_hello} = conn,
         record,
         %Handshake{type: :client_hello} = fragment
       ) do
    with {:ok, hello} <- Messages.decode(:client_hello, fragment.fragment),
         :valid <- cookie(conn, hello) do
      case Server.client_hello(conn.config, fragment.message_seq, fragment.fragment) do
        {:ok, handshake, flight} ->
          conn = %{
            conn
            | handshake: handshake,
              state: :wait_client_key_exchange,
              write_seq: record.sequence
          }

          send_flight(conn, flight)

        {:error, alert} ->
          fail(%{conn | write_seq: record.sequence}, alert)
      end
    else
      {:invalid, random} ->
        cookie = Cookie.make(conn.config.cookie_secret, conn.peer, random, now())

        {conn,
         [{:send, Cookie.hello_verify_request(record.sequence, fragment.message_seq, cookie)}]}

      {:error, alert} ->
        fail(%{conn | write_seq: record.sequence}, alert)
    end
  end

  defp step(%{state: :wait_client_hello} = conn, record, _fragment),
    do: fail(%{conn | write_seq: record.sequence}, :unexpected_message)

  defp step(%{state: state} = conn, record, fragment)
       when state in [:wait_client_key_exchange, :wait_change_cipher_spec, :wait_finished] do
    expected = conn.handshake.receive_seq

    cond do
      # Retransmissions and early messages: phase 5 answers and buffers them
      fragment.message_seq != expected -> {conn, []}
      true -> expected_message(conn, record, fragment)
    end
  end

  defp step(%{state: :established} = conn, %Record{epoch: 1}, %Handshake{type: :client_hello}) do
    {conn, bytes} = alert(conn, :warning, :no_renegotiation)
    {conn, [{:send, bytes}]}
  end

  defp step(conn, _record, _fragment), do: {conn, []}

  # The message with the expected message_seq: it must be the one the state
  # waits for, in the right epoch.
  #
  #   expected_message(%{state: :wait_client_key_exchange} = conn, record, cke) #=> {conn, []}
  defp expected_message(
         %{state: :wait_client_key_exchange} = conn,
         %Record{epoch: 0},
         %Handshake{type: :client_key_exchange} = fragment
       ) do
    case Server.client_key_exchange(conn.handshake, fragment.fragment) do
      {:ok, handshake, keys} ->
        {%{conn | handshake: handshake, pending: keys, state: :wait_change_cipher_spec}, []}

      {:error, alert} ->
        fail(conn, alert)
    end
  end

  defp expected_message(
         %{state: :wait_finished} = conn,
         %Record{epoch: 1},
         %Handshake{type: :finished} = fragment
       ) do
    case Server.client_finished(conn.handshake, fragment.fragment) do
      {:ok, handshake, finished} -> established(%{conn | handshake: handshake}, finished)
      {:error, alert} -> fail(conn, alert)
    end
  end

  defp expected_message(conn, _record, _fragment), do: fail(conn, :unexpected_message)

  # Sends ChangeCipherSpec and our Finished in one datagram, and starts
  # epoch 1 for writing.
  #
  #   established(conn, finished) #=> {%{conn | state: :established}, [{:send, datagram}, :established]}
  defp established(conn, finished) do
    {_read, protection} = conn.pending
    write = %{protection: protection, counter: :atomics.new(1, signed: false)}
    {conn, change} = plain(conn, :change_cipher_spec, ChangeCipherSpec.encode())
    {:ok, sealed} = sealed(write, :handshake, Handshake.encode_fragment(finished))

    conn = %{conn | state: :established, write: write, pending: nil}
    {conn, [{:send, [change, sealed]}, :established]}
  end

  # Checks the cookie again, so a connection is safe even without
  # check_hello/3 in front of it.
  #
  #   cookie(conn, %ClientHello{cookie: good}) #=> :valid
  #   cookie(conn, %ClientHello{cookie: ""})   #=> {:invalid, random}
  defp cookie(conn, hello) do
    if Cookie.valid?(conn.config.cookie_secret, conn.peer, hello.random, hello.cookie, now()),
      do: :valid,
      else: {:invalid, hello.random}
  end

  # Sends a flight of whole messages in epoch 0: each message cut into
  # fragments that fit a datagram, one fragment per record, records packed
  # into as few datagrams as fit `max_datagram_size`.
  #
  #   send_flight(conn, [server_hello, certificate, ...]) #=> {conn, [{:send, d1}, {:send, d2}]}
  defp send_flight(conn, messages) do
    size = conn.config.max_datagram_size
    fragments = Enum.flat_map(messages, &split(&1, size - @record_header - @handshake_header))

    {records, conn} =
      Enum.map_reduce(fragments, conn, fn fragment, conn ->
        {conn, bytes} = plain(conn, :handshake, Handshake.encode_fragment(fragment))
        {bytes, conn}
      end)

    {conn, for(datagram <- pack(records, size), do: {:send, datagram})}
  end

  # Cuts a whole message into fragments of at most `size` body bytes.
  #
  #   split(%Handshake{length: 5, fragment: <<1, 2, 3, 4, 5>>}, 2) #=> offsets 0, 2 and 4
  defp split(%Handshake{fragment: body} = message, size) when byte_size(body) <= size,
    do: [message]

  defp split(%Handshake{fragment: body} = message, size) do
    for offset <- 0..(byte_size(body) - 1)//size do
      %{
        message
        | fragment_offset: offset,
          fragment: binary_part(body, offset, min(size, byte_size(body) - offset))
      }
    end
  end

  # Packs records into datagrams of at most `size` bytes, in order.
  #
  #   pack([<<1::800>>, <<2::800>>, <<3::800>>], 250) #=> [[r1, r2], [r3]]
  defp pack(records, size) do
    records
    |> Enum.chunk_while(
      {[], 0},
      fn record, {current, used} ->
        cond do
          current == [] ->
            {:cont, {[record], byte_size(record)}}

          used + byte_size(record) <= size ->
            {:cont, {[record | current], used + byte_size(record)}}

          true ->
            {:cont, Enum.reverse(current), {[record], byte_size(record)}}
        end
      end,
      fn
        {[], 0} -> {:cont, {[], 0}}
        {current, _used} -> {:cont, Enum.reverse(current), {[], 0}}
      end
    )
  end

  # Fails the connection: a fatal alert, then `{:closed, {:alert, d}}`.
  #
  #   fail(conn, :handshake_failure) #=> {%{conn | state: :closed}, [{:send, alert}, {:closed, {:alert, :handshake_failure}}]}
  defp fail(conn, description) do
    {conn, bytes} = alert(conn, :fatal, description)
    {%{conn | state: :closed}, [{:send, bytes}, {:closed, {:alert, description}}]}
  end

  # An alert record: encrypted once we write epoch 1, plaintext before.
  #
  #   alert(conn, :warning, :close_notify) #=> {conn, <<21, ...>>}
  defp alert(%{write: nil} = conn, level, description),
    do: plain(conn, :alert, Alert.encode(level, description))

  defp alert(%{write: write} = conn, level, description) do
    case sealed(write, :alert, Alert.encode(level, description)) do
      {:ok, bytes} -> {conn, bytes}
      {:error, :sequence_exhausted} -> {conn, []}
    end
  end

  # A plaintext epoch 0 record with the next epoch 0 record number.
  #
  #   plain(%{conn | write_seq: 3}, :alert, <<2, 40>>) #=> {%{conn | write_seq: 4}, <<21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 3, ...>>}
  defp plain(conn, type, fragment) do
    {:ok, bytes} =
      Record.encode(%Record{
        type: type,
        version: :dtls1_2,
        epoch: 0,
        sequence: conn.write_seq,
        fragment: fragment
      })

    {%{conn | write_seq: conn.write_seq + 1}, bytes}
  end

  # An encrypted epoch 1 record. The record number comes from the shared
  # counter, so copies of the conn never reuse one.
  #
  #   sealed(write, :application_data, "hi") #=> {:ok, <<23, 254, 253, 0, 1, ...>>}
  defp sealed(%{protection: protection, counter: counter}, type, fragment) do
    sequence = :atomics.add_get(counter, 1, 1) - 1

    if sequence > Record.max_sequence() do
      {:error, :sequence_exhausted}
    else
      record = %Record{
        type: type,
        version: :dtls1_2,
        epoch: 1,
        sequence: sequence,
        fragment: fragment
      }

      {:ok, record} = Protection.seal(protection, record)
      Record.encode(record)
    end
  end

  # The time in seconds, for cookie windows.
  #
  #   now() #=> 1765432100
  defp now, do: System.os_time(:second)
end
