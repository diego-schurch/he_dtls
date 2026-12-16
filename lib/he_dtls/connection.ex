defmodule HeDTLS.Connection do
  @moduledoc """
  One server connection: the record layer around `HeDTLS.Handshake.Server`.

  It splits datagrams into records, decrypts epoch 1, passes handshake
  messages to the handshake in order, and turns what comes back into
  actions (see `HeDTLS`). Use it through the functions in `HeDTLS`.

  States, in order: `:wait_client_hello`, `:wait_client_certificate` (only
  when client certificates are asked for), `:wait_client_key_exchange`,
  `:wait_certificate_verify` (only after a non-empty client certificate),
  `:wait_finished`, `:established`, and `:closed` from any of them. The
  states follow the client's handshake messages; its ChangeCipherSpec is a
  record of its own, and switches on epoch 1 once both it and the
  ClientKeyExchange have come, in whichever order.

  Bad records are dropped without a word (RFC 6347, section 4.1.2.7): ones
  that fail to decrypt, come from an epoch we can't read, or don't decode.
  A well-formed message that breaks the handshake fails the connection
  with a fatal alert.

  Records already seen are dropped too: each epoch has a replay window,
  checked before decrypting and marked after.

  Handshake fragments go through `HeDTLS.Handshake.Reassembly`, which hands
  out whole messages in message_seq order, so the handshake only ever sees
  the next message.

  Retransmission follows RFC 6347, section 4.2.4. After our first flight a
  timer runs (`{:timer, ms}`), and each `handle_timeout/1` sends the flight
  again and doubles it, up to the configured maximum. Part of the client's
  flight doesn't stop it; the whole flight does (`{:timer, :cancel}`). Our
  last flight has no timer: it is sent again when the client sends the last
  message of its previous flight again, which means ours was lost.

  Records can come in any order. Epoch 1 records that come before the
  client's ChangeCipherSpec (a few of them) are kept and read once the keys
  change, and a ChangeCipherSpec that comes before the ClientKeyExchange
  takes effect right after it.

  With `verify: :optional` or `:required`, our first flight asks for a
  client certificate. The client's chain is checked by
  `HeDTLS.Crypto.Chain` when its Certificate comes, and its
  CertificateVerify against the handshake so far; either failing ends the
  handshake with an alert.
  """

  alias HeDTLS.{Alert, ChangeCipherSpec, Cookie, Handshake, Record, ReplayWindow}
  alias HeDTLS.Handshake.{Messages, Reassembly, Server}
  alias HeDTLS.Record.Protection

  # A record header is 13 bytes and a handshake header 12
  @record_header 13
  @handshake_header 12
  @max_plaintext 16_384

  # The states between our first flight and the client's Finished
  @handshaking [
    :wait_client_certificate,
    :wait_client_key_exchange,
    :wait_certificate_verify,
    :wait_finished
  ]

  # Epoch 1 records kept while their keys don't exist yet
  @max_early 8

  @enforce_keys [:config, :peer]
  defstruct @enforce_keys ++
              [
                state: :wait_client_hello,
                handshake: nil,
                write_seq: 0,
                read_epoch: 0,
                read: nil,
                pending: nil,
                write: nil,
                incoming: Reassembly.new(),
                flight: [],
                timeout: nil,
                resend_on: nil,
                early: [],
                early_change_cipher_spec: false,
                windows: %{0 => ReplayWindow.new(), 1 => ReplayWindow.new()}
              ]

  @type state() ::
          :wait_client_hello
          | :wait_client_certificate
          | :wait_client_key_exchange
          | :wait_certificate_verify
          | :wait_finished
          | :established
          | :closed

  @typedoc """
  * `handshake` - the handshake state, kept after it ends for `info/1`
  * `write_seq` - the next record number in epoch 0
  * `read` - the client's epoch 1 protection, once its ChangeCipherSpec came
  * `pending` - both epoch 1 protections, between ClientKeyExchange and use
  * `write` - our epoch 1 protection and its shared record counter
  * `windows` - the replay window of each epoch we read
  * `incoming` - client handshake messages being put back together
  * `flight` - our last flight, kept to send again: whole messages in epoch
    0 (`{:plain, message}`), `:change_cipher_spec`, and encrypted ones
    (`{:sealed, message}`)
  * `timeout` - the retransmit timer's current interval, nil when no timer
    runs
  * `resend_on` - the message_seq of the last message of the client's
    previous flight: seeing its start again means our flight was lost
  * `early` - epoch 1 records that came before the client's
    ChangeCipherSpec, newest first, read once the keys are switched on
  * `early_change_cipher_spec` - the client's ChangeCipherSpec came before
    its ClientKeyExchange; it takes effect once the keys exist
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
          write: %{protection: Protection.t(), counter: :atomics.atomics_ref()} | nil,
          windows: %{0 => ReplayWindow.t(), 1 => ReplayWindow.t()},
          incoming: Reassembly.t(),
          flight: [{:plain | :sealed, Handshake.t()} | :change_cipher_spec],
          timeout: pos_integer() | nil,
          resend_on: non_neg_integer() | nil,
          early: [Record.t()],
          early_change_cipher_spec: boolean()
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
    if restarted?(conn, datagram) do
      closed(conn, :peer_restarted)
    else
      handle_records(conn, datagram)
    end
  end

  # Whether the client started over from the same address and port
  # (RFC 6347, section 4.2.8): the datagram starts with a ClientHello whose
  # random isn't the one this connection began with, and whose cookie is
  # valid for this address, so the client is really there. The cookie is
  # checked here too, since a caller's check_hello/3 may not have seen this
  # datagram (it reads only the first record, and passes on later pieces).
  #
  #   restarted?(established, retransmitted_hello) #=> false
  #   restarted?(established, new_client_hello)    #=> true
  defp restarted?(%__MODULE__{handshake: %Server{client_random: random}} = conn, datagram) do
    secret = conn.config.cookie_secret
    now = System.os_time(:second)

    valid? = fn new_random, cookie ->
      new_random != random and Cookie.valid?(secret, conn.peer, new_random, cookie, now)
    end

    Cookie.check(datagram, valid?, fn _random -> "" end) == :new
  end

  defp restarted?(%__MODULE__{}, _datagram), do: false

  # Splits a datagram into records and handles each one, until the
  # connection closes.
  #
  #   handle_records(conn, datagram) #=> {conn, [{:send, flight}, {:timer, 1000}]}
  defp handle_records(conn, datagram) do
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
  Handles the retransmit timer firing: sends our flight again and doubles
  the timer, while waiting for the client's flight. Does nothing at other
  times. See `HeDTLS.handle_timeout/1`.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> conn = HeDTLS.Connection.new(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000})
      iex> HeDTLS.Connection.handle_timeout(conn)
      {conn, []}

  """
  @spec handle_timeout(t()) :: {t(), [HeDTLS.action()]}
  def handle_timeout(%__MODULE__{state: state, timeout: timeout} = conn)
      when state in @handshaking and
             is_integer(timeout) do
    {conn, sends} = transmit(conn)
    next = min(timeout * 2, conn.config.retransmit[:max])
    {%{conn | timeout: next}, sends ++ [{:timer, next}]}
  end

  def handle_timeout(%__MODULE__{} = conn), do: {conn, []}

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
    {conn, send} = alert(conn, :warning, :close_notify)
    {conn, actions} = closed(conn, :normal)
    {conn, send ++ actions}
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
      client_certificate: handshake && handshake.client_certificate,
      state: state
    }
  end

  # Adds one record's actions (newest first) to the ones so far.
  #
  #   collect({conn, [:a, :b]}, [:x]) #=> {conn, [:b, :a, :x]}
  defp collect({conn, new}, actions), do: {conn, Enum.reverse(new, actions)}

  # Handles one record: decode, check the replay window, decrypt, mark it
  # seen, then by type. Anything that doesn't decode or decrypt, or was
  # seen already, is dropped.
  #
  #   record(conn, <<23, 254, 253, 0, 1, ...>>) #=> {conn, [{:data, "hi"}]}
  defp record(conn, bytes) do
    case Record.decode(bytes) do
      {:ok, record} -> readable(conn, record)
      {:error, _reason} -> {conn, []}
    end
  end

  # Handles a decoded record. An epoch 1 record that comes while the
  # handshake waits for the client's keys is kept for later, if there is
  # room.
  #
  #   readable(%{read_epoch: 0, state: :wait_finished} = conn, %Record{epoch: 1}) #=> {%{conn | early: [record]}, []}
  defp readable(%{read_epoch: 0, state: state} = conn, %Record{epoch: 1} = record)
       when state in @handshaking do
    if length(conn.early) < @max_early,
      do: {%{conn | early: [record | conn.early]}, []},
      else: {conn, []}
  end

  # After the handshake nothing in epoch 0 counts: the client's flight is
  # done, and its alerts and data come encrypted. Dropped before the replay
  # window, so they change nothing.
  defp readable(%{state: :established} = conn, %Record{epoch: 0}), do: {conn, []}

  defp readable(conn, record) do
    with {:ok, window} <- Map.fetch(conn.windows, record.epoch),
         :ok <- ReplayWindow.check(window, record.sequence),
         {:ok, record} <- unprotect(conn, record) do
      {window, _newest?} = ReplayWindow.accept(window, record.sequence)
      content(%{conn | windows: %{conn.windows | record.epoch => window}}, record)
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
    incoming = start_at_client_hello(conn, record)

    case Reassembly.push(incoming, record.epoch, record.fragment) do
      {:ok, incoming, resend} ->
        {conn, resent} = resend(%{conn | incoming: incoming}, record, resend)
        {conn, actions} = drain(conn, record, Enum.reverse(resent))
        {conn, Enum.reverse(actions)}

      {:error, _reason} ->
        {conn, []}
    end
  end

  defp content(conn, %Record{type: :change_cipher_spec, epoch: 0, fragment: fragment}) do
    # Before the ClientKeyExchange the keys don't exist yet: remember it
    case {ChangeCipherSpec.decode(fragment), conn.state, conn.read_epoch, conn.pending} do
      {:ok, state, 0, {_read, _write}} when state in @handshaking ->
        switch_read_epoch(conn)

      {:ok, state, 0, nil} when state in @handshaking ->
        {%{conn | early_change_cipher_spec: true}, []}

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
        # RFC 5246, 7.2.1: answer with a close_notify of our own
        {conn, send} = alert(conn, :warning, :close_notify)
        {conn, actions} = closed(conn, :peer_closed)
        {conn, send ++ actions}

      {:ok, {:fatal, description}} ->
        closed(conn, {:peer_alert, description})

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

  # The first message a connection takes is the ClientHello, whatever its
  # message_seq (1 after the cookie exchange): reassembly starts there.
  #
  #   start_at_client_hello(%{state: :wait_client_hello} = conn, record) #=> %Reassembly{next: 1}
  defp start_at_client_hello(%{state: :wait_client_hello, incoming: incoming}, record) do
    case Handshake.decode_fragments(record.fragment) do
      {:ok, [%Handshake{type: :client_hello, message_seq: seq} | _]} ->
        Reassembly.advance_to(incoming, seq)

      _ ->
        incoming
    end
  end

  defp start_at_client_hello(conn, _record), do: conn.incoming

  # Gives the handshake every whole message that is ready, in order, until
  # none is left or the connection closes. Actions newest first.
  #
  #   drain(conn, record, []) #=> {conn, [{:send, flight}]}
  defp drain(%{state: :closed} = conn, _record, actions), do: {conn, actions}

  defp drain(conn, record, actions) do
    case Reassembly.pop(conn.incoming) do
      {:ok, incoming, message, epoch} ->
        {conn, new} = step(%{conn | incoming: incoming}, %{record | epoch: epoch}, message)
        drain(conn, record, Enum.reverse(new, actions))

      :none ->
        {conn, actions}
    end
  end

  # The handshake by state, one whole message at a time. `record` is the
  # record that completed it, with the epoch the message came in.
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
          timeout = conn.config.retransmit[:initial]

          conn = %{
            conn
            | handshake: handshake,
              state: first_wait(handshake),
              write_seq: record.sequence,
              flight: Enum.map(flight, &{:plain, &1}),
              timeout: timeout,
              resend_on: fragment.message_seq
          }

          {conn, sends} = transmit(conn)
          {conn, sends ++ [{:timer, timeout}]}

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
       when state in @handshaking,
       do: expected_message(conn, record, fragment)

  defp step(%{state: :established} = conn, %Record{epoch: 1}, %Handshake{type: :client_hello}) do
    alert(conn, :warning, :no_renegotiation)
  end

  defp step(conn, _record, _fragment), do: {conn, []}

  # The next message: it must be the one the state waits for, in the right
  # epoch.
  #
  #   expected_message(%{state: :wait_client_key_exchange} = conn, record, cke) #=> {conn, []}
  defp expected_message(
         %{state: :wait_client_certificate} = conn,
         %Record{epoch: 0},
         %Handshake{type: :certificate} = fragment
       ) do
    case Server.client_certificate(conn.handshake, fragment.fragment) do
      {:ok, handshake} -> {%{conn | handshake: handshake, state: :wait_client_key_exchange}, []}
      {:error, alert} -> fail(conn, alert)
    end
  end

  defp expected_message(
         %{state: :wait_client_key_exchange} = conn,
         %Record{epoch: 0},
         %Handshake{type: :client_key_exchange} = fragment
       ) do
    case Server.client_key_exchange(conn.handshake, fragment.fragment) do
      {:ok, handshake, keys} ->
        next = if handshake.client_certificate, do: :wait_certificate_verify, else: :wait_finished
        conn = %{conn | handshake: handshake, pending: keys, state: next}

        if conn.early_change_cipher_spec,
          do: switch_read_epoch(%{conn | early_change_cipher_spec: false}),
          else: {conn, []}

      {:error, alert} ->
        fail(conn, alert)
    end
  end

  defp expected_message(
         %{state: :wait_certificate_verify} = conn,
         %Record{epoch: 0},
         %Handshake{type: :certificate_verify} = fragment
       ) do
    case Server.certificate_verify(conn.handshake, fragment.fragment) do
      {:ok, handshake} -> {%{conn | handshake: handshake, state: :wait_finished}, []}
      {:error, alert} -> fail(conn, alert)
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

  # The state after our first flight: the client's Certificate first, when
  # we asked for one.
  #
  #   first_wait(%Server{client_auth: nil}) #=> :wait_client_key_exchange
  defp first_wait(%Server{client_auth: nil}), do: :wait_client_key_exchange
  defp first_wait(%Server{}), do: :wait_client_certificate

  # The client's ChangeCipherSpec took effect: read epoch 1 from now on,
  # starting with the epoch 1 records kept so far, in the order they came.
  #
  #   switch_read_epoch(conn) #=> {%{conn | read_epoch: 1}, actions}
  defp switch_read_epoch(conn) do
    {read, _write} = conn.pending
    early = Enum.reverse(conn.early)
    conn = %{conn | read_epoch: 1, read: read, early: []}

    {conn, actions} =
      Enum.reduce(early, {conn, []}, fn
        _record, {%{state: :closed}, _actions} = done -> done
        record, {conn, actions} -> collect(readable(conn, record), actions)
      end)

    {conn, Enum.reverse(actions)}
  end

  # Sends ChangeCipherSpec and our Finished in one datagram, and starts
  # epoch 1 for writing. Pieces kept for the handshake are dropped
  # (CVE-2016-2179).
  #
  #   established(conn, finished) #=> {%{conn | state: :established}, [{:send, datagram}, :established]}
  defp established(conn, finished) do
    {_read, protection} = conn.pending
    write = %{protection: protection, counter: :atomics.new(1, signed: false)}

    conn = %{
      conn
      | state: :established,
        write: write,
        pending: nil,
        incoming: Reassembly.clear(conn.incoming),
        flight: [:change_cipher_spec, {:sealed, finished}],
        timeout: nil,
        resend_on: conn.handshake.receive_seq - 1
    }

    {conn, sends} = transmit(conn)
    {conn, sends ++ [{:timer, :cancel}, :established]}
  end

  # Sends our last flight again when the record held the start of the last
  # message of the client's previous flight: the client didn't get ours.
  # After the handshake that message is the client's Finished, which must
  # come encrypted, so a forged plaintext record can't make us resend.
  #
  #   resend(conn, record, :retransmit_start) #=> {conn, [{:send, flight}]}
  defp resend(%{resend_on: seq, flight: [_ | _]} = conn, record, :retransmit_start)
       when is_integer(seq) do
    starts_last? =
      case Handshake.decode_fragments(record.fragment) do
        {:ok, fragments} ->
          Enum.any?(fragments, &(&1.message_seq == seq and &1.fragment_offset == 0))

        {:error, _} ->
          false
      end

    if starts_last? and (conn.state != :established or record.epoch == 1),
      do: transmit(conn),
      else: {conn, []}
  end

  defp resend(conn, _record, _resend), do: {conn, []}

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

  # Sends `conn.flight` (again): each message cut into fragments that fit
  # a datagram, one fragment per record, every record with a new record
  # number, and records packed into as few datagrams as fit
  # `max_datagram_size`.
  #
  #   transmit(conn) #=> {conn, [{:send, d1}, {:send, d2}]}
  defp transmit(conn) do
    size = conn.config.max_datagram_size
    {records, conn} = Enum.flat_map_reduce(conn.flight, conn, &records(&2, &1, size))
    {conn, for(datagram <- pack(records, size), do: {:send, datagram})}
  end

  # The records for one item of a flight.
  #
  #   records(conn, {:plain, server_hello}, 1200) #=> {[<<22, ...>>], conn}
  #   records(conn, :change_cipher_spec, 1200)   #=> {[<<20, ...>>], conn}
  defp records(conn, {:plain, message}, size) do
    message
    |> split(size - @record_header - @handshake_header)
    |> Enum.map_reduce(conn, fn fragment, conn ->
      {conn, bytes} = plain(conn, :handshake, Handshake.encode_fragment(fragment))
      {bytes, conn}
    end)
  end

  defp records(conn, :change_cipher_spec, _size) do
    {conn, bytes} = plain(conn, :change_cipher_spec, ChangeCipherSpec.encode())
    {[bytes], conn}
  end

  defp records(%{write: write} = conn, {:sealed, message}, size) do
    room = size - @record_header - Protection.overhead(write.protection) - @handshake_header

    records =
      for fragment <- split(message, room) do
        {:ok, bytes} = sealed(write, :handshake, Handshake.encode_fragment(fragment))
        bytes
      end

    {records, conn}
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
    {conn, send} = alert(conn, :fatal, description)
    {conn, actions} = closed(conn, {:alert, description})
    {conn, send ++ actions}
  end

  # Ends the connection: cancels the timer if one runs, then
  # `{:closed, reason}`.
  #
  #   closed(%{conn | timeout: 1000}, :peer_closed) #=> {conn, [{:timer, :cancel}, {:closed, :peer_closed}]}
  defp closed(conn, reason) do
    {conn, cancel} = stop_timer(conn)
    {%{conn | state: :closed}, cancel ++ [{:closed, reason}]}
  end

  # Stops the retransmit timer, if one runs.
  #
  #   stop_timer(%{conn | timeout: 1000}) #=> {%{conn | timeout: nil}, [{:timer, :cancel}]}
  #   stop_timer(%{conn | timeout: nil})  #=> {conn, []}
  defp stop_timer(%{timeout: nil} = conn), do: {conn, []}
  defp stop_timer(conn), do: {%{conn | timeout: nil}, [{:timer, :cancel}]}

  # The action that sends an alert: encrypted once we write epoch 1,
  # plaintext before. None once epoch 1 has no record numbers left.
  #
  #   alert(conn, :warning, :close_notify) #=> {conn, [{:send, <<21, ...>>}]}
  defp alert(%{write: nil} = conn, level, description) do
    {conn, bytes} = plain(conn, :alert, Alert.encode(level, description))
    {conn, [{:send, bytes}]}
  end

  defp alert(%{write: write} = conn, level, description) do
    case sealed(write, :alert, Alert.encode(level, description)) do
      {:ok, bytes} -> {conn, [{:send, bytes}]}
      # No record numbers left: nothing can be sent, not even an empty datagram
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
