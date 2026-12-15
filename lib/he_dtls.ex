defmodule HeDTLS do
  @moduledoc """
  DTLS 1.2 servers in pure Elixir, with no sockets of its own: you pass it
  the datagrams a client sends, and it returns the datagrams to send back,
  the decrypted data and the timers to set. The code that owns the socket
  (Heliostat, or your own) decides where each datagram goes and keeps one
  connection per client.

  ## Using it

  Make a config once (see `HeDTLS.Config` for every option):

      config = HeDTLS.Config.new!(certfile: "cert.pem", keyfile: "key.pem")

  Then, for each datagram from a client at `peer`:

    1. `check_hello/3` first, without any state. A new client gets
       `{:reply, hello_verify_request}`: send it back and keep nothing.
       Only a ClientHello that returns the cookie gets `:new`, so a spoofed
       address never gets a connection.
    2. On `:new`, start a connection with `new_server/2` (unless the client
       has one already). On `:not_hello`, use the client's connection, or
       drop the datagram if it has none.
    3. `handle_datagram/2` returns the new connection and its actions.

  A whole server on `:gen_udp` takes about 150 lines: see
  `examples/echo_server.exs`.

      case HeDTLS.check_hello(datagram, peer, config) do
        {:reply, hello_verify_request} -> :gen_udp.send(socket, ip, port, hello_verify_request)
        :new -> HeDTLS.handle_datagram(conns[peer] || HeDTLS.new_server(config, peer), datagram)
        :not_hello -> if conn = conns[peer], do: HeDTLS.handle_datagram(conn, datagram)
        :drop -> :ok
      end

  After the handshake, `send/2` encrypts data for the client, `close/1`
  ends the connection with a close_notify, and `info/1` says what was
  negotiated.

  ## Scope

  DTLS 1.2 (RFC 6347), server role. ECDHE key exchange on x25519 or P-256;
  ECDSA (P-256) or RSA certificates; AES-128-GCM, AES-256-GCM and
  ChaCha20-Poly1305; extended master secret (RFC 7627); optional client
  certificates, checked against your CAs with `:public_key`. Only OTP's
  `:crypto` and `:public_key` are used: no native code.

  ## Actions

  `handle_datagram/2`, `handle_timeout/1` and `close/1` return the new conn
  and a list of actions, to carry out in order:

    * `{:send, iodata}` - one datagram to send to the client
    * `{:data, binary}` - one record of application data from the client
    * `:established` - the handshake finished
    * `{:timer, ms}`, `{:timer, :cancel}` - set or cancel the retransmit
      timer; call `handle_timeout/1` when it fires
    * `{:closed, reason}` - the connection is over, always last. `reason` is
      `:normal` (after `close/1`), `:peer_closed` (the client sent
      close_notify), `:peer_restarted` (the client started over from the
      same address and port, and proved it with a cookie: drop this
      connection and start a new one with the same datagram, RFC 6347
      section 4.2.8), `{:alert, description}` (we failed it, and sent the
      alert just before) or `{:peer_alert, description}` (the client did)
  """

  @type action() ::
          {:send, iodata()}
          | {:data, binary()}
          | :established
          | {:timer, pos_integer() | :cancel}
          | {:closed,
             :normal
             | :peer_closed
             | :peer_restarted
             | {:alert, atom()}
             | {:peer_alert, atom() | 0..255}}

  @doc """
  Decides what to do with a datagram from a client that may not have a
  connection yet, without keeping any state. Meant for the code that reads
  the socket, before it looks up or starts a connection (Heliostat's
  `route/3`):

    * `:new` - a ClientHello with a valid cookie: give it to the connection
      for `peer`, starting one if there is none
    * `{:reply, datagram}` - a ClientHello without a valid cookie: send this
      HelloVerifyRequest back and keep nothing
    * `:not_hello` - any other packet, a later piece of a fragmented
      ClientHello included: give it to the existing connection for `peer`,
      or drop it if there is none
    * `:drop` - broken, truncated, or not DTLS 1.2

  `now` is the time in seconds, for the cookie's 60-second windows.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> config = HeDTLS.Config.new!(cert: cert, key: key)
      iex> HeDTLS.check_hello(<<23, 254, 253, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0>>, {{127, 0, 0, 1}, 4000}, config)
      :not_hello

  """
  @spec check_hello(binary(), term(), HeDTLS.Config.t(), integer()) ::
          :new | {:reply, iodata()} | :not_hello | :drop
  def check_hello(
        datagram,
        peer,
        %HeDTLS.Config{cookie_secret: secret},
        now \\ System.os_time(:second)
      ) do
    HeDTLS.Cookie.check(
      datagram,
      &HeDTLS.Cookie.valid?(secret, peer, &1, &2, now),
      &HeDTLS.Cookie.make(secret, peer, &1, now)
    )
  end

  @doc """
  A new server connection for the client at `peer`, waiting for its
  ClientHello. Start one when `check_hello/3` returns `:new`, and give it
  that datagram.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> conn = HeDTLS.new_server(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000})
      iex> HeDTLS.info(conn).state
      :wait_client_hello

  """
  @spec new_server(HeDTLS.Config.t(), term()) :: HeDTLS.Connection.t()
  def new_server(config, peer), do: HeDTLS.Connection.new(config, peer)

  @doc """
  Handles one datagram from the client. Never raises and never returns an
  error: bad records are dropped, and a broken handshake ends with a fatal
  alert and `{:closed, {:alert, description}}`.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> conn = HeDTLS.new_server(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000})
      iex> {_conn, actions} = HeDTLS.handle_datagram(conn, "not DTLS")
      iex> actions
      []

  """
  @spec handle_datagram(HeDTLS.Connection.t(), binary()) :: {HeDTLS.Connection.t(), [action()]}
  def handle_datagram(conn, datagram), do: HeDTLS.Connection.handle_datagram(conn, datagram)

  @doc """
  Handles the retransmit timer firing: call it when the time of the last
  `{:timer, ms}` action has passed. While the handshake waits for the
  client, this sends our flight again and sets a longer timer (doubling up
  to the `:retransmit` maximum). At other times it does nothing. HeDTLS
  never gives up by itself: end a handshake that takes too long by
  dropping the conn.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> conn = HeDTLS.new_server(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000})
      iex> HeDTLS.handle_timeout(conn) == {conn, []}
      true

  """
  @spec handle_timeout(HeDTLS.Connection.t()) :: {HeDTLS.Connection.t(), [action()]}
  def handle_timeout(conn), do: HeDTLS.Connection.handle_timeout(conn)

  @doc """
  Encrypts `data` as one record in one datagram, at most 16384 bytes.
  Returns the datagrams to send; the conn doesn't change, because the
  record counter is shared (see the plan's `:atomics` decision).

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> conn = HeDTLS.new_server(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000})
      iex> HeDTLS.send(conn, "too early")
      {:error, :not_established}

  """
  @spec send(HeDTLS.Connection.t(), iodata()) ::
          {:ok, [iodata()]}
          | {:error, :not_established | :closed | :too_large | :sequence_exhausted}
  def send(conn, data), do: HeDTLS.Connection.send(conn, data)

  @doc """
  Closes the connection with a close_notify, ending with
  `{:closed, :normal}`. Closing twice does nothing.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> conn = HeDTLS.new_server(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000})
      iex> {_conn, actions} = HeDTLS.close(conn)
      iex> List.last(actions)
      {:closed, :normal}

  """
  @spec close(HeDTLS.Connection.t()) :: {HeDTLS.Connection.t(), [action()]}
  def close(conn), do: HeDTLS.Connection.close(conn)

  @doc """
  What the handshake negotiated: the version, the cipher suite's name, the
  curve, the client certificate (DER, or `nil` when none was asked for or
  sent) and the state.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> conn = HeDTLS.new_server(HeDTLS.Config.new!(cert: cert, key: key), {{127, 0, 0, 1}, 4000})
      iex> HeDTLS.info(conn).cipher_suite
      nil

  """
  @spec info(HeDTLS.Connection.t()) :: map()
  def info(conn), do: HeDTLS.Connection.info(conn)
end
