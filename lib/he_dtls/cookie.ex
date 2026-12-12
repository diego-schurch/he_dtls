defmodule HeDTLS.Cookie do
  @moduledoc """
  The stateless cookie exchange (RFC 6347, section 4.2.1).

  Before a server keeps any state for a client, it answers its first
  ClientHello with a HelloVerifyRequest holding a cookie. A client at a real
  address sends the ClientHello again with that cookie; a spoofed source
  never sees it. This keeps forged packets from making the server work or
  amplify traffic.

  The cookie is an HMAC-SHA256 over the client's address, port and
  ClientHello random. The HMAC key changes every 60 seconds and is derived
  from one secret, so nothing has to be stored or rotated; cookies from the
  current and the previous window are accepted.
  """

  alias HeDTLS.{Handshake, Record}

  @window 60

  @doc """
  Makes the cookie for a client at `now` (seconds).

  ## Examples

      iex> cookie = HeDTLS.Cookie.make(:binary.copy(<<1>>, 32), {{127, 0, 0, 1}, 5000}, <<0::256>>, 120)
      iex> byte_size(cookie)
      32

  """
  @spec make(binary(), term(), binary(), integer()) :: <<_::256>>
  def make(secret, peer, client_random, now),
    do: make_for_window(secret, peer, client_random, window(now))

  @doc """
  Checks a cookie against the current and the previous window, in constant
  time.

  ## Examples

      iex> secret = :binary.copy(<<1>>, 32)
      iex> peer = {{127, 0, 0, 1}, 5000}
      iex> cookie = HeDTLS.Cookie.make(secret, peer, <<0::256>>, 120)
      iex> HeDTLS.Cookie.valid?(secret, peer, <<0::256>>, cookie, 150)
      true
      iex> HeDTLS.Cookie.valid?(secret, peer, <<0::256>>, cookie, 240)
      false

  """
  @spec valid?(binary(), term(), binary(), binary(), integer()) :: boolean()
  def valid?(secret, peer, client_random, cookie, now) when byte_size(cookie) == 32 do
    current = window(now)

    # Both are computed and compared every time, so the time taken doesn't
    # reveal which window matched
    matches =
      for window <- [current, current - 1] do
        :crypto.hash_equals(make_for_window(secret, peer, client_random, window), cookie)
      end

    Enum.any?(matches)
  end

  def valid?(_secret, _peer, _client_random, _cookie, _now), do: false

  @doc """
  Looks at a datagram before any state exists and decides what to do with it:

    * `:new` - an epoch 0 ClientHello whose cookie `valid?` accepts
    * `{:reply, datagram}` - a ClientHello without a valid cookie: send this
      HelloVerifyRequest back, with a cookie from `make`
    * `:not_hello` - anything else; only an existing connection can use it
    * `:drop` - something that starts like a ClientHello but is truncated or
      broken

  A later piece of a fragmented ClientHello is `:not_hello`: it belongs to
  the connection made from the first piece, if there is one.

  `valid?` gets the ClientHello random and the cookie; `make` gets the
  random. `HeDTLS.check_hello/4` passes the HMAC versions; tests can pass
  others. Only the start of the ClientHello is read, up to the cookie, so a
  first fragment is enough.

  ## Examples

      iex> HeDTLS.Cookie.check(<<23, 254, 253, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0>>, fn _, _ -> true end, fn _ -> "" end)
      :not_hello

  """
  @spec check(binary(), (binary(), binary() -> boolean()), (binary() -> binary())) ::
          :new | {:reply, iodata()} | :not_hello | :drop
  def check(datagram, valid?, make) when is_binary(datagram) do
    if client_hello?(datagram), do: check_hello(datagram, valid?, make), else: :not_hello
  end

  # Reads and answers what looks like a ClientHello.
  #
  #   check_hello(client_hello, valid?, make) #=> :new | {:reply, hvr} | :drop
  defp check_hello(datagram, valid?, make) do
    with {:ok, [record | _]} <- first_record(datagram),
         {:ok, %Record{epoch: 0, type: :handshake} = record} <- Record.decode(record),
         {:ok, [%Handshake{type: :client_hello} = fragment | _]} <-
           Handshake.decode_fragments(record.fragment),
         :first <- first_piece(fragment),
         {:ok, random, cookie} <- random_and_cookie(fragment.fragment) do
      if valid?.(random, cookie) do
        :new
      else
        {:reply, hello_verify_request(record.sequence, fragment.message_seq, make.(random))}
      end
    else
      :later -> :not_hello
      _ -> :drop
    end
  end

  # Whether a datagram starts like a ClientHello: an epoch 0 handshake record
  # whose first message is type 1, or one too short to tell (OpenSSL drops
  # those as broken ClientHellos).
  #
  #   client_hello?(<<22, 254, 253, 0, 0, _seq::48, _len::16, 1, ...>>) #=> true
  #   client_hello?(<<22, 254, 255, 0, 0, 0, 0, 0>>)                   #=> true
  #   client_hello?(<<22, 254, 253, 0, 1, ...>>)                        #=> false (epoch 1)
  #   client_hello?(<<23, ...>>)                                        #=> false
  defp client_hello?(<<22, _version::16, 0::16, _sequence::48, _length::16, type, _::binary>>),
    do: type == 1

  defp client_hello?(<<22, _version::16, 0::16, _::binary>>), do: true
  defp client_hello?(_datagram), do: false

  # Whether a ClientHello piece is the first one. A later piece only
  # matters to a connection made from the first, so it isn't a new hello.
  #
  #   first_piece(%Handshake{fragment_offset: 0})   #=> :first
  #   first_piece(%Handshake{fragment_offset: 203}) #=> :later
  defp first_piece(%Handshake{fragment_offset: 0}), do: :first
  defp first_piece(%Handshake{}), do: :later

  # The first complete record, if there is one.
  #
  #   first_record(<<22, ...complete...>>) #=> {:ok, [record | rest]}
  #   first_record(<<22, 254>>)            #=> :error
  defp first_record(datagram) do
    case Record.split(datagram) do
      {:ok, [_ | _] = records} -> {:ok, records}
      {:error, _reason, [_ | _] = records} -> {:ok, records}
      _ -> :error
    end
  end

  # Reads the ClientHello random and cookie from the start of its body:
  # version (2), random (32), session ID, cookie. The rest may be missing.
  #
  #   random_and_cookie(<<254, 253, random::32-bytes, 0, 0, ...>>) #=> {:ok, random, ""}
  #   random_and_cookie(<<254, 253>>)                              #=> :error
  defp random_and_cookie(
         <<_version::16, random::binary-size(32), id_length, _id::binary-size(id_length),
           cookie_length, cookie::binary-size(cookie_length), _rest::binary>>
       )
       when id_length <= 32,
       do: {:ok, random, cookie}

  defp random_and_cookie(_body), do: :error

  @doc """
  The HelloVerifyRequest datagram for a ClientHello: DTLS 1.0 as the
  version (RFC 6347, 4.2.1), and the ClientHello's record sequence number
  and message_seq, so the server keeps no counters of its own.

  ## Examples

      iex> HeDTLS.Cookie.hello_verify_request(7, 0, <<1, 2>>) |> IO.iodata_to_binary()
      <<22, 254, 255, 0, 0, 0, 0, 0, 0, 0, 7, 0, 17, 3, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 5, 254, 255, 2, 1, 2>>

  """
  @spec hello_verify_request(non_neg_integer(), non_neg_integer(), binary()) :: binary()
  def hello_verify_request(record_sequence, message_seq, cookie) do
    body = <<0xFEFF::16, byte_size(cookie), cookie::binary>>

    handshake =
      Handshake.encode_fragment(%Handshake{
        type: :hello_verify_request,
        length: byte_size(body),
        message_seq: message_seq,
        fragment_offset: 0,
        fragment: body
      })

    {:ok, bytes} =
      Record.encode(%Record{
        type: :handshake,
        version: :dtls1_0,
        epoch: 0,
        sequence: record_sequence,
        fragment: handshake
      })

    bytes
  end

  # The cookie for one window: HMAC(window key, peer || random), where the
  # window key is HMAC(secret, label || window).
  #
  #   make_for_window(secret, peer, random, 2) #=> <<32 bytes>>
  defp make_for_window(secret, peer, client_random, window) do
    key = :crypto.mac(:hmac, :sha256, secret, ["HeDTLS cookie", <<window::signed-64>>])

    :crypto.mac(:hmac, :sha256, key, [
      :erlang.term_to_binary(peer, [:deterministic]),
      client_random
    ])
  end

  # The 60-second window a time falls in.
  #
  #   window(119) #=> 1
  #   window(120) #=> 2
  defp window(now), do: Integer.floor_div(now, @window)
end
