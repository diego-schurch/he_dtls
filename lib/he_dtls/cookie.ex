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

  A ClientHello may come in pieces (fragments), each in its own record.
  Every piece in the datagram is read, in any order, and only the start of
  the ClientHello is put back together, up to the cookie: a first piece
  that holds it is enough, and nothing is kept between datagrams. Pieces
  are only joined when they belong to the same message (same message_seq
  and length). A ClientHello with message_seq above 2 is ignored, as
  OpenSSL's `DTLSv1_listen` does: a client's first ClientHello has 0, the
  one with the cookie 1.

  `valid?` gets the ClientHello random and the cookie; `make` gets the
  random. `HeDTLS.check_hello/4` passes the HMAC versions; tests can pass
  others.

  ## Examples

      iex> HeDTLS.Cookie.check(<<23, 254, 253, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0>>, fn _, _ -> true end, fn _ -> "" end)
      :not_hello

  """
  @spec check(binary(), (binary(), binary() -> boolean()), (binary() -> binary())) ::
          :new | {:reply, iodata()} | :not_hello | :drop
  def check(datagram, valid?, make) when is_binary(datagram) do
    if client_hello?(datagram), do: check_hello(datagram, valid?, make), else: :not_hello
  end

  # The most of a ClientHello the cookie check reads: version (2), random
  # (32), session ID (1 + 32), cookie (1 + 255).
  @hello_start 323

  # Reads and answers what looks like a ClientHello.
  #
  #   check_hello(client_hello, valid?, make) #=> :new | {:reply, hvr} | :drop
  defp check_hello(datagram, valid?, make) do
    with {:ok, records} <- records(datagram),
         [_ | _] = pieces <- hello_pieces(records),
         {:ok, {record_seq, first}, start} <- hello_start(pieces),
         {:ok, random, cookie} <- random_and_cookie(start) do
      if valid?.(random, cookie) do
        :new
      else
        {:reply, hello_verify_request(record_seq, first.message_seq, make.(random))}
      end
    else
      :later -> :not_hello
      _ -> :drop
    end
  end

  # The ClientHello pieces in a datagram's records, in order, each with its
  # record's sequence number: epoch 0 handshake records only, message_seq
  # 0 to 2 only. Records that don't decode are skipped.
  #
  #   hello_pieces([record]) #=> [{0, %Handshake{type: :client_hello, ...}}]
  #   hello_pieces([record_with_message_seq_7]) #=> []
  defp hello_pieces(records) do
    for record <- records,
        {:ok, %Record{epoch: 0, type: :handshake} = record} <- [Record.decode(record)],
        {:ok, fragments} <- [Handshake.decode_fragments(record.fragment)],
        %Handshake{type: :client_hello, message_seq: seq} = piece when seq <= 2 <- fragments,
        do: {record.sequence, piece}
  end

  # Puts the start of the ClientHello back together from its pieces, up to
  # @hello_start bytes: the message of the first piece (its message_seq
  # and length), from offset 0 for as long as the pieces join up. Returns
  # the piece at offset 0 with its record's sequence, and the bytes, or
  # :later when no piece starts at 0.
  #
  #   hello_start([{0, %Handshake{fragment_offset: 0, fragment: "ab"}},
  #                {1, %Handshake{fragment_offset: 2, fragment: "cd"}}])
  #   #=> {:ok, {0, %Handshake{fragment_offset: 0, ...}}, "abcd"}
  #   hello_start([{1, %Handshake{fragment_offset: 2}}]) #=> :later
  defp hello_start([{_seq, %Handshake{message_seq: seq, length: length}} | _] = pieces) do
    same = for {_, %{message_seq: ^seq, length: ^length}} = piece <- pieces, do: piece

    case Enum.find(same, fn {_, piece} -> piece.fragment_offset == 0 end) do
      nil ->
        :later

      first ->
        same
        |> Enum.map(fn {_, piece} -> piece end)
        |> Enum.sort_by(& &1.fragment_offset)
        |> Enum.reduce_while("", &join/2)
        |> then(&{:ok, first, &1})
    end
  end

  # Adds a piece to the bytes so far if it starts within them, keeping only
  # the new bytes; stops at a gap or at @hello_start bytes.
  #
  #   join(%Handshake{fragment_offset: 2, fragment: "cde"}, "abcd") #=> {:cont, "abcde"}
  #   join(%Handshake{fragment_offset: 9, fragment: "x"}, "abcd")   #=> {:halt, "abcd"}
  defp join(%Handshake{fragment_offset: offset, fragment: bytes}, start) do
    have = byte_size(start)
    skip = have - offset

    cond do
      have >= @hello_start or offset > have -> {:halt, start}
      skip >= byte_size(bytes) -> {:cont, start}
      true -> {:cont, start <> binary_part(bytes, skip, byte_size(bytes) - skip)}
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

  # The datagram's complete records, if there is at least one.
  #
  #   records(<<22, ...complete...>>) #=> {:ok, [record | rest]}
  #   records(<<22, 254>>)            #=> :error
  defp records(datagram) do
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
