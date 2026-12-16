defmodule HeDTLS.Handshake.Reassembly do
  @moduledoc """
  Puts incoming handshake messages back together and hands them out in
  order (RFC 6347, section 4.2.3).

  Fragments may come in any order, more than once, and cut differently by
  a resend. Each message is kept as pieces of its body; overlapping pieces
  must agree byte for byte. A message is handed out by `pop/1` once it is
  whole and it is the next message_seq.

  Limits, so a peer can't make us keep much:

    * messages more than 6 ahead of the next one are dropped
      (BoringSSL's flight window)
    * a message may be at most #{102_400} bytes (OpenSSL's default
      certificate list limit)
    * at most #{1000} separate pieces are kept in all

  A record that breaks any rule changes nothing: `push/3` either takes all
  of its fragments or none.
  """

  alias HeDTLS.Handshake

  @max_message_length 102_400
  @max_pieces 1000
  @window 7

  defstruct next: 0, messages: %{}, pieces: 0

  @typedoc "A message being put together: its header fields, the record epoch, and its pieces in order."
  @type message() :: %{
          type: atom() | byte(),
          length: non_neg_integer(),
          epoch: non_neg_integer(),
          pieces: [{non_neg_integer(), binary()}]
        }

  @typedoc """
  * `next` - the message_seq `pop/1` hands out next
  * `messages` - messages being put together, by message_seq
  * `pieces` - how many separate pieces are kept, in all messages
  """
  @type t() :: %__MODULE__{
          next: non_neg_integer(),
          messages: %{non_neg_integer() => message()},
          pieces: non_neg_integer()
        }

  @typedoc """
  What a record held: `:fresh` when nothing in it was old,
  `:retransmit` when it held part of a message already handed out, and
  `:retransmit_start` when that part was the start of one.
  """
  @type result() :: :fresh | :retransmit | :retransmit_start

  @doc """
  An empty buffer, expecting message_seq 0.

  ## Examples

      iex> HeDTLS.Handshake.Reassembly.new().next
      0

  """
  @spec new() :: t()
  def new, do: %__MODULE__{}

  @doc """
  The largest message accepted, in bytes.

  ## Examples

      iex> HeDTLS.Handshake.Reassembly.max_message_length()
      102400

  """
  @spec max_message_length() :: pos_integer()
  def max_message_length, do: @max_message_length

  @doc """
  The most separate pieces kept at once.

  ## Examples

      iex> HeDTLS.Handshake.Reassembly.max_pieces()
      1000

  """
  @spec max_pieces() :: pos_integer()
  def max_pieces, do: @max_pieces

  @doc """
  Moves on to `message_seq`: messages before it count as old from now on,
  and their pieces are dropped. Never goes back.

  ## Examples

      iex> HeDTLS.Handshake.Reassembly.advance_to(HeDTLS.Handshake.Reassembly.new(), 3).next
      3

  """
  @spec advance_to(t(), non_neg_integer()) :: t()
  def advance_to(%__MODULE__{next: next} = buffer, message_seq) when message_seq <= next,
    do: buffer

  def advance_to(%__MODULE__{} = buffer, message_seq) do
    {old, kept} = Map.split_with(buffer.messages, fn {seq, _message} -> seq < message_seq end)
    dropped = old |> Map.values() |> Enum.map(&length(&1.pieces)) |> Enum.sum()
    %{buffer | next: message_seq, messages: kept, pieces: buffer.pieces - dropped}
  end

  @doc """
  Forgets every kept piece, keeping the next message_seq. For the end of
  the handshake: nothing kept for it is needed any more (OpenSSL's
  CVE-2016-2179 kept such messages for good), but a resent Finished or a
  ClientHello asking to renegotiate is still told apart by message_seq.

  ## Examples

      iex> buffer = HeDTLS.Handshake.Reassembly.new()
      iex> {:ok, buffer, :fresh} = HeDTLS.Handshake.Reassembly.push(buffer, 0, <<20, 0, 0, 2, 0, 3, 0, 0, 0, 0, 0, 1, 7>>)
      iex> buffer.pieces
      1
      iex> HeDTLS.Handshake.Reassembly.clear(buffer).pieces
      0

  """
  @spec clear(t()) :: t()
  def clear(%__MODULE__{} = buffer), do: %{buffer | messages: %{}, pieces: 0}

  @doc """
  Adds the fragments of one handshake record, read in `epoch`. Returns the
  new buffer and whether the record held old messages (see `result/0`), or
  an error and no change:

    * `:decode_error` - the fragments don't parse
    * `:illegal_parameter` - a fragment disagrees with what is kept: its
      epoch, type or length, or overlapping bytes. Except when the kept
      pieces came in epoch 0, which has no MAC, so they may be forged: a
      fragment of a later epoch replaces them (it is authenticated), and
      so does a newer epoch 0 fragment (the client's retransmission then
      beats a forged record sent before it)
    * `:too_large` - a message above `max_message_length/0`, or more pieces
      than `max_pieces/0`

  ## Examples

      iex> buffer = HeDTLS.Handshake.Reassembly.new()
      iex> {:ok, buffer, :fresh} = HeDTLS.Handshake.Reassembly.push(buffer, 0, <<20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 7>>)
      iex> {:ok, buffer, :fresh} = HeDTLS.Handshake.Reassembly.push(buffer, 0, <<20, 0, 0, 2, 0, 0, 0, 0, 1, 0, 0, 1, 8>>)
      iex> {:ok, _buffer, message, 0} = HeDTLS.Handshake.Reassembly.pop(buffer)
      iex> message.fragment
      <<7, 8>>
      iex> HeDTLS.Handshake.Reassembly.push(buffer, 0, <<20, 0, 0>>)
      {:error, :decode_error}

  """
  @spec push(t(), non_neg_integer(), binary()) :: {:ok, t(), result()} | {:error, atom()}
  def push(%__MODULE__{} = buffer, epoch, bytes) do
    with {:ok, fragments} <- Handshake.decode_fragments(bytes) do
      Enum.reduce_while(fragments, {:ok, buffer, :fresh}, fn fragment, {:ok, buffer, result} ->
        case add(buffer, epoch, fragment) do
          {:ok, buffer, this} -> {:cont, {:ok, buffer, combine(result, this)}}
          {:error, reason} -> {:halt, {:error, reason}}
        end
      end)
    end
  end

  @doc """
  Hands out the next message if it is whole: as one fragment holding all of
  it, with the epoch it came in. `:none` otherwise.

  ## Examples

      iex> HeDTLS.Handshake.Reassembly.pop(HeDTLS.Handshake.Reassembly.new())
      :none

  """
  @spec pop(t()) :: {:ok, t(), Handshake.t(), non_neg_integer()} | :none
  def pop(%__MODULE__{next: next, messages: messages} = buffer) do
    case Map.fetch(messages, next) do
      {:ok, %{length: length, pieces: [{0, body}]} = message} when byte_size(body) == length ->
        whole = %Handshake{
          type: message.type,
          length: length,
          message_seq: next,
          fragment_offset: 0,
          fragment: body
        }

        buffer = %{
          buffer
          | next: next + 1,
            messages: Map.delete(messages, next),
            pieces: buffer.pieces - 1
        }

        {:ok, buffer, whole, message.epoch}

      _ ->
        :none
    end
  end

  # Adds one fragment.
  #
  #   add(buffer, 0, %Handshake{message_seq: 0, ...}) #=> {:ok, buffer, :fresh}
  defp add(%{next: next} = buffer, _epoch, %Handshake{message_seq: seq} = fragment)
       when seq < next,
       do:
         {:ok, buffer,
          if(fragment.fragment_offset == 0, do: :retransmit_start, else: :retransmit)}

  defp add(_buffer, _epoch, %Handshake{} = fragment) when fragment.length > @max_message_length,
    do: {:error, :too_large}

  defp add(%{next: next} = buffer, _epoch, %Handshake{message_seq: seq})
       when seq >= next + @window,
       do: {:ok, buffer, :fresh}

  defp add(buffer, epoch, %Handshake{message_seq: seq} = fragment) do
    buffer = forget_earlier(buffer, seq, epoch)

    # Pieces kept from epoch 0 that disagree give way to the newer fragment
    # (HE-25). A later epoch already replaced them above, so this is the
    # epoch 0 against epoch 0 case.
    case merge(buffer, epoch, fragment) do
      {:error, :illegal_parameter} ->
        if match?(%{epoch: 0}, buffer.messages[seq]),
          do: merge(forget(buffer, seq), epoch, fragment),
          else: {:error, :illegal_parameter}

      result ->
        result
    end
  end

  # Adds one fragment to what is kept of its message, which must agree.
  #
  #   merge(buffer, 0, %Handshake{message_seq: 2, ...}) #=> {:ok, buffer, :fresh}
  #   merge(buffer_with_other_type_at_2, 0, fragment)   #=> {:error, :illegal_parameter}
  defp merge(buffer, epoch, %Handshake{message_seq: seq} = fragment) do
    message =
      Map.get(buffer.messages, seq, %{
        type: fragment.type,
        length: fragment.length,
        epoch: epoch,
        pieces: []
      })

    cond do
      message.type != fragment.type or message.length != fragment.length or message.epoch != epoch ->
        {:error, :illegal_parameter}

      fragment.fragment == "" and fragment.length > 0 ->
        {:ok, buffer, :fresh}

      true ->
        with {:ok, pieces} <- insert(message.pieces, fragment.fragment_offset, fragment.fragment) do
          count = buffer.pieces - length(message.pieces) + length(pieces)

          if count > @max_pieces do
            {:error, :too_large}
          else
            messages = Map.put(buffer.messages, seq, %{message | pieces: pieces})
            {:ok, %{buffer | messages: messages, pieces: count}, :fresh}
          end
        end
    end
  end

  # Drops the kept pieces of message `seq` if they came in epoch 0 and
  # `epoch` is above 0: a fragment of a later epoch is authenticated, and
  # epoch 0 pieces aren't, so they may be forged (HE-24). Between two
  # authenticated epochs the usual check stays (PI-88).
  #
  #   forget_earlier(buffer_with_epoch_0_pieces_of_3, 3, 1) #=> buffer without them
  #   forget_earlier(buffer, 3, 0)                          #=> buffer
  defp forget_earlier(buffer, seq, epoch) do
    case Map.fetch(buffer.messages, seq) do
      {:ok, %{epoch: 0}} when epoch > 0 -> forget(buffer, seq)
      _ -> buffer
    end
  end

  # Drops the kept pieces of message `seq`.
  #
  #   forget(buffer_with_2_pieces_of_3, 3) #=> %{buffer | pieces: buffer.pieces - 2}
  defp forget(buffer, seq) do
    case Map.pop(buffer.messages, seq) do
      {%{pieces: pieces}, messages} ->
        %{buffer | messages: messages, pieces: buffer.pieces - length(pieces)}

      {nil, _messages} ->
        buffer
    end
  end

  # Puts a piece into a message's pieces, which are kept in order and apart
  # (pieces that overlap or touch are joined). Overlapping bytes must agree.
  #
  #   insert([{0, <<1, 2>>}], 2, <<3>>)    #=> {:ok, [{0, <<1, 2, 3>>}]}
  #   insert([{0, <<1, 2>>}], 1, <<9>>)    #=> {:error, :illegal_parameter}
  #   insert([{0, <<1>>}], 5, <<6>>)       #=> {:ok, [{0, <<1>>}, {5, <<6>>}]}
  defp insert(pieces, start, data) do
    stop = start + byte_size(data)

    {before, rest} =
      Enum.split_while(pieces, fn {from, bytes} -> from + byte_size(bytes) < start end)

    {touching, after_} = Enum.split_while(rest, fn {from, _bytes} -> from <= stop end)

    if Enum.all?(touching, &agree?(&1, {start, data})) do
      {:ok, before ++ [join([{start, data} | touching])] ++ after_}
    else
      {:error, :illegal_parameter}
    end
  end

  # Whether two pieces have the same bytes where they overlap.
  #
  #   agree?({0, <<1, 2>>}, {1, <<2, 3>>}) #=> true
  #   agree?({0, <<1, 2>>}, {1, <<9>>})    #=> false
  defp agree?({a, a_bytes}, {b, b_bytes}) do
    from = max(a, b)
    to = min(a + byte_size(a_bytes), b + byte_size(b_bytes))

    to <= from or
      binary_part(a_bytes, from - a, to - from) == binary_part(b_bytes, from - b, to - from)
  end

  # Joins pieces that overlap or touch into one. The result is always a new
  # binary, also for a single piece, so a kept piece holds none of the rest
  # of its record (HE-23).
  #
  #   join([{2, <<3>>}, {0, <<1, 2>>}]) #=> {0, <<1, 2, 3>>}
  defp join(pieces) do
    [{first, _} | _] = sorted = Enum.sort_by(pieces, &elem(&1, 0))

    {bytes, _end} =
      Enum.reduce(sorted, {[], first}, fn {from, data}, {acc, position} ->
        stop = from + byte_size(data)

        if stop > position,
          do: {[acc, binary_part(data, position - from, stop - position)], stop},
          else: {acc, position}
      end)

    {first, IO.iodata_to_binary(bytes)}
  end

  # Combines what two fragments say about resends: start wins, then resend.
  #
  #   combine(:fresh, :retransmit) #=> :retransmit
  #   combine(:retransmit_start, :retransmit) #=> :retransmit_start
  defp combine(:retransmit_start, _), do: :retransmit_start
  defp combine(_, :retransmit_start), do: :retransmit_start
  defp combine(:retransmit, _), do: :retransmit
  defp combine(_, other), do: other
end
