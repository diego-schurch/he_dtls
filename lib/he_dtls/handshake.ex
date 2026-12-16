defmodule HeDTLS.Handshake do
  @moduledoc """
  Handshake fragments: the 12-byte DTLS handshake header and the bytes it
  carries (RFC 6347, section 4.2.2).

      type (1) | length (3) | message_seq (2) | fragment_offset (3) | fragment_length (3) | fragment

  A record of type `:handshake` holds one or more fragments. A message small
  enough for one datagram travels as a single fragment at offset 0; a larger
  one is cut into several, which the receiver puts back together. Reading the
  message inside is `HeDTLS.Handshake.Messages`.
  """

  alias HeDTLS.Handshake.{Codes, Messages}

  @enforce_keys [:type, :length, :message_seq, :fragment_offset, :fragment]
  defstruct @enforce_keys

  @type t() :: %__MODULE__{
          type: atom() | 0..255,
          length: 0..0xFFFFFF,
          message_seq: 0..0xFFFF,
          fragment_offset: 0..0xFFFFFF,
          fragment: binary()
        }

  @doc """
  Reads every handshake fragment in a record's fragment. An empty record has
  none.

  ## Examples

      iex> HeDTLS.Handshake.decode_fragments(<<14, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0>>)
      {:ok, [%HeDTLS.Handshake{type: :server_hello_done, length: 0, message_seq: 1, fragment_offset: 0, fragment: ""}]}

      iex> HeDTLS.Handshake.decode_fragments(<<14, 0, 0, 0>>)
      {:error, :decode_error}

  """
  @spec decode_fragments(binary()) :: {:ok, [t()]} | {:error, :decode_error}
  def decode_fragments(bytes) when is_binary(bytes), do: decode_fragments(bytes, [])

  @doc """
  Builds the bytes of one fragment, header included.

  ## Examples

      iex> fragment = %HeDTLS.Handshake{type: :finished, length: 2, message_seq: 5, fragment_offset: 0, fragment: <<1, 2>>}
      iex> HeDTLS.Handshake.encode_fragment(fragment)
      <<20, 0, 0, 2, 0, 5, 0, 0, 0, 0, 0, 2, 1, 2>>

  """
  @spec encode_fragment(t()) :: binary()
  def encode_fragment(%__MODULE__{} = f) do
    type = if is_atom(f.type), do: elem(Codes.encode(:handshake, f.type), 1), else: f.type

    <<type, f.length::24, f.message_seq::16, f.fragment_offset::24, byte_size(f.fragment)::24,
      f.fragment::binary>>
  end

  @doc """
  Returns whether a fragment holds its whole message.

  ## Examples

      iex> HeDTLS.Handshake.complete?(%HeDTLS.Handshake{type: :finished, length: 1, message_seq: 0, fragment_offset: 0, fragment: <<9>>})
      true

      iex> HeDTLS.Handshake.complete?(%HeDTLS.Handshake{type: :finished, length: 2, message_seq: 0, fragment_offset: 0, fragment: <<9>>})
      false

  """
  @spec complete?(t()) :: boolean()
  def complete?(%__MODULE__{fragment_offset: 0, length: length, fragment: fragment}),
    do: byte_size(fragment) == length

  def complete?(%__MODULE__{}), do: false

  @doc """
  Builds a whole handshake message as one fragment, header included.

  ## Examples

      iex> HeDTLS.Handshake.encode(%HeDTLS.Handshake.ServerHelloDone{}, 3)
      {:ok, <<14, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0>>}

  """
  @spec encode(Messages.message(), 0..0xFFFF) :: {:ok, binary()} | {:error, atom()}
  def encode(message, message_seq) do
    with {:ok, body} <- Messages.encode(message) do
      if byte_size(body) > 0xFFFFFF do
        {:error, :too_large}
      else
        fragment = %__MODULE__{
          type: Messages.type(message),
          length: byte_size(body),
          message_seq: message_seq,
          fragment_offset: 0,
          fragment: body
        }

        {:ok, encode_fragment(fragment)}
      end
    end
  end

  # Reads fragments until the bytes are used up; `acc` holds them newest
  # first. A fragment must fit inside its message.
  #
  #   decode_fragments(<<>>, [f]) #=> {:ok, [f]}
  #   decode_fragments(<<1>>, []) #=> {:error, :decode_error}
  defp decode_fragments(<<>>, acc), do: {:ok, Enum.reverse(acc)}

  defp decode_fragments(
         <<type, length::24, seq::16, offset::24, size::24, fragment::binary-size(size),
           rest::binary>>,
         acc
       )
       when offset + size <= length do
    fragment = %__MODULE__{
      type: Codes.decode(:handshake, type),
      length: length,
      message_seq: seq,
      fragment_offset: offset,
      fragment: fragment
    }

    decode_fragments(rest, [fragment | acc])
  end

  defp decode_fragments(_bytes, _acc), do: {:error, :decode_error}
end
