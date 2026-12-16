defmodule HeDTLS.Record do
  @moduledoc """
  DTLS 1.2 records (RFC 6347, section 4.1): the 13-byte header and the
  fragment it carries.

      type (1) | version (2) | epoch (2) | sequence number (6) | length (2) | fragment

  A datagram can carry several records; `split/1` cuts it into records and
  `decode/1` reads one. `encode/1` builds one. Nothing here encrypts: the
  fragment is whatever the layer above puts in it.
  """

  @enforce_keys [:type, :version, :epoch, :sequence, :fragment]
  defstruct @enforce_keys

  @typedoc "The content types of DTLS 1.2."
  @type content_type() :: :change_cipher_spec | :alert | :handshake | :application_data

  @typedoc "Protocol versions as they appear on the wire."
  @type version() :: :dtls1_0 | :dtls1_2 | :dtls1_3

  @type t() :: %__MODULE__{
          type: content_type(),
          version: :dtls1_0 | :dtls1_2,
          epoch: 0..0xFFFF,
          sequence: 0..0xFFFF_FFFF_FFFF,
          fragment: binary()
        }

  @max_sequence 0xFFFF_FFFF_FFFF
  # RFC 6347 4.1 via RFC 5246 6.2.3: a protected fragment may be up to 2^14 + 2048 bytes
  @max_fragment 16_384 + 2048

  @doc """
  The largest sequence number a record can carry (2^48 - 1).

  ## Examples

      iex> HeDTLS.Record.max_sequence()
      281474976710655

  """
  @spec max_sequence() :: pos_integer()
  def max_sequence, do: @max_sequence

  @doc """
  Builds the bytes of one record.

  The fragment may be up to 65,535 bytes, what the length field can hold.
  Records sent to a peer must also stay within the limits of RFC 6347; the
  callers check that.

  ## Examples

      iex> record = %HeDTLS.Record{type: :handshake, version: :dtls1_2, epoch: 0, sequence: 1, fragment: <<1, 2>>}
      iex> HeDTLS.Record.encode(record)
      {:ok, <<22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 1, 2>>}

      iex> record = %HeDTLS.Record{type: :handshake, version: :dtls1_2, epoch: 0, sequence: 2 ** 48, fragment: ""}
      iex> HeDTLS.Record.encode(record)
      {:error, :bad_sequence}

  """
  @spec encode(t()) ::
          {:ok, binary()}
          | {:error, :bad_content_type | :bad_version | :bad_epoch | :bad_sequence | :too_large}
  def encode(%__MODULE__{} = record) do
    with {:ok, type} <- encode_type(record.type),
         {:ok, version} <- encode_record_version(record.version),
         :ok <- check_epoch(record.epoch),
         :ok <- check_sequence(record.sequence),
         :ok <- check_size(record.fragment) do
      {:ok,
       <<type, version::binary, record.epoch::16, record.sequence::48,
         byte_size(record.fragment)::16, record.fragment::binary>>}
    end
  end

  @doc """
  Reads exactly one record. Bytes missing or left over are an error.

  ## Examples

      iex> HeDTLS.Record.decode(<<21, 254, 253, 0, 1, 0, 0, 0, 0, 0, 7, 0, 2, 1, 0>>)
      {:ok, %HeDTLS.Record{type: :alert, version: :dtls1_2, epoch: 1, sequence: 7, fragment: <<1, 0>>}}

      iex> HeDTLS.Record.decode(<<21, 254, 253, 0, 1, 0, 0, 0, 0, 0, 7, 0, 2, 1>>)
      {:error, :truncated}

  """
  @spec decode(binary()) ::
          {:ok, t()}
          | {:error,
             :truncated | :trailing_bytes | :bad_content_type | :bad_version | :record_overflow}
  def decode(<<type, version::binary-size(2), epoch::16, sequence::48, length::16, rest::binary>>) do
    with {:ok, type} <- decode_type(type),
         {:ok, version} <- decode_record_version(version),
         :ok <- check_overflow(length),
         {:ok, fragment} <- exact(rest, length) do
      {:ok,
       %__MODULE__{
         type: type,
         version: version,
         epoch: epoch,
         sequence: sequence,
         fragment: fragment
       }}
    end
  end

  def decode(bytes) when is_binary(bytes), do: {:error, :truncated}

  @doc """
  Cuts a datagram into the records it carries, without reading them.

  Returns `{:ok, records}`, or `{:error, reason, records}` with the complete
  records found before the problem: the caller can still use those and drop
  the rest (RFC 6347, section 4.1.2.7). A DTLS 1.3 record (unified header) is
  `:unified_header`, since its length can't be found the DTLS 1.2 way.

  ## Examples

      iex> one = <<23, 254, 253, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 42>>
      iex> HeDTLS.Record.split(one <> one)
      {:ok, [one, one]}

      iex> one = <<23, 254, 253, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 42>>
      iex> HeDTLS.Record.split(one <> <<23, 254>>)
      {:error, :truncated, [one]}

  """
  @spec split(binary()) ::
          {:ok, [binary()]} | {:error, :truncated | :unified_header, [binary()]}
  def split(datagram) when is_binary(datagram), do: split(datagram, [])

  @doc """
  Returns the two bytes of a protocol version.

  ## Examples

      iex> HeDTLS.Record.encode_version(:dtls1_2)
      <<254, 253>>

  """
  @spec encode_version(version()) :: <<_::16>>
  def encode_version(:dtls1_0), do: <<0xFE, 0xFF>>
  def encode_version(:dtls1_2), do: <<0xFE, 0xFD>>
  def encode_version(:dtls1_3), do: <<0xFE, 0xFC>>

  @doc """
  Reads the two bytes of a protocol version. Only DTLS versions are known.

  ## Examples

      iex> HeDTLS.Record.decode_version(<<254, 255>>)
      {:ok, :dtls1_0}

      iex> HeDTLS.Record.decode_version(<<3, 3>>)
      {:error, :bad_version}

  """
  @spec decode_version(binary()) :: {:ok, version()} | {:error, :bad_version}
  def decode_version(<<0xFE, 0xFF>>), do: {:ok, :dtls1_0}
  def decode_version(<<0xFE, 0xFD>>), do: {:ok, :dtls1_2}
  def decode_version(<<0xFE, 0xFC>>), do: {:ok, :dtls1_3}
  def decode_version(_bytes), do: {:error, :bad_version}

  # Cuts records off the front of the datagram one at a time; `acc` holds the
  # records found so far, newest first.
  #
  #   split(<<>>, [r2, r1])          #=> {:ok, [r1, r2]}
  #   split(<<0x2C, ...>>, [r1])     #=> {:error, :unified_header, [r1]}
  defp split(<<>>, acc), do: {:ok, Enum.reverse(acc)}

  defp split(<<first, _::binary>>, acc) when first in 0x20..0x3F,
    do: {:error, :unified_header, Enum.reverse(acc)}

  # Each record is built anew, not cut out of the datagram: a piece of a
  # binary keeps the whole binary alive, and a conn keeps some records (and
  # pieces of them) for later. Copying here means nothing kept can hold on
  # to a datagram (HE-23).
  defp split(<<header::binary-size(11), length::16, rest::binary>>, acc)
       when byte_size(rest) >= length do
    <<fragment::binary-size(^length), rest::binary>> = rest
    split(rest, [<<header::binary, length::16, fragment::binary>> | acc])
  end

  defp split(_bytes, acc), do: {:error, :truncated, Enum.reverse(acc)}

  # Returns the fragment if `rest` is exactly `length` bytes long.
  #
  #   exact(<<1, 2>>, 2)    #=> {:ok, <<1, 2>>}
  #   exact(<<1>>, 2)       #=> {:error, :truncated}
  #   exact(<<1, 2, 3>>, 2) #=> {:error, :trailing_bytes}
  defp exact(rest, length) when byte_size(rest) == length, do: {:ok, rest}
  defp exact(rest, length) when byte_size(rest) < length, do: {:error, :truncated}
  defp exact(_rest, _length), do: {:error, :trailing_bytes}

  # Maps a content type to its byte.
  #
  #   encode_type(:handshake) #=> {:ok, 22}
  #   encode_type(:tls12_cid) #=> {:error, :bad_content_type}
  defp encode_type(:change_cipher_spec), do: {:ok, 20}
  defp encode_type(:alert), do: {:ok, 21}
  defp encode_type(:handshake), do: {:ok, 22}
  defp encode_type(:application_data), do: {:ok, 23}
  defp encode_type(_type), do: {:error, :bad_content_type}

  # Maps a content type byte to its name.
  #
  #   decode_type(23) #=> {:ok, :application_data}
  #   decode_type(25) #=> {:error, :bad_content_type}
  defp decode_type(20), do: {:ok, :change_cipher_spec}
  defp decode_type(21), do: {:ok, :alert}
  defp decode_type(22), do: {:ok, :handshake}
  defp decode_type(23), do: {:ok, :application_data}
  defp decode_type(_byte), do: {:error, :bad_content_type}

  # Records carry DTLS 1.0 (first ClientHello, HelloVerifyRequest) or 1.2.
  #
  #   encode_record_version(:dtls1_2) #=> {:ok, <<254, 253>>}
  #   encode_record_version(:dtls1_3) #=> {:error, :bad_version}
  defp encode_record_version(version) when version in [:dtls1_0, :dtls1_2],
    do: {:ok, encode_version(version)}

  defp encode_record_version(_version), do: {:error, :bad_version}

  # Reads a record's version, accepting DTLS 1.0 and 1.2.
  #
  #   decode_record_version(<<254, 253>>) #=> {:ok, :dtls1_2}
  #   decode_record_version(<<254, 252>>) #=> {:error, :bad_version}
  defp decode_record_version(bytes) do
    case decode_version(bytes) do
      {:ok, version} when version in [:dtls1_0, :dtls1_2] -> {:ok, version}
      _other -> {:error, :bad_version}
    end
  end

  # Epochs are 16 bits.
  #
  #   check_epoch(1)       #=> :ok
  #   check_epoch(65_536)  #=> {:error, :bad_epoch}
  defp check_epoch(epoch) when epoch in 0..0xFFFF//1, do: :ok
  defp check_epoch(_epoch), do: {:error, :bad_epoch}

  # Sequence numbers are 48 bits.
  #
  #   check_sequence(7)       #=> :ok
  #   check_sequence(2 ** 48) #=> {:error, :bad_sequence}
  defp check_sequence(sequence) when sequence in 0..@max_sequence//1, do: :ok
  defp check_sequence(_sequence), do: {:error, :bad_sequence}

  # The length field is 16 bits.
  #
  #   check_size(<<1>>)                         #=> :ok
  #   check_size(:binary.copy(<<0>>, 65_536))   #=> {:error, :too_large}
  defp check_size(fragment) when byte_size(fragment) <= 0xFFFF, do: :ok
  defp check_size(_fragment), do: {:error, :too_large}

  # A received fragment longer than 2^14 + 2048 bytes is a record_overflow.
  #
  #   check_overflow(18_432) #=> :ok
  #   check_overflow(18_433) #=> {:error, :record_overflow}
  defp check_overflow(length) when length <= @max_fragment, do: :ok
  defp check_overflow(_length), do: {:error, :record_overflow}
end
