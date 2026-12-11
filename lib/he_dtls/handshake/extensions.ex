defmodule HeDTLS.Handshake.Extensions do
  @moduledoc """
  Hello extensions (RFC 5246, section 7.4.1.4).

  Messages keep their extensions as a list of `{type, data}` pairs, in the
  order they arrived, with the type named when HeDTLS knows it (see
  `HeDTLS.Handshake.Codes`). `decode/2` and `encode/2` read and build the data
  of the extensions a DTLS 1.2 server uses:

  | Type | Value |
  | --- | --- |
  | `:supported_groups` | list of groups, such as `[:x25519, :secp256r1]` |
  | `:ec_point_formats` | list of point formats, such as `[:uncompressed]` |
  | `:signature_algorithms` | list of signature schemes |
  | `:extended_master_secret` | `true` (the data is empty) |
  | `:renegotiation_info` | the renegotiated connection, `""` on a first handshake |
  """

  alias HeDTLS.Handshake.Codes

  @typedoc "An extension type: its name if HeDTLS knows it, or its number."
  @type type() :: atom() | 0..0xFFFF

  @typedoc "One extension as it appears in a message."
  @type extension() :: {type(), binary()}

  @doc """
  Reads an extensions block: a 2-byte length, then the extensions.

  ## Examples

      iex> HeDTLS.Handshake.Extensions.decode_list(<<0, 4, 0, 23, 0, 0>>)
      {:ok, [{:extended_master_secret, ""}]}

      iex> HeDTLS.Handshake.Extensions.decode_list(<<0, 5, 0, 23, 0, 0>>)
      {:error, :decode_error}

  """
  @spec decode_list(binary()) :: {:ok, [extension()]} | {:error, :decode_error}
  def decode_list(<<length::16, block::binary-size(length)>>), do: decode_entries(block, [])
  def decode_list(_bytes), do: {:error, :decode_error}

  @doc """
  Builds an extensions block, with its 2-byte length.

  ## Examples

      iex> HeDTLS.Handshake.Extensions.encode_list([{:extended_master_secret, ""}])
      {:ok, <<0, 4, 0, 23, 0, 0>>}

  """
  @spec encode_list([extension()]) :: {:ok, binary()} | {:error, :too_large | :bad_extension}
  def encode_list(extensions) do
    with {:ok, entries} <- encode_entries(extensions, []) do
      block = IO.iodata_to_binary(entries)

      if byte_size(block) <= 0xFFFF,
        do: {:ok, <<byte_size(block)::16, block::binary>>},
        else: {:error, :too_large}
    end
  end

  @doc """
  Finds the data of the first extension of a type.

  ## Examples

      iex> HeDTLS.Handshake.Extensions.find([{:renegotiation_info, <<0>>}], :renegotiation_info)
      {:ok, <<0>>}

      iex> HeDTLS.Handshake.Extensions.find([], :renegotiation_info)
      :error

  """
  @spec find([extension()], type()) :: {:ok, binary()} | :error
  def find(extensions, type) do
    case List.keyfind(extensions, type, 0) do
      {^type, data} -> {:ok, data}
      nil -> :error
    end
  end

  @doc """
  Reads the data of an extension HeDTLS uses. Other types are
  `{:error, :unsupported}`.

  ## Examples

      iex> HeDTLS.Handshake.Extensions.decode(:supported_groups, <<0, 2, 0, 29>>)
      {:ok, [:x25519]}

      iex> HeDTLS.Handshake.Extensions.decode(:extended_master_secret, <<>>)
      {:ok, true}

      iex> HeDTLS.Handshake.Extensions.decode(:renegotiation_info, <<0>>)
      {:ok, ""}

  """
  @spec decode(type(), binary()) :: {:ok, term()} | {:error, :decode_error | :unsupported}
  def decode(:supported_groups, <<length::16, list::binary-size(length)>>)
      when length > 0 and rem(length, 2) == 0,
      do: {:ok, for(<<code::16 <- list>>, do: Codes.decode(:group, code))}

  def decode(:signature_algorithms, <<length::16, list::binary-size(length)>>)
      when length > 0 and rem(length, 2) == 0,
      do: {:ok, for(<<code::16 <- list>>, do: Codes.decode(:scheme, code))}

  def decode(:ec_point_formats, <<length, list::binary-size(length)>>) when length > 0,
    do: {:ok, for(<<code <- list>>, do: Codes.decode(:point_format, code))}

  def decode(:extended_master_secret, <<>>), do: {:ok, true}

  def decode(:renegotiation_info, <<length, connection::binary-size(length)>>),
    do: {:ok, connection}

  def decode(type, _data)
      when type in [
             :supported_groups,
             :signature_algorithms,
             :ec_point_formats,
             :extended_master_secret,
             :renegotiation_info
           ],
      do: {:error, :decode_error}

  def decode(_type, _data), do: {:error, :unsupported}

  @doc """
  Builds the data of an extension HeDTLS uses.

  ## Examples

      iex> HeDTLS.Handshake.Extensions.encode(:ec_point_formats, [:uncompressed])
      {:ok, <<1, 0>>}

      iex> HeDTLS.Handshake.Extensions.encode(:renegotiation_info, "")
      {:ok, <<0>>}

  """
  @spec encode(type(), term()) :: {:ok, binary()} | {:error, :too_large | :bad_value}
  def encode(:supported_groups, groups), do: encode_codes(:group, groups, 16, 16)
  def encode(:signature_algorithms, schemes), do: encode_codes(:scheme, schemes, 16, 16)
  def encode(:ec_point_formats, formats), do: encode_codes(:point_format, formats, 8, 8)
  def encode(:extended_master_secret, true), do: {:ok, <<>>}

  def encode(:renegotiation_info, connection)
      when is_binary(connection) and byte_size(connection) <= 255,
      do: {:ok, <<byte_size(connection), connection::binary>>}

  def encode(:renegotiation_info, connection) when is_binary(connection), do: {:error, :too_large}
  def encode(_type, _value), do: {:error, :bad_value}

  # Reads `{type, data}` entries until the block is used up; `acc` holds them
  # newest first.
  #
  #   decode_entries(<<0, 23, 0, 0>>, []) #=> {:ok, [{:extended_master_secret, ""}]}
  #   decode_entries(<<0, 23, 0>>, [])    #=> {:error, :decode_error}
  defp decode_entries(<<>>, acc), do: {:ok, Enum.reverse(acc)}

  defp decode_entries(<<type::16, length::16, data::binary-size(length), rest::binary>>, acc),
    do: decode_entries(rest, [{Codes.decode(:extension, type), data} | acc])

  defp decode_entries(_bytes, _acc), do: {:error, :decode_error}

  # Builds each `{type, data}` entry; `acc` holds them newest first.
  #
  #   encode_entries([{:padding, <<0>>}], []) #=> {:ok, [<<0, 21, 0, 1, 0>>]}
  #   encode_entries([{:nope, <<>>}], [])     #=> {:error, :bad_extension}
  defp encode_entries([], acc), do: {:ok, Enum.reverse(acc)}

  defp encode_entries([{type, data} | rest], acc) when is_binary(data) do
    case Codes.encode(:extension, type) do
      {:ok, code} when byte_size(data) <= 0xFFFF ->
        encode_entries(rest, [<<code::16, byte_size(data)::16, data::binary>> | acc])

      {:ok, _code} ->
        {:error, :too_large}

      :error ->
        {:error, :bad_extension}
    end
  end

  defp encode_entries(_extensions, _acc), do: {:error, :bad_extension}

  # Builds a list of codes from `kind`, each `bits` wide, behind a length of
  # `length_bits`.
  #
  #   encode_codes(:group, [:x25519], 16, 16)        #=> {:ok, <<0, 2, 0, 29>>}
  #   encode_codes(:point_format, [:nope], 8, 8)     #=> {:error, :bad_value}
  defp encode_codes(kind, values, bits, length_bits) when is_list(values) do
    codes = Enum.map(values, &Codes.encode(kind, &1))

    if Enum.all?(codes, &match?({:ok, _}, &1)) do
      list = for {:ok, code} <- codes, into: <<>>, do: <<code::size(bits)>>

      if byte_size(list) < Bitwise.bsl(1, length_bits),
        do: {:ok, <<byte_size(list)::size(length_bits), list::binary>>},
        else: {:error, :too_large}
    else
      {:error, :bad_value}
    end
  end

  defp encode_codes(_kind, _values, _bits, _length_bits), do: {:error, :bad_value}
end
