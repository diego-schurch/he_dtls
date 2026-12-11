defmodule HeDTLS.ChangeCipherSpec do
  @moduledoc """
  The ChangeCipherSpec message (RFC 5246, section 7.1): a record of type
  `:change_cipher_spec` whose fragment is the single byte `1`. It tells the
  peer that the next records use the new keys.
  """

  @doc """
  Returns the fragment of a ChangeCipherSpec record.

  ## Examples

      iex> HeDTLS.ChangeCipherSpec.encode()
      <<1>>

  """
  @spec encode() :: <<_::8>>
  def encode, do: <<1>>

  @doc """
  Checks the fragment of a ChangeCipherSpec record: anything but the single
  byte `1` is an error.

  ## Examples

      iex> HeDTLS.ChangeCipherSpec.decode(<<1>>)
      :ok

      iex> HeDTLS.ChangeCipherSpec.decode(<<1, 1>>)
      {:error, :bad_change_cipher_spec}

  """
  @spec decode(binary()) :: :ok | {:error, :bad_change_cipher_spec}
  def decode(<<1>>), do: :ok
  def decode(_fragment), do: {:error, :bad_change_cipher_spec}
end
