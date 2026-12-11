defmodule HeDTLS.Alert do
  @moduledoc """
  Alert messages (RFC 5246, section 7.2): a level and a description, two
  bytes in a record of type `:alert`.

  Descriptions HeDTLS knows are atoms, such as `:handshake_failure`; any other
  is kept as its number, so an alert from a newer peer can still be reported.
  """

  @typedoc "How serious the alert is. A fatal alert ends the connection."
  @type level() :: :warning | :fatal

  @typedoc "What happened: a known name, or the number of an unknown one."
  @type description() :: atom() | 0..255

  @descriptions [
    close_notify: 0,
    unexpected_message: 10,
    bad_record_mac: 20,
    decryption_failed: 21,
    record_overflow: 22,
    decompression_failure: 30,
    handshake_failure: 40,
    no_certificate: 41,
    bad_certificate: 42,
    unsupported_certificate: 43,
    certificate_revoked: 44,
    certificate_expired: 45,
    certificate_unknown: 46,
    illegal_parameter: 47,
    unknown_ca: 48,
    access_denied: 49,
    decode_error: 50,
    decrypt_error: 51,
    export_restriction: 60,
    protocol_version: 70,
    insufficient_security: 71,
    internal_error: 80,
    inappropriate_fallback: 86,
    user_canceled: 90,
    no_renegotiation: 100,
    missing_extension: 109,
    unsupported_extension: 110,
    unrecognized_name: 112,
    unknown_psk_identity: 115,
    certificate_required: 116,
    no_application_protocol: 120
  ]

  @doc """
  The descriptions HeDTLS knows by name.

  ## Examples

      iex> :handshake_failure in HeDTLS.Alert.descriptions()
      true

  """
  @spec descriptions() :: [atom()]
  def descriptions, do: Keyword.keys(@descriptions)

  @doc """
  Builds the two bytes of an alert.

  ## Examples

      iex> HeDTLS.Alert.encode(:fatal, :handshake_failure)
      <<2, 40>>

      iex> HeDTLS.Alert.encode(:warning, :close_notify)
      <<1, 0>>

  """
  @spec encode(level(), description()) :: <<_::16>>
  def encode(level, description), do: <<encode_level(level), encode_description(description)>>

  @doc """
  Reads the two bytes of an alert.

  ## Examples

      iex> HeDTLS.Alert.decode(<<2, 42>>)
      {:ok, {:fatal, :bad_certificate}}

      iex> HeDTLS.Alert.decode(<<2>>)
      {:error, :bad_alert}

  """
  @spec decode(binary()) :: {:ok, {level(), description()}} | {:error, :bad_alert}
  def decode(<<level, description>>) when level in [1, 2],
    do: {:ok, {decode_level(level), decode_description(description)}}

  def decode(_bytes), do: {:error, :bad_alert}

  # Maps a level to its byte.
  #
  #   encode_level(:fatal) #=> 2
  defp encode_level(:warning), do: 1
  defp encode_level(:fatal), do: 2

  # Maps a level byte to its name; only 1 and 2 reach here.
  #
  #   decode_level(1) #=> :warning
  defp decode_level(1), do: :warning
  defp decode_level(2), do: :fatal

  # Maps a description to its byte; numbers pass through.
  #
  #   encode_description(:decode_error) #=> 50
  #   encode_description(200)           #=> 200
  for {name, code} <- @descriptions do
    defp encode_description(unquote(name)), do: unquote(code)
  end

  defp encode_description(code) when code in 0..255, do: code

  # Maps a description byte to its name, or keeps the number.
  #
  #   decode_description(50)  #=> :decode_error
  #   decode_description(200) #=> 200
  for {name, code} <- @descriptions do
    defp decode_description(unquote(code)), do: unquote(name)
  end

  defp decode_description(code), do: code
end
