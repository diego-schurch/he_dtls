defmodule HeDTLS.Handshake.Codes do
  @moduledoc """
  Names for the numbers in handshake messages: handshake types, extension
  types, named groups, signature schemes, client certificate types and point
  formats, from the IANA TLS registries.

  `decode/2` gives a name when HeDTLS knows the number and the number itself
  otherwise, so values from newer peers (and GREASE values) pass through.
  """

  @typedoc "The tables in this module."
  @type kind() :: :handshake | :extension | :group | :scheme | :certificate_type | :point_format

  @tables %{
    handshake: [
      hello_request: 0,
      client_hello: 1,
      server_hello: 2,
      hello_verify_request: 3,
      certificate: 11,
      server_key_exchange: 12,
      certificate_request: 13,
      server_hello_done: 14,
      certificate_verify: 15,
      client_key_exchange: 16,
      finished: 20
    ],
    extension: [
      server_name: 0,
      max_fragment_length: 1,
      status_request: 5,
      supported_groups: 10,
      ec_point_formats: 11,
      signature_algorithms: 13,
      use_srtp: 14,
      heartbeat: 15,
      alpn: 16,
      signed_certificate_timestamp: 18,
      padding: 21,
      encrypt_then_mac: 22,
      extended_master_secret: 23,
      session_ticket: 35,
      supported_versions: 43,
      cookie: 44,
      key_share: 51,
      connection_id: 54,
      renegotiation_info: 0xFF01
    ],
    group: [
      secp256r1: 23,
      secp384r1: 24,
      secp521r1: 25,
      x25519: 29,
      x448: 30
    ],
    scheme: [
      rsa_pkcs1_sha1: 0x0201,
      ecdsa_sha1: 0x0203,
      rsa_pkcs1_sha256: 0x0401,
      ecdsa_secp256r1_sha256: 0x0403,
      rsa_pkcs1_sha384: 0x0501,
      ecdsa_secp384r1_sha384: 0x0503,
      rsa_pkcs1_sha512: 0x0601,
      ecdsa_secp521r1_sha512: 0x0603,
      rsa_pss_rsae_sha256: 0x0804,
      rsa_pss_rsae_sha384: 0x0805,
      rsa_pss_rsae_sha512: 0x0806,
      ed25519: 0x0807,
      ed448: 0x0808,
      rsa_pss_pss_sha256: 0x0809,
      rsa_pss_pss_sha384: 0x080A,
      rsa_pss_pss_sha512: 0x080B
    ],
    certificate_type: [
      rsa_sign: 1,
      dss_sign: 2,
      rsa_fixed_dh: 3,
      dss_fixed_dh: 4,
      ecdsa_sign: 64,
      rsa_fixed_ecdh: 65,
      ecdsa_fixed_ecdh: 66
    ],
    point_format: [
      uncompressed: 0,
      ansix962_compressed_prime: 1,
      ansix962_compressed_char2: 2
    ]
  }

  @sizes %{
    handshake: 8,
    extension: 16,
    group: 16,
    scheme: 16,
    certificate_type: 8,
    point_format: 8
  }

  @doc """
  Returns the names in one table.

  ## Examples

      iex> HeDTLS.Handshake.Codes.names(:group)
      [:secp256r1, :secp384r1, :secp521r1, :x25519, :x448]

  """
  @spec names(kind()) :: [atom()]
  def names(kind), do: Keyword.keys(Map.fetch!(@tables, kind))

  @doc """
  Returns the number for a name, or the number itself if it fits the field.

  ## Examples

      iex> HeDTLS.Handshake.Codes.encode(:scheme, :rsa_pss_rsae_sha256)
      {:ok, 0x0804}

      iex> HeDTLS.Handshake.Codes.encode(:group, 0xFAFA)
      {:ok, 0xFAFA}

      iex> HeDTLS.Handshake.Codes.encode(:group, :not_a_group)
      :error

      iex> HeDTLS.Handshake.Codes.encode(:point_format, 256)
      :error

  """
  @spec encode(kind(), atom() | integer()) :: {:ok, non_neg_integer()} | :error
  def encode(kind, value) when is_atom(value) do
    Keyword.fetch(Map.fetch!(@tables, kind), value)
  end

  def encode(kind, value) when is_integer(value) do
    if value >= 0 and value < Bitwise.bsl(1, Map.fetch!(@sizes, kind)),
      do: {:ok, value},
      else: :error
  end

  def encode(_kind, _value), do: :error

  @doc """
  Returns the name for a number, or the number if HeDTLS has no name for it.

  ## Examples

      iex> HeDTLS.Handshake.Codes.decode(:group, 29)
      :x25519

      iex> HeDTLS.Handshake.Codes.decode(:group, 0xFAFA)
      0xFAFA

  """
  @spec decode(kind(), non_neg_integer()) :: atom() | non_neg_integer()
  for {kind, table} <- @tables, {name, code} <- table do
    def decode(unquote(kind), unquote(code)), do: unquote(name)
  end

  def decode(_kind, code), do: code
end
