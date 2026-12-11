defmodule HeDTLS.CipherSuites do
  @moduledoc """
  The cipher suites of HeDTLS 1: ECDHE key exchange, ECDSA or RSA
  certificates, and an AEAD for the records (RFC 5289 for AES-GCM,
  RFC 7905 for ChaCha20-Poly1305).

  Each suite is a map:

  | Key | Meaning |
  | --- | --- |
  | `code` | IANA number, as in the ClientHello |
  | `name` | IANA name |
  | `aead` | `:aes_128_gcm`, `:aes_256_gcm` or `:chacha20_poly1305` |
  | `auth` | the certificate key it needs: `:ecdsa` or `:rsa` |
  | `prf` | the PRF hash, `:sha256` or `:sha384` |
  | `key_length` | write key bytes |
  | `iv_length` | write IV bytes from the key block (the implicit part of the nonce) |
  | `explicit_nonce_length` | nonce bytes sent in each record (8 for GCM, 0 for ChaCha20) |
  """

  @aeads [:aes_128_gcm, :chacha20_poly1305, :aes_256_gcm]

  @suites [
    {0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", :aes_128_gcm, :ecdsa},
    {0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", :aes_128_gcm, :rsa},
    {0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", :chacha20_poly1305, :ecdsa},
    {0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", :chacha20_poly1305, :rsa},
    {0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", :aes_256_gcm, :ecdsa},
    {0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", :aes_256_gcm, :rsa}
  ]

  @sizes %{
    aes_128_gcm: %{prf: :sha256, key_length: 16, iv_length: 4, explicit_nonce_length: 8},
    aes_256_gcm: %{prf: :sha384, key_length: 32, iv_length: 4, explicit_nonce_length: 8},
    chacha20_poly1305: %{prf: :sha256, key_length: 32, iv_length: 12, explicit_nonce_length: 0}
  }

  @typedoc "A cipher suite and its parameters."
  @type suite() :: %{
          code: 0..0xFFFF,
          name: String.t(),
          aead: :aes_128_gcm | :aes_256_gcm | :chacha20_poly1305,
          auth: :ecdsa | :rsa,
          prf: :sha256 | :sha384,
          key_length: pos_integer(),
          iv_length: pos_integer(),
          explicit_nonce_length: non_neg_integer()
        }

  @doc """
  The AEADs HeDTLS offers, in its default order of preference.

  ## Examples

      iex> HeDTLS.CipherSuites.aeads()
      [:aes_128_gcm, :chacha20_poly1305, :aes_256_gcm]

  """
  @spec aeads() :: [atom()]
  def aeads, do: @aeads

  @doc """
  Every suite, in the default order of preference.

  ## Examples

      iex> length(HeDTLS.CipherSuites.all())
      6

  """
  @spec all() :: [suite()]
  def all, do: Enum.map(@suites, &build/1)

  @doc """
  Finds a suite by its code.

  ## Examples

      iex> {:ok, suite} = HeDTLS.CipherSuites.fetch(0xC02F)
      iex> {suite.aead, suite.auth}
      {:aes_128_gcm, :rsa}

      iex> HeDTLS.CipherSuites.fetch(0x002F)
      :error

  """
  @spec fetch(0..0xFFFF) :: {:ok, suite()} | :error
  def fetch(code) do
    case List.keyfind(@suites, code, 0) do
      nil -> :error
      entry -> {:ok, build(entry)}
    end
  end

  @doc """
  Picks the suite for a handshake: the first of our `aeads` (in our order)
  that the client offered with the certificate key type `auth`.

  ## Examples

      iex> {:ok, suite} = HeDTLS.CipherSuites.choose([0xCCA8, 0xC02F], [:aes_128_gcm, :chacha20_poly1305], :rsa)
      iex> suite.name
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"

      iex> HeDTLS.CipherSuites.choose([0xC02B], [:aes_128_gcm], :rsa)
      {:error, :handshake_failure}

  """
  @spec choose([0..0xFFFF], [atom()], :ecdsa | :rsa) ::
          {:ok, suite()} | {:error, :handshake_failure}
  def choose(offered, aeads, auth) do
    found =
      Enum.find_value(aeads, fn aead ->
        Enum.find(@suites, fn {code, _name, suite_aead, suite_auth} ->
          suite_aead == aead and suite_auth == auth and code in offered
        end)
      end)

    if found, do: {:ok, build(found)}, else: {:error, :handshake_failure}
  end

  # Turns a table entry into the suite map.
  #
  #   build({0xC02B, "TLS_...", :aes_128_gcm, :ecdsa}) #=> %{code: 0xC02B, key_length: 16, ...}
  defp build({code, name, aead, auth}) do
    Map.merge(%{code: code, name: name, aead: aead, auth: auth}, Map.fetch!(@sizes, aead))
  end
end
