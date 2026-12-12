defmodule HeDTLS.Crypto.KeyExchange do
  @moduledoc """
  ECDHE key exchange (RFC 8422) for the two groups HeDTLS offers: x25519 and
  secp256r1 (P-256).

  Public keys are in the form TLS sends them: 32 bytes for x25519, an
  uncompressed point (`0x04`, X, Y; 65 bytes) for P-256. A peer key that is
  the wrong size, not on the curve, compressed, or that gives an all-zero
  x25519 secret is refused with `:illegal_parameter`, the alert to send.
  """

  @groups [:x25519, :secp256r1]

  @typedoc "A group HeDTLS offers for ECDHE."
  @type group() :: :x25519 | :secp256r1

  @doc """
  The groups HeDTLS offers, in its order of preference.

  ## Examples

      iex> HeDTLS.Crypto.KeyExchange.groups()
      [:x25519, :secp256r1]

  """
  @spec groups() :: [group()]
  def groups, do: @groups

  @doc """
  Makes a new key pair for one handshake. Returns `{public, private}`.

  ## Examples

      iex> {:ok, {public, private}} = HeDTLS.Crypto.KeyExchange.generate(:x25519)
      iex> {byte_size(public), byte_size(private)}
      {32, 32}

      iex> HeDTLS.Crypto.KeyExchange.generate(:x448)
      {:error, :unsupported_group}

  """
  @spec generate(term()) :: {:ok, {binary(), binary()}} | {:error, :unsupported_group}
  def generate(group) when group in @groups,
    do: {:ok, normalize(group, :crypto.generate_key(:ecdh, group))}

  def generate(_group), do: {:error, :unsupported_group}

  @doc """
  Returns the public key that goes with a private key.

  ## Examples

      iex> {:ok, public} = HeDTLS.Crypto.KeyExchange.public_key(:x25519, <<9::256>>)
      iex> byte_size(public)
      32

  """
  @spec public_key(term(), binary()) :: {:ok, binary()} | {:error, :unsupported_group}
  def public_key(group, private) when group in @groups do
    {public, _private} = normalize(group, :crypto.generate_key(:ecdh, group, private))
    {:ok, public}
  end

  def public_key(_group, _private), do: {:error, :unsupported_group}

  @doc """
  Computes the shared secret (the pre-master secret) from our private key
  and the peer's public key.

  ## Examples

      iex> alias HeDTLS.Crypto.KeyExchange
      iex> {:ok, {a_public, a_private}} = KeyExchange.generate(:secp256r1)
      iex> {:ok, {b_public, b_private}} = KeyExchange.generate(:secp256r1)
      iex> KeyExchange.shared_secret(:secp256r1, a_private, b_public) == KeyExchange.shared_secret(:secp256r1, b_private, a_public)
      true

      iex> HeDTLS.Crypto.KeyExchange.shared_secret(:x25519, <<9::256>>, <<0::256>>)
      {:error, :illegal_parameter}

  """
  @spec shared_secret(term(), binary(), binary()) ::
          {:ok, binary()} | {:error, :illegal_parameter | :unsupported_group}
  # RFC 8422, section 5.11: an all-zero x25519 secret (from a low-order peer
  # key) must abort the handshake. OpenSSL already refuses to compute it, which
  # `compute/3` turns into :error; the explicit check keeps the rule even if
  # that changes.
  def shared_secret(:x25519, private, <<peer::binary-size(32)>>) do
    with {:ok, secret} <- compute(:x25519, private, peer),
         # Constant time: the secret mustn't decide how long this takes
         false <- :crypto.hash_equals(secret, <<0::256>>) do
      {:ok, secret}
    else
      _ -> {:error, :illegal_parameter}
    end
  end

  def shared_secret(:secp256r1, private, <<4, _point::binary-size(64)>> = peer) do
    case compute(:secp256r1, private, peer) do
      {:ok, secret} -> {:ok, secret}
      :error -> {:error, :illegal_parameter}
    end
  end

  def shared_secret(group, _private, _peer) when group in @groups,
    do: {:error, :illegal_parameter}

  def shared_secret(_group, _private, _peer), do: {:error, :unsupported_group}

  # Runs the ECDH computation; OpenSSL refuses points not on the curve by
  # raising, which becomes :error.
  #
  #   compute(:x25519, private, public)       #=> {:ok, <<...32 bytes...>>}
  #   compute(:secp256r1, private, bad_point) #=> :error
  defp compute(group, private, peer) do
    {:ok, :crypto.compute_key(:ecdh, peer, private, group)}
  rescue
    ErlangError -> :error
  end

  # Makes a P-256 private key exactly 32 bytes; OpenSSL may return fewer
  # when the scalar has leading zeros.
  #
  #   normalize(:secp256r1, {public, <<1>>}) #=> {public, <<1::256>>}
  #   normalize(:x25519, {public, private})  #=> {public, private}
  defp normalize(:secp256r1, {public, private}),
    do: {public, <<:binary.decode_unsigned(private)::256>>}

  defp normalize(:x25519, keys), do: keys
end
