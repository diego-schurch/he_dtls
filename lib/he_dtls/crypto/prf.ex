defmodule HeDTLS.Crypto.PRF do
  @moduledoc """
  The TLS 1.2 pseudorandom function and the key schedule built on it
  (RFC 5246, sections 5, 6.3, 7.4.9 and 8.1; RFC 7627 for the extended
  master secret). DTLS 1.2 uses it unchanged.

  `hash` is the cipher suite's PRF hash: `:sha256` for the AES-128-GCM and
  ChaCha20-Poly1305 suites, `:sha384` for AES-256-GCM.
  """

  @typedoc "The hash a cipher suite's PRF uses."
  @type hash() :: :sha256 | :sha384

  @doc """
  The TLS 1.2 PRF: `P_hash(secret, label <> seed)`, cut to `length` bytes.

  ## Examples

      iex> HeDTLS.Crypto.PRF.prf(:sha256, "secret", "label", "seed", 8) |> Base.encode16()
      "7ED42A23A133AD37"

  """
  @spec prf(hash(), binary(), binary(), binary(), non_neg_integer()) :: binary()
  def prf(hash, secret, label, seed, length) do
    seed = label <> seed
    p_hash(hash, secret, seed, seed, length, [])
  end

  @doc """
  The master secret from the pre-master secret and both randoms
  (RFC 5246, section 8.1). Used when the client doesn't offer the extended
  master secret.

  ## Examples

      iex> master = HeDTLS.Crypto.PRF.master_secret(:sha256, <<1::256>>, <<2::256>>, <<3::256>>)
      iex> byte_size(master)
      48

  """
  @spec master_secret(hash(), binary(), <<_::256>>, <<_::256>>) :: <<_::384>>
  def master_secret(hash, pre_master_secret, client_random, server_random),
    do: prf(hash, pre_master_secret, "master secret", client_random <> server_random, 48)

  @doc """
  The extended master secret (RFC 7627, section 4): bound to the whole
  handshake through its session hash, instead of only the randoms.

  ## Examples

      iex> session_hash = HeDTLS.Crypto.PRF.session_hash(:sha256, ["hello", "world"])
      iex> byte_size(HeDTLS.Crypto.PRF.extended_master_secret(:sha256, <<1::256>>, session_hash))
      48

  """
  @spec extended_master_secret(hash(), binary(), binary()) :: <<_::384>>
  def extended_master_secret(hash, pre_master_secret, session_hash),
    do: prf(hash, pre_master_secret, "extended master secret", session_hash, 48)

  @doc """
  The session hash of RFC 7627: the hash of the handshake messages from the
  ClientHello up to and including the ClientKeyExchange, in order, each with
  its handshake header.

  ## Examples

      iex> HeDTLS.Crypto.PRF.session_hash(:sha256, [<<0>>, <<1>>]) == :crypto.hash(:sha256, <<0, 1>>)
      true

  """
  @spec session_hash(hash(), [iodata()]) :: binary()
  def session_hash(hash, messages), do: :crypto.hash(hash, messages)

  @doc """
  The key block (RFC 5246, section 6.3): `length` bytes, enough for every
  key and IV of the cipher suite.

  ## Examples

      iex> block = HeDTLS.Crypto.PRF.key_block(:sha256, <<1::384>>, <<2::256>>, <<3::256>>, 40)
      iex> byte_size(block)
      40

  """
  @spec key_block(hash(), binary(), <<_::256>>, <<_::256>>, non_neg_integer()) :: binary()
  def key_block(hash, master_secret, client_random, server_random, length),
    do: prf(hash, master_secret, "key expansion", server_random <> client_random, length)

  @doc """
  Splits the key block into the write keys and IVs of an AEAD suite: client
  key, server key, client IV, server IV. AEAD suites have no MAC keys.

  ## Examples

      iex> keys = HeDTLS.Crypto.PRF.keys(:sha256, <<1::384>>, <<2::256>>, <<3::256>>, 16, 4)
      iex> {byte_size(keys.client_write_key), byte_size(keys.server_write_iv)}
      {16, 4}

  """
  @spec keys(hash(), binary(), <<_::256>>, <<_::256>>, pos_integer(), non_neg_integer()) :: %{
          client_write_key: binary(),
          server_write_key: binary(),
          client_write_iv: binary(),
          server_write_iv: binary()
        }
  def keys(hash, master_secret, client_random, server_random, key_length, iv_length) do
    block =
      key_block(hash, master_secret, client_random, server_random, 2 * (key_length + iv_length))

    <<client_key::binary-size(^key_length), server_key::binary-size(^key_length),
      client_iv::binary-size(^iv_length), server_iv::binary-size(^iv_length)>> = block

    %{
      client_write_key: client_key,
      server_write_key: server_key,
      client_write_iv: client_iv,
      server_write_iv: server_iv
    }
  end

  @doc """
  The 12 bytes of a Finished message (RFC 5246, section 7.4.9), from the
  hash of every handshake message before it.

  ## Examples

      iex> data = HeDTLS.Crypto.PRF.verify_data(:sha256, <<1::384>>, :server, :crypto.hash(:sha256, "messages"))
      iex> byte_size(data)
      12

  """
  @spec verify_data(hash(), binary(), :client | :server, binary()) :: <<_::96>>
  def verify_data(hash, master_secret, :client, handshake_hash),
    do: prf(hash, master_secret, "client finished", handshake_hash, 12)

  def verify_data(hash, master_secret, :server, handshake_hash),
    do: prf(hash, master_secret, "server finished", handshake_hash, 12)

  # P_hash of RFC 5246, section 5: A(i) = HMAC(secret, A(i-1)) with
  # A(0) = seed, and the output is HMAC(secret, A(i) <> seed) for i = 1, 2, ...
  # `a` is A(i-1); `acc` holds output chunks, newest first.
  #
  #   p_hash(:sha256, "s", "seed", "seed", 0, [])  #=> ""
  #   p_hash(:sha256, "s", "seed", "seed", 40, []) #=> 40 bytes (two HMAC blocks, cut)
  defp p_hash(_hash, _secret, _seed, _a, length, acc) when length <= 0 do
    acc |> Enum.reverse() |> IO.iodata_to_binary() |> binary_part(0, total(acc) + length)
  end

  defp p_hash(hash, secret, seed, a, length, acc) do
    a = :crypto.mac(:hmac, hash, secret, a)
    chunk = :crypto.mac(:hmac, hash, secret, [a, seed])
    p_hash(hash, secret, seed, a, length - byte_size(chunk), [chunk | acc])
  end

  # Total size of the chunks produced so far.
  #
  #   total([<<1, 2>>, <<3>>]) #=> 3
  defp total(chunks), do: Enum.reduce(chunks, 0, &(byte_size(&1) + &2))
end
