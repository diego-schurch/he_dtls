defmodule HeDTLS.Record.Protection do
  @moduledoc """
  Encrypts and decrypts record fragments with an AEAD, the way DTLS 1.2
  does it (RFC 5246 6.2.3.3, RFC 6347 4.1.2.1).

  The additional data is the record's 64-bit sequence number (epoch, then
  the 48-bit sequence), its type, its version and the plaintext length.
  The nonce depends on the AEAD:

    * AES-GCM (RFC 5288): the 4-byte IV from the key block, then 8 bytes
      sent at the start of the fragment. HeDTLS sends the epoch and sequence
      number there, so a nonce never repeats under one key.
    * ChaCha20-Poly1305 (RFC 7905): the 12-byte IV XORed with the 64-bit
      sequence number; nothing extra is sent.

  One `Protection` holds one direction's key and IV. Opening fails with
  `:bad_record_mac` for any change to the record; the caller drops it
  (RFC 6347, section 4.1.2.7).
  """

  alias HeDTLS.Record

  @enforce_keys [:aead, :key, :iv]
  defstruct @enforce_keys

  @type aead() :: :aes_128_gcm | :aes_256_gcm | :chacha20_poly1305

  @type t() :: %__MODULE__{aead: aead(), key: binary(), iv: binary()}

  @sizes %{aes_128_gcm: {16, 4}, aes_256_gcm: {32, 4}, chacha20_poly1305: {32, 12}}
  @tag 16
  @max_plaintext 16_384

  @doc """
  Makes the protection for one direction from its write key and IV.

  ## Examples

      iex> {:ok, protection} = HeDTLS.Record.Protection.new(:aes_128_gcm, <<1::128>>, <<2::32>>)
      iex> protection.aead
      :aes_128_gcm

      iex> HeDTLS.Record.Protection.new(:aes_128_gcm, <<1::64>>, <<2::32>>)
      {:error, :bad_key}

  """
  @spec new(atom(), binary(), binary()) :: {:ok, t()} | {:error, :bad_key}
  def new(aead, key, iv) do
    case Map.fetch(@sizes, aead) do
      {:ok, {key_size, iv_size}} when byte_size(key) == key_size and byte_size(iv) == iv_size ->
        {:ok, %__MODULE__{aead: aead, key: key, iv: iv}}

      _ ->
        {:error, :bad_key}
    end
  end

  @doc """
  How many bytes sealing adds to a record's plaintext: the explicit nonce
  and tag for AES-GCM (8 + 16), the tag for ChaCha20-Poly1305 (16).

  ## Examples

      iex> {:ok, prot} = HeDTLS.Record.Protection.new(:aes_128_gcm, <<0::128>>, <<0::32>>)
      iex> HeDTLS.Record.Protection.overhead(prot)
      24

  """
  @spec overhead(t()) :: pos_integer()
  def overhead(%__MODULE__{aead: :chacha20_poly1305}), do: 16
  def overhead(%__MODULE__{}), do: 24

  @doc """
  Encrypts a record's fragment. The record's type, version, epoch and
  sequence number are authenticated with it.

  ## Examples

      iex> {:ok, protection} = HeDTLS.Record.Protection.new(:chacha20_poly1305, <<1::256>>, <<2::96>>)
      iex> record = %HeDTLS.Record{type: :application_data, version: :dtls1_2, epoch: 1, sequence: 0, fragment: "hi"}
      iex> {:ok, sealed} = HeDTLS.Record.Protection.seal(protection, record)
      iex> byte_size(sealed.fragment)
      18

  """
  @spec seal(t(), Record.t()) :: {:ok, Record.t()} | {:error, :too_large}
  def seal(%__MODULE__{}, %Record{fragment: plaintext})
      when byte_size(plaintext) > @max_plaintext,
      do: {:error, :too_large}

  def seal(%__MODULE__{} = protection, %Record{fragment: plaintext} = record) do
    {nonce, explicit} = nonce(protection, record)
    aad = additional_data(record, byte_size(plaintext))
    sealed = encrypt(protection.aead, protection.key, nonce, aad, plaintext)
    {:ok, %{record | fragment: explicit <> sealed}}
  end

  @doc """
  Decrypts a record's fragment and checks it. Any change to the record, or a
  fragment too short to hold a nonce and tag, is `:bad_record_mac`; a
  plaintext over 2^14 bytes is `:record_overflow`.

  ## Examples

      iex> {:ok, protection} = HeDTLS.Record.Protection.new(:aes_128_gcm, <<1::128>>, <<2::32>>)
      iex> record = %HeDTLS.Record{type: :application_data, version: :dtls1_2, epoch: 1, sequence: 5, fragment: "hi"}
      iex> {:ok, sealed} = HeDTLS.Record.Protection.seal(protection, record)
      iex> HeDTLS.Record.Protection.open(protection, sealed) == {:ok, record}
      true
      iex> HeDTLS.Record.Protection.open(protection, %{sealed | sequence: 6})
      {:error, :bad_record_mac}

  """
  @spec open(t(), Record.t()) :: {:ok, Record.t()} | {:error, :bad_record_mac | :record_overflow}
  def open(%__MODULE__{aead: aead} = protection, %Record{fragment: fragment} = record)
      when aead in [:aes_128_gcm, :aes_256_gcm] do
    case fragment do
      <<explicit::binary-size(8), sealed::binary>> when byte_size(sealed) >= @tag ->
        finish_open(protection, record, protection.iv <> explicit, sealed)

      _ ->
        {:error, :bad_record_mac}
    end
  end

  def open(%__MODULE__{} = protection, %Record{fragment: fragment} = record)
      when byte_size(fragment) >= @tag do
    {nonce, <<>>} = nonce(protection, record)
    finish_open(protection, record, nonce, fragment)
  end

  def open(%__MODULE__{}, %Record{}), do: {:error, :bad_record_mac}

  @doc """
  The additional data of a record (RFC 6347, section 4.1.2.1): epoch,
  sequence number, type, version and plaintext length.

  ## Examples

      iex> record = %HeDTLS.Record{type: :application_data, version: :dtls1_2, epoch: 1, sequence: 2, fragment: ""}
      iex> HeDTLS.Record.Protection.additional_data(record, 5)
      <<0, 1, 0, 0, 0, 0, 0, 2, 23, 254, 253, 0, 5>>

  """
  @spec additional_data(Record.t(), non_neg_integer()) :: binary()
  def additional_data(%Record{} = record, length) do
    {:ok, <<header::binary-size(11), _length::16>>} = Record.encode(%{record | fragment: ""})
    <<type, version::binary-size(2), epoch_and_sequence::binary-size(8)>> = header
    <<epoch_and_sequence::binary, type, version::binary, length::16>>
  end

  @doc """
  Encrypts with an AEAD: the ciphertext followed by the 16-byte tag.

  ## Examples

      iex> sealed = HeDTLS.Record.Protection.encrypt(:aes_128_gcm, <<0::128>>, <<0::96>>, "", "")
      iex> Base.encode16(sealed)
      "58E2FCCEFA7E3061367F1D57A4E7455A"

  """
  @spec encrypt(aead(), binary(), binary(), binary(), binary()) :: binary()
  def encrypt(aead, key, nonce, aad, plaintext) do
    {ciphertext, tag} = :crypto.crypto_one_time_aead(aead, key, nonce, plaintext, aad, true)
    ciphertext <> tag
  end

  @doc """
  Decrypts with an AEAD and checks the tag at the end of `sealed`. A wrong
  tag, or a key or nonce of a size DTLS doesn't use, is `:error`.

  ## Examples

      iex> HeDTLS.Record.Protection.decrypt(:aes_128_gcm, <<0::128>>, <<0::96>>, "", Base.decode16!("58E2FCCEFA7E3061367F1D57A4E7455A"))
      {:ok, ""}

      iex> HeDTLS.Record.Protection.decrypt(:aes_128_gcm, <<0::128>>, <<0::96>>, "", <<0::128>>)
      :error

  """
  @spec decrypt(aead(), binary(), binary(), binary(), binary()) :: {:ok, binary()} | :error
  def decrypt(aead, key, nonce, aad, sealed) do
    with {key_size, _iv_size} <- Map.get(@sizes, aead),
         true <- byte_size(key) == key_size and byte_size(nonce) == 12,
         true <- byte_size(sealed) >= @tag do
      size = byte_size(sealed) - @tag
      <<ciphertext::binary-size(^size), tag::binary>> = sealed

      case :crypto.crypto_one_time_aead(aead, key, nonce, ciphertext, aad, tag, false) do
        :error -> :error
        plaintext -> {:ok, plaintext}
      end
    else
      _ -> :error
    end
  end

  # Opens `sealed` with a nonce and checks the plaintext size.
  #
  #   finish_open(protection, record, nonce, sealed) #=> {:ok, %{record | fragment: plaintext}}
  defp finish_open(protection, record, nonce, sealed) do
    length = byte_size(sealed) - @tag
    aad = additional_data(record, length)

    case decrypt(protection.aead, protection.key, nonce, aad, sealed) do
      {:ok, plaintext} when byte_size(plaintext) > @max_plaintext -> {:error, :record_overflow}
      {:ok, plaintext} -> {:ok, %{record | fragment: plaintext}}
      :error -> {:error, :bad_record_mac}
    end
  end

  # The nonce for a record, and the bytes to send in front of the fragment.
  #
  #   nonce(%{aead: :aes_128_gcm, iv: iv}, record)       #=> {iv <> epoch_seq, epoch_seq}
  #   nonce(%{aead: :chacha20_poly1305, iv: iv}, record) #=> {iv xor (0^32 <> epoch_seq), ""}
  defp nonce(%__MODULE__{aead: :chacha20_poly1305, iv: iv}, record) do
    <<iv_value::96>> = iv
    {<<Bitwise.bxor(iv_value, sequence_number(record))::96>>, <<>>}
  end

  defp nonce(%__MODULE__{iv: iv}, record) do
    explicit = <<sequence_number(record)::64>>
    {iv <> explicit, explicit}
  end

  # The record's 64-bit sequence number: epoch, then the 48-bit sequence.
  #
  #   sequence_number(%Record{epoch: 1, sequence: 2}) #=> 0x0001_000000000002
  defp sequence_number(%Record{epoch: epoch, sequence: sequence}),
    do: Bitwise.bor(Bitwise.bsl(epoch, 48), sequence)
end
