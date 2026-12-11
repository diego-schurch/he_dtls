defmodule HeDTLS.Crypto.Signature do
  @moduledoc """
  Handshake signatures: the server's signature over its ECDHE parameters in
  ServerKeyExchange (RFC 8422, section 5.4), and checking a client's
  CertificateVerify (RFC 5246, section 7.4.8).

  Keys are in the forms OTP's `:public_key` reads from PEM files: an
  `RSAPrivateKey` or `ECPrivateKey` record to sign, and an `RSAPublicKey`
  record or `{ECPoint, {:namedCurve, oid}}` to verify.

  HeDTLS supports RSA (PKCS#1 v1.5, and PSS with rsaEncryption keys) and
  ECDSA with SHA-256, SHA-384 and SHA-512. SHA-1, EdDSA and RSA-PSS keys
  (`rsa_pss_pss_*`) are not supported.
  """

  require Record

  Record.defrecordp(
    :tbs,
    :OTPTBSCertificate,
    Record.extract(:OTPTBSCertificate, from_lib: "public_key/include/OTP-PUB-KEY.hrl")
  )

  Record.defrecordp(
    :spki,
    :OTPSubjectPublicKeyInfo,
    Record.extract(:OTPSubjectPublicKeyInfo, from_lib: "public_key/include/OTP-PUB-KEY.hrl")
  )

  Record.defrecordp(
    :algorithm,
    :PublicKeyAlgorithm,
    Record.extract(:PublicKeyAlgorithm, from_lib: "public_key/include/OTP-PUB-KEY.hrl")
  )

  @typedoc "A signature scheme name or number (see `HeDTLS.Handshake.Codes`)."
  @type scheme() :: atom() | 0..0xFFFF

  # Our order of preference for each key type
  @rsa [
    :rsa_pss_rsae_sha256,
    :rsa_pss_rsae_sha384,
    :rsa_pss_rsae_sha512,
    :rsa_pkcs1_sha256,
    :rsa_pkcs1_sha384,
    :rsa_pkcs1_sha512
  ]
  @ecdsa [:ecdsa_secp256r1_sha256, :ecdsa_secp384r1_sha384, :ecdsa_secp521r1_sha512]

  @hashes %{
    rsa_pkcs1_sha1: :sha,
    ecdsa_sha1: :sha,
    rsa_pkcs1_sha256: :sha256,
    rsa_pkcs1_sha384: :sha384,
    rsa_pkcs1_sha512: :sha512,
    ecdsa_secp256r1_sha256: :sha256,
    ecdsa_secp384r1_sha384: :sha384,
    ecdsa_secp521r1_sha512: :sha512,
    rsa_pss_rsae_sha256: :sha256,
    rsa_pss_rsae_sha384: :sha384,
    rsa_pss_rsae_sha512: :sha512,
    rsa_pss_pss_sha256: :sha256,
    rsa_pss_pss_sha384: :sha384,
    rsa_pss_pss_sha512: :sha512
  }

  @pss [
    :rsa_pss_rsae_sha256,
    :rsa_pss_rsae_sha384,
    :rsa_pss_rsae_sha512,
    :rsa_pss_pss_sha256,
    :rsa_pss_pss_sha384,
    :rsa_pss_pss_sha512
  ]

  @curves %{
    {1, 2, 840, 10045, 3, 1, 7} => :secp256r1,
    {1, 3, 132, 0, 34} => :secp384r1,
    {1, 3, 132, 0, 35} => :secp521r1
  }

  @doc """
  The schemes HeDTLS supports, ECDSA first, in its order of preference.

  ## Examples

      iex> hd(HeDTLS.Crypto.Signature.schemes())
      :ecdsa_secp256r1_sha256

  """
  @spec schemes() :: [atom()]
  def schemes, do: @ecdsa ++ @rsa

  @doc """
  Whether HeDTLS can sign or verify with a scheme.

  ## Examples

      iex> HeDTLS.Crypto.Signature.supported?(:rsa_pss_rsae_sha256)
      true

      iex> HeDTLS.Crypto.Signature.supported?(:rsa_pkcs1_sha1)
      false

  """
  @spec supported?(scheme()) :: boolean()
  def supported?(scheme), do: scheme in @ecdsa or scheme in @rsa

  @doc """
  Keeps the schemes of a peer's list that HeDTLS supports, in the peer's order.

  ## Examples

      iex> HeDTLS.Crypto.Signature.usable([0x0402, :ecdsa_sha1, :rsa_pkcs1_sha256])
      [:rsa_pkcs1_sha256]

  """
  @spec usable([scheme()]) :: [atom()]
  def usable(schemes), do: Enum.filter(schemes, &supported?/1)

  @doc """
  Whether a scheme is RSA-PSS.

  ## Examples

      iex> HeDTLS.Crypto.Signature.pss?(:rsa_pss_rsae_sha384)
      true

      iex> HeDTLS.Crypto.Signature.pss?(:ed25519)
      false

  """
  @spec pss?(scheme()) :: boolean()
  def pss?(scheme), do: scheme in @pss

  @doc """
  The hash a scheme signs with, or `nil` for schemes without a separate hash
  (EdDSA) and unknown ones.

  ## Examples

      iex> HeDTLS.Crypto.Signature.hash(:ecdsa_secp384r1_sha384)
      :sha384

      iex> HeDTLS.Crypto.Signature.hash(:ed25519)
      nil

  """
  @spec hash(scheme()) :: :sha | :sha256 | :sha384 | :sha512 | nil
  def hash(scheme), do: Map.get(@hashes, scheme)

  @doc """
  Picks the scheme to sign ServerKeyExchange with: the first in our order
  that suits our key and that the client offered in signature_algorithms.
  For an ECDSA key, the scheme whose hash matches its curve comes first.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp384r1})
      iex> HeDTLS.Crypto.Signature.choose([:ecdsa_secp256r1_sha256, :ecdsa_secp384r1_sha384], key)
      {:ok, :ecdsa_secp384r1_sha384}

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> HeDTLS.Crypto.Signature.choose([:rsa_pkcs1_sha256], key)
      {:error, :handshake_failure}

  """
  @spec choose([scheme()], tuple()) :: {:ok, atom()} | {:error, :handshake_failure}
  def choose(offered, private_key) do
    candidates =
      case key_type(private_key) do
        :rsa -> @rsa
        {:ecdsa, curve} -> Enum.sort_by(@ecdsa, &(curve_hash(curve) != hash(&1)))
        :unknown -> []
      end

    case Enum.find(candidates, &(&1 in offered)) do
      nil -> {:error, :handshake_failure}
      scheme -> {:ok, scheme}
    end
  end

  @doc """
  The bytes the server signs in ServerKeyExchange: both randoms and its
  ECDHE parameters (curve type, named group, public key).

  ## Examples

      iex> HeDTLS.Crypto.Signature.server_params(<<1>>, <<2>>, :x25519, <<9, 9>>)
      <<1, 2, 3, 0, 29, 2, 9, 9>>

  """
  @spec server_params(binary(), binary(), atom(), binary()) :: binary()
  def server_params(client_random, server_random, group, public_key) do
    {:ok, code} = HeDTLS.Handshake.Codes.encode(:group, group)

    <<client_random::binary, server_random::binary, 3, code::16, byte_size(public_key),
      public_key::binary>>
  end

  @doc """
  Signs `message` with a private key. A scheme that doesn't suit the key, or
  that HeDTLS doesn't support, is `{:error, :illegal_parameter}`.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> {:ok, signature} = HeDTLS.Crypto.Signature.sign(:ecdsa_secp256r1_sha256, key, "hello")
      iex> HeDTLS.Crypto.Signature.verify(:ecdsa_secp256r1_sha256, HeDTLS.Crypto.Signature.public_key(key), "hello", signature)
      :ok

  """
  @spec sign(scheme(), tuple(), iodata()) :: {:ok, binary()} | {:error, :illegal_parameter}
  def sign(scheme, private_key, message) do
    if suits?(scheme, key_type(private_key)) do
      message = IO.iodata_to_binary(message)
      {:ok, :public_key.sign(message, hash(scheme), private_key, options(scheme))}
    else
      {:error, :illegal_parameter}
    end
  end

  @doc """
  Checks a signature. A wrong or malformed signature is
  `{:error, :decrypt_error}` (the alert RFC 5246 asks for); a scheme that
  doesn't suit the key is `{:error, :illegal_parameter}`.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> HeDTLS.Crypto.Signature.verify(:ecdsa_secp256r1_sha256, HeDTLS.Crypto.Signature.public_key(key), "hello", <<0>>)
      {:error, :decrypt_error}

  """
  @spec verify(scheme(), term(), iodata(), binary()) ::
          :ok | {:error, :decrypt_error | :illegal_parameter}
  def verify(scheme, public_key, message, signature) do
    if suits?(scheme, key_type(public_key)) do
      message = IO.iodata_to_binary(message)

      if check(message, hash(scheme), signature, public_key, options(scheme)),
        do: :ok,
        else: {:error, :decrypt_error}
    else
      {:error, :illegal_parameter}
    end
  end

  @doc """
  The public key of a private key.

  ## Examples

      iex> key = :public_key.generate_key({:rsa, 1024, 65537})
      iex> {:RSAPublicKey, _modulus, 65537} = HeDTLS.Crypto.Signature.public_key(key)

  """
  @spec public_key(tuple()) :: term()
  def public_key({:RSAPrivateKey, _, modulus, exponent, _, _, _, _, _, _, _}),
    do: {:RSAPublicKey, modulus, exponent}

  def public_key({:ECPrivateKey, _version, _private, parameters, point, _attributes}),
    do: {{:ECPoint, point}, parameters}

  @doc """
  The public key of a certificate, given as DER or as PEM text.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> der = :public_key.pkix_test_root_cert(~c"Test", [key: key])[:cert]
      iex> HeDTLS.Crypto.Signature.certificate_public_key(der) == HeDTLS.Crypto.Signature.public_key(key)
      true

  """
  @spec certificate_public_key(binary()) :: term()
  def certificate_public_key("-----BEGIN" <> _ = pem) do
    [{:Certificate, der, :not_encrypted} | _] = :public_key.pem_decode(pem)
    certificate_public_key(der)
  end

  def certificate_public_key(der) do
    {:OTPCertificate, tbs_certificate, _algorithm, _signature} =
      :public_key.pkix_decode_cert(der, :otp)

    info = tbs(tbs_certificate, :subjectPublicKeyInfo)
    key = spki(info, :subjectPublicKey)

    case spki(info, :algorithm) |> algorithm(:parameters) do
      {:namedCurve, _oid} = parameters -> {key, parameters}
      _rsa -> key
    end
  end

  # Whether a scheme can be used with a key type.
  #
  #   suits?(:rsa_pkcs1_sha256, :rsa)                    #=> true
  #   suits?(:ecdsa_secp256r1_sha256, {:ecdsa, :secp384r1}) #=> true (TLS 1.2 allows any curve)
  #   suits?(:rsa_pkcs1_sha256, {:ecdsa, :secp256r1})    #=> false
  defp suits?(scheme, :rsa), do: scheme in @rsa
  defp suits?(scheme, {:ecdsa, _curve}), do: scheme in @ecdsa
  defp suits?(_scheme, :unknown), do: false

  # Tells what kind of key this is, private or public.
  #
  #   key_type({:RSAPublicKey, n, e})                  #=> :rsa
  #   key_type({{:ECPoint, p}, {:namedCurve, oid}})    #=> {:ecdsa, :secp256r1}
  #   key_type(:nonsense)                              #=> :unknown
  defp key_type({:RSAPrivateKey, _, _, _, _, _, _, _, _, _, _}), do: :rsa
  defp key_type({:RSAPublicKey, _, _}), do: :rsa

  defp key_type({:ECPrivateKey, _, _, {:namedCurve, curve}, _, _}), do: ec_type(curve)
  defp key_type({{:ECPoint, _}, {:namedCurve, curve}}), do: ec_type(curve)
  defp key_type(_key), do: :unknown

  # Names an EC curve given as an OID or an atom; unknown curves can't sign.
  #
  #   ec_type({1, 3, 132, 0, 34}) #=> {:ecdsa, :secp384r1}
  #   ec_type(:secp256r1)         #=> {:ecdsa, :secp256r1}
  defp ec_type(curve) when is_tuple(curve) do
    case Map.fetch(@curves, curve) do
      {:ok, name} -> {:ecdsa, name}
      :error -> :unknown
    end
  end

  defp ec_type(curve) when curve in [:secp256r1, :secp384r1, :secp521r1], do: {:ecdsa, curve}
  defp ec_type(_curve), do: :unknown

  # The hash that goes with a curve, to prefer the matching ECDSA scheme.
  #
  #   curve_hash(:secp384r1) #=> :sha384
  defp curve_hash(:secp256r1), do: :sha256
  defp curve_hash(:secp384r1), do: :sha384
  defp curve_hash(:secp521r1), do: :sha512

  # :public_key options for a scheme: PSS padding with MGF1 on the same hash
  # and a salt as long as the hash (RFC 8446, section 4.2.3).
  #
  #   options(:rsa_pkcs1_sha256)    #=> []
  #   options(:rsa_pss_rsae_sha256) #=> [rsa_padding: :rsa_pkcs1_pss_padding, ...]
  defp options(scheme) when scheme in @pss do
    [rsa_padding: :rsa_pkcs1_pss_padding, rsa_pss_saltlen: -1, rsa_mgf1_md: hash(scheme)]
  end

  defp options(_scheme), do: []

  # Runs the verification; malformed signatures can make OpenSSL raise,
  # which counts as a failed check.
  #
  #   check("m", :sha256, <<0>>, key, []) #=> false
  defp check(message, hash, signature, public_key, options) do
    :public_key.verify(message, hash, signature, public_key, options)
  rescue
    _ -> false
  end
end
