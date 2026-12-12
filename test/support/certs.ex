defmodule HeDTLS.Test.Certs do
  @moduledoc """
  Certificates for tests, made with OTP's `:public_key.pkix_test_data/1`:
  a root and a leaf for the server, and the same for a client.

  Making RSA keys is slow, so each kind is made once per test run and kept
  in `:persistent_term`.
  """

  @doc """
  Returns certificates of one key type (`:ecdsa` or `:rsa`):

      %{server: %{cert: der, key: key, cacerts: [der]},
        client: %{cert: der, key: key, cacerts: [der]}}

  `key` is decoded, as `HeDTLS.Config` takes it. Each side's `cacerts` holds
  the root that signed the *other* side, so it can check its peer.

  ## Examples

      iex> %{server: server} = HeDTLS.Test.Certs.get(:ecdsa)
      iex> elem(server.key, 0)
      :ECPrivateKey

  """
  @spec get(:ecdsa | :rsa) :: %{server: map(), client: map()}
  def get(type) do
    case :persistent_term.get({__MODULE__, type}, nil) do
      nil ->
        certs = make(type)
        :persistent_term.put({__MODULE__, type}, certs)
        certs

      certs ->
        certs
    end
  end

  @doc """
  Writes one side's certificate and key to PEM files in `dir`. Returns
  `{certfile, keyfile}`.

  ## Examples

      iex> dir = Path.join(System.tmp_dir!(), "he_dtls_certs_doctest")
      iex> {certfile, keyfile} = HeDTLS.Test.Certs.write_pem!(HeDTLS.Test.Certs.get(:ecdsa).server, dir)
      iex> {File.exists?(certfile), File.exists?(keyfile)}
      {true, true}

  """
  @spec write_pem!(map(), Path.t()) :: {Path.t(), Path.t()}
  def write_pem!(%{cert: cert, key: key}, dir) do
    File.mkdir_p!(dir)
    certfile = Path.join(dir, "cert.pem")
    keyfile = Path.join(dir, "key.pem")
    File.write!(certfile, :public_key.pem_encode([{:Certificate, cert, :not_encrypted}]))

    File.write!(
      keyfile,
      :public_key.pem_encode([:public_key.pem_entry_encode(elem(key, 0), key)])
    )

    {certfile, keyfile}
  end

  # Makes both chains for one key type and decodes the keys.
  #
  #   make(:ecdsa) #=> %{server: %{cert: ..., key: {:ECPrivateKey, ...}, cacerts: [...]}, client: ...}
  defp make(type) do
    key =
      case type do
        :ecdsa -> {:namedCurve, :secp256r1}
        :rsa -> {:rsa, 2048, 65_537}
      end

    # pkix_test_data signs with SHA-1 unless told otherwise, and OTP's own
    # client refuses SHA-1 ECDSA certificates
    chain = %{root: [key: key, digest: :sha256], peer: [key: key, digest: :sha256]}
    data = :public_key.pkix_test_data(%{server_chain: chain, client_chain: chain})

    %{server: side(data.server_config), client: side(data.client_config)}
  end

  # Turns one side of pkix_test_data's result into our map, decoding the key.
  #
  #   side(cert: der, key: {:RSAPrivateKey, der}, cacerts: [r1, r2]) #=> %{cert: der, key: {:RSAPrivateKey, ...}, cacerts: [r1, r2]}
  defp side(options) do
    {type, der} = Keyword.fetch!(options, :key)

    %{
      cert: Keyword.fetch!(options, :cert),
      key: :public_key.der_decode(type, der),
      cacerts: Keyword.fetch!(options, :cacerts)
    }
  end
end
