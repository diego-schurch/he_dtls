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
      nil -> :global.trans({{__MODULE__, type}, self()}, fn -> make_once(type) end)
      certs -> certs
    end
  end

  # Makes the certificates of a type unless another process just did: runs
  # under a lock, so tests that start together all get the same ones. (Two
  # sets would have roots with the same name but different keys, and a
  # client given the other set's root fails to check the server.)
  #
  #   make_once(:ecdsa) #=> %{server: ..., client: ...}
  defp make_once(type) do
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
  A client chain made to order, with a root of its own that nothing else
  trusts. Options:

    * `:key_type` - `:ecdsa` (default) or `:rsa`
    * `:intermediates` - how many intermediate CAs between root and leaf
      (default 0)
    * `:validity` - the leaf's `{from, to}` dates
    * `:extensions` - the leaf's extensions (`{:Extension, oid, critical, value}`)

  Returns `%{chain: [leaf | intermediates], key: key, cacerts: [root]}`:
  the client sends `chain` and signs with `key`; a server trusts `cacerts`.

  ## Examples

      iex> %{chain: chain, cacerts: [_root]} = HeDTLS.Test.Certs.client_chain(intermediates: 2)
      iex> length(chain)
      3

  """
  @spec client_chain(keyword()) :: %{chain: [binary()], key: tuple(), cacerts: [binary()]}
  def client_chain(options \\ []) do
    # Each CA gets a new P-256 key, so chains made separately never trust
    # each other; the leaf reuses the cached key of its type (RSA keys are
    # slow to make)
    key = get(Keyword.get(options, :key_type, :ecdsa)).client.key
    ca = fn -> [key: {:namedCurve, :secp256r1}, digest: :sha256] end
    peer = [key: key, digest: :sha256] ++ Keyword.take(options, [:validity, :extensions])

    chain =
      case Keyword.get(options, :intermediates, 0) do
        0 -> %{root: ca.(), peer: peer}
        n -> %{root: ca.(), intermediates: Enum.map(1..n, fn _ -> ca.() end), peer: peer}
      end

    data = :public_key.pkix_test_data(chain)
    {roots, middle} = data[:cacerts] |> Enum.uniq() |> Enum.split_with(&self_signed?/1)
    %{chain: [data[:cert] | issuers(data[:cert], middle)], key: key, cacerts: roots}
  end

  @doc """
  A self-signed client certificate, for pinning: the certificate trusts
  itself, so `cacerts` is just the certificate. Its key is a new P-256 key.
  `:validity` sets its `{from, to}` dates.

  Returns `%{chain: [cert], key: key, cacerts: [cert]}`, like
  `client_chain/1`.

  ## Examples

      iex> %{chain: [cert], cacerts: [cert]} = HeDTLS.Test.Certs.self_signed()
      iex> :public_key.pkix_is_self_signed(cert)
      true

  """
  @spec self_signed(keyword()) :: %{chain: [binary()], key: tuple(), cacerts: [binary()]}
  def self_signed(options \\ []) do
    base = [key: {:namedCurve, :secp256r1}, digest: :sha256]

    %{cert: cert, key: key} =
      :public_key.pkix_test_root_cert(
        ~c"pinned client",
        base ++ Keyword.take(options, [:validity])
      )

    %{chain: [cert], key: key, cacerts: [cert]}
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

  # Whether a certificate signed itself.
  #
  #   self_signed?(root) #=> true
  defp self_signed?(der), do: :public_key.pkix_is_self_signed(der)

  # Orders intermediates from the one that issued `cert` up to the root.
  #
  #   issuers(leaf, [top, bottom]) #=> [bottom, top]
  defp issuers(cert, pool) do
    case Enum.find(pool, &:public_key.pkix_is_issuer(cert, &1)) do
      nil -> []
      issuer -> [issuer | issuers(issuer, List.delete(pool, issuer))]
    end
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
