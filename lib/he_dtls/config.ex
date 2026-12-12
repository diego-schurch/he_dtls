defmodule HeDTLS.Config do
  @moduledoc """
  Server settings, checked and loaded once.

  Build it with `new!/1` when the server starts (in Heliostat, in the
  transport's `init/1`) and pass it to every connection. Reading files,
  decoding keys and checking options all happen here, so a new connection
  costs nothing extra.

  Options:

    * `:cert` - the certificate chain: one DER certificate or a list, leaf
      first. Or `:certfile`, a PEM file with the same.
    * `:key` - the private key, decoded (`RSAPrivateKey` or `ECPrivateKey`,
      as `:public_key.pem_entry_decode/1` returns them). Or `:keyfile`, a
      PEM file (PKCS#1, SEC 1 or PKCS#8, not encrypted).
    * `:cipher_suites` - AEADs in our order of preference (default
      `[:aes_128_gcm, :chacha20_poly1305, :aes_256_gcm]`).
    * `:groups` - ECDHE groups in our order (default `[:x25519, :secp256r1]`).
    * `:max_datagram_size` - the largest datagram we send, 100 to 65507
      (default 1200).
    * `:retransmit` - `[initial: ms, max: ms]` for the retransmission timer
      (default `[initial: 1_000, max: 60_000]`).
    * `:cookie_secret` - at least 16 bytes for HelloVerifyRequest cookies;
      generated when missing. Servers that share a port must share it.
    * `:verify` - client certificates: `:none` (default), `:optional` or
      `:required`.
    * `:cacerts` - CA certificates (DER) for client certificates. Or
      `:cacertfile`, a PEM file.
    * `:verify_depth` - the longest client chain accepted (default 4).

  Anything wrong raises `ArgumentError` naming the option.
  """

  alias HeDTLS.Crypto.Signature

  @enforce_keys [:certificates, :key, :key_type, :cookie_secret]
  defstruct certificates: nil,
            key: nil,
            key_type: nil,
            cookie_secret: nil,
            cipher_suites: [:aes_128_gcm, :chacha20_poly1305, :aes_256_gcm],
            groups: [:x25519, :secp256r1],
            max_datagram_size: 1200,
            retransmit: [initial: 1_000, max: 60_000],
            verify: :none,
            cacerts: [],
            verify_depth: 4

  @type t() :: %__MODULE__{
          certificates: [binary()],
          key: tuple(),
          key_type: :ecdsa | :rsa,
          cookie_secret: binary(),
          cipher_suites: [atom()],
          groups: [atom()],
          max_datagram_size: pos_integer(),
          retransmit: [initial: pos_integer(), max: pos_integer()],
          verify: :none | :optional | :required,
          cacerts: [binary()],
          verify_depth: non_neg_integer()
        }

  @options [
    :cert,
    :certfile,
    :key,
    :keyfile,
    :cipher_suites,
    :groups,
    :max_datagram_size,
    :retransmit,
    :cookie_secret,
    :verify,
    :cacerts,
    :cacertfile,
    :verify_depth
  ]

  @doc """
  Checks the options and builds the config. Raises `ArgumentError` naming
  the first bad option.

  ## Examples

      iex> key = :public_key.generate_key({:namedCurve, :secp256r1})
      iex> cert = :public_key.pkix_test_root_cert(~c"Test", key: key)[:cert]
      iex> config = HeDTLS.Config.new!(cert: cert, key: key)
      iex> {config.key_type, config.max_datagram_size}
      {:ecdsa, 1200}

      iex> HeDTLS.Config.new!(cert: <<1>>, key: nil, colour: :blue)
      ** (ArgumentError) unknown option :colour

  """
  @spec new!(keyword()) :: t()
  def new!(options) when is_list(options) do
    Enum.each(options, fn {name, _value} ->
      unless name in @options, do: raise(ArgumentError, "unknown option #{inspect(name)}")
    end)

    certificates = one_of!(options, :cert, :certfile, &certificates!/1, &certfile!/1)
    key = one_of!(options, :key, :keyfile, &key!/1, &keyfile!/1)
    key_type = key_type!(key)

    unless Signature.public_key(key) == Signature.certificate_public_key(hd(certificates)) do
      raise ArgumentError, "the key doesn't match the certificate"
    end

    cacerts = cacerts!(options)
    verify = check!(options, :verify, :none, &(&1 in [:none, :optional, :required]))

    if verify != :none and cacerts == [] do
      raise ArgumentError, ":verify needs :cacerts or :cacertfile"
    end

    %__MODULE__{
      certificates: certificates,
      key: key,
      key_type: key_type,
      cookie_secret: cookie_secret!(options),
      cipher_suites:
        check!(
          options,
          :cipher_suites,
          HeDTLS.CipherSuites.aeads(),
          &subset?(&1, HeDTLS.CipherSuites.aeads())
        ),
      groups:
        check!(
          options,
          :groups,
          HeDTLS.Crypto.KeyExchange.groups(),
          &subset?(&1, HeDTLS.Crypto.KeyExchange.groups())
        ),
      max_datagram_size:
        check!(options, :max_datagram_size, 1200, &(is_integer(&1) and &1 in 100..65_507)),
      retransmit: retransmit!(options),
      verify: verify,
      cacerts: cacerts,
      verify_depth: check!(options, :verify_depth, 4, &(is_integer(&1) and &1 >= 0))
    }
  end

  # Reads a value that can come from memory (`direct`) or a file (`file`),
  # but not both; one of the two is required.
  #
  #   one_of!([cert: der], :cert, :certfile, &certificates!/1, &certfile!/1) #=> [der]
  defp one_of!(options, direct, file, read_direct, read_file) do
    case {Keyword.fetch(options, direct), Keyword.fetch(options, file)} do
      {{:ok, _}, {:ok, _}} ->
        raise ArgumentError, "only one of #{inspect(direct)} and #{inspect(file)} can be given"

      {{:ok, value}, :error} ->
        read_direct.(value)

      {:error, {:ok, path}} ->
        read_file.(path)

      {:error, :error} ->
        raise ArgumentError, "#{inspect(direct)} or #{inspect(file)} is required"
    end
  end

  # Checks a DER certificate or a non-empty list of them.
  #
  #   certificates!(der)        #=> [der]
  #   certificates!([der, ca])  #=> [der, ca]
  #   certificates!([])         #=> raises
  defp certificates!(der) when is_binary(der), do: certificates!([der])

  defp certificates!([_ | _] = ders) do
    if Enum.all?(ders, &certificate?/1),
      do: ders,
      else: invalid!(:cert, "expected DER certificates")
  end

  defp certificates!(_value), do: invalid!(:cert, "expected a DER certificate or a list of them")

  # Reads every certificate in a PEM file.
  #
  #   certfile!("cert.pem") #=> [leaf_der, intermediate_der]
  defp certfile!(path) do
    case pem_entries(path, :certfile) |> Enum.filter(&match?({:Certificate, _, _}, &1)) do
      [] -> invalid!(:certfile, "no certificate in #{path}")
      entries -> for {:Certificate, der, _} <- entries, do: der
    end
  end

  # Checks a decoded private key.
  #
  #   key!({:ECPrivateKey, ...}) #=> {:ECPrivateKey, ...}
  #   key!("pem")                #=> raises
  defp key!(key) when is_tuple(key) and elem(key, 0) in [:RSAPrivateKey, :ECPrivateKey], do: key
  defp key!(_value), do: invalid!(:key, "expected a decoded RSAPrivateKey or ECPrivateKey")

  # Reads the first private key in a PEM file.
  #
  #   keyfile!("key.pem") #=> {:RSAPrivateKey, ...}
  defp keyfile!(path) do
    entry =
      Enum.find(pem_entries(path, :keyfile), fn {type, _der, _} ->
        type in [:RSAPrivateKey, :ECPrivateKey, :PrivateKeyInfo]
      end)

    case entry do
      {_type, _der, :not_encrypted} -> key!(:public_key.pem_entry_decode(entry))
      {_type, _der, _cipher} -> invalid!(:keyfile, "encrypted keys are not supported")
      nil -> invalid!(:keyfile, "no private key in #{path}")
    end
  rescue
    error in ArgumentError -> reraise error, __STACKTRACE__
    _ -> invalid!(:keyfile, "can't decode the key in #{path}")
  end

  # The kind of signatures a key makes; EC keys must be on a curve HeDTLS knows.
  #
  #   key_type!({:RSAPrivateKey, ...}) #=> :rsa
  #   key_type!({:ECPrivateKey, ...})  #=> :ecdsa
  defp key_type!({:RSAPrivateKey, _, _, _, _, _, _, _, _, _, _}), do: :rsa

  defp key_type!(key) do
    case Signature.choose(Signature.schemes(), key) do
      {:ok, _scheme} -> :ecdsa
      {:error, _} -> invalid!(:key, "unsupported key type")
    end
  end

  # Reads CA certificates from :cacerts or :cacertfile (or neither).
  #
  #   cacerts!(cacerts: [der]) #=> [der]
  #   cacerts!([])             #=> []
  defp cacerts!(options) do
    case {Keyword.fetch(options, :cacerts), Keyword.fetch(options, :cacertfile)} do
      {{:ok, _}, {:ok, _}} ->
        raise ArgumentError, "only one of :cacerts and :cacertfile can be given"

      {{:ok, ders}, :error} when is_list(ders) ->
        if Enum.all?(ders, &certificate?/1),
          do: ders,
          else: invalid!(:cacerts, "expected DER certificates")

      {{:ok, _}, :error} ->
        invalid!(:cacerts, "expected a list of DER certificates")

      {:error, {:ok, path}} ->
        for {:Certificate, der, _} <- pem_entries(path, :cacertfile), do: der

      {:error, :error} ->
        []
    end
  end

  # The cookie secret: given (at least 16 bytes) or random.
  #
  #   cookie_secret!([])                         #=> <<32 random bytes>>
  #   cookie_secret!(cookie_secret: "short")     #=> raises
  defp cookie_secret!(options) do
    case Keyword.fetch(options, :cookie_secret) do
      {:ok, secret} when is_binary(secret) and byte_size(secret) >= 16 -> secret
      {:ok, nil} -> :crypto.strong_rand_bytes(32)
      {:ok, _} -> invalid!(:cookie_secret, "expected at least 16 bytes")
      :error -> :crypto.strong_rand_bytes(32)
    end
  end

  # The retransmission timer: both values, initial no larger than max.
  #
  #   retransmit!(retransmit: [initial: 500, max: 2_000]) #=> [initial: 500, max: 2_000]
  defp retransmit!(options) do
    case Keyword.get(options, :retransmit, initial: 1_000, max: 60_000) do
      [initial: initial, max: max]
      when is_integer(initial) and is_integer(max) and initial > 0 and initial <= max ->
        [initial: initial, max: max]

      _ ->
        invalid!(:retransmit, "expected [initial: ms, max: ms] with 0 < initial <= max")
    end
  end

  # Returns an option's value (or its default) if `valid?` accepts it.
  #
  #   check!([verify: :none], :verify, :none, &(&1 == :none)) #=> :none
  defp check!(options, name, default, valid?) do
    value = Keyword.get(options, name, default)
    if valid?.(value), do: value, else: invalid!(name, "got #{inspect(value)}")
  end

  # A non-empty list whose items are all in `allowed`.
  #
  #   subset?([:x25519], [:x25519, :secp256r1]) #=> true
  #   subset?([], [:x25519])                    #=> false
  defp subset?([_ | _] = values, allowed), do: Enum.all?(values, &(&1 in allowed))
  defp subset?(_values, _allowed), do: false

  # Whether a binary decodes as a DER certificate.
  #
  #   certificate?(der)   #=> true
  #   certificate?("no")  #=> false
  defp certificate?(der) when is_binary(der) do
    match?({:OTPCertificate, _, _, _}, :public_key.pkix_decode_cert(der, :otp))
  rescue
    _ -> false
  end

  defp certificate?(_value), do: false

  # Reads the entries of a PEM file, naming the option on failure.
  #
  #   pem_entries("cert.pem", :certfile) #=> [{:Certificate, der, :not_encrypted}]
  defp pem_entries(path, option) do
    case File.read(path) do
      {:ok, text} -> :public_key.pem_decode(text)
      {:error, reason} -> invalid!(option, "can't read #{path}: #{:file.format_error(reason)}")
    end
  end

  # Raises the ArgumentError for a bad option.
  #
  #   invalid!(:groups, "got []") #=> ** (ArgumentError) invalid option :groups: got []
  @spec invalid!(atom(), String.t()) :: no_return()
  defp invalid!(name, reason),
    do: raise(ArgumentError, "invalid option #{inspect(name)}: #{reason}")
end
