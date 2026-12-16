defmodule HeDTLS.Crypto.Chain do
  @moduledoc """
  Checks a client's certificate chain against the CA certificates in the
  config, with OTP's `:public_key`.

  The chain is what the client sent, leaf first. A path is built from the
  leaf up: each certificate's issuer is looked for among the configured CA
  certificates first (any of them is trusted, intermediates included), then
  among the rest of the client's chain. `:public_key.pkix_path_validation/3`
  then checks the signatures, dates and CA constraints, and the path may
  have at most `verify_depth` certificates between the leaf and the trusted
  one.

  A leaf that is itself one of the configured CA certificates is trusted on
  its own (a pinned certificate, often self-signed), as OpenSSL, GnuTLS and
  OTP's `:ssl` do; only its dates are checked, since there is no path to
  validate. The rest of the client's chain is then ignored.

  The leaf must also be fit for client authentication: if it has a key
  usage extension, digitalSignature; if it has an extended key usage
  extension, clientAuth (or anyExtendedKeyUsage).

  Failures come back as the alert to send.
  """

  @digital_signature :digitalSignature
  @client_auth {1, 3, 6, 1, 5, 5, 7, 3, 2}
  @any_extended_key_usage {2, 5, 29, 37, 0}
  @key_usage {2, 5, 29, 15}
  @extended_key_usage {2, 5, 29, 37}

  @doc """
  Checks `chain` (DER certificates, leaf first) against `cacerts` (DER).
  Returns `:ok`, or `{:error, alert}`:

    * `:bad_certificate` - a certificate doesn't decode, a signature is
      wrong, or the chain is broken
    * `:unknown_ca` - no configured CA certificate issued the chain, or it
      is longer than `depth` (a chain of more than `depth + 2` certificates
      is refused before any signature is checked)
    * `:certificate_expired` - outside its validity dates (a pinned leaf
      included)
    * `:unsupported_certificate` - the leaf may not be used for client
      authentication

  ## Examples

      iex> HeDTLS.Crypto.Chain.validate([<<1, 2, 3>>], [], 4)
      {:error, :bad_certificate}

      iex> %{cert: cert} = :public_key.pkix_test_root_cert(~c"pinned", [])
      iex> HeDTLS.Crypto.Chain.validate([cert], [cert], 4)
      :ok

  """
  @spec validate([binary()], [binary()], non_neg_integer()) :: :ok | {:error, atom()}
  # More certificates than any allowed path needs (the leaf, `depth`
  # intermediates, and perhaps the root): refused before any signature is
  # checked, so a long chain can't make us do much work
  def validate([_leaf | rest], _cacerts, depth) when length(rest) > depth + 1,
    do: {:error, :unknown_ca}

  def validate([leaf | rest], cacerts, depth) do
    with :ok <- decodes([leaf | rest]),
         :ok <- trusted(leaf, rest, cacerts, depth) do
      check_usage(leaf)
    end
  catch
    # A certificate can decode and still make :public_key raise (an unknown
    # signature algorithm, an odd key): it is a bad certificate, and must
    # never crash the conn
    _kind, _reason -> {:error, :bad_certificate}
  end

  def validate([], _cacerts, _depth), do: {:error, :bad_certificate}

  # Whether the leaf is trusted: pinned (listed in `cacerts` itself) and
  # within its dates, or with a valid path up to a configured CA.
  #
  #   trusted(leaf, [], [leaf], 4) #=> :ok
  #   trusted(leaf, [intermediate], [root], 4) #=> :ok
  defp trusted(leaf, rest, cacerts, depth) do
    if leaf in cacerts do
      check_dates(leaf)
    else
      with {:ok, anchor, path} <- build(leaf, rest, cacerts, depth + 1, []) do
        check_path(anchor, path, depth)
      end
    end
  end

  # A pinned certificate's dates, the one check path validation would have
  # made on it.
  #
  #   check_dates(current) #=> :ok
  #   check_dates(expired) #=> {:error, :certificate_expired}
  defp check_dates(cert) do
    {:OTPCertificate, tbs, _algorithm, _signature} = :public_key.pkix_decode_cert(cert, :otp)
    {:Validity, from, to} = elem(tbs, 5)
    now = :calendar.datetime_to_gregorian_seconds(:calendar.universal_time())

    if :pubkey_cert.time_str_2_gregorian_sec(from) <= now and
         now <= :pubkey_cert.time_str_2_gregorian_sec(to),
       do: :ok,
       else: {:error, :certificate_expired}
  end

  # Every certificate must decode.
  #
  #   decodes([der]) #=> :ok
  #   decodes([<<1>>]) #=> {:error, :bad_certificate}
  defp decodes(chain) do
    Enum.reduce_while(chain, :ok, fn der, :ok ->
      try do
        _ = :public_key.pkix_decode_cert(der, :otp)
        {:cont, :ok}
      rescue
        _ -> {:halt, {:error, :bad_certificate}}
      end
    end)
  end

  # Builds the path from `cert` up to a trusted CA certificate. `path` is
  # the certificates so far, nearest the trusted one first; `room` is how
  # many more may be added.
  #
  #   build(leaf, [], [root], 5, []) #=> {:ok, root, [leaf]}
  defp build(_cert, _rest, _cacerts, 0, _path), do: {:error, :unknown_ca}

  defp build(cert, rest, cacerts, room, path) do
    path = [cert | path]

    cond do
      anchor = Enum.find(cacerts, &issued?(cert, &1)) ->
        {:ok, anchor, path}

      issuer = Enum.find(rest, &issued?(cert, &1)) ->
        build(issuer, List.delete(rest, issuer), cacerts, room - 1, path)

      true ->
        {:error, :unknown_ca}
    end
  end

  # Whether `issuer` issued `cert`: its name, and a signature its key made.
  # Another CA with the same name doesn't count, so a chain from it ends
  # in :unknown_ca.
  #
  #   issued?(leaf, root) #=> true
  defp issued?(cert, issuer) do
    cert != issuer and :public_key.pkix_is_issuer(cert, issuer) and
      :public_key.pkix_verify(cert, HeDTLS.Crypto.Signature.certificate_public_key(issuer))
  end

  # Runs OTP's path validation and turns its reason into an alert.
  #
  #   check_path(root, [leaf], 4) #=> :ok
  defp check_path(anchor, path, depth) do
    case :public_key.pkix_path_validation(anchor, path, max_path_length: depth) do
      {:ok, _result} -> :ok
      {:error, {:bad_cert, reason}} -> {:error, alert(reason)}
    end
  end

  # The alert for a path validation failure.
  #
  #   alert(:cert_expired) #=> :certificate_expired
  defp alert(:cert_expired), do: :certificate_expired
  defp alert(:unknown_ca), do: :unknown_ca
  defp alert(:max_path_length_reached), do: :unknown_ca
  defp alert(_reason), do: :bad_certificate

  # The leaf's key usage and extended key usage must allow client
  # authentication, when the leaf has those extensions.
  #
  #   check_usage(leaf) #=> :ok
  defp check_usage(leaf) do
    {:OTPCertificate, tbs, _algorithm, _signature} = :public_key.pkix_decode_cert(leaf, :otp)
    extensions = extensions(tbs)

    usage_ok? =
      case Map.fetch(extensions, @key_usage) do
        {:ok, usages} -> @digital_signature in usages
        :error -> true
      end

    extended_ok? =
      case Map.fetch(extensions, @extended_key_usage) do
        {:ok, purposes} -> @client_auth in purposes or @any_extended_key_usage in purposes
        :error -> true
      end

    if usage_ok? and extended_ok?, do: :ok, else: {:error, :unsupported_certificate}
  end

  # A certificate's extensions, by OID.
  #
  #   extensions(tbs) #=> %{{2, 5, 29, 15} => [:digitalSignature]}
  defp extensions(tbs) do
    case elem(tbs, 10) do
      list when is_list(list) ->
        Map.new(list, fn {:Extension, oid, _critical, value} -> {oid, value} end)

      _none ->
        %{}
    end
  end
end
