defmodule HeDTLS.Test.Bogo.Flags do
  @moduledoc """
  Parses the command line BoGo's runner gives the shim (see
  `HeDTLS.Test.Bogo.Shim`). The flags are BoringSSL's, from
  `ssl/test/test_config.cc` at commit 32e3494 (2026-12-11).

  Only the flags HeDTLS can honour are parsed. Any other flag means the test
  asks for something we can't do, so parsing stops with
  `{:unimplemented, flag}` and the shim exits with 89: the runner then
  counts the test as skipped, not failed. Flags that change nothing for us
  are accepted and ignored, each with its reason below.

  Prefixes: `-on-initial-` and `-on-shim-` flags apply (there is only one
  connection: resumption is never asked, as `-resume-count` above 0 is
  unimplemented); `-on-resume-`, `-on-retry-` and `-on-handshaker-` flags
  are skipped, with their value if they take one.
  """

  @enforce_keys []
  defstruct port: nil,
            shim_id: 0,
            ipv6: false,
            server: false,
            dtls: false,
            handshaker_query: false,
            cert_file: nil,
            key_file: nil,
            trust_cert: nil,
            min_version: nil,
            max_version: nil,
            expect_version: nil,
            curves: nil,
            expect_curve_id: nil,
            expect_peer_cert_file: nil,
            verify: :none,
            shim_writes_first: false,
            shim_initial_write: "hello",
            shim_shuts_down: false,
            mtu: nil,
            initial_timeout_ms: nil

  @type t() :: %__MODULE__{}

  # Flags that take a value, from test_config.cc (IntFlag, StringFlag,
  # Base64Flag, the vector and optional kinds): needed to skip a prefixed
  # flag we don't apply, and its value
  @with_value ~w(-accepted-peer-cert-types -advertise-alpn -advertise-npn
    -alps-use-new-codepoint -application-settings -available-client-cert-types
    -available-trust-anchors -cert-file -cert-properties -cipher -curves -curves-flags
    -delegated-credential -early-write-after-message -ech-config-list
    -ech-is-retry-config -ech-server-config -ech-server-key -expect-advertised-alpn
    -expect-alpn -expect-certificate-types -expect-channel-id -expect-cipher
    -expect-cipher-aes -expect-cipher-no-aes -expect-client-ca-list -expect-curve-id
    -expect-early-data-reason -expect-ech-name-override -expect-ech-retry-configs
    -expect-msg-callback -expect-next-proto -expect-ocsp-response
    -expect-peer-application-settings -expect-peer-available-trust-anchors
    -expect-peer-cert-file -expect-peer-certificate-type -expect-peer-rpk-sha256
    -expect-peer-signature-algorithm -expect-peer-verify-pref
    -expect-quic-transport-params -expect-selected-credential -expect-server-name
    -expect-signed-cert-timestamps -expect-ticket-age-skew -expect-total-renegotiations
    -expect-version -export-context -export-keying-material -export-label
    -fail-cert-callback-alert -handshaker-path -host-name -initial-timeout-duration-ms
    -install-one-cert-compression-alg -key-file -key-shares -max-cert-list
    -max-send-fragment -max-version -min-version -mtu -ocsp-response -pake-client-id
    -pake-context -pake-password -pake-server-id -port -private-key-delay-ms -psk
    -psk-identity -psk-importer-context -psk-importer-identity -psk-importer-key
    -quic-early-data-context -quic-transport-params -quic-use-legacy-codepoint -read-size
    -repeat-shim-initial-write -request-server-padding -requested-trust-anchors
    -resume-count -resumption-delay -select-alpn -select-next-proto -send-channel-id
    -server-supported-groups-hint -session-id-context -shim-id -shim-initial-write
    -signed-cert-timestamps -signing-prefs -srtp-profiles -ticket-key -tls13-ciphers
    -tls13-ciphers-flags -trust-cert -use-client-ca-list -verify-prefs -write-hint-trace
    -write-settings)

  # Accepted and ignored, because they change nothing for HeDTLS:
  #   -async: BoringSSL's own non-blocking I/O test mode; HeDTLS has no I/O
  #   -implicit-handshake: BoringSSL's handshake-on-first-read mode; HeDTLS
  #     always handshakes on the first datagram
  #   -no-ticket: HeDTLS never issues session tickets
  #   -no-tls13, -no-tls11, -no-tls1: HeDTLS only speaks DTLS 1.2
  #   -expect-session-miss: HeDTLS never resumes a session
  @ignored ~w(-async -implicit-handshake -no-ticket -no-tls13 -no-tls11 -no-tls1
    -expect-session-miss)

  # Ignored with their value: -read-size is how much BoringSSL's shim reads
  # at once; HeDTLS gives whole records
  @ignored_with_value ~w(-read-size)

  @doc """
  Parses `argv`. Returns `{:ok, flags}`, `{:unimplemented, flag}` for the
  first flag we can't honour, or `{:error, message}` for a flag missing its
  value or with a bad one.

  ## Examples

      iex> {:ok, flags} = HeDTLS.Test.Bogo.Flags.parse(~w(-port 4000 -shim-id 7 -server -dtls))
      iex> {flags.port, flags.shim_id, flags.server, flags.dtls}
      {4000, 7, true, true}

      iex> HeDTLS.Test.Bogo.Flags.parse(~w(-server -select-alpn foo))
      {:unimplemented, "-select-alpn"}

      iex> {:ok, flags} = HeDTLS.Test.Bogo.Flags.parse(~w(-on-resume-select-alpn foo -on-initial-mtu 512))
      iex> flags.mtu
      512

  """
  @spec parse([String.t()]) :: {:ok, t()} | {:unimplemented, String.t()} | {:error, String.t()}
  def parse(argv), do: parse(argv, %__MODULE__{})

  # Parses one flag (and its value) at a time.
  #
  #   parse(["-server"], %Flags{}) #=> {:ok, %Flags{server: true}}
  defp parse([], flags), do: {:ok, flags}

  defp parse([flag | rest], flags) do
    cond do
      prefixed = strip(flag, ["-on-initial", "-on-shim"]) ->
        parse([prefixed | rest], flags)

      skipped = strip(flag, ["-on-resume", "-on-retry", "-on-handshaker"]) ->
        parse(skip_value(skipped, rest), flags)

      flag in @ignored ->
        parse(rest, flags)

      flag in @ignored_with_value ->
        parse(skip_value(flag, rest), flags)

      true ->
        with {:ok, flags, rest} <- one(flag, rest, flags), do: parse(rest, flags)
    end
  end

  # The flag without one of the prefixes, or nil.
  #
  #   strip("-on-initial-mtu", ["-on-initial"]) #=> "-mtu"
  #   strip("-mtu", ["-on-initial"]) #=> nil
  defp strip(flag, prefixes) do
    Enum.find_value(prefixes, fn prefix ->
      if String.starts_with?(flag, prefix <> "-"), do: String.replace_prefix(flag, prefix, "")
    end)
  end

  # Drops the flag's value from the rest of the line, if it takes one.
  #
  #   skip_value("-mtu", ["512", "-server"]) #=> ["-server"]
  #   skip_value("-async", ["-server"]) #=> ["-server"]
  defp skip_value(flag, rest) do
    if flag in @with_value, do: Enum.drop(rest, 1), else: rest
  end

  # Applies one flag we know. Returns the new flags and the rest of the line.
  #
  #   one("-mtu", ["512"], %Flags{}) #=> {:ok, %Flags{mtu: 512}, []}
  #   one("-cipher", ["ALL"], %Flags{}) #=> {:unimplemented, "-cipher"}
  defp one("-server", rest, flags), do: {:ok, %{flags | server: true}, rest}
  defp one("-dtls", rest, flags), do: {:ok, %{flags | dtls: true}, rest}
  defp one("-ipv6", rest, flags), do: {:ok, %{flags | ipv6: true}, rest}

  defp one("-is-handshaker-supported", rest, flags),
    do: {:ok, %{flags | handshaker_query: true}, rest}

  defp one("-shim-writes-first", rest, flags), do: {:ok, %{flags | shim_writes_first: true}, rest}
  defp one("-shim-shuts-down", rest, flags), do: {:ok, %{flags | shim_shuts_down: true}, rest}

  # BoringSSL's -verify-peer on a server asks for a certificate without
  # requiring one; -require-any-client-certificate requires one
  defp one("-verify-peer", rest, flags),
    do: {:ok, %{flags | verify: max_verify(flags.verify, :optional)}, rest}

  defp one("-require-any-client-certificate", rest, flags),
    do: {:ok, %{flags | verify: :required}, rest}

  defp one("-enable-all-curves", rest, flags),
    do: {:ok, %{flags | curves: [29, 23]}, rest}

  defp one(flag, [value | rest], flags) when flag in @with_value do
    case value(flag, value, flags) do
      {:ok, flags} -> {:ok, flags, rest}
      other -> other
    end
  end

  defp one(flag, [], _flags) when flag in @with_value, do: {:error, "#{flag} needs a value"}
  defp one(flag, _rest, _flags), do: {:unimplemented, flag}

  # Applies a flag with a value.
  #
  #   value("-port", "4000", %Flags{}) #=> {:ok, %Flags{port: 4000}}
  defp value("-port", value, flags), do: int(value, &%{flags | port: &1})
  defp value("-shim-id", value, flags), do: int(value, &%{flags | shim_id: &1})
  defp value("-cert-file", value, flags), do: {:ok, %{flags | cert_file: value}}
  defp value("-key-file", value, flags), do: {:ok, %{flags | key_file: value}}
  defp value("-trust-cert", value, flags), do: {:ok, %{flags | trust_cert: value}}
  defp value("-min-version", value, flags), do: int(value, &%{flags | min_version: &1})
  defp value("-max-version", value, flags), do: int(value, &%{flags | max_version: &1})
  defp value("-expect-version", value, flags), do: int(value, &%{flags | expect_version: &1})
  defp value("-expect-curve-id", value, flags), do: int(value, &%{flags | expect_curve_id: &1})
  defp value("-mtu", value, flags), do: int(value, &%{flags | mtu: &1})
  defp value("-shim-initial-write", value, flags), do: {:ok, %{flags | shim_initial_write: value}}

  defp value("-expect-peer-cert-file", value, flags),
    do: {:ok, %{flags | expect_peer_cert_file: value}}

  defp value("-initial-timeout-duration-ms", value, flags),
    do: int(value, &%{flags | initial_timeout_ms: &1})

  # -curves is repeated, one curve ID each time, in preference order
  defp value("-curves", value, flags),
    do: int(value, &%{flags | curves: (flags.curves || []) ++ [&1]})

  # No resumption: only a count of 0 can be honoured
  defp value("-resume-count", "0", flags), do: {:ok, flags}
  defp value(flag, _value, _flags), do: {:unimplemented, flag}

  # Parses an integer value and applies it.
  #
  #   int("12", &%{flags | mtu: &1}) #=> {:ok, %Flags{mtu: 12}}
  #   int("x", fun) #=> {:error, "not an integer: x"}
  defp int(value, apply) do
    case Integer.parse(value) do
      {n, ""} -> {:ok, apply.(n)}
      _ -> {:error, "not an integer: #{value}"}
    end
  end

  # The stricter of two verify modes.
  #
  #   max_verify(:required, :optional) #=> :required
  defp max_verify(:required, _mode), do: :required
  defp max_verify(_current, mode), do: mode
end
