defmodule HeDTLS.Handshake.ClientHello do
  @moduledoc """
  The client's first message (RFC 6347, section 4.2.1): what it supports,
  and the cookie from a HelloVerifyRequest once it has one.

  `version` is the number on the wire (`0xFEFD` is DTLS 1.2); `extensions`
  are raw `{type, data}` pairs, read with `HeDTLS.Handshake.Extensions`.
  """
  @enforce_keys [:version, :random, :session_id, :cookie, :cipher_suites]
  defstruct @enforce_keys ++ [compression_methods: [0], extensions: []]

  @type t() :: %__MODULE__{
          version: 0..0xFFFF,
          random: <<_::256>>,
          session_id: binary(),
          cookie: binary(),
          cipher_suites: [0..0xFFFF],
          compression_methods: [0..255],
          extensions: [HeDTLS.Handshake.Extensions.extension()]
        }
end

defmodule HeDTLS.Handshake.ServerHello do
  @moduledoc """
  The server's choice of version, cipher suite and extensions
  (RFC 5246, section 7.4.1.3).
  """
  @enforce_keys [:version, :random, :session_id, :cipher_suite]
  defstruct @enforce_keys ++ [compression_method: 0, extensions: []]

  @type t() :: %__MODULE__{
          version: 0..0xFFFF,
          random: <<_::256>>,
          session_id: binary(),
          cipher_suite: 0..0xFFFF | nil,
          compression_method: 0..255,
          extensions: [HeDTLS.Handshake.Extensions.extension()]
        }
end

defmodule HeDTLS.Handshake.HelloVerifyRequest do
  @moduledoc """
  The server's answer to a ClientHello without a valid cookie
  (RFC 6347, section 4.2.1). `version` is usually `0xFEFF` (DTLS 1.0).
  """
  @enforce_keys [:version, :cookie]
  defstruct @enforce_keys

  @type t() :: %__MODULE__{version: 0..0xFFFF, cookie: binary()}
end

defmodule HeDTLS.Handshake.Certificate do
  @moduledoc """
  A certificate chain, leaf first, each certificate DER-encoded
  (RFC 5246, section 7.4.2). A client without a certificate sends an empty list.
  """
  @enforce_keys [:certificates]
  defstruct @enforce_keys

  @type t() :: %__MODULE__{certificates: [binary()]}
end

defmodule HeDTLS.Handshake.ServerKeyExchange do
  @moduledoc """
  The server's ECDHE public key and its signature over the handshake randoms
  (RFC 8422, section 5.4). `scheme` and `signature` are `nil` only in
  anonymous key exchange, which HeDTLS never offers.
  """
  @enforce_keys [:group, :public_key, :scheme, :signature]
  defstruct @enforce_keys

  @type t() :: %__MODULE__{
          group: atom(),
          public_key: binary(),
          scheme: atom() | 0..0xFFFF | nil,
          signature: binary() | nil
        }
end

defmodule HeDTLS.Handshake.CertificateRequest do
  @moduledoc """
  The server asking for a client certificate (RFC 5246, section 7.4.4):
  certificate types, signature schemes and accepted CA names (DER).
  """
  @enforce_keys [:certificate_types, :schemes, :authorities]
  defstruct @enforce_keys

  @type t() :: %__MODULE__{
          certificate_types: [atom() | 0..255],
          schemes: [atom() | 0..0xFFFF],
          authorities: [binary()]
        }
end

defmodule HeDTLS.Handshake.ServerHelloDone do
  @moduledoc "The end of the server's first flight (RFC 5246, section 7.4.5). It has no fields."
  defstruct []

  @type t() :: %__MODULE__{}
end

defmodule HeDTLS.Handshake.CertificateVerify do
  @moduledoc """
  The client's signature over the handshake so far, proving it holds the
  key of its certificate (RFC 5246, section 7.4.8).
  """
  @enforce_keys [:scheme, :signature]
  defstruct @enforce_keys

  @type t() :: %__MODULE__{scheme: atom() | 0..0xFFFF, signature: binary()}
end

defmodule HeDTLS.Handshake.ClientKeyExchange do
  @moduledoc "The client's ECDHE public key (RFC 8422, section 5.7)."
  @enforce_keys [:public_key]
  defstruct @enforce_keys

  @type t() :: %__MODULE__{public_key: binary()}
end

defmodule HeDTLS.Handshake.Finished do
  @moduledoc "The hash of the whole handshake, under the new keys (RFC 5246, section 7.4.9)."
  @enforce_keys [:verify_data]
  defstruct @enforce_keys

  @type t() :: %__MODULE__{verify_data: binary()}
end

defmodule HeDTLS.Handshake.Messages do
  @moduledoc """
  Encodes and decodes the body of each DTLS 1.2 handshake message, without
  the 12-byte handshake header (see `HeDTLS.Handshake` for that).

  Decoding is strict about framing: lengths must match and no bytes may be
  left over, or the result is `{:error, :decode_error}`. A well-formed value
  HeDTLS can't accept, such as an unknown curve in a ServerKeyExchange, is
  `{:error, :illegal_parameter}`. Values HeDTLS has no name for (cipher
  suites, signature schemes) pass through as numbers; the handshake decides
  what to do with them.
  """

  alias HeDTLS.Handshake.{Codes, Extensions}

  alias HeDTLS.Handshake.{
    Certificate,
    CertificateRequest,
    CertificateVerify,
    ClientHello,
    ClientKeyExchange,
    Finished,
    HelloVerifyRequest,
    ServerHello,
    ServerHelloDone,
    ServerKeyExchange
  }

  @typedoc "Any handshake message HeDTLS reads or writes."
  @type message() ::
          ClientHello.t()
          | ServerHello.t()
          | HelloVerifyRequest.t()
          | Certificate.t()
          | ServerKeyExchange.t()
          | CertificateRequest.t()
          | ServerHelloDone.t()
          | CertificateVerify.t()
          | ClientKeyExchange.t()
          | Finished.t()

  @types %{
    ClientHello => :client_hello,
    ServerHello => :server_hello,
    HelloVerifyRequest => :hello_verify_request,
    Certificate => :certificate,
    ServerKeyExchange => :server_key_exchange,
    CertificateRequest => :certificate_request,
    ServerHelloDone => :server_hello_done,
    CertificateVerify => :certificate_verify,
    ClientKeyExchange => :client_key_exchange,
    Finished => :finished
  }

  # ECCurveType named_curve (RFC 8422, section 5.4)
  @named_curve 3

  @doc """
  Returns the handshake type of a message.

  ## Examples

      iex> HeDTLS.Handshake.Messages.type(%HeDTLS.Handshake.ServerHelloDone{})
      :server_hello_done

  """
  @spec type(message()) :: atom()
  def type(%module{}), do: Map.fetch!(@types, module)

  @doc """
  Builds the body of a handshake message.

  ## Examples

      iex> HeDTLS.Handshake.Messages.encode(%HeDTLS.Handshake.HelloVerifyRequest{version: 0xFEFF, cookie: <<1, 2>>})
      {:ok, <<254, 255, 2, 1, 2>>}

      iex> HeDTLS.Handshake.Messages.encode(%HeDTLS.Handshake.ClientKeyExchange{public_key: :binary.copy(<<0>>, 256)})
      {:error, :public_key_too_long}

  """
  @spec encode(message()) :: {:ok, binary()} | {:error, atom()}
  def encode(%ClientHello{} = hello) do
    with :ok <- check_random(hello.random),
         :ok <- check(byte_size(hello.session_id) <= 32, :session_id_too_long),
         :ok <- check(byte_size(hello.cookie) <= 255, :cookie_too_long),
         {:ok, suites} <- encode_suites(hello.cipher_suites),
         {:ok, methods} <- encode_compression_methods(hello.compression_methods),
         {:ok, extensions} <- encode_extensions(hello.extensions) do
      {:ok,
       <<hello.version::16, hello.random::binary, byte_size(hello.session_id),
         hello.session_id::binary, byte_size(hello.cookie), hello.cookie::binary, suites::binary,
         methods::binary, extensions::binary>>}
    end
  end

  def encode(%ServerHello{} = hello) do
    with :ok <- check(hello.cipher_suite in 0..0xFFFF//1, :cipher_suite_unset),
         :ok <- check_random(hello.random),
         :ok <- check(byte_size(hello.session_id) <= 32, :session_id_too_long),
         {:ok, extensions} <- encode_extensions(hello.extensions) do
      {:ok,
       <<hello.version::16, hello.random::binary, byte_size(hello.session_id),
         hello.session_id::binary, hello.cipher_suite::16, hello.compression_method,
         extensions::binary>>}
    end
  end

  def encode(%HelloVerifyRequest{version: version, cookie: cookie}) do
    with :ok <- check(byte_size(cookie) <= 255, :cookie_too_long) do
      {:ok, <<version::16, byte_size(cookie), cookie::binary>>}
    end
  end

  def encode(%Certificate{certificates: certificates}) do
    list = for der <- certificates, into: <<>>, do: <<byte_size(der)::24, der::binary>>

    with :ok <- check(byte_size(list) < 0x1000000, :too_large) do
      {:ok, <<byte_size(list)::24, list::binary>>}
    end
  end

  def encode(%ServerKeyExchange{} = exchange) do
    with {:ok, group} <- code(:group, exchange.group, :bad_group),
         :ok <- check(byte_size(exchange.public_key) in 1..255, :public_key_too_long),
         {:ok, signed} <- encode_signature(exchange.scheme, exchange.signature) do
      {:ok,
       <<@named_curve, group::16, byte_size(exchange.public_key), exchange.public_key::binary,
         signed::binary>>}
    end
  end

  def encode(%CertificateRequest{} = request) do
    with :ok <- check(length(request.certificate_types) <= 255, :certificate_types_too_long),
         {:ok, types} <- codes(:certificate_type, request.certificate_types, 8),
         {:ok, schemes} <- codes(:scheme, request.schemes, 16),
         :ok <- check(byte_size(schemes) <= 0xFFFF, :too_large),
         {:ok, authorities} <- encode_authorities(request.authorities) do
      {:ok,
       <<byte_size(types), types::binary, byte_size(schemes)::16, schemes::binary,
         authorities::binary>>}
    end
  end

  def encode(%ServerHelloDone{}), do: {:ok, <<>>}

  def encode(%CertificateVerify{scheme: scheme, signature: signature}),
    do: encode_signature(scheme, signature)

  def encode(%ClientKeyExchange{public_key: key}) do
    with :ok <- check(byte_size(key) <= 255, :public_key_too_long),
         :ok <- check(byte_size(key) > 0, :bad_public_key) do
      {:ok, <<byte_size(key), key::binary>>}
    end
  end

  def encode(%Finished{verify_data: verify_data}), do: {:ok, verify_data}

  @doc """
  Reads the body of a handshake message of the given type.

  ## Examples

      iex> HeDTLS.Handshake.Messages.decode(:finished, <<1, 2, 3>>)
      {:ok, %HeDTLS.Handshake.Finished{verify_data: <<1, 2, 3>>}}

      iex> HeDTLS.Handshake.Messages.decode(:client_key_exchange, <<5, 1>>)
      {:error, :decode_error}

      iex> HeDTLS.Handshake.Messages.decode(:hello_request, <<>>)
      {:error, :unexpected_message}

  """
  @spec decode(atom() | non_neg_integer(), binary()) ::
          {:ok, message()} | {:error, :decode_error | :illegal_parameter | :unexpected_message}
  def decode(:client_hello, <<version::16, random::binary-size(32), length, rest::binary>>)
      when length <= 32 do
    with <<session_id::binary-size(^length), cookie_length, rest::binary>> <- rest,
         <<cookie::binary-size(^cookie_length), suites_length::16, rest::binary>> <- rest,
         true <- rem(suites_length, 2) == 0,
         <<suites::binary-size(^suites_length), methods_length, rest::binary>> <- rest,
         <<methods::binary-size(^methods_length), rest::binary>> <- rest,
         {:ok, extensions} <- decode_extensions(rest) do
      {:ok,
       %ClientHello{
         version: version,
         random: random,
         session_id: session_id,
         cookie: cookie,
         cipher_suites: for(<<suite::16 <- suites>>, do: suite),
         compression_methods: for(<<method <- methods>>, do: method),
         extensions: extensions
       }}
    else
      _ -> {:error, :decode_error}
    end
  end

  def decode(:server_hello, <<version::16, random::binary-size(32), length, rest::binary>>)
      when length <= 32 do
    with <<session_id::binary-size(^length), suite::16, method, rest::binary>> <- rest,
         {:ok, extensions} <- decode_extensions(rest) do
      {:ok,
       %ServerHello{
         version: version,
         random: random,
         session_id: session_id,
         cipher_suite: suite,
         compression_method: method,
         extensions: extensions
       }}
    else
      _ -> {:error, :decode_error}
    end
  end

  def decode(:hello_verify_request, <<version::16, length, cookie::binary-size(length)>>),
    do: {:ok, %HelloVerifyRequest{version: version, cookie: cookie}}

  def decode(:certificate, <<length::24, list::binary-size(length)>>) do
    case decode_vectors(list, 24, []) do
      {:ok, certificates} -> {:ok, %Certificate{certificates: certificates}}
      :error -> {:error, :decode_error}
    end
  end

  def decode(:server_key_exchange, <<@named_curve, group::16, length, rest::binary>>)
      when length > 0 do
    with <<key::binary-size(^length), rest::binary>> <- rest,
         {:ok, scheme, signature} <- decode_signature(rest),
         group when is_atom(group) <- Codes.decode(:group, group) do
      {:ok,
       %ServerKeyExchange{group: group, public_key: key, scheme: scheme, signature: signature}}
    else
      group when is_integer(group) -> {:error, :illegal_parameter}
      _ -> {:error, :decode_error}
    end
  end

  def decode(:server_key_exchange, <<@named_curve, group::16, _rest::binary>>) do
    if is_integer(Codes.decode(:group, group)),
      do: {:error, :illegal_parameter},
      else: {:error, :decode_error}
  end

  def decode(:server_key_exchange, <<curve_type, _, _::binary>>) when curve_type != @named_curve,
    do: {:error, :illegal_parameter}

  def decode(
        :certificate_request,
        <<types_length, types::binary-size(types_length), rest::binary>>
      ) do
    with <<schemes_length::16, schemes::binary-size(schemes_length), rest::binary>> <- rest,
         true <- rem(schemes_length, 2) == 0,
         <<authorities_length::16, authorities::binary-size(authorities_length)>> <- rest,
         {:ok, authorities} <- decode_vectors(authorities, 16, []) do
      {:ok,
       %CertificateRequest{
         certificate_types: for(<<code <- types>>, do: Codes.decode(:certificate_type, code)),
         schemes: for(<<code::16 <- schemes>>, do: Codes.decode(:scheme, code)),
         authorities: authorities
       }}
    else
      _ -> {:error, :decode_error}
    end
  end

  def decode(:server_hello_done, <<>>), do: {:ok, %ServerHelloDone{}}

  def decode(:certificate_verify, body) do
    case decode_signature(body) do
      {:ok, scheme, signature} when scheme != nil ->
        {:ok, %CertificateVerify{scheme: scheme, signature: signature}}

      _ ->
        {:error, :decode_error}
    end
  end

  def decode(:client_key_exchange, <<length, key::binary-size(length)>>) when length > 0,
    do: {:ok, %ClientKeyExchange{public_key: key}}

  def decode(:finished, verify_data), do: {:ok, %Finished{verify_data: verify_data}}

  def decode(type, _body) when type in [:hello_request] or is_integer(type),
    do: {:error, :unexpected_message}

  def decode(_type, _body), do: {:error, :decode_error}

  # Returns :ok when `condition` holds, or the error.
  #
  #   check(true, :too_large)  #=> :ok
  #   check(false, :too_large) #=> {:error, :too_large}
  defp check(true, _reason), do: :ok
  defp check(false, reason), do: {:error, reason}

  # Randoms are always 32 bytes.
  #
  #   check_random(:binary.copy(<<0>>, 32)) #=> :ok
  #   check_random(<<0>>)                   #=> {:error, :bad_random}
  defp check_random(random) when is_binary(random) and byte_size(random) == 32, do: :ok
  defp check_random(_random), do: {:error, :bad_random}

  # Returns the code for a named value, or `reason` if it has none.
  #
  #   code(:group, :x25519, :bad_group) #=> {:ok, 29}
  #   code(:group, :nope, :bad_group)   #=> {:error, :bad_group}
  defp code(kind, value, reason) do
    case Codes.encode(kind, value) do
      {:ok, code} -> {:ok, code}
      :error -> {:error, reason}
    end
  end

  # Builds a list of codes, each `bits` wide, without a length.
  #
  #   codes(:scheme, [:rsa_pkcs1_sha256], 16) #=> {:ok, <<4, 1>>}
  #   codes(:scheme, [:nope], 16)             #=> {:error, :bad_value}
  defp codes(kind, values, bits) do
    Enum.reduce_while(values, {:ok, <<>>}, fn value, {:ok, acc} ->
      case Codes.encode(kind, value) do
        {:ok, code} -> {:cont, {:ok, <<acc::binary, code::size(bits)>>}}
        :error -> {:halt, {:error, :bad_value}}
      end
    end)
  end

  # Builds the cipher suite list with its 2-byte length.
  #
  #   encode_suites([0xC02B]) #=> {:ok, <<0, 2, 192, 43>>}
  defp encode_suites(suites) do
    with {:ok, list} <- numbers(suites, 16),
         :ok <- check(byte_size(list) <= 0xFFFE, :cipher_suites_too_long) do
      {:ok, <<byte_size(list)::16, list::binary>>}
    end
  end

  # Builds the compression method list with its 1-byte length.
  #
  #   encode_compression_methods([0]) #=> {:ok, <<1, 0>>}
  defp encode_compression_methods(methods) do
    with :ok <- check(length(methods) <= 255, :compression_methods_too_long),
         {:ok, list} <- numbers(methods, 8) do
      {:ok, <<byte_size(list), list::binary>>}
    end
  end

  # Packs integers, each `bits` wide.
  #
  #   numbers([1, 2], 8)   #=> {:ok, <<1, 2>>}
  #   numbers([256], 8)    #=> {:error, :bad_value}
  defp numbers(values, bits) do
    if Enum.all?(values, &(is_integer(&1) and &1 >= 0 and &1 < Bitwise.bsl(1, bits))),
      do: {:ok, for(value <- values, into: <<>>, do: <<value::size(bits)>>)},
      else: {:error, :bad_value}
  end

  # Builds the extensions block of a hello.
  #
  #   encode_extensions([]) #=> {:ok, <<0, 0>>}
  defp encode_extensions(extensions) do
    case Extensions.encode_list(extensions) do
      {:ok, block} -> {:ok, block}
      {:error, :too_large} -> {:error, :extensions_too_long}
      {:error, reason} -> {:error, reason}
    end
  end

  # Reads what follows the fixed fields of a hello: nothing, or an extensions
  # block that uses up the rest.
  #
  #   decode_extensions(<<>>)         #=> {:ok, []}
  #   decode_extensions(<<0, 0>>)     #=> {:ok, []}
  #   decode_extensions(<<0, 0, 1>>)  #=> {:error, :decode_error}
  defp decode_extensions(<<>>), do: {:ok, []}
  defp decode_extensions(block), do: Extensions.decode_list(block)

  # Builds a signature: scheme, 2-byte length, bytes. `nil` scheme means no
  # signature at all (anonymous key exchange).
  #
  #   encode_signature(:ecdsa_secp256r1_sha256, <<1>>) #=> {:ok, <<4, 3, 0, 1, 1>>}
  #   encode_signature(nil, nil)                       #=> {:ok, <<>>}
  defp encode_signature(nil, nil), do: {:ok, <<>>}

  defp encode_signature(scheme, signature) when is_binary(signature) do
    with {:ok, code} <- code(:scheme, scheme, :bad_signature_scheme),
         :ok <- check(byte_size(signature) <= 0xFFFF, :too_large) do
      {:ok, <<code::16, byte_size(signature)::16, signature::binary>>}
    end
  end

  defp encode_signature(_scheme, _signature), do: {:error, :bad_signature_scheme}

  # Reads a signature that must use up the bytes; nothing at all is the
  # anonymous case.
  #
  #   decode_signature(<<4, 3, 0, 1, 9>>) #=> {:ok, :ecdsa_secp256r1_sha256, <<9>>}
  #   decode_signature(<<>>)              #=> {:ok, nil, nil}
  defp decode_signature(<<>>), do: {:ok, nil, nil}

  defp decode_signature(<<scheme::16, length::16, signature::binary-size(length)>>),
    do: {:ok, Codes.decode(:scheme, scheme), signature}

  defp decode_signature(_bytes), do: :error

  # Builds the certificate_authorities list: each name with a 2-byte length,
  # all behind a 2-byte length.
  #
  #   encode_authorities(["test"]) #=> {:ok, <<0, 6, 0, 4, "test">>}
  defp encode_authorities(names) do
    list = for name <- names, into: <<>>, do: <<byte_size(name)::16, name::binary>>

    with :ok <- check(byte_size(list) <= 0xFFFF, :too_large) do
      {:ok, <<byte_size(list)::16, list::binary>>}
    end
  end

  # Reads a list of vectors, each with a length of `bits` bits, until the
  # bytes are used up.
  #
  #   decode_vectors(<<0, 1, 7>>, 16, []) #=> {:ok, [<<7>>]}
  #   decode_vectors(<<0, 2, 7>>, 16, []) #=> :error
  defp decode_vectors(<<>>, _bits, acc), do: {:ok, Enum.reverse(acc)}

  defp decode_vectors(bytes, bits, acc) do
    case bytes do
      <<length::size(^bits), value::binary-size(length), rest::binary>> ->
        decode_vectors(rest, bits, [value | acc])

      _ ->
        :error
    end
  end
end
