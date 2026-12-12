defmodule HeDTLS.Test.GnutlsClient do
  @moduledoc """
  Runs GnuTLS's `gnutls-cli` as a DTLS 1.2 client, through an Erlang port:
  what is written to the port goes to the server as application data, and
  what the server sends comes out of the port.

      {:ok, client} = GnutlsClient.start(port, cacerts)
      GnutlsClient.write(client, "hello")
      GnutlsClient.read_until(client, "reply", 2_000)

  Only for interop tests; `available?/0` says whether `gnutls-cli` is
  installed. Writing, reading and stopping work as in
  `HeDTLS.Test.OpensslClient`, since both are ports.
  """

  alias HeDTLS.Test.OpensslClient

  @doc """
  Whether a `gnutls-cli` binary is on the PATH.

  ## Examples

      iex> is_boolean(HeDTLS.Test.GnutlsClient.available?())
      true

  """
  @spec available?() :: boolean()
  def available?, do: System.find_executable("gnutls-cli") != nil

  @doc """
  Starts `gnutls-cli --udp` against 127.0.0.1:`port`, offering only DTLS
  1.2 and trusting `cacerts` (DER). The server certificate is checked,
  name included: the test certificates name this host
  (`:net_adm.localhost/0`).

  Options:

    * `:priority` - added to the GnuTLS priority string after the DTLS 1.2
      part (`"-CIPHER-ALL:+AES-128-GCM"`...)
    * `:mtu` - the client's datagram size (`--mtu`)
    * `:cert` - `{certfile, keyfile}` to send a client certificate

  ## Examples

      # See test/interop/gnutls_client_test.exs
      iex> is_function(&HeDTLS.Test.GnutlsClient.start/3)
      true

  """
  @spec start(:inet.port_number(), [binary()], keyword()) :: {:ok, port()}
  def start(port, cacerts, options \\ []) do
    cafile =
      Path.join(System.tmp_dir!(), "he_dtls_gnutls_ca_#{System.unique_integer([:positive])}.pem")

    File.write!(
      cafile,
      :public_key.pem_encode(for der <- cacerts, do: {:Certificate, der, :not_encrypted})
    )

    priority =
      Enum.join(["NORMAL:-VERS-ALL:+VERS-DTLS1.2" | List.wrap(options[:priority])], ":")

    args =
      ["--udp", "--port", "#{port}", "--x509cafile", cafile, "--priority", priority] ++
        ["--verify-hostname", "#{:net_adm.localhost()}"] ++
        mtu_args(options[:mtu]) ++ cert_args(options[:cert]) ++ ["127.0.0.1"]

    port =
      Port.open({:spawn_executable, System.find_executable("gnutls-cli")}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        args: args
      ])

    {:ok, port}
  end

  @doc """
  Sends `data` to the server as application data.

  ## Examples

      # See test/interop/gnutls_client_test.exs
      iex> is_function(&HeDTLS.Test.GnutlsClient.write/2)
      true

  """
  @spec write(port(), iodata()) :: true
  defdelegate write(client, data), to: OpensslClient

  @doc """
  Reads the client's output until it contains `text`. Returns
  `{:ok, output}`, `{:exit, status, output}` if gnutls-cli stopped, or
  `{:timeout, output}`.

  ## Examples

      # See test/interop/gnutls_client_test.exs
      iex> is_function(&HeDTLS.Test.GnutlsClient.read_until/3)
      true

  """
  @spec read_until(port(), String.t(), timeout()) ::
          {:ok, binary()} | {:exit, integer(), binary()} | {:timeout, binary()}
  defdelegate read_until(client, text, timeout), to: OpensslClient

  @doc """
  Stops the client if it is still running.

  ## Examples

      # See test/interop/gnutls_client_test.exs
      iex> is_function(&HeDTLS.Test.GnutlsClient.stop/1)
      true

  """
  @spec stop(port()) :: :ok
  defdelegate stop(client), to: OpensslClient

  # The --mtu argument, if a size was given.
  #
  #   mtu_args(512) #=> ["--mtu", "512"]
  #   mtu_args(nil) #=> []
  defp mtu_args(nil), do: []
  defp mtu_args(size), do: ["--mtu", "#{size}"]

  # The client certificate arguments, if files were given.
  #
  #   cert_args({"c.pem", "k.pem"}) #=> ["--x509certfile", "c.pem", "--x509keyfile", "k.pem"]
  #   cert_args(nil) #=> []
  defp cert_args(nil), do: []
  defp cert_args({cert, key}), do: ["--x509certfile", cert, "--x509keyfile", key]
end
