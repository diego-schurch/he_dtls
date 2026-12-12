defmodule HeDTLS.Test.OpensslClient do
  @moduledoc """
  Runs OpenSSL's `s_client` as a DTLS 1.2 client, through an Erlang port:
  what is written to the port goes to the server as application data, and
  what the server sends comes out of the port.

      {:ok, client} = OpensslClient.start(port, cacerts)
      OpensslClient.write(client, "hello")
      OpensslClient.read_until(client, "reply", 2_000)

  Only for interop tests; `available?/0` says whether `openssl` is
  installed.
  """

  @doc """
  Whether an `openssl` binary is on the PATH.

  ## Examples

      iex> is_boolean(HeDTLS.Test.OpensslClient.available?())
      true

  """
  @spec available?() :: boolean()
  def available?, do: System.find_executable("openssl") != nil

  @doc """
  Starts `openssl s_client -dtls1_2` against 127.0.0.1:`port`, trusting
  `cacerts` (DER) and failing if the server certificate doesn't check out.
  `extra` is added to the command line (`["-mtu", "512"]`...).

  ## Examples

      # See test/interop/openssl_client_test.exs
      iex> is_function(&HeDTLS.Test.OpensslClient.start/3)
      true

  """
  @spec start(:inet.port_number(), [binary()], [String.t()]) :: {:ok, port()}
  def start(port, cacerts, extra \\ []) do
    cafile =
      Path.join(System.tmp_dir!(), "he_dtls_openssl_ca_#{System.unique_integer([:positive])}.pem")

    File.write!(
      cafile,
      :public_key.pem_encode(for der <- cacerts, do: {:Certificate, der, :not_encrypted})
    )

    args =
      ["s_client", "-dtls1_2", "-connect", "127.0.0.1:#{port}", "-CAfile", cafile] ++
        ["-verify_return_error", "-quiet"] ++ extra

    port =
      Port.open({:spawn_executable, System.find_executable("openssl")}, [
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

      # See test/interop/openssl_client_test.exs
      iex> is_function(&HeDTLS.Test.OpensslClient.write/2)
      true

  """
  @spec write(port(), iodata()) :: true
  def write(client, data), do: Port.command(client, data)

  @doc """
  Reads the client's output until it contains `text`. Returns
  `{:ok, output}`, `{:exit, status, output}` if openssl stopped, or
  `{:timeout, output}`.

  ## Examples

      # See test/interop/openssl_client_test.exs
      iex> is_function(&HeDTLS.Test.OpensslClient.read_until/3)
      true

  """
  @spec read_until(port(), String.t(), timeout()) ::
          {:ok, binary()} | {:exit, integer(), binary()} | {:timeout, binary()}
  def read_until(client, text, timeout), do: read_until(client, text, timeout, "")

  @doc """
  Stops the client if it is still running.

  ## Examples

      # See test/interop/openssl_client_test.exs
      iex> is_function(&HeDTLS.Test.OpensslClient.stop/1)
      true

  """
  @spec stop(port()) :: :ok
  def stop(client) do
    case Port.info(client, :os_pid) do
      {:os_pid, pid} ->
        Port.close(client)
        System.cmd("kill", ["#{pid}"], stderr_to_stdout: true)
        :ok

      nil ->
        :ok
    end
  end

  # Collects output until it holds `text`, the port exits, or time runs out.
  #
  #   read_until(port, "hi", 1000, "") #=> {:ok, "...hi..."}
  defp read_until(client, text, timeout, acc) do
    if String.contains?(acc, text) do
      {:ok, acc}
    else
      receive do
        {^client, {:data, data}} -> read_until(client, text, timeout, acc <> data)
        {^client, {:exit_status, status}} -> {:exit, status, acc}
      after
        timeout -> {:timeout, acc}
      end
    end
  end
end
