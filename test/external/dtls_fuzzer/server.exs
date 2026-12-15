# A HeDTLS server for DTLS-Fuzzer to learn: a UDP server on 127.0.0.1 that
# routes datagrams like Heliostat will (cookie check, one conn per client
# address) and runs until killed. Events are printed unless --quiet.
#
#   MIX_ENV=test mix run test/external/dtls_fuzzer/server.exs \
#     --port 20000 --cert cert.pem --key key.pem --cafile ca.pem --verify required \
#     --retransmit 60000 --idle 5000
#
# --retransmit sets the retransmission timer (ms). Learning needs it far
# longer than a test run: a flight resent after the usual second shows up
# in whichever step of the test is running then, and the learner takes
# that timing for non-determinism. DTLS-Fuzzer's own setups do the same
# (Scandium with -timeout 20000000).
#
# --idle forgets a client's conn once it has heard nothing for that long
# (ms). The OS hands client ports out again, and without it a new test can
# reach a conn left over from an old one: the learner rechecks such
# answers and drops them, but each costs a recheck (141 in the first full
# run). Keep it well above the learner's wait between inputs.
#
# See agent/blockers.md (DF-06) for the whole run.

defmodule HeDTLS.External.DtlsFuzzerServer do
  @moduledoc """
  The DTLS-Fuzzer server: see the comment at the top of this file.
  """

  alias HeDTLS.Test.OtpClient

  # Parses the command line, starts the server and prints its events forever.
  #
  #   main(["--port", "20000", "--cert", "c.pem", "--key", "k.pem"]) #=> never returns
  @doc """
  Parses the command line, starts the server and prints its events
  forever.

  ## Examples

      # Never returns, so not run as a doctest
      iex> main(["--port", "20000", "--cert", "c.pem", "--key", "k.pem"])
      HeDTLS server listening on 127.0.0.1:20000

  """
  def main(argv) do
    {options, _rest} =
      OptionParser.parse!(argv,
        strict: [
          port: :integer,
          cert: :string,
          key: :string,
          cafile: :string,
          verify: :string,
          retransmit: :integer,
          idle: :integer,
          quiet: :boolean
        ]
      )

    config = HeDTLS.Config.new!(config_options(options))

    {:ok, _server, port} =
      OtpClient.start_server(config,
        port: Keyword.get(options, :port, 20_000),
        idle: Keyword.get(options, :idle)
      )

    IO.puts("HeDTLS server listening on 127.0.0.1:#{port}")
    print_events(Keyword.get(options, :quiet, false))
  end

  # Builds the HeDTLS.Config options from the command line options.
  #
  #   config_options(cert: "c.pem", key: "k.pem", verify: "required", cafile: "ca.pem")
  #   #=> [cert: <<...>>, key: {:RSAPrivateKey, ...}, verify: :required, cacerts: [<<...>>]]
  #   config_options(cert: "c.pem", key: "k.pem", retransmit: 60_000)
  #   #=> [cert: <<...>>, key: ..., retransmit: [initial: 60_000, max: 60_000]]
  defp config_options(options) do
    [{:Certificate, cert, :not_encrypted} | _] = read_pem(Keyword.fetch!(options, :cert))
    [key_entry | _] = read_pem(Keyword.fetch!(options, :key))

    base =
      [cert: cert, key: :public_key.pem_entry_decode(key_entry)] ++
        case Keyword.get(options, :retransmit) do
          nil -> []
          ms -> [retransmit: [initial: ms, max: ms]]
        end

    case Keyword.get(options, :verify, "none") do
      "none" ->
        base

      verify ->
        cacerts =
          for {:Certificate, der, _} <- read_pem(Keyword.fetch!(options, :cafile)), do: der

        base ++ [verify: String.to_existing_atom(verify), cacerts: cacerts]
    end
  end

  # Reads and decodes a PEM file into its entries.
  #
  #   read_pem("cert.pem") #=> [{:Certificate, <<...>>, :not_encrypted}]
  defp read_pem(path), do: path |> File.read!() |> :public_key.pem_decode()

  # Prints each server event, or just drops it when quiet, so the mailbox
  # never grows.
  #
  #   print_events(false) #=> never returns
  defp print_events(quiet?) do
    receive do
      {:he_dtls, event} -> unless quiet?, do: IO.inspect(event, label: "event", limit: 8)
    end

    print_events(quiet?)
  end
end

HeDTLS.External.DtlsFuzzerServer.main(System.argv())
