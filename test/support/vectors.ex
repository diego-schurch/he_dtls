defmodule HeDTLS.Test.Vectors do
  @moduledoc """
  Reads the test data copied from other projects into `test/vectors/`.

  Each folder there has the files, their license and a `SOURCE.md` saying
  where they came from. `test/CATALOG.md` lists which tests use them.
  """

  @root Path.expand("../vectors", __DIR__)

  @doc """
  Returns the absolute path of a file under `test/vectors/`, raising if it is
  missing.

  ## Examples

      iex> HeDTLS.Test.Vectors.path!("openssl/dtlsv1listen.json") |> Path.basename()
      "dtlsv1listen.json"

      iex> HeDTLS.Test.Vectors.path!("openssl/missing.json")
      ** (File.Error) could not find vector file "openssl/missing.json": no such file or directory

  """
  @spec path!(Path.t()) :: Path.t()
  def path!(relative) do
    path = Path.join(@root, relative)

    if File.regular?(path) do
      path
    else
      raise File.Error,
        reason: :enoent,
        action: "find vector file",
        path: relative
    end
  end

  @doc """
  Reads and decodes a JSON file under `test/vectors/`. Keys stay strings.

  ## Examples

      iex> HeDTLS.Test.Vectors.json!("illustrated_tls12/handshake.json")["cipher_suite"]
      "c013"

  """
  @spec json!(Path.t()) :: term()
  def json!(relative) do
    relative |> path!() |> File.read!() |> JSON.decode!()
  end

  @doc """
  Returns every test of a Wycheproof file as `{group, test}` pairs, where
  `group` holds the group's fields (key sizes, public keys, ...) without its
  `"tests"` list.

  ## Examples

      iex> [{group, test} | _] = HeDTLS.Test.Vectors.wycheproof!("x25519_test.json")
      iex> {group["curve"], test["tcId"], test["result"]}
      {"curve25519", 1, "valid"}

  """
  @spec wycheproof!(String.t()) :: [{map(), map()}]
  def wycheproof!(file) do
    data = json!(Path.join("wycheproof", file))

    for group <- data["testGroups"], test <- group["tests"] do
      {Map.delete(group, "tests"), test}
    end
  end

  @doc """
  Decodes a hex string, upper or lower case.

  ## Examples

      iex> HeDTLS.Test.Vectors.hex!("16feFD")
      <<0x16, 0xFE, 0xFD>>

      iex> HeDTLS.Test.Vectors.hex!("")
      ""

  """
  @spec hex!(String.t()) :: binary()
  def hex!(string), do: Base.decode16!(string, case: :mixed)

  @doc """
  Reads the edges of a Graphviz state machine, such as DTLS-Fuzzer's
  specifications. Inputs the server receives start with `?`, outputs it sends
  with `!`.

  ## Examples

      iex> edges = HeDTLS.Test.Vectors.dot_edges!("dtls_fuzzer/all_cert_req.dot")
      iex> hd(edges)
      %{from: "wait_ch1", to: "psk_send_hvr", label: "?PSK_CLIENT_HELLO"}

  """
  @spec dot_edges!(Path.t()) :: [%{from: String.t(), to: String.t(), label: String.t()}]
  def dot_edges!(relative) do
    relative
    |> path!()
    |> File.read!()
    |> String.split("\n")
    |> Enum.flat_map(&dot_edge/1)
  end

  @doc """
  Reads a DTLS-Fuzzer test file: input names, one per line, with `reset`
  starting a new connection. Returns one list of inputs per connection.

  ## Examples

      iex> HeDTLS.Test.Vectors.sequences!("dtls_fuzzer/test_ecdhe")
      [["ECDH_CLIENT_HELLO", "ECDH_CLIENT_HELLO", "ECDH_CLIENT_KEY_EXCHANGE",
        "CHANGE_CIPHER_SPEC", "FINISHED", "APPLICATION"]]

  """
  @spec sequences!(Path.t()) :: [[String.t()]]
  def sequences!(relative) do
    relative
    |> path!()
    |> File.read!()
    |> String.split("\n", trim: true)
    |> Enum.map(&String.trim/1)
    |> Enum.reject(&(&1 == ""))
    |> Enum.chunk_by(&(&1 == "reset"))
    |> Enum.reject(&(&1 == ["reset"]))
  end

  # Reads one line of a .dot file as an edge, or nothing if it is not one.
  #
  #   dot_edge(~s(a -> b [label="?X"])) #=> [%{from: "a", to: "b", label: "?X"}]
  #   dot_edge("digraph G {")           #=> []
  defp dot_edge(line) do
    case Regex.run(~r/^\s*(\w+)\s*->\s*(\w+)\s*\[label="([^"]*)"\]/, line) do
      [_, from, to, label] -> [%{from: from, to: to, label: label}]
      nil -> []
    end
  end
end
