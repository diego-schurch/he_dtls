# Checks a model learned by DTLS-Fuzzer (learnedModel.dot) for the property
# that matters most for a server asking for client certificates: it never
# finishes a handshake unless the client sent every required message. For
# each required input, the check removes the transitions on that input and
# looks for a server Finished that can still be reached. One found is an
# authentication bypass, like the JSSE one DTLS-Fuzzer found (Certificate
# sent, CertificateVerify skipped).
#
#   elixir test/external/dtls_fuzzer/check_model.exs output/hedtls/learnedModel.dot
#   elixir check_model.exs model.dot --require RSA_CLIENT_HELLO,FINISHED
#
# Plain Elixir, no Mix: it reads only the .dot file. Exits 1 on a violation.

defmodule HeDTLS.External.CheckModel do
  @moduledoc """
  The learned-model checker: see the comment at the top of this file.
  """

  @required ~w(ECDH_CLIENT_HELLO CERTIFICATE ECDH_CLIENT_KEY_EXCHANGE CERTIFICATE_VERIFY CHANGE_CIPHER_SPEC FINISHED)

  # Reads the model, runs the checks and prints the result.
  #
  #   main(["learnedModel.dot"]) #=> prints a report; halts with 1 on a bypass
  @doc """
  Reads the model, runs the checks and prints the result; halts with 1 on
  a bypass or when no handshake completes.

  ## Examples

      # Prints its report, so not run as a doctest
      iex> main(["learnedModel.dot"])
      12 states, 144 transitions, initial s0
      Shortest completed handshake: ECDH_CLIENT_HELLO, ECDH_CLIENT_HELLO, ...
      OK: every handshake that completes went through ECDH_CLIENT_HELLO, ...

  """
  def main(argv) do
    {options, [path]} = OptionParser.parse!(argv, strict: [require: :string])
    required = if r = options[:require], do: String.split(r, ","), else: @required
    {initial, edges} = parse(File.read!(path))
    done = Enum.filter(edges, &finished?/1)

    states = edges |> Enum.flat_map(&[&1.from, &1.to]) |> Enum.uniq()
    IO.puts("#{length(states)} states, #{length(edges)} transitions, initial #{initial}")

    case shortest(initial, edges) do
      nil ->
        IO.puts("The server never sends Finished: no handshake completes (check the setup)")
        System.halt(1)

      path ->
        IO.puts("Shortest completed handshake: " <> Enum.join(path, ", "))
    end

    bypasses = for input <- required, reachable_without?(initial, edges, done, input), do: input

    if bypasses == [] do
      IO.puts("OK: every handshake that completes went through #{Enum.join(required, ", ")}")
    else
      for input <- bypasses, do: IO.puts("BYPASS: a handshake completes without #{input}")
      System.halt(1)
    end
  end

  # Parses LearnLib's .dot output into the initial state and the transitions.
  #
  #   parse(~s(__start0 -> s0;\ns0 -> s1 [label="A / B"];))
  #   #=> {"s0", [%{from: "s0", to: "s1", input: "A", output: "B"}]}
  defp parse(text) do
    [_, initial] = Regex.run(~r/__start0\s*->\s*(\w+)/, text)

    edges =
      for [_, from, to, input, output] <-
            Regex.scan(~r/(\w+)\s*->\s*(\w+)\s*\[label="(.+?) \/ (.*?)"\]/, text) do
        %{from: from, to: to, input: input, output: output}
      end

    {initial, edges}
  end

  # Whether a transition is the server finishing the handshake: its output
  # holds the server's Finished. Outputs are joined with "|" (current
  # DTLS-Fuzzer) or "," (older models, like its examples).
  #
  #   finished?(%{output: "CHANGE_CIPHER_SPEC|FINISHED"}) #=> true
  #   finished?(%{output: "CHANGE_CIPHER_SPEC,FINISHED"}) #=> true
  #   finished?(%{output: "TIMEOUT"}) #=> false
  defp finished?(edge), do: edge.output |> String.split(["|", ","]) |> Enum.member?("FINISHED")

  # The shortest input sequence that ends in a server Finished, or nil.
  #
  #   shortest("s0", edges) #=> ["ECDH_CLIENT_HELLO", "ECDH_CLIENT_HELLO", ...]
  defp shortest(initial, edges), do: bfs([{initial, []}], MapSet.new([initial]), edges)

  # Breadth-first search for the first Finished transition, keeping the
  # inputs that led to each state (in reverse).
  #
  #   bfs([{"s0", []}], MapSet.new(["s0"]), edges) #=> ["A", "B"] or nil
  defp bfs([], _seen, _edges), do: nil

  defp bfs([{state, path} | queue], seen, edges) do
    out = Enum.filter(edges, &(&1.from == state))

    case Enum.find(out, &finished?/1) do
      %{input: input} ->
        Enum.reverse([input | path])

      nil ->
        new = Enum.reject(out, &MapSet.member?(seen, &1.to)) |> Enum.uniq_by(& &1.to)
        seen = Enum.reduce(new, seen, &MapSet.put(&2, &1.to))
        bfs(queue ++ Enum.map(new, &{&1.to, [&1.input | path]}), seen, edges)
    end
  end

  # Whether a Finished transition not on `input` can be reached when every
  # transition on `input` is removed.
  #
  #   reachable_without?("s0", edges, done, "CERTIFICATE_VERIFY") #=> false
  defp reachable_without?(initial, edges, done, input) do
    kept = Enum.reject(edges, &(&1.input == input))
    states = reach([initial], MapSet.new([initial]), kept)
    Enum.any?(done, &(&1.input != input and MapSet.member?(states, &1.from)))
  end

  # The states reachable from the queue over `edges`.
  #
  #   reach(["s0"], MapSet.new(["s0"]), edges) #=> MapSet.new(["s0", "s1"])
  defp reach([], seen, _edges), do: seen

  defp reach([state | queue], seen, edges) do
    next = for %{from: ^state, to: to} <- edges, not MapSet.member?(seen, to), uniq: true, do: to
    reach(queue ++ next, Enum.reduce(next, seen, &MapSet.put(&2, &1)), edges)
  end
end

HeDTLS.External.CheckModel.main(System.argv())
