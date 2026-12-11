defmodule HeDTLS.Test.LossyPipe do
  @moduledoc """
  An unreliable network in memory, for one direction of traffic.

  Modelled on Mbed TLS's `programs/test/udp_proxy.c`: it drops, duplicates
  and delays datagrams, and drops those above an MTU. Random choices come
  from a seed, so a failing run can be repeated exactly.

  Put each datagram in with `push/2`; it returns the datagrams that come out
  now, in order. A delayed datagram comes out after the next one, which
  reorders them. `flush/1` lets out whatever is still held.
  """

  defstruct rand: nil,
            drop: 0,
            duplicate: 0,
            delay: 0,
            mtu: nil,
            drop_nth: [],
            count: 0,
            delayed: [],
            log: []

  @typedoc "One thing that happened to a datagram, by its index (from 0)."
  @type event() ::
          {non_neg_integer(), :passed | :dropped | :too_big | :duplicated | :delayed}

  @type t() :: %__MODULE__{
          rand: :rand.state(),
          drop: non_neg_integer(),
          duplicate: non_neg_integer(),
          delay: non_neg_integer(),
          mtu: pos_integer() | nil,
          drop_nth: [non_neg_integer()],
          count: non_neg_integer(),
          delayed: [binary()],
          log: [event()]
        }

  @doc """
  Creates a pipe.

  Options:

    * `:seed` - seed for the random choices (default `0`)
    * `:drop`, `:duplicate`, `:delay` - do it to about 1 in N datagrams;
      `0` never does it (default `0`)
    * `:mtu` - drop datagrams larger than this many bytes (default: none)
    * `:drop_nth` - indexes of datagrams to drop, counting from 0

  ## Examples

      iex> pipe = HeDTLS.Test.LossyPipe.new(drop: 5, seed: 42)
      iex> {pipe.drop, pipe.count}
      {5, 0}

  """
  @spec new(keyword()) :: t()
  def new(options \\ []) do
    %__MODULE__{
      rand: :rand.seed_s(:exsss, Keyword.get(options, :seed, 0)),
      drop: Keyword.get(options, :drop, 0),
      duplicate: Keyword.get(options, :duplicate, 0),
      delay: Keyword.get(options, :delay, 0),
      mtu: Keyword.get(options, :mtu),
      drop_nth: Keyword.get(options, :drop_nth, [])
    }
  end

  @doc """
  Sends one datagram through the pipe. Returns the datagrams that come out
  now, in the order they arrive.

  ## Examples

  With no faults, everything passes in order:

      iex> pipe = HeDTLS.Test.LossyPipe.new()
      iex> {pipe, out1} = HeDTLS.Test.LossyPipe.push(pipe, "a")
      iex> {_pipe, out2} = HeDTLS.Test.LossyPipe.push(pipe, "b")
      iex> out1 ++ out2
      ["a", "b"]

  Dropping by index and by size:

      iex> pipe = HeDTLS.Test.LossyPipe.new(drop_nth: [0], mtu: 3)
      iex> {pipe, []} = HeDTLS.Test.LossyPipe.push(pipe, "a")
      iex> {pipe, []} = HeDTLS.Test.LossyPipe.push(pipe, "toolong")
      iex> {pipe, ["b"]} = HeDTLS.Test.LossyPipe.push(pipe, "b")
      iex> HeDTLS.Test.LossyPipe.events(pipe)
      [{0, :dropped}, {1, :too_big}, {2, :passed}]

  The same seed gives the same result:

      iex> run = fn ->
      ...>   pipe = HeDTLS.Test.LossyPipe.new(seed: 7, drop: 3, duplicate: 3, delay: 3)
      ...>   Enum.flat_map_reduce(1..20, pipe, fn n, pipe ->
      ...>     {pipe, out} = HeDTLS.Test.LossyPipe.push(pipe, <<n>>)
      ...>     {out, pipe}
      ...>   end)
      ...>   |> elem(0)
      ...> end
      iex> run.() == run.()
      true

  """
  @spec push(t(), binary()) :: {t(), [binary()]}
  def push(%__MODULE__{} = pipe, datagram) when is_binary(datagram) do
    index = pipe.count
    pipe = %{pipe | count: index + 1}

    cond do
      pipe.mtu != nil and byte_size(datagram) > pipe.mtu ->
        {log(pipe, index, :too_big), []}

      index in pipe.drop_nth ->
        {log(pipe, index, :dropped), []}

      true ->
        {drop?, pipe} = chance(pipe, pipe.drop)
        {delay?, pipe} = chance(pipe, pipe.delay)
        {duplicate?, pipe} = chance(pipe, pipe.duplicate)

        cond do
          drop? ->
            {log(pipe, index, :dropped), []}

          delay? ->
            pipe = log(pipe, index, :delayed)
            {%{pipe | delayed: pipe.delayed ++ [datagram]}, []}

          duplicate? ->
            release(log(pipe, index, :duplicated), [datagram, datagram])

          true ->
            release(log(pipe, index, :passed), [datagram])
        end
    end
  end

  @doc """
  Lets out every delayed datagram, oldest first.

  ## Examples

      iex> pipe = %{HeDTLS.Test.LossyPipe.new() | delayed: ["x", "y"]}
      iex> {pipe, out} = HeDTLS.Test.LossyPipe.flush(pipe)
      iex> {out, pipe.delayed}
      {["x", "y"], []}

  """
  @spec flush(t()) :: {t(), [binary()]}
  def flush(%__MODULE__{} = pipe), do: {%{pipe | delayed: []}, pipe.delayed}

  @doc """
  Returns what happened to each datagram so far, oldest first. Useful in
  failure messages.

  ## Examples

      iex> pipe = HeDTLS.Test.LossyPipe.new()
      iex> {pipe, _} = HeDTLS.Test.LossyPipe.push(pipe, "a")
      iex> HeDTLS.Test.LossyPipe.events(pipe)
      [{0, :passed}]

  """
  @spec events(t()) :: [event()]
  def events(%__MODULE__{log: log}), do: Enum.reverse(log)

  # Returns true about once in `n` calls, and the next random state.
  # `n == 0` never happens.
  #
  #   chance(%{pipe | ...}, 0) #=> {false, pipe}
  #   chance(pipe, 1)          #=> {true, pipe_with_next_state}
  defp chance(pipe, 0), do: {false, pipe}

  defp chance(pipe, n) do
    {value, rand} = :rand.uniform_s(n, pipe.rand)
    {value == 1, %{pipe | rand: rand}}
  end

  # Lets `datagrams` out, followed by any delayed datagrams.
  #
  #   release(%{pipe | delayed: ["old"]}, ["new"]) #=> {%{pipe | delayed: []}, ["new", "old"]}
  defp release(pipe, datagrams), do: {%{pipe | delayed: []}, datagrams ++ pipe.delayed}

  # Records what happened to the datagram at `index`.
  #
  #   log(pipe, 3, :dropped).log #=> [{3, :dropped} | pipe.log]
  defp log(pipe, index, event), do: %{pipe | log: [{index, event} | pipe.log]}
end
