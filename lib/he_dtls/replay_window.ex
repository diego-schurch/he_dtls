defmodule HeDTLS.ReplayWindow do
  @moduledoc """
  Detects replayed records (RFC 6347, section 4.1.2.6).

  Keeps the newest record number seen and a bitmap of the ones before it. A
  record is refused if it was seen already, or if it is too far behind the
  newest to tell. Connections use one window of 64 records per epoch.

  Use it in two steps: `check/2` before decrypting a record, and
  `accept/2` only once it decrypted. A forged record then can't move the
  window.
  """

  import Bitwise

  # The largest DTLS record number: 48 bits
  @max_sequence 0xFFFF_FFFF_FFFF

  defstruct size: 64, newest: nil, seen: 0

  @typedoc """
  * `size` - how many record numbers, counting back from the newest, are
    remembered; older ones are refused
  * `newest` - the newest record number accepted, nil before the first
  * `seen` - bit `n` is set when `newest - n` was accepted
  """
  @type t() :: %__MODULE__{
          size: non_neg_integer(),
          newest: non_neg_integer() | nil,
          seen: non_neg_integer()
        }

  @doc """
  A new, empty window remembering `size` records (64 by default).

  ## Examples

      iex> HeDTLS.ReplayWindow.new().size
      64

  """
  @spec new(non_neg_integer()) :: t()
  def new(size \\ 64) when is_integer(size) and size >= 0, do: %__MODULE__{size: size}

  @doc """
  Whether a record number may be new: `:ok`, or `:replay` if it was seen,
  is too old to tell, or is above 2^48 - 1. Changes nothing.

  ## Examples

      iex> window = HeDTLS.ReplayWindow.new()
      iex> HeDTLS.ReplayWindow.check(window, 5)
      :ok
      iex> {window, _newest?} = HeDTLS.ReplayWindow.accept(window, 5)
      iex> HeDTLS.ReplayWindow.check(window, 5)
      :replay

  """
  @spec check(t(), non_neg_integer()) :: :ok | :replay
  def check(%__MODULE__{}, sequence) when sequence > @max_sequence, do: :replay
  def check(%__MODULE__{newest: nil}, _sequence), do: :ok
  def check(%__MODULE__{newest: newest}, sequence) when sequence > newest, do: :ok

  def check(%__MODULE__{newest: newest, size: size, seen: seen}, sequence) do
    behind = newest - sequence
    if behind >= size or (seen >>> behind &&& 1) == 1, do: :replay, else: :ok
  end

  @doc """
  Marks a record number as seen, once `check/2` said `:ok` and the record
  decrypted. Also says whether it is now the newest.

  ## Examples

      iex> {window, true} = HeDTLS.ReplayWindow.accept(HeDTLS.ReplayWindow.new(), 10)
      iex> {_window, newest?} = HeDTLS.ReplayWindow.accept(window, 8)
      iex> newest?
      false

  """
  @spec accept(t(), non_neg_integer()) :: {t(), boolean()}
  def accept(%__MODULE__{newest: nil} = window, sequence),
    do: {%{window | newest: sequence, seen: 1}, true}

  def accept(%__MODULE__{newest: newest, size: size} = window, sequence) when sequence > newest do
    # A jump past the window forgets everything; shifting by it would build
    # a huge integer
    jump = sequence - newest
    seen = if jump >= size, do: 1, else: (window.seen <<< jump ||| 1) &&& mask(size)
    {%{window | newest: sequence, seen: seen}, true}
  end

  def accept(%__MODULE__{newest: newest} = window, sequence) do
    {%{window | seen: window.seen ||| 1 <<< (newest - sequence)}, false}
  end

  # The bits a window keeps: one per remembered record, and always one for
  # the newest.
  #
  #   mask(3) #=> 0b111
  #   mask(0) #=> 0b1
  defp mask(size), do: (1 <<< max(size, 1)) - 1
end
