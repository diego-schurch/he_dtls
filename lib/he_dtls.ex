defmodule HeDTLS do
  @moduledoc """
  DTLS in pure Elixir, with no sockets of its own: you pass it the datagrams a
  client sends, and it returns the datagrams to send back, the decrypted data
  and the timers to set.

  Work in progress: nothing is usable yet.
  """
end
