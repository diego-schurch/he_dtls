defmodule HeDTLS do
  @moduledoc """
  DTLS in pure Elixir, with no sockets of its own: you pass it the datagrams a
  client sends, and it returns the datagrams to send back, the decrypted data
  and the timers to set.

  Work in progress: see `plan.md` for the plan and `memory.md` for where it
  stands.
  """
end
