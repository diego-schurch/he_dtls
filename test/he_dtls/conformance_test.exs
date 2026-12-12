defmodule HeDTLS.ConformanceTest do
  @moduledoc """
  DF-05: dtls-fuzzer examples/specifications/servers/all_cert_req.dot
  @ 1085a5ac4c0d, the ECDHE paths of the expected state machine of a server
  that asks for client certificates.

  Every input of DTLS-Fuzzer's alphabet is sent in every state of the
  handshake, in place of the message the state waits for (with the
  message_seq that message would have), and then the rest of the client's
  real flight. Only the inputs the specification allows may let the
  handshake finish. Everything else must stop it with a fatal alert.

  Two kinds of input are let through, as in the specification's
  self-loops: application data (ignored until the handshake ends), and a
  ChangeCipherSpec, which only takes effect once the ClientKeyExchange has
  come (so it changes nothing before, and is ignored after). After the
  handshake every handshake message is ignored, except a ClientHello, which
  gets a no_renegotiation warning.
  """

  use ExUnit.Case, async: true

  alias HeDTLS.Handshake

  alias HeDTLS.Handshake.{
    Certificate,
    CertificateVerify,
    ClientHello,
    ClientKeyExchange,
    Finished
  }

  alias HeDTLS.Record
  alias HeDTLS.Record.Protection
  alias HeDTLS.Test.{Certs, Pair, ScriptedClient}

  @states [
    :wait_certificate,
    :wait_client_key_exchange,
    :wait_certificate_verify,
    :wait_change_cipher_spec,
    :wait_finished,
    :connected
  ]

  @inputs [
    :ecdh_client_hello,
    :rsa_client_hello,
    :psk_client_hello,
    :dh_client_hello,
    :certificate,
    :empty_certificate,
    :ecdh_client_key_exchange,
    :rsa_client_key_exchange,
    :dh_client_key_exchange,
    :psk_client_key_exchange,
    :certificate_verify,
    :finished,
    :change_cipher_spec,
    :application,
    :fatal_alert
  ]

  # The suites of DTLS-Fuzzer's other key exchanges: RSA, PSK, DHE
  @other_suites %{
    rsa_client_hello: [0x002F],
    psk_client_hello: [0x00A8],
    dh_client_hello: [0x009E]
  }

  setup_all do
    certificate = Certs.client_chain()

    {:ok,
     certificate: certificate,
     config: Pair.config(verify: :required, cacerts: certificate.cacerts)}
  end

  # A server conn after its first flight, and the client's real flight as
  # one record per message: Certificate, ClientKeyExchange,
  # CertificateVerify, ChangeCipherSpec, Finished.
  #
  #   start(context) #=> {pair, [cert, cke, cv, ccs, fin]}
  defp start(%{certificate: certificate, config: config}) do
    pair = Pair.hello(config)

    {client, flight} =
      ScriptedClient.client_flight(pair.client, certificate: {certificate.chain, certificate.key})

    {:ok, records} = Record.split(flight)
    5 = length(records)
    {%{pair | client: client}, records}
  end

  # Where each state is: how many real records came before it.
  #
  #   delivered(:wait_certificate_verify) #=> 2
  defp delivered(state), do: Enum.find_index(@states, &(&1 == state))

  # The message_seq of the message a state waits for: the Certificate's is
  # the first of the flight.
  #
  #   expected_seq(pair, :wait_client_key_exchange) #=> 3
  defp expected_seq(first, state),
    do: first + min(delivered(state), 3) + if(state == :connected, do: 1, else: 0)

  # The stray record for an input in a state: epoch 0 before the client's
  # ChangeCipherSpec, epoch 1 after it. Its record number is one the conn
  # hasn't seen and that is below the real records', so the replay window
  # takes both: epoch 0 record 0 went to the cookie exchange, not the conn,
  # and epoch 1 record 1 comes after the client's Finished (record 0).
  #
  #   stray(context, client, :finished, 5, :wait_certificate) #=> <<22, ...>>
  defp stray(context, client, input, seq, state) do
    epoch = if delivered(state) >= 4, do: 1, else: 0
    record_seq = if epoch == 1, do: 1, else: 0

    case input do
      :change_cipher_spec -> record(client, :change_cipher_spec, epoch, record_seq, <<1>>)
      :application -> record(client, :application_data, epoch, record_seq, "early data")
      :fatal_alert -> record(client, :alert, epoch, record_seq, <<2, 80>>)
      _ -> record(client, :handshake, epoch, record_seq, fragment(context, client, input, seq))
    end
  end

  # One whole handshake message for an input.
  #
  #   fragment(context, client, :finished, 5) #=> <<20, 0, 0, 12, 0, 5, ...>>
  defp fragment(context, client, input, seq) do
    {type, body} = body(context, client, input)

    Handshake.encode_fragment(%Handshake{
      type: type,
      length: byte_size(body),
      message_seq: seq,
      fragment_offset: 0,
      fragment: body
    })
  end

  # The type and body of each handshake input. The other key exchanges'
  # ClientKeyExchange bodies have their own shapes.
  #
  #   body(context, client, :empty_certificate) #=> {:certificate, <<0, 0, 0>>}
  defp body(context, client, input) do
    case input do
      :ecdh_client_hello ->
        encode(hello(client, client.cipher_suites))

      other when is_map_key(@other_suites, other) ->
        encode(hello(client, @other_suites[other]))

      :certificate ->
        encode(%Certificate{certificates: context.certificate.chain})

      :empty_certificate ->
        encode(%Certificate{certificates: []})

      :ecdh_client_key_exchange ->
        encode(%ClientKeyExchange{public_key: elem(:crypto.generate_key(:ecdh, :x25519), 0)})

      :rsa_client_key_exchange ->
        {:client_key_exchange, <<256::16, :crypto.strong_rand_bytes(256)::binary>>}

      :dh_client_key_exchange ->
        {:client_key_exchange, <<128::16, :crypto.strong_rand_bytes(128)::binary>>}

      :psk_client_key_exchange ->
        {:client_key_exchange, <<6::16, "Client_identity">>}

      :certificate_verify ->
        encode(certificate_verify(context))

      :finished ->
        encode(%Finished{verify_data: <<0::96>>})
    end
  end

  # A ClientHello with the client's random and cookie and these suites.
  #
  #   hello(client, [0x002F]) #=> %ClientHello{cipher_suites: [0x002F], ...}
  defp hello(client, suites) do
    %ClientHello{
      version: 0xFEFD,
      random: client.random,
      session_id: "",
      cookie: client.cookie,
      cipher_suites: suites,
      compression_methods: [0],
      extensions: client.extensions
    }
  end

  # A well-formed CertificateVerify signed over the wrong data.
  #
  #   certificate_verify(context) #=> %CertificateVerify{scheme: :ecdsa_secp256r1_sha256, ...}
  defp certificate_verify(context) do
    {:ok, signature} =
      HeDTLS.Crypto.Signature.sign(
        :ecdsa_secp256r1_sha256,
        context.certificate.key,
        "not the transcript"
      )

    %CertificateVerify{scheme: :ecdsa_secp256r1_sha256, signature: signature}
  end

  # A message's type and encoded body.
  #
  #   encode(%Finished{verify_data: <<0::96>>}) #=> {:finished, <<0::96>>}
  defp encode(message) do
    {:ok, body} = HeDTLS.Handshake.Messages.encode(message)
    {HeDTLS.Handshake.Messages.type(message), body}
  end

  # A record from the client, sealed with its keys in epoch 1.
  #
  #   record(client, :alert, 0, 200, <<2, 80>>) #=> <<21, 254, 253, 0, 0, ...>>
  defp record(client, type, epoch, sequence, fragment) do
    record = %Record{
      type: type,
      version: :dtls1_2,
      epoch: epoch,
      sequence: sequence,
      fragment: fragment
    }

    {:ok, record} = if epoch == 1, do: Protection.seal(client.write, record), else: {:ok, record}
    {:ok, bytes} = Record.encode(record)
    bytes
  end

  # Runs one cell: the real records before the state, the stray input, the
  # rest of the real records. Returns the pair and every action.
  #
  #   run(context, :wait_certificate_verify, :finished) #=> {pair, actions}
  defp run(context, state, input) do
    {pair, records} = start(context)
    # The flight has four handshake messages: the Certificate is the first
    first = pair.client.message_seq - 4
    {before, rest} = Enum.split(records, delivered(state))
    bad = stray(context, pair.client, input, expected_seq(first, state), state)

    Enum.reduce(before ++ [bad] ++ rest, {pair, []}, fn datagram, {pair, actions} ->
      pair = Pair.step(pair, datagram)
      {pair, actions ++ pair.actions}
    end)
  end

  # What should happen to an input in a state: the client's own fatal
  # alert closes, what the specification allows lets the handshake finish,
  # and anything else is refused.
  #
  #   outcome(:wait_certificate, :finished) #=> :refused
  defp outcome(_state, :fatal_alert), do: :peer_alert
  defp outcome(state, input), do: if(allowed?(state, input), do: :established, else: :refused)

  # What the specification allows: the input the state waits for (here only
  # the Certificate is the client's real one, the others are copies with
  # wrong contents), application data, and a ChangeCipherSpec.
  #
  #   allowed?(:wait_certificate, :certificate) #=> true
  defp allowed?(_state, input) when input in [:application, :change_cipher_spec], do: true
  defp allowed?(:wait_certificate, :certificate), do: true
  defp allowed?(_state, _input), do: false

  for state <- @states -- [:connected], input <- @inputs do
    test "#{input} while #{state}", context do
      {pair, actions} = run(context, unquote(state), unquote(input))
      check_outcome(outcome(unquote(state), unquote(input)), pair, actions)
    end
  end

  for input <- @inputs do
    test "#{input} after the handshake", context do
      {pair, _actions} = run(context, :connected, unquote(input))
      check_after_handshake(unquote(input), pair)
    end
  end

  # wait_ch1: a connection's first input. Only a ClientHello with a shared
  # ECDHE suite starts a handshake; other ClientHellos are refused, and the
  # rest is ignored (OS-16 in handshake/server_test.exs sends a message 0
  # that isn't a ClientHello: that one is unexpected). (wait_ch2 has no
  # state of its own here: the cookie exchange is stateless.)
  for input <- @inputs do
    test "#{input} as a connection's first input", context do
      config = context.config
      client = ScriptedClient.new()
      {client, first} = ScriptedClient.client_hello(client)
      {:reply, reply} = HeDTLS.check_hello(first, Pair.peer(), config)
      {client, [{:handshake, _, %{cookie: cookie}}]} = ScriptedClient.receive(client, reply)
      client = %{client | cookie: cookie}

      datagram = first_input(context, client, unquote(input))
      {conn, actions} = HeDTLS.handle_datagram(HeDTLS.new_server(config, Pair.peer()), datagram)
      check_first_input(unquote(input), conn, actions)
    end
  end

  # The checks live in functions, not in the generated tests, so that the
  # compiler doesn't warn about the branches each test doesn't take.

  # Checks one cell of the grid against its expected outcome.
  #
  #   check_outcome(:refused, pair, actions) #=> true
  defp check_outcome(:peer_alert, _pair, actions) do
    assert {:closed, {:peer_alert, :internal_error}} = List.last(actions)
    refute :established in actions
  end

  defp check_outcome(:established, pair, actions) do
    assert :established in actions
    assert pair.client.server_finished == :ok
  end

  defp check_outcome(:refused, _pair, actions) do
    refute :established in actions
    assert {:closed, {:alert, _description}} = List.last(actions)
  end

  # After the handshake: the client's fatal alert closes; anything else
  # leaves the connection working.
  #
  #   check_after_handshake(:finished, pair) #=> true
  defp check_after_handshake(:fatal_alert, pair), do: assert(pair.conn.state == :closed)

  defp check_after_handshake(_input, pair) do
    assert pair.conn.state == :established
    # Past the record number the stray took
    {client, datagram} =
      ScriptedClient.application_data(%{pair.client | record_seq: 10}, "still here")

    assert Pair.step(%{pair | client: client}, datagram).actions == [{:data, "still here"}]
  end

  # The datagram for a connection's first input.
  #
  #   first_input(context, client, :application) #=> <<23, ...>>
  defp first_input(_context, client, :change_cipher_spec),
    do: record(client, :change_cipher_spec, 0, 5, <<1>>)

  defp first_input(_context, client, :application),
    do: record(client, :application_data, 0, 5, "early")

  defp first_input(_context, client, :fatal_alert), do: record(client, :alert, 0, 5, <<2, 80>>)

  defp first_input(context, client, input),
    do: record(client, :handshake, 0, 5, fragment(context, client, input, 1))

  # What a connection does with its first input.
  #
  #   check_first_input(:ecdh_client_hello, conn, actions) #=> true
  defp check_first_input(:ecdh_client_hello, _conn, actions),
    do: assert([{:send, _}, {:timer, _}] = actions)

  defp check_first_input(hello, _conn, actions)
       when hello in [:rsa_client_hello, :psk_client_hello, :dh_client_hello],
       do: assert(List.last(actions) == {:closed, {:alert, :handshake_failure}})

  defp check_first_input(:fatal_alert, _conn, actions),
    do: assert(List.last(actions) == {:closed, {:peer_alert, :internal_error}})

  # Anything else is ignored: data and ChangeCipherSpec, and a handshake
  # message with message_seq 1, which waits for a message 0 that never comes
  defp check_first_input(_input, conn, actions),
    do: assert({actions, conn.state} == {[], :wait_client_hello})
end
