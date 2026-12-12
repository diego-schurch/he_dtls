defmodule HeDTLS.Scenarios.RecordsTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias HeDTLS.Record
  alias HeDTLS.Record.Protection
  alias HeDTLS.Test.{Network, Pair, ScriptedClient}

  # A connected pair, ready for application data.
  #
  #   connected() #=> %{conn: conn, client: client, ...}
  defp connected, do: Pair.connect(Pair.config())

  # Sends application data from the client; returns the new pair.
  #
  #   data(pair, "hi") #=> pair with actions [{:data, "hi"}]
  defp data(pair, bytes) do
    {client, datagram} = ScriptedClient.application_data(pair.client, bytes)
    Pair.step(%{pair | client: client}, datagram)
  end

  # Builds an epoch 1 application data record by hand, sealed with the
  # client's keys, so its parts can be broken.
  #
  #   sealed(pair, 7, "x") #=> <<23, 254, 253, 0, 1, ...>>
  defp sealed(pair, sequence, plaintext) do
    record = %Record{
      type: :application_data,
      version: :dtls1_2,
      epoch: 1,
      sequence: sequence,
      fragment: plaintext
    }

    {:ok, record} = Protection.seal(pair.client.write, record)
    {:ok, bytes} = Record.encode(record)
    bytes
  end

  describe "application data" do
    # PI-108: pion/dtls conn_test.go @ 105142842912,
    # TestMarshalRecordContentEnforcesPlaintextLimit; PI-110:
    # TestSealRecordContentAcceptsMaximumContent. 2^14 bytes is the most a
    # record holds, both ways.
    test "up to 2^14 bytes in a record, both ways" do
      pair = connected()
      big = :binary.copy(<<0x5A>>, 16_384)
      assert data(pair, big).actions == [{:data, big}]

      {:ok, [reply]} = HeDTLS.send(pair.conn, big)
      assert {_client, [{:application_data, ^big}]} = ScriptedClient.receive(pair.client, reply)
      assert HeDTLS.send(pair.conn, big <> "x") == {:error, :too_large}
    end

    test "empty records and every size in between" do
      pair = connected()

      Enum.reduce([0, 1, 2, 100, 1_000, 16_383], pair, fn size, pair ->
        bytes = :crypto.strong_rand_bytes(size)
        pair = data(pair, bytes)
        assert pair.actions == [{:data, bytes}]
        pair
      end)
    end

    test "a record whose plaintext would be above 2^14 is dropped" do
      pair = connected()

      # Sealed by hand: Protection.seal/2 refuses to make one. AES-128-GCM
      # (the default suite): the nonce is the IV and the explicit part
      plaintext = :binary.copy(<<1>>, 16_385)
      %Protection{aead: :aes_128_gcm} = write = pair.client.write

      record = %Record{
        type: :application_data,
        version: :dtls1_2,
        epoch: 1,
        sequence: 50,
        fragment: plaintext
      }

      explicit = <<1::16, 50::48>>
      aad = Protection.additional_data(record, byte_size(plaintext))
      sealed = Protection.encrypt(write.aead, write.key, write.iv <> explicit, aad, plaintext)
      {:ok, too_big} = Record.encode(%{record | fragment: explicit <> sealed})

      assert HeDTLS.handle_datagram(pair.conn, too_big) == {pair.conn, []}
    end

    # MB-42: mbed TLS tests/ssl-opt.sh @ ae4c2b2532fe, "DTLS proxy: multiple
    # records in same datagram" (pack=50): several records in one datagram
    # are all read, in order
    test "several records in one datagram" do
      pair = connected()

      {datagrams, client} =
        Enum.map_reduce(1..5, pair.client, fn i, client ->
          {client, datagram} = ScriptedClient.application_data(client, "part #{i}")
          {datagram, client}
        end)

      pair = Pair.step(%{pair | client: client}, Enum.join(datagrams))
      assert pair.actions == for(i <- 1..5, do: {:data, "part #{i}"})
    end

    # MB-43: ssl-opt.sh @ ae4c2b2532fe, "multiple records in same datagram,
    # duplicate every packet" (pack=50 duplicate=1); OS-22: openssl
    # test/dtlstest.c @ da41929ba000, test_duplicate_app_data_dtls1: a
    # duplicated record is delivered once
    test "packed and duplicated: each record once" do
      pair = connected()

      {datagrams, client} =
        Enum.map_reduce(1..3, pair.client, fn i, client ->
          {client, datagram} = ScriptedClient.application_data(client, "part #{i}")
          {datagram, client}
        end)

      packed = Enum.join(datagrams)
      pair = Pair.step(%{pair | client: client}, packed)
      assert length(pair.actions) == 3
      assert Pair.step(pair, packed).actions == []
      assert Pair.step(pair, packed <> packed).actions == []
    end

    # HE-12, HE-13: one record per call; the errors
    test "send/2: one record per call, and the errors" do
      pair = Pair.hello(Pair.config())
      assert HeDTLS.send(pair.conn, "early") == {:error, :not_established}

      pair = connected()
      {:ok, [datagram]} = HeDTLS.send(pair.conn, ["io", "data"])
      assert {:ok, [_one_record]} = Record.split(IO.iodata_to_binary(datagram))

      assert {_client, [{:application_data, "iodata"}]} =
               ScriptedClient.receive(pair.client, datagram)

      {conn, _actions} = HeDTLS.close(pair.conn)
      assert HeDTLS.send(conn, "late") == {:error, :closed}
    end

    # PI-109: pion/dtls conn_test.go @ 105142842912,
    # TestSequenceNumberOverflow, "ApplicationData": the last record number
    # can be used, then sending stops
    # OS-23: openssl test/dtlstest.c @ da41929ba000, test_seq_num_wrap, the
    # cases that apply to 48-bit DTLS 1.2 record numbers: no wrap
    test "the last record number, then :sequence_exhausted" do
      pair = connected()
      :atomics.put(pair.conn.write.counter, 1, Record.max_sequence())

      assert {:ok, [last]} = HeDTLS.send(pair.conn, "last")

      assert <<23, 0xFE, 0xFD, 1::16, 0xFFFF_FFFF_FFFF::48, _::binary>> =
               IO.iodata_to_binary(last)

      assert HeDTLS.send(pair.conn, "one more") == {:error, :sequence_exhausted}
      assert HeDTLS.send(pair.conn, "and more") == {:error, :sequence_exhausted}
    end

    # Security review: with no record numbers left, closing can't send an
    # alert, and doesn't send an empty datagram instead
    test "closing after the last record number" do
      pair = connected()
      :atomics.put(pair.conn.write.counter, 1, Record.max_sequence() + 1)
      assert HeDTLS.close(pair.conn) |> elem(1) == [{:closed, :normal}]
    end

    test "the client's last record numbers are read" do
      pair = connected()
      top = Record.max_sequence()

      pair =
        Enum.reduce([top - 1, top], pair, fn seq, pair ->
          {client, datagram} =
            ScriptedClient.application_data(%{pair.client | record_seq: seq}, "seq #{seq}")

          pair = Pair.step(%{pair | client: client}, datagram)
          assert pair.actions == [{:data, "seq #{seq}"}]
          pair
        end)

      assert pair.conn.state == :established
    end

    # HE-14: two processes sending at once never share a record number
    test "two processes sending at once" do
      pair = connected()
      conn = pair.conn

      numbers =
        1..2
        |> Enum.map(fn _ ->
          Task.async(fn ->
            for _ <- 1..2_000 do
              {:ok, [datagram]} = HeDTLS.send(conn, "x")
              <<_::binary-size(5), sequence::48, _::binary>> = IO.iodata_to_binary(datagram)
              sequence
            end
          end)
        end)
        |> Enum.flat_map(&Task.await/1)

      assert length(numbers) == 4_000
      assert length(Enum.uniq(numbers)) == 4_000
    end
  end

  describe "bad records" do
    # PI-111: pion/dtls conn_test.go @ 105142842912,
    # TestOpenCiphertextRecordRejectsInvalidRecords: the wrong record number,
    # the wrong epoch, or a changed byte, and the record doesn't open
    # HE-16: a bad packet gives no actions and leaves the conn as it was
    test "records that don't open are dropped and change nothing" do
      pair = connected()
      good = sealed(pair, 40, "good")
      <<head::binary-size(3), epoch::16, sequence::48, rest::binary>> = good

      bad = [
        <<head::binary, epoch::16, sequence + 1::48, rest::binary>>,
        <<head::binary, 2::16, sequence::48, rest::binary>>,
        binary_part(good, 0, byte_size(good) - 1) <> <<:binary.last(good) |> Bitwise.bxor(0x80)>>,
        binary_part(good, 0, 20) <> <<0x80>> <> binary_part(good, 21, byte_size(good) - 21)
      ]

      for datagram <- bad do
        assert HeDTLS.handle_datagram(pair.conn, datagram) == {pair.conn, []}
      end

      assert Pair.step(pair, good).actions == [{:data, "good"}]
    end

    # OS-30: openssl test/recordlentest.c @ da41929ba000,
    # test_dtls12_short_aead_record: a record too short to hold the explicit
    # nonce and tag
    test "a record too short for the AEAD" do
      pair = connected()

      for size <- [0, 1, 8, 23] do
        short = <<23, 0xFE, 0xFD, 1::16, 60 + size::48, size::16, 0::size(size * 8)>>
        assert HeDTLS.handle_datagram(pair.conn, short) == {pair.conn, []}
      end
    end

    # PI-114: pion/dtls conn_test.go @ 105142842912,
    # TestDiscardMalformedDatagrams: every one-byte datagram
    test "one-byte datagrams" do
      for conn <- [HeDTLS.new_server(Pair.config(), Pair.peer()), connected().conn],
          byte <- 0..255 do
        assert HeDTLS.handle_datagram(conn, <<byte>>) == {conn, []}
      end
    end

    # PI-116: pion/dtls conn_test.go @ 105142842912, TestDTLS12DiscardsACK:
    # a DTLS 1.3 ACK record (type 26) is dropped and uses up no record number
    test "a DTLS 1.3 ACK record" do
      pair = connected()

      for payload <- [<<0, 0>>, <<0>>] do
        ack = <<26, 0xFE, 0xFD, 0::16, 1_000_000::48, byte_size(payload)::16, payload::binary>>
        assert HeDTLS.handle_datagram(pair.conn, ack) == {pair.conn, []}
      end
    end

    # PI-107: pion/dtls state_test.go @ 105142842912,
    # TestStateRejectsDTLS12EpochOverflow, in our terms: DTLS 1.2 without
    # renegotiation only has epochs 0 and 1, so any later epoch is dropped
    test "records from epochs we never use" do
      pair = connected()
      good = sealed(pair, 70, "x")
      <<head::binary-size(3), _epoch::16, rest::binary>> = good

      for epoch <- [2, 3, 0xFFFF] do
        assert HeDTLS.handle_datagram(pair.conn, <<head::binary, epoch::16, rest::binary>>) ==
                 {pair.conn, []}
      end
    end

    # MB-44: mbed TLS tests/ssl-opt.sh @ ae4c2b2532fe, "DTLS proxy: inject
    # invalid AD record, default badmac_limit" (bad_ad=1): a record that
    # fails authentication is dropped and the connection goes on. HeDTLS
    # doesn't count them (a decision of phase 1: no counter).
    test "a record that fails authentication between good ones" do
      pair = connected()

      forged =
        sealed(pair, 30, "forged") |> then(&(binary_part(&1, 0, byte_size(&1) - 1) <> <<0>>))

      pair = data(pair, "before")
      assert Pair.step(pair, forged).actions == []
      assert data(pair, "after").actions == [{:data, "after"}]
    end

    property "random datagrams to an established conn change nothing, or close it last" do
      pair = connected()

      check all(datagram <- binary(max_length: 100), max_runs: 300) do
        {conn, actions} = HeDTLS.handle_datagram(pair.conn, datagram)

        if actions == [] do
          assert conn == pair.conn
        end
      end
    end
  end

  describe "duplicates during the handshake" do
    # OS-19: openssl test/dtlstest.c @ da41929ba000,
    # test_dtls_duplicate_records: every handshake record sent twice
    # MB-40: ssl-opt.sh @ ae4c2b2532fe, "DTLS proxy: duplicate every
    # packet" (duplicate=1)
    test "every datagram doubled, both ways" do
      assert {:ok, network} = Network.run(Pair.config(), c2s: [duplicate: 1], s2c: [duplicate: 1])
      assert network.now == 0
    end

    test "every record of the client flight doubled in its datagram" do
      pair = Pair.hello(Pair.config())
      {client, flight} = ScriptedClient.client_flight(pair.client)
      {:ok, records} = Record.split(flight)
      doubled = Enum.flat_map(records, &[&1, &1])

      pair = Pair.step(%{pair | client: client}, Enum.join(doubled))
      assert :established in pair.actions
      assert pair.client.server_finished == :ok
    end
  end

  describe "alerts" do
    # PI-112: pion/dtls conn_test.go @ 105142842912, TestAlertLevelsByVersion,
    # the DTLS 1.2 cases: the level an alert came with is the level it has.
    # A fatal alert closes; close_notify closes at either level; other
    # warnings are only noted by being ignored.
    for {level, description, expected} <- [
          {:warning, :close_notify, :peer_closed},
          {:fatal, :close_notify, :peer_closed},
          {:warning, :user_canceled, :open},
          {:fatal, :user_canceled, {:peer_alert, :user_canceled}},
          {:warning, :bad_certificate, :open},
          {:fatal, :bad_certificate, {:peer_alert, :bad_certificate}}
        ] do
      test "#{level} #{description}" do
        pair = connected()

        {client, datagram} =
          ScriptedClient.alert(pair.client, unquote(level), unquote(description))

        pair = Pair.step(%{pair | client: client}, datagram)

        case unquote(Macro.escape(expected)) do
          :open ->
            assert pair.actions == []
            assert pair.conn.state == :established

          reason ->
            assert {:closed, ^reason} = List.last(pair.actions)
        end
      end
    end

    # RFC 5246, 7.2.1: the other side answers close_notify with its own
    test "close_notify is answered with close_notify" do
      pair = connected()
      {client, datagram} = ScriptedClient.alert(pair.client, :warning, :close_notify)
      pair = Pair.step(%{pair | client: client}, datagram)
      assert [{:send, _}, {:closed, :peer_closed}] = pair.actions
      assert [{:alert, :warning, :close_notify}] = pair.items
    end

    # PI-117: pion/dtls conn_test.go @ 105142842912,
    # TestReadReturnsDataReceivedBeforeCloseNotify
    test "data before close_notify in the same datagram is delivered" do
      pair = connected()
      {client, last} = ScriptedClient.application_data(pair.client, "last")
      {client, close} = ScriptedClient.alert(client, :warning, :close_notify)
      pair = Pair.step(%{pair | client: client}, last <> close)
      assert [{:data, "last"}, {:send, _}, {:closed, :peer_closed}] = pair.actions
    end

    # PI-118: pion/dtls conn_test.go @ 105142842912,
    # TestReadDropsQueuedDataAfterFatalAlert. Pion throws away data still
    # queued for reading when a fatal alert comes. HeDTLS has no queue: data
    # that came, authenticated, before the alert was delivered already, and
    # in the same datagram it still comes first. Nothing after the alert is
    # read.
    test "a fatal alert: data before it delivered, nothing after it" do
      pair = connected()
      {client, before} = ScriptedClient.application_data(pair.client, "before")
      {client, fatal} = ScriptedClient.alert(client, :fatal, :internal_error)
      {client, after_} = ScriptedClient.application_data(client, "after")
      pair = Pair.step(%{pair | client: client}, before <> fatal <> after_)
      assert pair.actions == [{:data, "before"}, {:closed, {:peer_alert, :internal_error}}]
      assert HeDTLS.handle_datagram(pair.conn, after_) == {pair.conn, []}
    end

    test "a plaintext alert after the handshake is ignored" do
      pair = connected()
      forged = <<21, 0xFE, 0xFD, 0::16, 77::48, 2::16, 2, 40>>
      assert HeDTLS.handle_datagram(pair.conn, forged) == {pair.conn, []}
    end
  end

  describe "the end of a connection" do
    # HE-15: {:closed, reason} is always the last action, after the alert
    # that goes with it
    test "every way of closing ends with {:closed, reason}" do
      pair = connected()

      {_conn, actions} = HeDTLS.close(pair.conn)
      assert [{:send, _}, {:closed, :normal}] = actions

      {client, datagram} = ScriptedClient.alert(pair.client, :warning, :close_notify)

      assert [{:send, _}, {:closed, :peer_closed}] =
               Pair.step(%{pair | client: client}, datagram).actions

      {client, datagram} = ScriptedClient.alert(pair.client, :fatal, :decode_error)

      assert [{:closed, {:peer_alert, :decode_error}}] =
               Pair.step(%{pair | client: client}, datagram).actions

      failed = Pair.connect(Pair.config(), [], verify_data: <<0::96>>)
      assert [{:send, _}, {:timer, :cancel}, {:closed, {:alert, :decrypt_error}}] = failed.actions
    end

    property "nothing comes after {:closed, reason}" do
      fresh = HeDTLS.new_server(Pair.config(), Pair.peer())
      established = connected().conn

      check all(
              types <- list_of(member_of([20, 21, 22, 23]), min_length: 1, max_length: 6),
              bodies <- list_of(binary(max_length: 30), length: length(types)),
              max_runs: 300
            ) do
        datagram =
          Enum.zip_with(types, bodies, fn type, body ->
            <<type, 0xFE, 0xFD, 0::16, :rand.uniform(1000)::48, byte_size(body)::16,
              body::binary>>
          end)
          |> Enum.join()

        for conn <- [fresh, established] do
          {_conn, actions} = HeDTLS.handle_datagram(conn, datagram)
          closed = Enum.find_index(actions, &match?({:closed, _}, &1))
          assert closed == nil or closed == length(actions) - 1
        end
      end
    end

    test "a closed conn ignores everything" do
      pair = connected()
      {conn, _actions} = HeDTLS.close(pair.conn)
      {_client, datagram} = ScriptedClient.application_data(pair.client, "late")
      assert HeDTLS.handle_datagram(conn, datagram) == {conn, []}
      assert HeDTLS.handle_timeout(conn) == {conn, []}
      assert HeDTLS.close(conn) == {conn, []}
    end
  end

  # HE-17: info/1 says what was negotiated
  test "info/1" do
    pair =
      Pair.connect(
        Pair.config(key_type: :rsa, cipher_suites: [:chacha20_poly1305], groups: [:secp256r1])
      )

    assert HeDTLS.info(pair.conn) == %{
             version: :dtls1_2,
             cipher_suite: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
             group: :secp256r1,
             client_certificate: nil,
             state: :established
           }
  end
end
