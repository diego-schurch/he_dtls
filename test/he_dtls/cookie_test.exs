defmodule HeDTLS.CookieTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import HeDTLS.Test.Vectors, only: [hex!: 1]

  alias HeDTLS.Cookie
  alias HeDTLS.Test.{Certs, ScriptedClient}

  doctest HeDTLS.Cookie

  @listen HeDTLS.Test.Vectors.json!("openssl/dtlsv1listen.json")
  @test_cookie hex!(@listen["test_cookie"])
  @peer {{192, 0, 2, 1}, 4433}
  @secret :binary.copy(<<0x5A>>, 32)

  # OpenSSL's test cookie functions: the cookie is always 00..13
  #
  #   openssl_check(packet) #=> :new | {:reply, hvr} | :drop | :not_hello
  defp openssl_check(packet) do
    Cookie.check(packet, fn _random, cookie -> cookie == @test_cookie end, fn _random ->
      @test_cookie
    end)
  end

  # A config with a fixed cookie secret.
  #
  #   config() #=> %HeDTLS.Config{cookie_secret: <<0x5A, ...>>}
  defp config(secret \\ @secret) do
    ecdsa = Certs.get(:ecdsa).server
    HeDTLS.Config.new!(cert: ecdsa.cert, key: ecdsa.key, cookie_secret: secret)
  end

  describe "OpenSSL's listener packets" do
    # OS-01 to OS-09: openssl/openssl test/dtlsv1listentest.c @ da41929ba000,
    # the testpackets table: verify = send a HelloVerifyRequest, good =
    # accept, drop = ignore
    for %{"name" => name, "packet" => packet, "expected" => expected} <- @listen["cases"] do
      test name do
        result = openssl_check(hex!(unquote(packet)))

        # OpenSSL drops clienthello_2ndfrag (a later piece of a ClientHello).
        # We say :not_hello instead: with no connection it is dropped all
        # the same, and an existing connection (made from the first piece)
        # needs it to put the ClientHello together. OpenSSL's own client
        # cuts its ClientHello this way at small datagram sizes.
        expected =
          if unquote(name) == "clienthello_2ndfrag", do: "not_hello", else: unquote(expected)

        case expected do
          "verify" -> assert {:reply, _hello_verify_request} = result
          "good" -> assert :new = result
          "drop" -> assert :drop = result
          "not_hello" -> assert :not_hello = result
        end
      end
    end

    # OS-10: dtlsv1listentest.c @ da41929ba000, the `verify` bytes: what a
    # listener sends back to clienthello_nocookie
    test "the HelloVerifyRequest bytes" do
      [first | _] = @listen["cases"]
      assert {:reply, reply} = openssl_check(hex!(first["packet"]))
      assert IO.iodata_to_binary(reply) == hex!(@listen["hello_verify_request"])
    end
  end

  describe "check_hello/3" do
    # HE-03: :not_hello from the first bytes, for any packet that isn't an
    # epoch 0 ClientHello
    property "anything but an epoch 0 ClientHello is :not_hello" do
      check all(
              type <- integer(0..255),
              epoch <- integer(0..3),
              handshake_type <- integer(0..255),
              rest <- binary(max_length: 40),
              type != 22 or epoch != 0 or handshake_type != 1
            ) do
        packet =
          <<type, 0xFE, 0xFD, epoch::16, 0::48, byte_size(rest) + 1::16, handshake_type,
            rest::binary>>

        assert :not_hello = HeDTLS.check_hello(packet, @peer, config())
      end
    end

    test "short and empty packets are :not_hello, or :drop when they start like a ClientHello" do
      assert :not_hello = HeDTLS.check_hello(<<>>, @peer, config())
      assert :not_hello = HeDTLS.check_hello(<<23, 0xFE>>, @peer, config())

      assert :drop =
               HeDTLS.check_hello(
                 <<22, 0xFE, 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 1, 0, 0>>,
                 @peer,
                 config()
               )
    end

    test "a session ID longer than 32 bytes is :drop" do
      {_client, hello} = ScriptedClient.client_hello(ScriptedClient.new())
      <<header::binary-size(25), version_random::binary-size(34), 0, rest::binary>> = hello
      long = <<version_random::binary, 33, 0::264, rest::binary>>
      size = byte_size(long)
      <<record::binary-size(11), _length::16, 1, _::24, seq::16, 0::24, _::24>> = header

      broken =
        <<record::binary, size + 12::16, 1, size::24, seq::16, 0::24, size::24, long::binary>>

      assert :drop = HeDTLS.check_hello(broken, @peer, config())
    end

    test "a real ClientHello: HelloVerifyRequest first, then :new with the cookie" do
      {client, first} = ScriptedClient.client_hello(ScriptedClient.new())
      assert {:reply, reply} = HeDTLS.check_hello(first, @peer, config(), 1_000)

      [{:handshake, 0, %HeDTLS.Handshake.HelloVerifyRequest{version: 0xFEFF, cookie: cookie}}] =
        ScriptedClient.read(IO.iodata_to_binary(reply))

      assert byte_size(cookie) == 32

      {_client, second} = ScriptedClient.client_hello(client, cookie)
      assert :new = HeDTLS.check_hello(second, @peer, config(), 1_000)
    end

    test "the HelloVerifyRequest answers with the ClientHello's record sequence and message_seq" do
      client = %{ScriptedClient.new() | record_seq: 7, message_seq: 0}
      {_client, hello} = ScriptedClient.client_hello(client)
      {:reply, reply} = HeDTLS.check_hello(hello, @peer, config(), 1_000)
      assert <<22, 0xFE, 0xFF, 0::16, 7::48, _::binary>> = IO.iodata_to_binary(reply)
    end

    # HE-04: a cookie from the current or the previous 60-second window is
    # accepted; older ones, and ones from a later window, are refused
    test "cookies last one or two windows" do
      random = :binary.copy(<<1>>, 32)
      cookie = Cookie.make(@secret, @peer, random, 600)

      for {now, valid} <- [
            {600, true},
            {659, true},
            {660, true},
            {719, true},
            {720, false},
            {599, false},
            {0, false}
          ] do
        assert Cookie.valid?(@secret, @peer, random, cookie, now) == valid, "at #{now}"
      end
    end

    # HE-05: the cookie is bound to the client's IP, port and random
    test "a cookie only works for its own address, port and random" do
      random = :binary.copy(<<1>>, 32)
      cookie = Cookie.make(@secret, @peer, random, 600)

      assert Cookie.valid?(@secret, @peer, random, cookie, 600)
      refute Cookie.valid?(@secret, {{192, 0, 2, 2}, 4433}, random, cookie, 600)
      refute Cookie.valid?(@secret, {{192, 0, 2, 1}, 4434}, random, cookie, 600)
      refute Cookie.valid?(@secret, @peer, :binary.copy(<<2>>, 32), cookie, 600)
      refute Cookie.valid?(:binary.copy(<<0x5B>>, 32), @peer, random, cookie, 600)
      refute Cookie.valid?(@secret, @peer, random, binary_part(cookie, 0, 31), 600)
      refute Cookie.valid?(@secret, @peer, random, "", 600)
    end

    test "IPv6 peers work too" do
      peer = {{0x2001, 0xDB8, 0, 0, 0, 0, 0, 1}, 5684}
      random = :binary.copy(<<3>>, 32)
      assert Cookie.valid?(@secret, peer, random, Cookie.make(@secret, peer, random, 60), 60)
    end

    # HE-06: a secret is generated when none is configured, so two servers
    # without one don't accept each other's cookies
    test "a generated secret per config" do
      a = config(nil)
      b = config(nil)
      assert byte_size(a.cookie_secret) == 32
      assert a.cookie_secret != b.cookie_secret

      {client, first} = ScriptedClient.client_hello(ScriptedClient.new())
      {:reply, reply} = HeDTLS.check_hello(first, @peer, a, 1_000)
      [{:handshake, 0, %{cookie: cookie}}] = ScriptedClient.read(IO.iodata_to_binary(reply))
      {_client, second} = ScriptedClient.client_hello(client, cookie)

      assert :new = HeDTLS.check_hello(second, @peer, a, 1_000)
      assert {:reply, _} = HeDTLS.check_hello(second, @peer, b, 1_000)
    end
  end
end
