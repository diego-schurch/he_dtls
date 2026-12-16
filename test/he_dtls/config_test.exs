defmodule HeDTLS.ConfigTest do
  use ExUnit.Case, async: true

  alias HeDTLS.Config
  alias HeDTLS.Test.Certs

  doctest HeDTLS.Config

  @ecdsa Certs.get(:ecdsa).server

  # The smallest valid options: an ECDSA certificate and its key, in memory.
  #
  #   base() #=> [cert: <<...>>, key: {:ECPrivateKey, ...}]
  defp base, do: [cert: @ecdsa.cert, key: @ecdsa.key]

  describe "defaults" do
    test "the decided defaults" do
      config = Config.new!(base())

      assert config.certificates == [@ecdsa.cert]
      assert config.key == @ecdsa.key
      assert config.key_type == :ecdsa
      assert config.cipher_suites == [:aes_128_gcm, :chacha20_poly1305, :aes_256_gcm]
      assert config.groups == [:x25519, :secp256r1]
      assert config.max_datagram_size == 1200
      assert config.retransmit == [initial: 1_000, max: 60_000]
      assert config.verify == :none
      assert config.cacerts == []
      assert config.verify_depth == 4
      assert byte_size(config.cookie_secret) == 32
    end

    test "RSA keys are recognized" do
      rsa = Certs.get(:rsa).server
      assert %Config{key_type: :rsa} = Config.new!(cert: rsa.cert, key: rsa.key)
    end
  end

  # HE-01: each option's validation; unknown options raise ArgumentError
  describe "validation" do
    test "unknown options are refused by name" do
      assert_raise ArgumentError, ~r/unknown option :certfiel/, fn ->
        Config.new!(base() ++ [certfiel: "x"])
      end
    end

    test "a certificate and a key are required, each from one place" do
      assert_raise ArgumentError, ~r/:cert or :certfile is required/, fn ->
        Config.new!(key: @ecdsa.key)
      end

      assert_raise ArgumentError, ~r/:key or :keyfile is required/, fn ->
        Config.new!(cert: @ecdsa.cert)
      end

      assert_raise ArgumentError, ~r/only one of :cert and :certfile/, fn ->
        Config.new!(base() ++ [certfile: "cert.pem"])
      end

      assert_raise ArgumentError, ~r/only one of :key and :keyfile/, fn ->
        Config.new!(base() ++ [keyfile: "key.pem"])
      end
    end

    test "the key must belong to the certificate" do
      other = Certs.get(:ecdsa).client.key

      assert_raise ArgumentError, ~r/the key doesn't match the certificate/, fn ->
        Config.new!(cert: @ecdsa.cert, key: other)
      end
    end

    test "certificates must be DER, keys must be decoded RSA or EC keys" do
      assert_raise ArgumentError, ~r/invalid option :cert/, fn ->
        Config.new!(cert: "not der", key: @ecdsa.key)
      end

      assert_raise ArgumentError, ~r/invalid option :cert/, fn ->
        Config.new!(cert: [], key: @ecdsa.key)
      end

      assert_raise ArgumentError, ~r/invalid option :key/, fn ->
        Config.new!(cert: @ecdsa.cert, key: "pem text")
      end
    end

    test "each list option takes only what HeDTLS supports" do
      for {option, value} <- [
            cipher_suites: [],
            cipher_suites: [:aes_128_cbc],
            groups: [],
            groups: [:x448],
            verify: :sometimes,
            verify_depth: -1,
            max_datagram_size: 99,
            max_datagram_size: 70_000,
            retransmit: [initial: 0, max: 10],
            retransmit: [initial: 5_000, max: 1_000],
            retransmit: [initial: 1_000],
            cookie_secret: "short",
            cacerts: ["not der"]
          ] do
        assert_raise ArgumentError, ~r/invalid option :#{option}/, fn ->
          Config.new!(base() ++ [{option, value}])
        end
      end
    end

    test "checking client certificates needs CA certificates" do
      assert_raise ArgumentError, ~r/:verify needs :cacerts or :cacertfile/, fn ->
        Config.new!(base() ++ [verify: :required])
      end

      config = Config.new!(base() ++ [verify: :optional, cacerts: @ecdsa.cacerts])
      assert config.verify == :optional
      assert config.cacerts == @ecdsa.cacerts
    end

    test "options are kept as given when valid" do
      config =
        Config.new!(
          base() ++
            [
              cipher_suites: [:chacha20_poly1305],
              groups: [:secp256r1],
              max_datagram_size: 1400,
              retransmit: [initial: 500, max: 4_000],
              cookie_secret: :binary.copy(<<7>>, 32)
            ]
        )

      assert config.cipher_suites == [:chacha20_poly1305]
      assert config.groups == [:secp256r1]
      assert config.max_datagram_size == 1400
      assert config.retransmit == [initial: 500, max: 4_000]
      assert config.cookie_secret == :binary.copy(<<7>>, 32)
    end
  end

  # HE-02: cert and key from memory and from files give the same config
  describe "files" do
    @tag :tmp_dir
    test "PEM files give the same config as values in memory", %{tmp_dir: dir} do
      for type <- [:ecdsa, :rsa] do
        side = Certs.get(type).server
        {certfile, keyfile} = Certs.write_pem!(side, Path.join(dir, Atom.to_string(type)))
        cafile = Path.join(dir, "#{type}-ca.pem")

        File.write!(
          cafile,
          :public_key.pem_encode(for der <- side.cacerts, do: {:Certificate, der, :not_encrypted})
        )

        secret = :binary.copy(<<1>>, 32)

        from_files =
          Config.new!(
            certfile: certfile,
            keyfile: keyfile,
            cacertfile: cafile,
            verify: :optional,
            cookie_secret: secret
          )

        in_memory =
          Config.new!(
            cert: side.cert,
            key: side.key,
            cacerts: side.cacerts,
            verify: :optional,
            cookie_secret: secret
          )

        assert from_files == in_memory
      end
    end

    @tag :tmp_dir
    test "a chain file keeps every certificate, leaf first", %{tmp_dir: dir} do
      side = @ecdsa
      [root | _] = side.cacerts
      certfile = Path.join(dir, "chain.pem")

      File.write!(
        certfile,
        :public_key.pem_encode([
          {:Certificate, side.cert, :not_encrypted},
          {:Certificate, root, :not_encrypted}
        ])
      )

      assert Config.new!(certfile: certfile, key: side.key).certificates == [side.cert, root]
      assert Config.new!(cert: [side.cert, root], key: side.key).certificates == [side.cert, root]
    end

    @tag :tmp_dir
    test "missing or empty files are refused by option", %{tmp_dir: dir} do
      assert_raise ArgumentError, ~r/invalid option :certfile/, fn ->
        Config.new!(certfile: Path.join(dir, "missing.pem"), key: @ecdsa.key)
      end

      empty = Path.join(dir, "empty.pem")
      File.write!(empty, "")

      assert_raise ArgumentError, ~r/invalid option :keyfile/, fn ->
        Config.new!(cert: @ecdsa.cert, keyfile: empty)
      end
    end
  end

  # HE-27: what coverage showed untested. Each bad option or file gets its
  # own message.
  describe "bad files and options" do
    @describetag :tmp_dir

    # A PEM file of entries.
    #
    #   pem!(dir, "x.pem", [{:Certificate, der, :not_encrypted}]) #=> path
    defp pem!(dir, name, entries) do
      path = Path.join(dir, name)
      File.write!(path, :public_key.pem_encode(entries))
      path
    end

    test "a certificate file with no certificate", %{tmp_dir: dir} do
      side = Certs.get(:ecdsa).server
      keyfile = pem!(dir, "key.pem", [:public_key.pem_entry_encode(:ECPrivateKey, side.key)])

      assert_raise ArgumentError, ~r/:certfile: no certificate/, fn ->
        Config.new!(certfile: keyfile, key: side.key)
      end
    end

    test "an encrypted key file", %{tmp_dir: dir} do
      side = Certs.get(:ecdsa).server
      cipher = {{~c"AES-128-CBC", :crypto.strong_rand_bytes(16)}, ~c"secret"}

      keyfile =
        pem!(dir, "key.pem", [:public_key.pem_entry_encode(:ECPrivateKey, side.key, cipher)])

      assert_raise ArgumentError, ~r/:keyfile: encrypted keys are not supported/, fn ->
        Config.new!(cert: side.cert, keyfile: keyfile)
      end
    end

    test "a key file that doesn't decode", %{tmp_dir: dir} do
      side = Certs.get(:ecdsa).server
      keyfile = pem!(dir, "key.pem", [{:ECPrivateKey, "not DER", :not_encrypted}])

      assert_raise ArgumentError, ~r/:keyfile: can't decode the key/, fn ->
        Config.new!(cert: side.cert, keyfile: keyfile)
      end
    end

    test "an EC key on a curve HeDTLS can't sign with" do
      side = Certs.get(:ecdsa).server
      key = :public_key.generate_key({:namedCurve, :secp224r1})

      assert_raise ArgumentError, ~r/:key: unsupported key type/, fn ->
        Config.new!(cert: side.cert, key: key)
      end
    end

    test "both :cacerts and :cacertfile", %{tmp_dir: dir} do
      side = Certs.get(:ecdsa).server

      cafile =
        pem!(dir, "ca.pem", for(der <- side.cacerts, do: {:Certificate, der, :not_encrypted}))

      assert_raise ArgumentError, ~r/only one of :cacerts and :cacertfile/, fn ->
        Config.new!(cert: side.cert, key: side.key, cacerts: side.cacerts, cacertfile: cafile)
      end
    end

    test ":cacerts that aren't a list of DER certificates" do
      side = Certs.get(:ecdsa).server

      assert_raise ArgumentError, ~r/:cacerts: expected a list of DER certificates/, fn ->
        Config.new!(cert: side.cert, key: side.key, cacerts: hd(side.cacerts))
      end

      assert_raise ArgumentError, ~r/:cacerts: expected DER certificates/, fn ->
        Config.new!(cert: side.cert, key: side.key, cacerts: [123])
      end
    end
  end

  # HE-28 (mutation sweep): the edges of each range are allowed
  test "the smallest allowed values" do
    config =
      Config.new!(
        base() ++
          [
            verify_depth: 0,
            retransmit: [initial: 500, max: 500],
            cookie_secret: :binary.copy(<<1>>, 16)
          ]
      )

    assert config.verify_depth == 0
    assert config.retransmit == [initial: 500, max: 500]

    assert_raise ArgumentError, ~r/:cookie_secret/, fn ->
      Config.new!(base() ++ [cookie_secret: :binary.copy(<<1>>, 15)])
    end
  end
end
