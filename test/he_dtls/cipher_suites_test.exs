defmodule HeDTLS.CipherSuitesTest do
  use ExUnit.Case, async: true

  alias HeDTLS.CipherSuites

  doctest HeDTLS.CipherSuites

  test "the six suites of version 1, with their IANA codes" do
    assert Enum.map(CipherSuites.all(), &{&1.code, &1.name}) == [
             {0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
             {0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
             {0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"},
             {0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"},
             {0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
             {0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}
           ]
  end

  test "key, IV and nonce sizes follow RFC 5288 and RFC 7905" do
    for suite <- CipherSuites.all() do
      case suite.aead do
        :aes_128_gcm ->
          assert {suite.key_length, suite.iv_length, suite.explicit_nonce_length, suite.prf} ==
                   {16, 4, 8, :sha256}

        :aes_256_gcm ->
          assert {suite.key_length, suite.iv_length, suite.explicit_nonce_length, suite.prf} ==
                   {32, 4, 8, :sha384}

        :chacha20_poly1305 ->
          assert {suite.key_length, suite.iv_length, suite.explicit_nonce_length, suite.prf} ==
                   {32, 12, 0, :sha256}
      end
    end
  end

  test "the server's order wins, and the suite must fit the certificate key" do
    offered = [0xC030, 0xCCA8, 0xC02F, 0xC02B]

    assert {:ok, %{code: 0xC02F}} = CipherSuites.choose(offered, CipherSuites.aeads(), :rsa)
    assert {:ok, %{code: 0xC02B}} = CipherSuites.choose(offered, CipherSuites.aeads(), :ecdsa)
    assert {:ok, %{code: 0xCCA8}} = CipherSuites.choose(offered, [:chacha20_poly1305], :rsa)

    assert {:ok, %{code: 0xC030}} =
             CipherSuites.choose(offered, [:aes_256_gcm, :aes_128_gcm], :rsa)
  end

  test "no suite in common is a handshake_failure" do
    assert {:error, :handshake_failure} =
             CipherSuites.choose([0x002F, 0xC013], CipherSuites.aeads(), :rsa)

    assert {:error, :handshake_failure} =
             CipherSuites.choose([0xC02F], CipherSuites.aeads(), :ecdsa)

    assert {:error, :handshake_failure} = CipherSuites.choose([], CipherSuites.aeads(), :rsa)
  end

  test "fetching by code" do
    assert {:ok, %{aead: :chacha20_poly1305, auth: :ecdsa}} = CipherSuites.fetch(0xCCA9)
    assert :error = CipherSuites.fetch(0xC013)
  end
end
