defmodule HeDTLSTest do
  use ExUnit.Case, async: true

  doctest HeDTLS

  # Everything version 1 needs comes from OTP's :crypto
  test "OTP's crypto has the algorithms version 1 needs" do
    ciphers = :crypto.supports(:ciphers)
    curves = :crypto.supports(:curves)

    for cipher <- [:aes_128_gcm, :aes_256_gcm, :chacha20_poly1305] do
      assert cipher in ciphers
    end

    for curve <- [:x25519, :secp256r1] do
      assert curve in curves
    end
  end
end
