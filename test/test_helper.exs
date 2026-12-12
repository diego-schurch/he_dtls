# Make the shared test certificates before any test runs
HeDTLS.Test.Certs.get(:ecdsa)
HeDTLS.Test.Certs.get(:rsa)

ExUnit.start(exclude: [:interop, :external, :later])
