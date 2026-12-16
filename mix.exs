defmodule HeDTLS.MixProject do
  use Mix.Project

  @source_url "https://github.com/diego-schurch/he_dtls"

  def project do
    [
      app: :he_dtls,
      version: "0.1.0",
      elixir: "~> 1.20",
      start_permanent: Mix.env() == :prod,
      elixirc_paths: elixirc_paths(Mix.env()),
      # Scripts for external tools (DTLS-Fuzzer, BoGo), run by hand
      test_ignore_filters: [&String.starts_with?(&1, "test/external/")],
      deps: deps(),
      description:
        "DTLS 1.2 servers in pure Elixir, with no sockets of its own. Made for Heliostat.",
      package: package(),
      source_url: @source_url,
      docs: docs()
    ]
  end

  # For ex_doc, which comes with publishing: the README first, then the API
  # (HeDTLS and its config), then every other module under Internals
  defp docs do
    [
      main: "readme",
      extras: ["README.md", "CHANGELOG.md"],
      source_url: @source_url,
      groups_for_modules: [API: [HeDTLS, HeDTLS.Config], Internals: [~r/.*/]]
    ]
  end

  defp package do
    [
      licenses: ["MIT"],
      links: %{"GitHub" => @source_url},
      files: ~w(lib mix.exs README.md CHANGELOG.md LICENSE)
    ]
  end

  # Run "mix help compile.app" to learn about applications.
  def application do
    [
      extra_applications: [:logger, :crypto, :public_key] ++ test_applications(Mix.env())
    ]
  end

  # OTP's :ssl is only for tests: its DTLS client for interop, and its TLS 1.2
  # PRF as a second opinion. HeDTLS itself never uses it.
  defp test_applications(:test), do: [:ssl]
  defp test_applications(_env), do: []

  # Test helpers in test/support are compiled only for tests.
  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_env), do: ["lib"]

  # Runtime: none. Test only: StreamData for property tests. Dev only:
  # ExDoc for the docs Hex publishes.
  defp deps do
    [
      {:stream_data, "~> 1.3", only: [:dev, :test]},
      {:ex_doc, ">= 0.0.0", only: :dev, runtime: false}
    ]
  end
end
