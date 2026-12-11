defmodule HeDTLS.AlertTest do
  use ExUnit.Case, async: true

  alias HeDTLS.Alert

  doctest HeDTLS.Alert

  # PI-39: pion/dtls pkg/protocol/alert/alert_test.go @ 105142842912, TestAlert
  describe "TestAlert" do
    test "Valid Alert" do
      assert {:ok, {:fatal, :unexpected_message}} = Alert.decode(<<0x02, 0x0A>>)
      assert Alert.encode(:fatal, :unexpected_message) == <<0x02, 0x0A>>
    end

    test "Invalid alert length" do
      assert {:error, :bad_alert} = Alert.decode(<<0x00>>)
    end
  end

  test "an alert is exactly two bytes" do
    assert {:error, :bad_alert} = Alert.decode(<<>>)
    assert {:error, :bad_alert} = Alert.decode(<<1, 0, 0>>)
  end

  test "levels other than warning and fatal are refused" do
    assert {:error, :bad_alert} = Alert.decode(<<0, 0>>)
    assert {:error, :bad_alert} = Alert.decode(<<3, 40>>)
  end

  test "unknown descriptions keep their number" do
    assert {:ok, {:fatal, 200}} = Alert.decode(<<2, 200>>)
    assert Alert.encode(:warning, 200) == <<1, 200>>
  end

  test "every known description round-trips" do
    for description <- Alert.descriptions() do
      bytes = Alert.encode(:fatal, description)
      assert {:ok, {:fatal, ^description}} = Alert.decode(bytes)
    end
  end
end
