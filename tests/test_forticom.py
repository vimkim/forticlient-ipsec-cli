"""Tests for forticlient_ipsec_cli.forticom."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from forticlient_ipsec_cli.forticom import FortiVpnComClient, normalize_tunnel_list


class FakeComVpn:
    """In-memory fake of FortiClient's IVPN COM interface."""

    def __init__(
        self,
        tunnels: Any = ("vpn_ipsec",),
        *,
        connected: bool = False,
        key_life: tuple[int, int] | None = None,
    ) -> None:
        self._tunnels = tunnels
        self.connected = connected
        self.idle = False
        self.key_life = key_life
        self.active = "vpn_ipsec" if connected else ""
        self.xauth_calls: list[tuple[str, str, str, bool]] = []
        self.connect_calls: list[str] = []
        self.disconnect_calls: list[str] = []
        self.sink: Any = None
        self.actions: list[Callable[[FakeComVpn], None]] = []

    def GetTunnelList(self) -> Any:
        return self._tunnels

    def GetActiveTunnel(self) -> str:
        return self.active

    def IsConnected(self, tunnel_name: str) -> bool:
        return self.connected and tunnel_name == "vpn_ipsec"

    def IsIdle(self, tunnel_name: str) -> bool:
        return self.idle and tunnel_name == "vpn_ipsec"

    def GetRemainingKeyLife(self, tunnel_name: str) -> tuple[int, int]:
        if self.key_life is not None:
            return self.key_life
        return (41000, 128) if self.connected else (0, 0)

    def Connect(self, tunnel_name: str) -> None:
        self.connect_calls.append(tunnel_name)

    def Disconnect(self, tunnel_name: str) -> None:
        self.disconnect_calls.append(tunnel_name)

    def SendXAuthResponse(
        self, tunnel_name: str, username: str, password: str, save_password: bool
    ) -> None:
        self.xauth_calls.append((tunnel_name, username, password, save_password))


class FakeAdvise:
    def __init__(self) -> None:
        self.disconnected = False

    def disconnect(self) -> None:
        self.disconnected = True


class FakeClock:
    def __init__(self, step: float = 0.5) -> None:
        self.now = 0.0
        self.step = step

    def __call__(self) -> float:
        return self.now

    def advance(self) -> None:
        self.now += self.step


def test_normalize_tunnel_list() -> None:
    assert normalize_tunnel_list(None) == []
    assert normalize_tunnel_list("") == []
    assert normalize_tunnel_list("vpn_ipsec") == ["vpn_ipsec"]
    assert normalize_tunnel_list(("vpn_ipsec", " ", "backup")) == ["vpn_ipsec", "backup"]


def test_status_and_remaining_key_life() -> None:
    com = FakeComVpn(connected=True)
    client = FortiVpnComClient(com_obj=com)

    assert client.get_tunnel_list() == ["vpn_ipsec"]
    status = client.get_status("vpn_ipsec")
    assert status.connected is True
    assert status.idle is False
    assert status.active_tunnel == "vpn_ipsec"
    assert status.remaining_secs == 41000
    assert status.remaining_kbytes == 128


def test_connect_handles_xauth_request_and_connect_event() -> None:
    com = FakeComVpn(connected=False)
    advise = FakeAdvise()
    clock = FakeClock()
    events: list[str] = []

    def bind(obj: Any, sink: Any) -> FakeAdvise:
        obj.sink = sink
        return advise

    step = 0

    def pump(_interval: float) -> None:
        nonlocal step
        step += 1
        clock.advance()
        if step == 1:
            com.sink.OnXAuthRequest("vpn_ipsec")
        elif step == 2:
            com.connected = True
            com.sink.OnConnect("vpn_ipsec")

    client = FortiVpnComClient(com_obj=com, event_binder=bind, event_pumper=pump, clock=clock)
    ok = client.connect(
        "vpn_ipsec",
        credential_provider=lambda _t: ("alice", "secret123654321"),
        save_password=False,
        timeout=10,
        on_event=events.append,
    )

    assert ok is True
    assert com.connect_calls == ["vpn_ipsec"]
    assert com.xauth_calls == [("vpn_ipsec", "alice", "secret123654321", False)]
    assert advise.disconnected is True
    assert any("OnXAuthRequest(vpn_ipsec)" in e for e in events)
    assert any("OnConnect(vpn_ipsec)" in e for e in events)


def test_connect_returns_false_on_early_disconnect_after_xauth() -> None:
    com = FakeComVpn(connected=False)
    advise = FakeAdvise()
    clock = FakeClock(step=0.2)
    step = 0

    def bind(obj: Any, sink: Any) -> FakeAdvise:
        obj.sink = sink
        return advise

    def pump(_interval: float) -> None:
        nonlocal step
        step += 1
        clock.advance()
        if step == 1:
            com.sink.OnXAuthRequest("vpn_ipsec")
        elif step == 2:
            com.sink.OnDisconnect("vpn_ipsec")

    client = FortiVpnComClient(com_obj=com, event_binder=bind, event_pumper=pump, clock=clock)
    ok = client.connect(
        "vpn_ipsec",
        credential_provider=lambda _t: ("alice", "wrong"),
        timeout=30,
    )

    assert ok is False
    assert advise.disconnected is True


def test_connect_returns_false_on_disconnect_without_xauth_even_if_is_connected_flickers() -> None:
    com = FakeComVpn(connected=False)
    advise = FakeAdvise()
    clock = FakeClock(step=0.2)
    step = 0

    def bind(obj: Any, sink: Any) -> FakeAdvise:
        obj.sink = sink
        return advise

    def pump(_interval: float) -> None:
        nonlocal step
        step += 1
        clock.advance()
        if step == 1:
            # Simulate FortiClient briefly returning True on IsConnected after OnDisconnect
            com.connected = True
            com.sink.OnDisconnect("vpn_ipsec")

    client = FortiVpnComClient(com_obj=com, event_binder=bind, event_pumper=pump, clock=clock)
    ok = client.connect("vpn_ipsec", timeout=30)

    assert ok is False
    assert advise.disconnected is True


def test_connect_times_out_cleanly() -> None:
    com = FakeComVpn(connected=False)
    advise = FakeAdvise()
    clock = FakeClock(step=1.0)

    def bind(obj: Any, sink: Any) -> FakeAdvise:
        obj.sink = sink
        return advise

    client = FortiVpnComClient(
        com_obj=com,
        event_binder=bind,
        event_pumper=lambda _: clock.advance(),
        clock=clock,
    )
    ok = client.connect("vpn_ipsec", timeout=2)

    assert ok is False
    assert advise.disconnected is True


def test_disconnect_waits_for_event() -> None:
    com = FakeComVpn(connected=True)
    advise = FakeAdvise()
    clock = FakeClock(step=0.5)

    def bind(obj: Any, sink: Any) -> FakeAdvise:
        obj.sink = sink
        return advise

    def pump(_interval: float) -> None:
        clock.advance()
        com.connected = False
        com.sink.OnDisconnect("vpn_ipsec")

    client = FortiVpnComClient(com_obj=com, event_binder=bind, event_pumper=pump, clock=clock)
    assert client.disconnect("vpn_ipsec", timeout=5) is True
    assert com.disconnect_calls == ["vpn_ipsec"]
    assert advise.disconnected is True


def test_disconnect_waits_for_is_connected_false_even_after_event() -> None:
    com = FakeComVpn(connected=True)
    advise = FakeAdvise()
    clock = FakeClock(step=0.5)
    step = 0

    def bind(obj: Any, sink: Any) -> FakeAdvise:
        obj.sink = sink
        return advise

    def pump(_interval: float) -> None:
        nonlocal step
        step += 1
        clock.advance()
        if step == 1:
            # OnDisconnect arrives while IsConnected() still reports True.
            com.sink.OnDisconnect("vpn_ipsec")
        elif step == 2:
            com.connected = False
            com.active = ""

    client = FortiVpnComClient(com_obj=com, event_binder=bind, event_pumper=pump, clock=clock)
    assert client.disconnect("vpn_ipsec", timeout=5) is True
    assert step == 2
    assert advise.disconnected is True


def test_disconnect_waits_for_active_tunnel_clear_when_not_connected() -> None:
    com = FakeComVpn(connected=False)
    com.active = "vpn_ipsec"
    advise = FakeAdvise()
    clock = FakeClock(step=0.5)
    step = 0

    def bind(obj: Any, sink: Any) -> FakeAdvise:
        obj.sink = sink
        return advise

    def pump(_interval: float) -> None:
        nonlocal step
        step += 1
        clock.advance()
        if step == 2:
            com.active = ""

    client = FortiVpnComClient(com_obj=com, event_binder=bind, event_pumper=pump, clock=clock)
    assert client.disconnect("vpn_ipsec", timeout=5) is True
    assert step == 2
    assert advise.disconnected is True


def test_connect_ignores_transient_is_connected_with_negative_key_life_until_disconnect() -> None:
    com = FakeComVpn(connected=False)
    advise = FakeAdvise()
    clock = FakeClock(step=0.2)
    step = 0

    def bind(obj: Any, sink: Any) -> FakeAdvise:
        obj.sink = sink
        return advise

    def pump(_interval: float) -> None:
        nonlocal step
        step += 1
        clock.advance()
        if step == 1:
            com.connected = True
            com.idle = True
            com.key_life = (-1, -1)
        elif step == 2:
            com.sink.OnDisconnect("vpn_ipsec")

    client = FortiVpnComClient(com_obj=com, event_binder=bind, event_pumper=pump, clock=clock)
    ok = client.connect("vpn_ipsec", timeout=10)

    assert ok is False
    assert step == 2
    assert advise.disconnected is True


def test_connect_waits_for_valid_key_life_before_succeeding() -> None:
    com = FakeComVpn(connected=False)
    advise = FakeAdvise()
    clock = FakeClock(step=0.2)
    step = 0

    def bind(obj: Any, sink: Any) -> FakeAdvise:
        obj.sink = sink
        return advise

    def pump(_interval: float) -> None:
        nonlocal step
        step += 1
        clock.advance()
        if step == 1:
            com.connected = True
            com.idle = True
            com.key_life = (-1, -1)
        elif step == 2:
            com.key_life = (43199, -1)

    client = FortiVpnComClient(com_obj=com, event_binder=bind, event_pumper=pump, clock=clock)
    ok = client.connect("vpn_ipsec", timeout=10)

    assert ok is True
    assert step == 2
    assert advise.disconnected is True


def test_connect_times_out_when_key_life_stays_negative() -> None:
    com = FakeComVpn(connected=True, key_life=(-1, -1))
    advise = FakeAdvise()
    clock = FakeClock(step=1.0)

    def bind(obj: Any, sink: Any) -> FakeAdvise:
        obj.sink = sink
        return advise

    client = FortiVpnComClient(
        com_obj=com,
        event_binder=bind,
        event_pumper=lambda _: clock.advance(),
        clock=clock,
    )
    ok = client.connect("vpn_ipsec", timeout=2)

    assert ok is False
    assert advise.disconnected is True


def test_connect_waits_for_positive_key_life_past_zero_zero() -> None:
    com = FakeComVpn(connected=False)
    advise = FakeAdvise()
    clock = FakeClock(step=0.2)
    step = 0

    def bind(obj: Any, sink: Any) -> FakeAdvise:
        obj.sink = sink
        return advise

    def pump(_interval: float) -> None:
        nonlocal step
        step += 1
        clock.advance()
        if step == 1:
            com.connected = True
            com.idle = True
            com.key_life = (0, 0)
        elif step == 2:
            com.key_life = (43199, 0)

    client = FortiVpnComClient(com_obj=com, event_binder=bind, event_pumper=pump, clock=clock)
    ok = client.connect("vpn_ipsec", timeout=10)

    assert ok is True
    assert step == 2
    assert advise.disconnected is True
