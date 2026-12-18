"""Tests for forticlient_ipsec_cli.system onboarding and command handlers."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from forticlient_ipsec_cli.config import VpnConfig
from forticlient_ipsec_cli.forticom import TunnelStatus
from forticlient_ipsec_cli.profile import RegistryTunnelProfile
from forticlient_ipsec_cli.system import cmd_setup, cmd_up


class _FakeOnboardingClient:
    def __init__(self, initial_tunnels: list[str] | None = None) -> None:
        self.tunnels = list(initial_tunnels or [])
        self.connected = False
        self.connect_calls: list[str] = []

    def get_tunnel_list(self) -> list[str]:
        return list(self.tunnels)

    def is_connected(self, tunnel_name: str) -> bool:
        return self.connected and tunnel_name in self.tunnels

    def connect(self, tunnel_name: str, **_kwargs: Any) -> bool:
        self.connect_calls.append(tunnel_name)
        self.connected = True
        return True

    def get_status(self, tunnel_name: str) -> TunnelStatus:
        return TunnelStatus(
            tunnel_name=tunnel_name,
            connected=self.connected,
            idle=False,
            active_tunnel=tunnel_name if self.connected else "",
            remaining_secs=3600,
            remaining_kbytes=0,
        )


def test_cmd_up_auto_imports_missing_tunnel_and_connects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fc_dir = tmp_path / "FortiClient"
    fc_dir.mkdir()
    (fc_dir / "fccomintdll.dll").write_text("", encoding="utf-8")

    client = _FakeOnboardingClient(initial_tunnels=[])
    imported_xmls: list[str] = []

    def fake_import_xml(
        _dir: Path, xml_content: str, **_kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        imported_xmls.append(xml_content)
        client.tunnels.append("vpn_ipsec")
        return subprocess.CompletedProcess(["FCConfig.exe"], 0, stdout="", stderr="")

    monkeypatch.setattr("forticlient_ipsec_cli.system.import_profile_xml", fake_import_xml)
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.read_registry_tunnel_profile", lambda _n: None
    )
    monkeypatch.setattr("forticlient_ipsec_cli.system.get_vpn_adapter_status", lambda: None)

    cfg = VpnConfig(
        connection_name="vpn_ipsec",
        gateway="vpn.example.com",
        preshared_key="shared-psk",
        username="alice",
        password="pw",
        forticlient_dir=fc_dir,
    )
    rc = cmd_up(cfg, no_prompt=True, client=client)  # type: ignore[arg-type]
    out = capsys.readouterr().out

    assert rc == 0
    assert len(imported_xmls) == 1
    assert "<server>vpn.example.com</server>" in imported_xmls[0]
    assert client.connect_calls == ["vpn_ipsec"]
    assert "Imported FortiClient IPsec profile `vpn_ipsec`." in out


def test_cmd_up_no_auto_setup_refuses_import(capsys: pytest.CaptureFixture[str]) -> None:
    client = _FakeOnboardingClient(initial_tunnels=[])
    cfg = VpnConfig(
        connection_name="vpn_ipsec",
        gateway="vpn.example.com",
        preshared_key="shared-psk",
    )
    rc = cmd_up(cfg, auto_setup=False, client=client)  # type: ignore[arg-type]
    out = capsys.readouterr().out
    assert rc == 1
    assert "not found in FortiClient" in out
    assert client.connect_calls == []


def test_cmd_up_missing_tunnel_without_profile_source_prints_hint(
    capsys: pytest.CaptureFixture[str],
) -> None:
    client = _FakeOnboardingClient(initial_tunnels=[])
    cfg = VpnConfig(connection_name="vpn_ipsec")
    rc = cmd_up(cfg, client=client)  # type: ignore[arg-type]
    out = capsys.readouterr().out
    assert rc == 1
    assert "Copy .env.example to .env" in out


def test_cmd_setup_auto_imports_and_forces_reimport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fc_dir = tmp_path / "FortiClient"
    fc_dir.mkdir()
    (fc_dir / "fccomintdll.dll").write_text("", encoding="utf-8")

    client = _FakeOnboardingClient(initial_tunnels=[])
    import_count = 0

    def fake_import_xml(_dir: Path, _xml: str, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal import_count
        import_count += 1
        if "vpn_ipsec" not in client.tunnels:
            client.tunnels.append("vpn_ipsec")
        return subprocess.CompletedProcess(["FCConfig.exe"], 0, stdout="", stderr="")

    monkeypatch.setattr("forticlient_ipsec_cli.system.import_profile_xml", fake_import_xml)
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.get_service_info",
        lambda _name="FA_Scheduler": {"Status": "Running", "StartType": "Automatic"},
    )
    monkeypatch.setattr("forticlient_ipsec_cli.system.get_autostart_entries", lambda: [])

    cfg = VpnConfig(
        connection_name="vpn_ipsec",
        gateway="vpn.example.com",
        preshared_key="shared-psk",
        forticlient_dir=fc_dir,
    )

    assert cmd_setup(cfg, import_profile=False, client=client) == 0  # type: ignore[arg-type]
    assert import_count == 1
    assert "Tunnel `vpn_ipsec` is ready in FortiClient." in capsys.readouterr().out

    assert cmd_setup(cfg, import_profile=True, client=client) == 0  # type: ignore[arg-type]
    assert import_count == 2


def test_cmd_up_reports_fcconfig_error_output_even_on_zero_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fc_dir = tmp_path / "FortiClient"
    fc_dir.mkdir()
    (fc_dir / "fccomintdll.dll").write_text("", encoding="utf-8")

    client = _FakeOnboardingClient(initial_tunnels=[])

    def fake_import_xml(_dir: Path, _xml: str, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            ["FCConfig.exe"],
            0,
            stdout="Failed to process the configuration file - invalid format.\n",
            stderr="",
        )

    monkeypatch.setattr("forticlient_ipsec_cli.system.import_profile_xml", fake_import_xml)

    cfg = VpnConfig(
        connection_name="vpn_ipsec",
        gateway="vpn.example.com",
        preshared_key="shared-psk",
        forticlient_dir=fc_dir,
    )
    rc = cmd_up(cfg, no_prompt=True, client=client)  # type: ignore[arg-type]
    out = capsys.readouterr().out

    assert rc == 1
    assert "Imported FortiClient IPsec profile" not in out
    assert "Failed to process the configuration file - invalid format." in out
    assert client.connect_calls == []


def test_cmd_up_skips_prompt_when_save_password_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _FakeOnboardingClient(initial_tunnels=["vpn_ipsec"])
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.read_registry_tunnel_profile",
        lambda _n: RegistryTunnelProfile(
            name="vpn_ipsec",
            remote_gw="vpn.example.com",
            ike_version=2,
            prompt_username=1,
            has_auth_key=True,
            save_password=1,
        ),
    )
    monkeypatch.setattr("forticlient_ipsec_cli.system.get_vpn_adapter_status", lambda: None)

    def fail_prompt(_prompt: str) -> str:
        raise AssertionError("Should not prompt when SavePass=1")

    cfg = VpnConfig(connection_name="vpn_ipsec", username="alice")
    rc = cmd_up(
        cfg,
        client=client,  # type: ignore[arg-type]
        input_fn=fail_prompt,
        getpass_fn=fail_prompt,
    )
    assert rc == 0
    assert client.connect_calls == ["vpn_ipsec"]
