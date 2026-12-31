"""Tests for forticlient_ipsec_cli.system onboarding and command handlers."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from forticlient_ipsec_cli.config import VpnConfig
from forticlient_ipsec_cli.forticom import TunnelStatus
from forticlient_ipsec_cli.profile import RegistryTunnelProfile
from forticlient_ipsec_cli.system import (
    _PS_UTF8_PREAMBLE,
    _decode_log_bytes,
    _run_powershell_json,
    cmd_doctor,
    cmd_down,
    cmd_setup,
    cmd_up,
)


class _FakeOnboardingClient:
    def __init__(self, initial_tunnels: list[str] | None = None) -> None:
        self.tunnels = list(initial_tunnels or [])
        self.connected = False
        self.idle = False
        self.active_tunnel = ""
        self.connect_calls: list[str] = []
        self.disconnect_calls: list[str] = []

    def get_tunnel_list(self) -> list[str]:
        return list(self.tunnels)

    def get_active_tunnel(self) -> str:
        return self.active_tunnel

    def is_connected(self, tunnel_name: str) -> bool:
        return self.connected and tunnel_name in self.tunnels

    def is_idle(self, tunnel_name: str) -> bool:
        return self.idle and tunnel_name in self.tunnels

    def connect(self, tunnel_name: str, **_kwargs: Any) -> bool:
        self.connect_calls.append(tunnel_name)
        self.connected = True
        self.active_tunnel = tunnel_name
        return True

    def disconnect(self, tunnel_name: str, **_kwargs: Any) -> bool:
        self.disconnect_calls.append(tunnel_name)
        self.connected = False
        self.idle = False
        self.active_tunnel = ""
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
        "forticlient_ipsec_cli.system.sync_hkcu_credentials_from_hklm", lambda _n: False
    )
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
    sync_calls: list[str] = []
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.sync_hkcu_credentials_from_hklm",
        lambda name: sync_calls.append(name) or True,
    )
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
    assert sync_calls == ["vpn_ipsec"]
    setup_out = capsys.readouterr().out
    assert "Synced encrypted FortiClient credentials for `vpn_ipsec` to HKCU." in setup_out
    assert "Tunnel `vpn_ipsec` is ready in FortiClient." in setup_out

    assert cmd_setup(cfg, import_profile=True, client=client) == 0  # type: ignore[arg-type]
    assert import_count == 2
    assert sync_calls == ["vpn_ipsec", "vpn_ipsec"]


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


def test_cmd_up_syncs_hklm_creds_to_hkcu_when_auto_setup_enabled(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    client = _FakeOnboardingClient(initial_tunnels=["vpn_ipsec"])
    synced = False

    def fake_read_profile(_n: str) -> RegistryTunnelProfile:
        return RegistryTunnelProfile(
            name="vpn_ipsec",
            remote_gw="vpn.example.com",
            ike_version=2,
            prompt_username=0,
            has_auth_key=True,
            save_password=1 if synced else 0,
            has_hklm_saved_creds=True,
            has_hkcu_saved_creds=synced,
        )

    sync_calls: list[str] = []

    def fake_sync(name: str) -> bool:
        nonlocal synced
        sync_calls.append(name)
        synced = True
        return True

    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.read_registry_tunnel_profile", fake_read_profile
    )
    monkeypatch.setattr("forticlient_ipsec_cli.system.sync_hkcu_credentials_from_hklm", fake_sync)
    monkeypatch.setattr("forticlient_ipsec_cli.system.get_vpn_adapter_status", lambda: None)

    cfg = VpnConfig(connection_name="vpn_ipsec", username="alice", password="pw")
    rc_no_auto = cmd_up(
        cfg,
        no_prompt=True,
        auto_setup=False,
        client=client,  # type: ignore[arg-type]
    )
    assert rc_no_auto == 0
    assert sync_calls == []

    client.connected = False
    rc_auto = cmd_up(
        cfg,
        no_prompt=True,
        auto_setup=True,
        client=client,  # type: ignore[arg-type]
    )
    out = capsys.readouterr().out
    assert rc_auto == 0
    assert sync_calls == ["vpn_ipsec"]
    assert "Synced encrypted FortiClient credentials for `vpn_ipsec` from HKLM to HKCU." in out


def test_cmd_doctor_reports_hklm_only_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fc_dir = tmp_path / "FortiClient"
    fc_dir.mkdir()
    (fc_dir / "fccomintdll.dll").write_text("", encoding="utf-8")

    client = _FakeOnboardingClient(initial_tunnels=["vpn_ipsec"])
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.get_forticlient_version", lambda _dir: "7.4.3.4726"
    )
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.get_service_info",
        lambda _name="FA_Scheduler": {"Status": "Running", "StartType": "Automatic"},
    )
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.read_registry_tunnel_profile",
        lambda _n: RegistryTunnelProfile(
            name="vpn_ipsec",
            remote_gw="vpn.example.com",
            ike_version=2,
            modecfg=1,
            has_auth_key=True,
            save_password=1,
            has_hklm_saved_creds=True,
            has_hkcu_saved_creds=False,
        ),
    )
    monkeypatch.setattr("forticlient_ipsec_cli.system.get_vpn_adapter_status", lambda: None)
    monkeypatch.setattr("forticlient_ipsec_cli.system.get_forticlient_processes", lambda: [])
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(0, 0, 0, "", ("192.0.2.1", 500))],
    )

    cfg = VpnConfig(connection_name="vpn_ipsec", gateway="vpn.example.com", forticlient_dir=fc_dir)
    rc = cmd_doctor(cfg, tmp_path / "missing.env", client=client)  # type: ignore[arg-type]
    out = capsys.readouterr().out
    assert rc == 0
    assert "saved_pass=hklm-only" in out
    assert "HKLM has encrypted credentials but HKCU is not synced yet" in out


def test_cmd_down_disconnects_active_or_idle_tunnel_and_verifies_state(
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = VpnConfig(connection_name="vpn_ipsec")

    idle_client = _FakeOnboardingClient(initial_tunnels=["vpn_ipsec"])
    idle_client.idle = True
    assert cmd_down(cfg, client=idle_client) == 0  # type: ignore[arg-type]
    assert idle_client.disconnect_calls == ["vpn_ipsec"]
    assert "VPN `vpn_ipsec` disconnected." in capsys.readouterr().out

    active_client = _FakeOnboardingClient(initial_tunnels=["vpn_ipsec"])
    active_client.active_tunnel = "vpn_ipsec"
    assert cmd_down(cfg, tunnel="vpn_ipsec", client=active_client) == 0  # type: ignore[arg-type]
    assert active_client.disconnect_calls == ["vpn_ipsec"]
    assert "VPN `vpn_ipsec` disconnected." in capsys.readouterr().out

    class _StillConnectedClient(_FakeOnboardingClient):
        def disconnect(self, tunnel_name: str, **_kwargs: Any) -> bool:
            self.disconnect_calls.append(tunnel_name)
            return True

    stuck_client = _StillConnectedClient(initial_tunnels=["vpn_ipsec"])
    stuck_client.connected = True
    assert cmd_down(cfg, client=stuck_client) == 1  # type: ignore[arg-type]
    assert "Disconnect timed out for `vpn_ipsec`" in capsys.readouterr().out


def test_run_powershell_json_forces_utf8_output(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout='"이더넷 3"\r\n', stderr="")

    monkeypatch.setattr("forticlient_ipsec_cli.system.subprocess.run", fake_run)
    result = _run_powershell_json("(Get-NetAdapter).Name | ConvertTo-Json -Compress")

    assert result == "이더넷 3"
    assert len(captured_cmds) == 1
    assert captured_cmds[0][-1].startswith(_PS_UTF8_PREAMBLE)


def test_decode_log_bytes_handles_utf8_and_cp949_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _decode_log_bytes("Time Zone: 대한민국 표준시".encode()) == "Time Zone: 대한민국 표준시"
    monkeypatch.setattr("forticlient_ipsec_cli.system.locale.getencoding", lambda: "cp949")
    assert _decode_log_bytes("Time Zone: 대한민국 표준시".encode("cp949")) == (
        "Time Zone: 대한민국 표준시"
    )


def test_cmd_up_fails_when_key_life_negative_or_adapter_disconnected(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class _HalfOpenClient(_FakeOnboardingClient):
        def get_status(self, tunnel_name: str) -> TunnelStatus:
            return TunnelStatus(
                tunnel_name=tunnel_name,
                connected=True,
                idle=True,
                active_tunnel=tunnel_name,
                remaining_secs=-1,
                remaining_kbytes=-1,
            )

    client = _HalfOpenClient(initial_tunnels=["vpn_ipsec"])
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.read_registry_tunnel_profile", lambda _n: None
    )
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.get_vpn_adapter_status",
        lambda: {
            "Name": "이더넷 3",
            "Status": "Disconnected",
            "IPv4": [{"IPAddress": "169.254.239.172", "PrefixLength": 16}],
        },
    )

    cfg = VpnConfig(connection_name="vpn_ipsec")
    rc = cmd_up(
        cfg,
        no_prompt=True,
        client=client,  # type: ignore[arg-type]
        sleep_fn=lambda _s: None,
        adapter_settle_polls=2,
    )
    out = capsys.readouterr().out

    assert rc == 1
    assert "VPN connected:" not in out
    assert "did not finish establishing" in out
    assert "이더넷 3 (Disconnected)" in out


def test_cmd_up_waits_for_adapter_to_come_up_with_vpn_ip(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class _ValidSaClient(_FakeOnboardingClient):
        def get_status(self, tunnel_name: str) -> TunnelStatus:
            return TunnelStatus(
                tunnel_name=tunnel_name,
                connected=True,
                idle=False,
                active_tunnel=tunnel_name,
                remaining_secs=43199,
                remaining_kbytes=-1,
            )

    client = _ValidSaClient(initial_tunnels=["vpn_ipsec"])
    adapter_states = [
        {
            "Name": "이더넷 3",
            "Status": "Disconnected",
            "IPv4": [{"IPAddress": "169.254.239.172", "PrefixLength": 16}],
        },
        {
            "Name": "이더넷 3",
            "Status": "Up",
            "IPv4": [{"IPAddress": "10.212.134.10", "PrefixLength": 32}],
        },
    ]
    calls = 0

    def fake_adapter() -> dict[str, Any]:
        nonlocal calls
        state = adapter_states[min(calls, len(adapter_states) - 1)]
        calls += 1
        return state

    sleeps: list[float] = []
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.read_registry_tunnel_profile", lambda _n: None
    )
    monkeypatch.setattr("forticlient_ipsec_cli.system.get_vpn_adapter_status", fake_adapter)

    cfg = VpnConfig(connection_name="vpn_ipsec")
    rc = cmd_up(
        cfg,
        no_prompt=True,
        client=client,  # type: ignore[arg-type]
        sleep_fn=sleeps.append,
        adapter_settle_polls=5,
        adapter_poll_interval=0.25,
    )
    out = capsys.readouterr().out

    assert rc == 0
    assert "VPN connected:" in out
    assert "10.212.134.10/32" in out
    assert sleeps == [0.25]


def test_cmd_up_fails_if_adapter_stays_disconnected_after_settle_polls(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class _ValidSaClient(_FakeOnboardingClient):
        def get_status(self, tunnel_name: str) -> TunnelStatus:
            return TunnelStatus(
                tunnel_name=tunnel_name,
                connected=True,
                idle=False,
                active_tunnel=tunnel_name,
                remaining_secs=43199,
                remaining_kbytes=-1,
            )

    client = _ValidSaClient(initial_tunnels=["vpn_ipsec"])
    sleeps: list[float] = []
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.read_registry_tunnel_profile", lambda _n: None
    )
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.get_vpn_adapter_status",
        lambda: {
            "Name": "이더넷 3",
            "Status": "Disconnected",
            "IPv4": [{"IPAddress": "169.254.239.172", "PrefixLength": 16}],
        },
    )

    cfg = VpnConfig(connection_name="vpn_ipsec")
    rc = cmd_up(
        cfg,
        no_prompt=True,
        client=client,  # type: ignore[arg-type]
        sleep_fn=sleeps.append,
        adapter_settle_polls=2,
        adapter_poll_interval=0.1,
    )
    out = capsys.readouterr().out

    assert rc == 1
    assert "VPN connected:" not in out
    assert "did not finish establishing" in out
    assert sleeps == [0.1, 0.1]


def test_cmd_doctor_warns_on_invisible_chars_in_env_without_leaking_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fc_dir = tmp_path / "FortiClient"
    fc_dir.mkdir()
    (fc_dir / "fccomintdll.dll").write_text("", encoding="utf-8")
    env_file = tmp_path / ".env"
    env_file.write_text(
        "VPN_GATEWAY=vpn.example.com\nPRESHARED_KEY=supersecretpsk\u200b\n",
        encoding="utf-8",
    )

    client = _FakeOnboardingClient(initial_tunnels=["vpn_ipsec"])
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.get_forticlient_version", lambda _dir: "7.4.3.6002"
    )
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.get_service_info",
        lambda _name="FA_Scheduler": {"Status": "Running", "StartType": "Automatic"},
    )
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.read_registry_tunnel_profile",
        lambda _n: None,
    )
    monkeypatch.setattr("forticlient_ipsec_cli.system.get_vpn_adapter_status", lambda: None)
    monkeypatch.setattr("forticlient_ipsec_cli.system.get_forticlient_processes", lambda: [])
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(0, 0, 0, "", ("192.0.2.1", 500))],
    )

    cfg = VpnConfig(connection_name="vpn_ipsec", gateway="vpn.example.com", forticlient_dir=fc_dir)
    rc = cmd_doctor(cfg, env_file, client=client)  # type: ignore[arg-type]
    out = capsys.readouterr().out

    assert rc == 0
    assert "[WARN]" in out
    assert "PRESHARED_KEY" in out
    assert "U+200B" in out
    assert "supersecretpsk" not in out


def test_cmd_up_fails_when_key_life_is_zero_zero(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class _ZeroKeyLifeClient(_FakeOnboardingClient):
        def get_status(self, tunnel_name: str) -> TunnelStatus:
            return TunnelStatus(
                tunnel_name=tunnel_name,
                connected=True,
                idle=True,
                active_tunnel=tunnel_name,
                remaining_secs=0,
                remaining_kbytes=0,
            )

    client = _ZeroKeyLifeClient(initial_tunnels=["vpn_ipsec"])
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.read_registry_tunnel_profile", lambda _n: None
    )
    monkeypatch.setattr("forticlient_ipsec_cli.system.get_vpn_adapter_status", lambda: None)

    cfg = VpnConfig(connection_name="vpn_ipsec")
    rc = cmd_up(
        cfg,
        no_prompt=True,
        client=client,  # type: ignore[arg-type]
        sleep_fn=lambda _s: None,
        adapter_settle_polls=2,
    )
    out = capsys.readouterr().out

    assert rc == 1
    assert "VPN connected:" not in out
    assert "did not finish establishing" in out
