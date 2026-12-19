"""Tests for forticlient_ipsec_cli.profile."""

from __future__ import annotations

import base64
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from forticlient_ipsec_cli.config import VpnConfig
from forticlient_ipsec_cli.profile import (
    format_forticlient_proposals,
    import_profile_xml,
    read_registry_tunnel_profile,
    render_forticlient_ipsec_xml,
    run_fcconfig,
    sync_hkcu_credentials_from_hklm,
)


def test_read_registry_tunnel_profile_redacts_auth_key() -> None:
    def fake_reader(name: str) -> dict[str, object] | None:
        assert name == "vpn_ipsec"
        return {
            "p1": {
                "RemoteGW": "vpn.example.com",
                "ikeversion": 2,
                "AuthMethod": 1,
                "XAuth": 1,
                "Modecfg": 1,
                "udp_port": 500,
                "KeyLife": 86400,
                "DHGroup": 8,
                "DPD": 1,
                "promptusername": 1,
                "sso_enabled": 0,
                "AuthKey": b"encrypted-secret-blob",
                "User": "alice",
                "Pass": "EncLM deadbeef",
            },
            "p2": {"KeyLifeSec": 43200, "DHGroup": 8},
            "hkcu": {"save_username": 0},
            "hkcu_p1": {"SavePass": 1},
            "p1_proposals": [("128", "256")],
            "p2_proposals": [("128", "256")],
        }

    profile = read_registry_tunnel_profile("vpn_ipsec", reg_reader=fake_reader)
    assert profile is not None
    assert profile.remote_gw == "vpn.example.com"
    assert profile.ike_version == 2
    assert profile.has_auth_key is True
    assert profile.save_password == 1
    assert profile.has_hklm_saved_creds is True
    assert profile.has_hkcu_saved_creds is False
    assert profile.has_usable_hkcu_credentials is False
    assert "encrypted-secret-blob" not in repr(profile)
    assert "EncLM deadbeef" not in repr(profile)
    assert profile.p1_proposals == (("128", "256"),)


def test_read_registry_tunnel_profile_hkcu_usable_creds() -> None:
    def fake_reader(_name: str) -> dict[str, object] | None:
        return {
            "p1": {"RemoteGW": "vpn.example.com", "ikeversion": 2, "SavePass": 0},
            "p2": {},
            "hkcu": {"save_username": 1},
            "hkcu_p1": {"SavePass": 1, "User": "alice", "Pass": "EncCU deadbeef"},
            "p1_proposals": [],
            "p2_proposals": [],
        }

    profile = read_registry_tunnel_profile("vpn_ipsec", reg_reader=fake_reader)
    assert profile is not None
    assert profile.has_hklm_saved_creds is False
    assert profile.has_hkcu_saved_creds is True
    assert profile.has_usable_hkcu_credentials is True
    assert "EncCU deadbeef" not in repr(profile)


def test_sync_hkcu_credentials_from_hklm_copies_encrypted_creds() -> None:
    written: list[tuple[str, str, str]] = []

    def fake_reader(_name: str) -> dict[str, object] | None:
        return {
            "p1": {"User": "alice@example.com", "Pass": "EncLM deadbeef", "SavePass": 1},
            "p2": {},
            "hkcu": {},
            "hkcu_p1": {"SavePass": 0},
        }

    synced = sync_hkcu_credentials_from_hklm(
        "vpn_ipsec",
        reg_reader=fake_reader,
        hkcu_writer=lambda t, u, p: written.append((t, u, p)),
    )
    assert synced is True
    assert written == [("vpn_ipsec", "alice@example.com", "EncLM deadbeef")]


@pytest.mark.parametrize(
    "p1_data",
    [
        {"User": "alice", "Pass": "plaintext-pw", "SavePass": 1},
        {"User": "alice", "Pass": "", "SavePass": 1},
        {"User": "", "Pass": "EncLM deadbeef", "SavePass": 1},
        {"User": "alice", "Pass": "EncLM deadbeef", "SavePass": 0},
    ],
)
def test_sync_hkcu_credentials_from_hklm_refuses_invalid_or_plaintext(
    p1_data: dict[str, object],
) -> None:
    written: list[tuple[str, str, str]] = []
    synced = sync_hkcu_credentials_from_hklm(
        "vpn_ipsec",
        reg_reader=lambda _n: {"p1": p1_data, "p2": {}, "hkcu": {}, "hkcu_p1": {}},
        hkcu_writer=lambda t, u, p: written.append((t, u, p)),
    )
    assert synced is False
    assert written == []


def test_read_registry_tunnel_profile_missing() -> None:
    assert read_registry_tunnel_profile("missing", reg_reader=lambda _: None) is None


def test_format_forticlient_proposals() -> None:
    assert format_forticlient_proposals("aes256-sha256-modp2048") == ["AES256|SHA256"]
    assert format_forticlient_proposals("aes256-sha256,aes128-sha1") == [
        "AES256|SHA256",
        "AES128|SHA1",
    ]
    assert format_forticlient_proposals("AES256GCM|SHA384") == ["AES256GCM|SHA384"]
    assert format_forticlient_proposals("") == ["AES256|SHA256"]


def test_render_forticlient_ipsec_xml_74_schema_and_redaction() -> None:
    cfg = VpnConfig(
        connection_name="corp&<vpn>",
        gateway="vpn.example.com",
        preshared_key='psk&"<secret>',
        username="alice<1>",
        ike_proposals="aes256-sha256-modp2048",
        esp_proposals="aes256-sha256-modp2048",
    )

    redacted = render_forticlient_ipsec_xml(
        cfg, redact=True, forticlient_version="7.4.0.0", export_date="2026/12/18"
    )
    assert "<forticlient_version>7.4.0.0</forticlient_version>" in redacted
    assert "<exported_by_version>7.4.0.0</exported_by_version>" in redacted
    assert "<date>2026/12/18</date>" in redacted
    assert "<partial_configuration>1</partial_configuration>" in redacted
    assert "<os_version>windows</os_version>" in redacted
    assert "<os_architecture>x64</os_architecture>" in redacted
    assert "<name>corp&amp;&lt;vpn&gt;</name>" in redacted
    assert "<udp_port>500</udp_port>" in redacted
    assert "<mode_config>1</mode_config>" in redacted
    assert "<replay_detection>1</replay_detection>" in redacted
    assert "<use_vip>1</use_vip>" in redacted
    assert "<proposal>AES256|SHA256</proposal>" in redacted
    assert "<preshared_key><REDACTED></preshared_key>" in redacted
    assert "psk&" not in redacted
    assert "<username>alice&lt;1&gt;</username>" in redacted
    assert "<prompt_username>1</prompt_username>" in redacted
    assert "<save_password>0</save_password>" in redacted

    full = render_forticlient_ipsec_xml(cfg, redact=False)
    assert '<preshared_key>psk&amp;"&lt;secret&gt;</preshared_key>' in full

    cfg_with_creds = VpnConfig(
        connection_name="vpn_ipsec",
        gateway="vpn.example.com",
        preshared_key="plain",
        username="alice<1>",
        password='pw&"<1>',
    )
    redacted_creds = render_forticlient_ipsec_xml(cfg_with_creds, redact=True)
    assert "<prompt_username>0</prompt_username>" in redacted_creds
    assert "<password><REDACTED></password>" in redacted_creds
    assert "pw&" not in redacted_creds
    assert "<save_password>1</save_password>" in redacted_creds

    full_creds = render_forticlient_ipsec_xml(cfg_with_creds, redact=False)
    assert '<password>pw&amp;"&lt;1&gt;</password>' in full_creds

    cfg_enc = VpnConfig(
        connection_name="vpn_ipsec",
        gateway="vpn.example.com",
        preshared_key="plain",
        preshared_key_enc="Enc deadbeef",
    )
    rendered_enc = render_forticlient_ipsec_xml(cfg_enc, redact=False)
    assert "<preshared_key>Enc deadbeef</preshared_key>" in rendered_enc


def test_run_fcconfig_direct_vs_uac_elevation(tmp_path: Path) -> None:
    fc_dir = tmp_path / "FortiClient"
    fc_dir.mkdir()
    (fc_dir / "FCConfig.exe").write_text("", encoding="utf-8")
    profile_path = tmp_path / "profile.xml"
    profile_path.write_text("<xml/>", encoding="utf-8")

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    res_admin = run_fcconfig(
        fc_dir,
        profile_path,
        password="secret",
        elevate=True,
        admin_checker=lambda: True,
        runner=fake_run,
    )
    assert res_admin.returncode == 0
    assert calls[0] == [
        str(fc_dir / "FCConfig.exe"),
        "-m",
        "vpn",
        "-f",
        str(profile_path),
        "-o",
        "import",
        "-q",
        "-i",
        "1",
        "-d",
        "-p",
        "secret",
    ]

    calls.clear()

    def fake_elevated_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        # Verify Start-Process uses -EncodedCommand and -Verb RunAs -Wait -PassThru
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    res_user = run_fcconfig(
        fc_dir,
        profile_path,
        elevate=True,
        admin_checker=lambda: False,
        runner=fake_elevated_run,
    )
    assert res_user.returncode == 0
    assert "-Command" in calls[0]
    assert "-Verb RunAs -Wait -PassThru" in calls[0][-1]
    assert "-EncodedCommand" in calls[0][-1]


def test_import_profile_xml_cleans_up_temp_file(tmp_path: Path) -> None:
    fc_dir = tmp_path / "FortiClient"
    fc_dir.mkdir()
    (fc_dir / "FCConfig.exe").write_text("", encoding="utf-8")

    seen_paths: list[Path] = []

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        f_idx = cmd.index("-f")
        p = Path(cmd[f_idx + 1])
        seen_paths.append(p)
        assert p.is_file()
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    res = import_profile_xml(
        fc_dir,
        "<forticlient_configuration/>",
        elevate=False,
        admin_checker=lambda: True,
        runner=fake_run,
    )
    assert res.returncode == 0
    assert len(seen_paths) == 1
    assert not seen_paths[0].exists()


def test_run_fcconfig_precreates_log_and_handles_permission_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fc_dir = tmp_path / "FortiClient"
    fc_dir.mkdir()
    (fc_dir / "FCConfig.exe").write_text("", encoding="utf-8")
    profile_path = tmp_path / "profile.xml"
    profile_path.write_text("<xml/>", encoding="utf-8")

    observed_precreated: list[Path] = []

    def fake_elevated_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        m = re.search(r"-EncodedCommand','([^']+)'", cmd[-1])
        assert m is not None
        decoded = base64.b64decode(m.group(1)).decode("utf-16-le")
        log_match = re.search(r"WriteAllText\('([^']+fcconfig\.log)'", decoded)
        assert log_match is not None
        log_file = Path(log_match.group(1))
        assert log_file.is_file()
        observed_precreated.append(log_file)
        return subprocess.CompletedProcess(cmd, 0, stdout="fallback stdout", stderr="")

    orig_read_text = Path.read_text

    def failing_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        if self.name == "fcconfig.log":
            raise PermissionError("Access denied")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", failing_read_text)

    res = run_fcconfig(
        fc_dir,
        profile_path,
        elevate=True,
        admin_checker=lambda: False,
        runner=fake_elevated_run,
    )
    assert res.returncode == 0
    assert len(observed_precreated) == 1
    assert res.stdout == "fallback stdout"
