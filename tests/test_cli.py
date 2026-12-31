"""Tests for forticlient_ipsec_cli.cli."""

from __future__ import annotations

from pathlib import Path

import pytest

from forticlient_ipsec_cli.cli import build_parser, main
from forticlient_ipsec_cli.config import APP_CONFIG_DIR_NAME, VpnConfig
from forticlient_ipsec_cli.forticom import TunnelStatus


def test_parser_subcommands_and_flags() -> None:
    parser = build_parser()

    args = parser.parse_args(
        [
            "up",
            "--tunnel",
            "vpn_ipsec",
            "--otp",
            "--no-prompt",
            "--no-auto-setup",
            "--timeout",
            "40",
        ]
    )
    assert args.command == "up"
    assert args.tunnel == "vpn_ipsec"
    assert args.otp is True
    assert args.no_prompt is True
    assert args.no_auto_setup is True
    assert args.timeout == 40

    args_setup = parser.parse_args(["setup", "--export-profile", "out.xml"])
    assert args_setup.command == "setup"
    assert args_setup.export_profile == Path("out.xml")

    args_xml = parser.parse_args(["show-config", "--xml"])
    assert args_xml.command == "show-config"
    assert args_xml.xml is True

    args_init = parser.parse_args(["init", "--global", "--advanced", "--import-profile"])
    assert args_init.command == "init"
    assert args_init.use_global is True
    assert args_init.use_local is False
    assert args_init.advanced is True
    assert args_init.import_profile is True

    args_init_local = parser.parse_args(["init", "--local"])
    assert args_init_local.use_local is True
    assert args_init_local.use_global is False

    args_tui = parser.parse_args(["tui", "--global", "--import-profile"])
    assert args_tui.command == "tui"
    assert args_tui.use_global is True
    assert args_tui.use_local is False
    assert args_tui.import_profile is True

    args_tui_local = parser.parse_args(["tui", "--local"])
    assert args_tui_local.use_local is True
    assert args_tui_local.use_global is False

    args_init_cli = parser.parse_args(
        [
            "init",
            "--non-interactive",
            "--gateway",
            "vpn.example.com",
            "--psk",
            "my-psk",
            "--no-dpd",
            "--prompt-otp",
            "--clear",
            "password",
        ]
    )
    assert args_init_cli.non_interactive is True
    assert args_init_cli.gateway == "vpn.example.com"
    assert args_init_cli.psk == "my-psk"
    assert args_init_cli.dpd is False
    assert args_init_cli.prompt_otp is True
    assert args_init_cli.clear == ["password"]

    args_init_tui = parser.parse_args(["init", "--tui"])
    assert args_init_tui.tui is True


def test_main_show_config_xml_redacts_secrets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "VPN_CONNECTION_NAME=vpn_ipsec\nVPN_GATEWAY=vpn.example.com\nPRESHARED_KEY=top-secret\n",
        encoding="utf-8",
    )

    rc = main(["--env-file", str(env_file), "show-config", "--xml"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "top-secret" not in out
    assert "<preshared_key><REDACTED></preshared_key>" in out
    assert "<server>vpn.example.com</server>" in out


def test_main_list_and_status_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class StubClient:
        def get_tunnel_list(self) -> list[str]:
            return ["vpn_ipsec"]

        def get_active_tunnel(self) -> str:
            return "vpn_ipsec"

        def is_connected(self, _name: str) -> bool:
            return True

        def get_status(self, name: str) -> TunnelStatus:
            return TunnelStatus(
                tunnel_name=name,
                connected=True,
                idle=False,
                active_tunnel="vpn_ipsec",
                remaining_secs=3600,
                remaining_kbytes=0,
            )

    monkeypatch.setattr("forticlient_ipsec_cli.system.FortiVpnComClient", StubClient)
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.read_registry_tunnel_profile", lambda _n: None
    )
    monkeypatch.setattr("forticlient_ipsec_cli.system.get_vpn_adapter_status", lambda: None)
    monkeypatch.setattr(
        "forticlient_ipsec_cli.cli.load_config",
        lambda *_args, **_kwargs: VpnConfig(connection_name="vpn_ipsec"),
    )

    assert main(["--env-file", str(tmp_path / "missing.env"), "list"]) == 0
    assert "- vpn_ipsec [default, connected]" in capsys.readouterr().out

    assert main(["--env-file", str(tmp_path / "missing.env"), "status"]) == 0
    status_out = capsys.readouterr().out
    assert "Tunnel: vpn_ipsec" in status_out
    assert "Connected: True | Idle: False" in status_out


def test_parser_help_renders_env_file_fallback() -> None:
    help_text = build_parser().format_help()
    assert "--env-file" in help_text
    assert "%APPDATA%" in help_text


def test_main_show_config_uses_appdata_env_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cwd = tmp_path / "work"
    cwd.mkdir()
    fake_appdata = tmp_path / "appdata"
    appdata_env = fake_appdata / APP_CONFIG_DIR_NAME / ".env"
    appdata_env.parent.mkdir(parents=True)
    appdata_env.write_text(
        "VPN_CONNECTION_NAME=global_ipsec\nVPN_GATEWAY=vpn.example.com\nPRESHARED_KEY=top-secret\n",
        encoding="utf-8",
    )

    monkeypatch.chdir(cwd)
    monkeypatch.setenv("APPDATA", str(fake_appdata))
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    monkeypatch.setattr(
        "forticlient_ipsec_cli.system.read_registry_tunnel_profile", lambda _n: None
    )

    rc = main(["show-config"])
    out = capsys.readouterr().out
    assert rc == 0
    assert f"Env File:        {appdata_env}" in out
    assert "Connection Name: global_ipsec" in out
    assert "top-secret" not in out
    assert "<REDACTED>" in out


def test_main_init_dispatch_writes_env_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target_env = tmp_path / "office.env"
    answers = iter(["office_vpn", "1", "vpn.office.example", "alice", "n", "n", "y"])
    secrets = iter(["psk-${KEEP}", "pw-#1"])

    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(secrets))

    rc = main(["--env-file", str(target_env), "init"])
    out = capsys.readouterr().out
    assert rc == 0
    assert target_env.is_file()
    assert "psk-${KEEP}" not in out
    assert "pw-#1" not in out
    assert "<REDACTED>" in out


def test_main_init_cli_flags_write_env_non_interactively(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target_env = tmp_path / "flags.env"
    rc = main(
        [
            "--env-file",
            str(target_env),
            "init",
            "--non-interactive",
            "--connection-name",
            "corp_vpn",
            "--gateway",
            "vpn.corp.example",
            "--psk",
            "flag-psk-${RAW}",
            "--username",
            "bob",
            "--password",
            "flag-pw-#1",
            "--prompt-otp",
            "--no-dpd",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert target_env.is_file()
    assert "flag-psk-${RAW}" not in out
    assert "flag-pw-#1" not in out
    assert "<REDACTED>" in out
    text = target_env.read_text(encoding="utf-8")
    assert "VPN_CONNECTION_NAME=corp_vpn" in text
    assert "VPN_DPD=false" in text
    assert "VPN_PROMPT_OTP=true" in text


def test_main_tui_dispatches_with_lock_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_env = tmp_path / "tui.env"
    captured: dict[str, object] = {}

    def _fake_run_tui(path: Path, **kwargs: object) -> int:
        captured["path"] = path
        captured.update(kwargs)
        return 0

    monkeypatch.setattr("forticlient_ipsec_cli.tui.run_config_tui", _fake_run_tui)

    rc = main(["--env-file", str(target_env), "tui", "--import-profile"])
    assert rc == 0
    assert captured["path"] == target_env
    assert captured["lock_target"] is True
    assert captured["import_profile"] is True


def test_main_init_tui_and_non_interactive_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(["init", "--tui", "--non-interactive"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "Cannot combine --tui and --non-interactive" in err
