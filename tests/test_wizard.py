"""Tests for forticlient_ipsec_cli.wizard."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from dotenv import dotenv_values

from forticlient_ipsec_cli.config import (
    APP_CONFIG_DIR_NAME,
    ConfigError,
    load_config,
    resolve_init_env_path,
)
from forticlient_ipsec_cli.wizard import (
    format_dotenv_value,
    render_env_file,
    run_init_wizard,
)


def _clear_vpn_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "PRESHARED_KEY",
        "VPN_PSK",
        "VPN_USERNAME",
        "VPN_USER",
        "VPN_PASSWORD",
        "VPN_PASS",
        "VPN_GATEWAY",
        "VPN_CONNECTION_NAME",
        "VPN_IKE_REKEY_TIME",
        "VPN_ESP_REKEY_TIME",
        "VPN_DH_GROUP",
        "VPN_DPD",
        "VPN_TIMEOUT",
        "VPN_PROMPT_OTP",
        "VPN_SAVE_PASSWORD",
        "FORTICLIENT_DIR",
        "FORTICLIENT_PSK_ENC",
        "VPN_PROFILE_FILE",
        "VPN_PROFILE_PASSWORD",
        "VPN_IKE_PROPOSALS",
        "VPN_ESP_PROPOSALS",
    ):
        monkeypatch.delenv(key, raising=False)


def _make_inputs(items: list[str]):
    it = iter(items)

    def _fn(_prompt: str) -> str:
        return next(it)

    return _fn


@pytest.mark.parametrize(
    "value",
    [
        "",
        "simple_value-123.example.com",
        "a#b",
        "a$VAR",
        "a${VAR}",
        "a${VAR:-fallback}",
        "it's",
        'say "hi"',
        "C:\\a\\b\\",
        "a=b",
        "a b",
        "a!b%c",
        "Enc abc 123",
        "'\\$#\"=",
        "trail\\",
        "a\\nLiteral",
    ],
)
def test_format_dotenv_value_round_trips(value: str) -> None:
    line = f"KEY={format_dotenv_value(value)}\n"
    parsed = dotenv_values(stream=io.StringIO(line), interpolate=False)
    assert parsed["KEY"] == value


def test_format_dotenv_value_rejects_newlines() -> None:
    with pytest.raises(ConfigError, match="newline"):
        format_dotenv_value("line1\nline2")
    with pytest.raises(ConfigError, match="newline"):
        format_dotenv_value("line1\rline2")


def test_render_env_file_round_trips_through_load_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    psk = "p#s'k\"\\${FOO}!"
    pw = "pa$s${BAR}=word\\end\\"
    env_file = tmp_path / ".env"
    rendered = render_env_file(
        {
            "VPN_CONNECTION_NAME": "corp_vpn",
            "VPN_GATEWAY": "vpn.corp.example",
            "PRESHARED_KEY": psk,
            "VPN_USERNAME": "alice@corp.example",
            "VPN_PASSWORD": pw,
            "VPN_DH_GROUP": "20",
            "VPN_TIMEOUT": "60",
            "VPN_PROMPT_OTP": "true",
            "VPN_DPD": "true",  # default: should stay commented
        },
        extra_values={"CUSTOM_NOTE": "hello # world"},
    )
    env_file.write_text(rendered, encoding="utf-8", newline="\n")

    assert "# VPN_DPD=true" in rendered
    assert "VPN_DH_GROUP=20" in rendered
    assert "VPN_TIMEOUT=60" in rendered
    assert "CUSTOM_NOTE='hello # world'" in rendered

    cfg = load_config(env_file)
    assert cfg.connection_name == "corp_vpn"
    assert cfg.gateway == "vpn.corp.example"
    assert cfg.preshared_key == psk
    assert cfg.username == "alice@corp.example"
    assert cfg.password == pw
    assert cfg.dh_group == 20
    assert cfg.timeout == 60
    assert cfg.prompt_otp is True
    assert cfg.dpd is True


def test_resolve_init_env_path_rules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cwd = tmp_path / "work"
    cwd.mkdir()
    fake_appdata = tmp_path / "appdata"
    monkeypatch.setenv("APPDATA", str(fake_appdata))
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")
    user_env = fake_appdata / APP_CONFIG_DIR_NAME / ".env"
    local_env = cwd / ".env"
    explicit = tmp_path / "custom.env"

    with pytest.raises(ConfigError, match="--global and --local"):
        resolve_init_env_path(None, use_global=True, use_local=True, cwd=cwd)
    with pytest.raises(ConfigError, match="--env-file"):
        resolve_init_env_path(explicit, use_global=True, cwd=cwd)
    with pytest.raises(ConfigError, match="--env-file"):
        resolve_init_env_path(explicit, use_local=True, cwd=cwd)

    assert resolve_init_env_path(explicit, cwd=cwd) == explicit
    assert resolve_init_env_path(None, use_global=True, cwd=cwd) == user_env
    assert resolve_init_env_path(None, use_local=True, cwd=cwd) == local_env

    # Empty cwd, no user env -> user env
    assert resolve_init_env_path(None, cwd=cwd) == user_env

    # Repo directory containing .env.example (no user env yet) -> local .env
    (cwd / ".env.example").write_text("VPN_CONNECTION_NAME=vpn_ipsec\n", encoding="utf-8")
    assert resolve_init_env_path(None, cwd=cwd) == local_env

    # Existing user env takes priority over .env.example
    user_env.parent.mkdir(parents=True)
    user_env.write_text("VPN_CONNECTION_NAME=global\n", encoding="utf-8")
    assert resolve_init_env_path(None, cwd=cwd) == user_env

    # Existing local .env takes highest auto priority
    local_env.write_text("VPN_CONNECTION_NAME=local\n", encoding="utf-8")
    assert resolve_init_env_path(None, cwd=cwd) == local_env


def test_wizard_mode1_creates_env_and_redacts_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    target = tmp_path / "cfg" / ".env"
    output: list[str] = []
    psk = "super-psk-${KEEP}"
    pw = "super-pw-#1'x"

    rc = run_init_wizard(
        target,
        input_fn=_make_inputs(
            [
                "office_vpn",  # VPN_CONNECTION_NAME
                "",  # mode default (1)
                "vpn.office.example",  # VPN_GATEWAY
                "alice",  # VPN_USERNAME
                "y",  # VPN_PROMPT_OTP
                "n",  # configure advanced?
                "y",  # save?
            ]
        ),
        secret_fn=_make_inputs([psk, pw]),
        print_fn=output.append,
    )

    assert rc == 0
    assert target.is_file()
    joined = "\n".join(output)
    assert psk not in joined
    assert pw not in joined
    assert "<REDACTED>" in joined

    cfg = load_config(target)
    assert cfg.connection_name == "office_vpn"
    assert cfg.gateway == "vpn.office.example"
    assert cfg.preshared_key == psk
    assert cfg.username == "alice"
    assert cfg.password == pw
    assert cfg.prompt_otp is True


def test_wizard_mode2_strips_quotes_and_warns_missing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    target = tmp_path / ".env"
    output: list[str] = []
    profile_path = str(tmp_path / "missing_profile.xml")

    rc = run_init_wizard(
        target,
        input_fn=_make_inputs(
            [
                "",  # connection name default
                "2",  # exported profile mode
                f'"{profile_path}"',  # Windows Copy as path
                "",  # username
                "",  # otp
                "n",  # advanced
                "y",  # save
            ]
        ),
        secret_fn=_make_inputs(["enc-pass", ""]),
        print_fn=output.append,
    )

    assert rc == 0
    assert any("File not found yet" in line for line in output)
    assert "enc-pass" not in "\n".join(output)

    cfg = load_config(target)
    assert cfg.profile_file == Path(profile_path)
    assert cfg.profile_password == "enc-pass"
    assert cfg.gateway == ""
    assert cfg.preshared_key == ""


def test_wizard_mode3_encrypted_psk_and_switch_clears_old_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    target = tmp_path / ".env"
    target.write_text(
        "\n".join(
            [
                "VPN_CONNECTION_NAME=old_vpn",
                "VPN_GATEWAY=old.example",
                "VPN_PSK=old-alias-psk",
                "VPN_USER=old-user",
                "VPN_PASS=old-pass",
                "CUSTOM_KEY=keep-me",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    output: list[str] = []
    rc = run_init_wizard(
        target,
        input_fn=_make_inputs(
            [
                "",  # keep old_vpn
                "3",  # switch to encrypted PSK mode
                "",  # keep old.example
                "-",  # clear username
                "",  # keep otp default (false)
                "n",  # advanced
                "y",  # save
            ]
        ),
        secret_fn=_make_inputs(["Enc deadbeef", "-"]),  # set enc PSK, clear password
        print_fn=output.append,
    )

    assert rc == 0
    assert "Enc deadbeef" not in "\n".join(output)
    raw = dotenv_values(target, interpolate=False)
    assert raw["VPN_CONNECTION_NAME"] == "old_vpn"
    assert raw["VPN_GATEWAY"] == "old.example"
    assert raw["FORTICLIENT_PSK_ENC"] == "Enc deadbeef"
    assert raw["PRESHARED_KEY"] == ""
    assert "VPN_PSK" not in raw
    assert "VPN_USER" not in raw
    assert "VPN_PASS" not in raw
    assert raw["VPN_USERNAME"] == ""
    assert raw["VPN_PASSWORD"] == ""
    assert raw["CUSTOM_KEY"] == "keep-me"


def test_wizard_advanced_validation_and_keep_existing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    target = tmp_path / ".env"
    target.write_text(
        "VPN_CONNECTION_NAME=corp\nVPN_GATEWAY=gw.example\nPRESHARED_KEY=existing-secret\n",
        encoding="utf-8",
    )
    output: list[str] = []
    rc = run_init_wizard(
        target,
        advanced=True,
        input_fn=_make_inputs(
            [
                "",  # name
                "",  # mode default (1)
                "",  # gateway
                "bob",  # username
                "maybe",  # invalid bool retry
                "n",  # otp
                "aes256-sha256-modp3072",  # ike proposals
                "",  # esp default
                "not-int",  # invalid int retry
                "0",  # non-positive retry
                "19",  # dh group
                "",  # ike rekey default
                "",  # esp rekey default
                "n",  # dpd false
                "45",  # timeout
                "y",  # save password flag
                r"D:\Fortinet\FortiClient",  # forticlient dir
                "y",  # save
            ]
        ),
        secret_fn=_make_inputs(["", ""]),  # Enter keeps existing PSK, empty password
        print_fn=output.append,
    )

    assert rc == 0
    joined = "\n".join(output)
    assert "existing-secret" not in joined
    assert "Please enter y or n." in joined
    assert "Please enter a positive integer." in joined
    assert "greater than 0" in joined

    cfg = load_config(target)
    assert cfg.preshared_key == "existing-secret"
    assert cfg.ike_proposals == "aes256-sha256-modp3072"
    assert cfg.dh_group == 19
    assert cfg.dpd is False
    assert cfg.timeout == 45
    assert cfg.save_password is True
    assert cfg.forticlient_dir == Path(r"D:\Fortinet\FortiClient")


def test_wizard_decline_and_cancel_leave_file_untouched(tmp_path: Path) -> None:
    target = tmp_path / ".env"
    original = "VPN_CONNECTION_NAME=keep\n"
    target.write_text(original, encoding="utf-8")

    # Decline at confirmation
    rc_decline = run_init_wizard(
        target,
        input_fn=_make_inputs(["", "", "gw.example", "", "", "n", "n"]),
        secret_fn=_make_inputs(["psk", ""]),
        print_fn=lambda _m: None,
    )
    assert rc_decline == 0
    assert target.read_text(encoding="utf-8") == original

    # KeyboardInterrupt
    def _interrupt(_prompt: str) -> str:
        raise KeyboardInterrupt

    rc_cancel = run_init_wizard(
        target,
        input_fn=_interrupt,
        secret_fn=_make_inputs([]),
        print_fn=lambda _m: None,
    )
    assert rc_cancel == 130
    assert target.read_text(encoding="utf-8") == original


def test_wizard_import_profile_invokes_runner(tmp_path: Path) -> None:
    target = tmp_path / ".env"
    called_with: list[Path] = []

    def _runner(path: Path) -> int:
        called_with.append(path)
        return 7

    rc = run_init_wizard(
        target,
        import_profile=True,
        input_fn=_make_inputs(["corp", "1", "gw.example", "", "", "n", "y"]),
        secret_fn=_make_inputs(["psk", ""]),
        print_fn=lambda _m: None,
        import_runner=_runner,
    )
    assert rc == 7
    assert called_with == [target]
