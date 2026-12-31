"""Tests for forticlient_ipsec_cli.config."""

from __future__ import annotations

from pathlib import Path

import pytest

from forticlient_ipsec_cli.config import (
    APP_CONFIG_DIR_NAME,
    DEFAULT_FORTICLIENT_DIR,
    ConfigError,
    find_invisible_chars,
    load_config,
    resolve_env_file,
    strip_invisible_chars,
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


def test_load_config_defaults_without_env_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    cfg = load_config(tmp_path / "missing.env")
    assert cfg.connection_name == "vpn_ipsec"
    assert cfg.gateway == ""
    assert cfg.preshared_key == ""
    assert cfg.username is None
    assert cfg.password is None
    assert cfg.ike_rekey_time == 86400
    assert cfg.esp_rekey_time == 43200
    assert cfg.dh_group == 14
    assert cfg.dpd is True
    assert cfg.timeout == 30
    assert cfg.prompt_otp is False
    assert cfg.save_password is False
    assert cfg.forticlient_dir == DEFAULT_FORTICLIENT_DIR


def test_load_config_env_file_and_process_env_overlay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "VPN_CONNECTION_NAME=office_ipsec",
                "VPN_GATEWAY=vpn.example.com",
                'PRESHARED_KEY="psk-secret"',
                "VPN_USER=alice",
                "VPN_PASS=pw-from-file",
                "VPN_DPD=false",
                "VPN_PROMPT_OTP=true",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VPN_PASS", "pw-from-env")
    monkeypatch.setenv("VPN_TIMEOUT", "45")
    monkeypatch.setenv("FORTICLIENT_DIR", r"D:\Fortinet\FortiClient")

    cfg = load_config(env_file)
    assert cfg.connection_name == "office_ipsec"
    assert cfg.gateway == "vpn.example.com"
    assert cfg.preshared_key == "psk-secret"
    assert cfg.username == "alice"
    assert cfg.password == "pw-from-env"
    assert cfg.dpd is False
    assert cfg.prompt_otp is True
    assert cfg.timeout == 45
    assert cfg.forticlient_dir == Path(r"D:\Fortinet\FortiClient")
    assert cfg.has_profile_source is True


def test_load_config_profile_file_and_enc_psk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    monkeypatch.setenv("VPN_GATEWAY", "vpn.example.com")
    monkeypatch.setenv("FORTICLIENT_PSK_ENC", "Enc abcdef0123")
    cfg_enc = load_config(tmp_path / "missing.env", require_gateway=True, require_psk=True)
    assert cfg_enc.preshared_key_enc == "Enc abcdef0123"
    assert cfg_enc.has_profile_source is True

    _clear_vpn_env(monkeypatch)
    profile_path = tmp_path / "corp.xml"
    monkeypatch.setenv("VPN_PROFILE_FILE", str(profile_path))
    monkeypatch.setenv("VPN_PROFILE_PASSWORD", "cfg-pass")
    cfg_file = load_config(tmp_path / "missing.env", require_gateway=True, require_psk=True)
    assert cfg_file.profile_file == profile_path
    assert cfg_file.profile_password == "cfg-pass"
    assert cfg_file.has_profile_source is True


def test_load_config_required_fields_for_profile_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    env_file = tmp_path / ".env"
    env_file.write_text("VPN_USERNAME=alice\n", encoding="utf-8")

    with pytest.raises(ConfigError, match="VPN_GATEWAY"):
        load_config(env_file, require_gateway=True, require_psk=True)

    monkeypatch.setenv("VPN_GATEWAY", "vpn.example.com")
    with pytest.raises(ConfigError, match="PRESHARED_KEY"):
        load_config(env_file, require_gateway=True, require_psk=True)


def test_load_config_invalid_bool_and_int(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_vpn_env(monkeypatch)
    monkeypatch.setenv("VPN_DPD", "maybe")
    with pytest.raises(ConfigError, match="VPN_DPD"):
        load_config(tmp_path / "missing.env")

    monkeypatch.setenv("VPN_DPD", "true")
    monkeypatch.setenv("VPN_TIMEOUT", "0")
    with pytest.raises(ConfigError, match="VPN_TIMEOUT"):
        load_config(tmp_path / "missing.env")


def test_resolve_env_file_priority(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cwd = tmp_path / "work"
    cwd.mkdir()
    fake_home = tmp_path / "home"
    fake_appdata = tmp_path / "appdata"
    monkeypatch.setenv("APPDATA", str(fake_appdata))
    monkeypatch.setattr(Path, "home", lambda: fake_home)

    explicit = tmp_path / "custom.env"
    local_env = cwd / ".env"
    appdata_env = fake_appdata / APP_CONFIG_DIR_NAME / ".env"
    xdg_env = fake_home / ".config" / APP_CONFIG_DIR_NAME / ".env"

    assert resolve_env_file(explicit, cwd=cwd) == explicit
    assert resolve_env_file(None, cwd=cwd) == local_env

    xdg_env.parent.mkdir(parents=True)
    xdg_env.write_text("VPN_CONNECTION_NAME=xdg_vpn\n", encoding="utf-8")
    assert resolve_env_file(None, cwd=cwd) == xdg_env

    appdata_env.parent.mkdir(parents=True)
    appdata_env.write_text("VPN_CONNECTION_NAME=appdata_vpn\n", encoding="utf-8")
    assert resolve_env_file(None, cwd=cwd) == appdata_env

    local_env.write_text("VPN_CONNECTION_NAME=local_vpn\n", encoding="utf-8")
    assert resolve_env_file(None, cwd=cwd) == local_env

    assert resolve_env_file(explicit, cwd=cwd) == explicit


def test_load_config_falls_back_to_appdata_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    cwd = tmp_path / "work"
    cwd.mkdir()
    fake_appdata = tmp_path / "appdata"
    appdata_env = fake_appdata / APP_CONFIG_DIR_NAME / ".env"
    appdata_env.parent.mkdir(parents=True)
    appdata_env.write_text(
        "VPN_CONNECTION_NAME=global_ipsec\nVPN_GATEWAY=vpn.example.com\n",
        encoding="utf-8",
    )

    monkeypatch.chdir(cwd)
    monkeypatch.setenv("APPDATA", str(fake_appdata))
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "home")

    cfg = load_config(None)
    assert cfg.connection_name == "global_ipsec"
    assert cfg.gateway == "vpn.example.com"


def test_load_config_preserves_literal_dollar_brace_values(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    monkeypatch.setenv("FOO", "should-not-expand")
    env_file = tmp_path / ".env"
    env_file.write_text(
        "PRESHARED_KEY='abc${FOO}xyz'\nVPN_PASSWORD='pw${BAR:-def}'\n",
        encoding="utf-8",
    )

    cfg = load_config(env_file)
    assert cfg.preshared_key == "abc${FOO}xyz"
    assert cfg.password == "pw${BAR:-def}"


def test_invisible_char_helpers_and_load_config_sanitization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    assert find_invisible_chars("plain") == []
    assert find_invisible_chars("\ufeffabc\u200b\u200b\u200d") == ["U+200B", "U+200D", "U+FEFF"]
    assert strip_invisible_chars("\ufeffabc\u200bdef\u2060") == "abcdef"

    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "VPN_GATEWAY=\ufeffvpn.example.com\u200b",
                "PRESHARED_KEY=clean-psk-value\u200b",
                "VPN_USERNAME=\u200balice",
                "VPN_PASSWORD=secret\u200c",
            ]
        ),
        encoding="utf-8",
    )

    cfg = load_config(env_file)
    assert cfg.gateway == "vpn.example.com"
    assert cfg.preshared_key == "clean-psk-value"
    assert cfg.username == "alice"
    assert cfg.password == "secret"
