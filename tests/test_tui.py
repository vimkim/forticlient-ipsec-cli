"""Headless Textual Pilot tests for forticlient_ipsec_cli.tui."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from dotenv import dotenv_values
from textual.widgets import Checkbox, Input, RadioButton, Static

from forticlient_ipsec_cli.config import load_config
from forticlient_ipsec_cli.tui import ConfigTuiApp, TuiResult, run_config_tui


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


def test_tui_mode1_save_round_trips_special_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    target = tmp_path / ".env"
    psk = "psk-${KEEP}-'#"
    pw = 'pw-"${RAW}!'

    async def _run() -> TuiResult | None:
        app = ConfigTuiApp(target, local_path=target, global_path=tmp_path / "global.env")
        async with app.run_test(size=(100, 45)) as pilot:
            app.query_one("#input-connection-name", Input).value = "office_vpn"
            app.query_one("#input-gateway", Input).value = "vpn.office.example"
            app.query_one("#input-psk", Input).value = psk
            app.query_one("#input-username", Input).value = "alice"
            app.query_one("#input-password", Input).value = pw
            app.query_one("#cb-prompt-otp", Checkbox).value = True
            await pilot.press("ctrl+s")
            await pilot.pause()
        return app.return_value

    result = asyncio.run(_run())
    assert result is not None
    assert result.saved is True
    assert result.run_import is False
    assert result.target_path == target
    assert target.is_file()

    cfg = load_config(target)
    assert cfg.connection_name == "office_vpn"
    assert cfg.gateway == "vpn.office.example"
    assert cfg.preshared_key == psk
    assert cfg.username == "alice"
    assert cfg.password == pw
    assert cfg.prompt_otp is True


def test_tui_mode2_switch_visibility_and_clears_mode1_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clear_vpn_env(monkeypatch)
    target = tmp_path / ".env"
    target.write_text(
        "VPN_CONNECTION_NAME=corp\nVPN_GATEWAY=gw.example\nPRESHARED_KEY=old-psk\n",
        encoding="utf-8",
    )
    profile_path = tmp_path / "corp.xml"
    profile_path.write_text("<xml/>", encoding="utf-8")

    async def _run() -> TuiResult | None:
        app = ConfigTuiApp(target, lock_target=True)
        async with app.run_test(size=(100, 45)) as pilot:
            app.query_one("#mode-2", RadioButton).value = True
            await pilot.pause()

            assert app.query_one("#group-gateway").has_class("hidden")
            assert app.query_one("#group-psk").has_class("hidden")
            assert not app.query_one("#group-profile").has_class("hidden")

            app.query_one("#input-profile-file", Input).value = f'"{profile_path}"'
            app.query_one("#input-profile-password", Input).value = "export-pw"
            await pilot.click("#btn-save")
            await pilot.pause()
        return app.return_value

    result = asyncio.run(_run())
    assert result is not None
    assert result.mode == "2"
    raw = dotenv_values(target, interpolate=False)
    assert raw["VPN_PROFILE_FILE"] == str(profile_path)
    assert raw["VPN_PROFILE_PASSWORD"] == "export-pw"
    assert raw["VPN_GATEWAY"] == ""
    assert raw["PRESHARED_KEY"] == ""


def test_tui_mode3_encrypted_psk_save(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_vpn_env(monkeypatch)
    target = tmp_path / ".env"

    async def _run() -> TuiResult | None:
        app = ConfigTuiApp(target, lock_target=True)
        async with app.run_test(size=(100, 45)) as pilot:
            app.query_one("#mode-3", RadioButton).value = True
            await pilot.pause()

            assert not app.query_one("#group-gateway").has_class("hidden")
            assert app.query_one("#group-psk").has_class("hidden")
            assert not app.query_one("#group-psk-enc").has_class("hidden")

            app.query_one("#input-gateway", Input).value = "gw3.example"
            app.query_one("#input-psk-enc", Input).value = "Enc deadbeef"
            await pilot.press("ctrl+s")
            await pilot.pause()
        return app.return_value

    result = asyncio.run(_run())
    assert result is not None
    assert result.mode == "3"
    cfg = load_config(target)
    assert cfg.gateway == "gw3.example"
    assert cfg.preshared_key_enc == "Enc deadbeef"
    assert cfg.preshared_key == ""


def test_tui_toggle_secrets_visibility(tmp_path: Path) -> None:
    target = tmp_path / ".env"

    async def _run() -> None:
        app = ConfigTuiApp(target, lock_target=True)
        async with app.run_test(size=(100, 45)) as pilot:
            secret_ids = (
                "#input-psk",
                "#input-profile-password",
                "#input-psk-enc",
                "#input-password",
            )
            assert all(app.query_one(wid, Input).password is True for wid in secret_ids)

            await pilot.press("ctrl+r")
            await pilot.pause()
            assert all(app.query_one(wid, Input).password is False for wid in secret_ids)

            await pilot.press("ctrl+r")
            await pilot.pause()
            assert all(app.query_one(wid, Input).password is True for wid in secret_ids)

    asyncio.run(_run())


def test_tui_validation_failure_blocks_save_without_leaking_secrets(tmp_path: Path) -> None:
    target = tmp_path / ".env"

    async def _run() -> None:
        app = ConfigTuiApp(target, lock_target=True)
        async with app.run_test(size=(100, 45)) as pilot:
            app.query_one("#input-gateway", Input).value = ""
            app.query_one("#input-psk", Input).value = "top-secret-psk"
            await pilot.click("#btn-save")
            await pilot.pause()

            assert app.is_running
            assert not target.exists()
            status = app.query_one("#status-message", Static)
            rendered = str(status.render())
            assert "VPN_GATEWAY is required" in rendered
            assert "top-secret-psk" not in rendered
            assert status.has_class("error")

    asyncio.run(_run())


def test_tui_target_radio_switches_and_reloads_files(tmp_path: Path) -> None:
    local_env = tmp_path / "local.env"
    global_env = tmp_path / "global.env"
    local_env.write_text(
        "VPN_CONNECTION_NAME=local_vpn\nVPN_GATEWAY=local.example\nPRESHARED_KEY=local-psk\n",
        encoding="utf-8",
    )
    global_env.write_text(
        "VPN_CONNECTION_NAME=global_vpn\nVPN_GATEWAY=global.example\nPRESHARED_KEY=global-psk\n",
        encoding="utf-8",
    )

    async def _run() -> TuiResult | None:
        app = ConfigTuiApp(local_env, local_path=local_env, global_path=global_env)
        async with app.run_test(size=(100, 45)) as pilot:
            assert app.query_one("#input-connection-name", Input).value == "local_vpn"
            assert app.query_one("#input-gateway", Input).value == "local.example"

            app.query_one("#target-global", RadioButton).value = True
            await pilot.pause()

            assert app.query_one("#input-connection-name", Input).value == "global_vpn"
            assert app.query_one("#input-gateway", Input).value == "global.example"
            app.query_one("#input-username", Input).value = "global-user"
            await pilot.press("ctrl+s")
            await pilot.pause()
        return app.return_value

    result = asyncio.run(_run())
    assert result is not None
    assert result.target_path == global_env
    assert dotenv_values(global_env, interpolate=False)["VPN_USERNAME"] == "global-user"
    assert dotenv_values(local_env, interpolate=False).get("VPN_USERNAME") is None


def test_tui_save_and_import_and_run_config_tui_redacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / ".env"

    async def _run_button() -> TuiResult | None:
        app = ConfigTuiApp(target, lock_target=True)
        async with app.run_test(size=(100, 45)) as pilot:
            app.query_one("#input-gateway", Input).value = "gw.example"
            app.query_one("#input-psk", Input).value = "secret-psk"
            await pilot.click("#btn-save-import")
            await pilot.pause()
        return app.return_value

    res = asyncio.run(_run_button())
    assert res is not None
    assert res.saved is True
    assert res.run_import is True

    # Verify run_config_tui invokes import_runner and redacts secrets.
    fake_result = TuiResult(
        saved=True,
        target_path=target,
        run_import=True,
        mode="1",
        values={
            "VPN_CONNECTION_NAME": "corp",
            "VPN_GATEWAY": "gw.example",
            "PRESHARED_KEY": "super-secret-psk",
            "VPN_PASSWORD": "super-secret-pw",
        },
    )
    monkeypatch.setattr(ConfigTuiApp, "run", lambda self: fake_result)
    output: list[str] = []
    imported: list[Path] = []
    rc = run_config_tui(
        target,
        print_fn=output.append,
        import_runner=lambda p: imported.append(p) or 9,
    )
    joined = "\n".join(output)
    assert rc == 9
    assert imported == [target]
    assert "super-secret-psk" not in joined
    assert "super-secret-pw" not in joined
    assert "<REDACTED>" in joined


def test_tui_cancel_leaves_file_untouched(tmp_path: Path) -> None:
    target = tmp_path / ".env"
    original = "VPN_CONNECTION_NAME=keep\n"
    target.write_text(original, encoding="utf-8")

    async def _run() -> TuiResult | None:
        app = ConfigTuiApp(target, lock_target=True)
        async with app.run_test(size=(100, 45)) as pilot:
            app.query_one("#input-connection-name", Input).value = "changed"
            await pilot.press("ctrl+q")
            await pilot.pause()
        return app.return_value

    result = asyncio.run(_run())
    assert result is None
    assert target.read_text(encoding="utf-8") == original
