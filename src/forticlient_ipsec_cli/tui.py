"""Fullscreen Textual TUI editor for `.env` VPN configuration."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button,
    Checkbox,
    Collapsible,
    Footer,
    Header,
    Input,
    Label,
    RadioButton,
    RadioSet,
    Static,
)

from forticlient_ipsec_cli.config import get_user_env_path
from forticlient_ipsec_cli.wizard import (
    ADVANCED_KEYS,
    ENV_DEFAULTS,
    detect_onboarding_mode,
    load_existing_env,
    normalize_mode_values,
    print_config_summary,
    save_env_file,
    validate_env_values,
)

_TRUE_VALUES = {"1", "true", "yes", "on", "y"}

_SECRET_INPUT_IDS = (
    "input-psk",
    "input-profile-password",
    "input-psk-enc",
    "input-password",
)

_ERROR_WIDGET_MAP: tuple[tuple[str, str], ...] = (
    ("VPN_CONNECTION_NAME", "input-connection-name"),
    ("VPN_GATEWAY", "input-gateway"),
    ("PRESHARED_KEY", "input-psk"),
    ("VPN_PROFILE_FILE", "input-profile-file"),
    ("VPN_PROFILE_PASSWORD", "input-profile-password"),
    ("FORTICLIENT_PSK_ENC", "input-psk-enc"),
    ("VPN_USERNAME", "input-username"),
    ("VPN_PASSWORD", "input-password"),
    ("VPN_IKE_PROPOSALS", "input-ike-proposals"),
    ("VPN_ESP_PROPOSALS", "input-esp-proposals"),
    ("VPN_DH_GROUP", "input-dh-group"),
    ("VPN_IKE_REKEY_TIME", "input-ike-rekey-time"),
    ("VPN_ESP_REKEY_TIME", "input-esp-rekey-time"),
    ("VPN_TIMEOUT", "input-timeout"),
    ("FORTICLIENT_DIR", "input-forticlient-dir"),
)


@dataclass(frozen=True)
class TuiResult:
    """Outcome returned when `ConfigTuiApp` exits."""

    saved: bool
    target_path: Path
    run_import: bool
    mode: str
    values: dict[str, str]


def _to_bool(raw: str | bool | None, default: bool) -> bool:
    if isinstance(raw, bool):
        return raw
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in _TRUE_VALUES


def _has_non_default_advanced(values: Mapping[str, str]) -> bool:
    for key in ADVANCED_KEYS:
        if key == "VPN_PROMPT_OTP":
            continue
        val = values.get(key, "")
        if val and val != ENV_DEFAULTS[key]:
            return True
    return False


class ConfigTuiApp(App[TuiResult | None]):
    """Interactive fullscreen editor for FortiClient IPsec `.env` settings."""

    TITLE = "FortiClient IPsec VPN Configuration"

    CSS = """
    Screen {
        background: $surface;
    }

    #form-scroll {
        padding: 1 2;
        height: 1fr;
    }

    .section {
        background: $panel;
        border: round $primary 40%;
        padding: 1 2;
        margin-bottom: 1;
        height: auto;
    }

    .section-title {
        text-style: bold;
        color: $primary;
        margin-bottom: 1;
    }

    .field-label {
        margin-top: 1;
        color: $text;
    }

    .field-label-first {
        margin-top: 0;
        color: $text;
    }

    .hint {
        color: $text-muted;
        margin-top: 1;
    }

    RadioSet {
        background: transparent;
        border: none;
        padding: 0;
        height: auto;
    }

    Input {
        margin-bottom: 0;
    }

    Checkbox {
        background: transparent;
        border: none;
        padding: 0;
        margin-top: 1;
        height: auto;
    }

    Collapsible {
        background: $panel;
        border: round $primary 40%;
        margin-bottom: 1;
        padding: 0 1;
    }

    #advanced-body {
        padding: 0 1 1 1;
        height: auto;
    }

    #section-actions {
        background: $panel;
        border-top: solid $primary 40%;
        padding: 0 2 1 2;
        height: auto;
    }

    #status-message {
        margin-top: 1;
        height: auto;
    }

    #status-message.error {
        color: $error;
        text-style: bold;
    }

    #status-message.warning {
        color: $warning;
    }

    #action-bar {
        height: auto;
        margin-top: 1;
    }

    #action-bar Button {
        margin-right: 1;
    }

    .hidden {
        display: none;
    }
    """

    BINDINGS = [
        Binding("ctrl+s", "save", "Save"),
        Binding("ctrl+r", "toggle_secrets", "Show/Hide Secrets"),
        Binding("ctrl+q", "cancel", "Quit"),
    ]

    def __init__(
        self,
        target_path: Path,
        *,
        local_path: Path | None = None,
        global_path: Path | None = None,
        lock_target: bool = False,
        import_profile: bool = False,
        prefill: Mapping[str, str | bool | int | None] | None = None,
    ) -> None:
        super().__init__()
        self.local_path = local_path if local_path is not None else Path.cwd() / ".env"
        self.global_path = global_path if global_path is not None else get_user_env_path()
        self.target_path = target_path
        self.lock_target = lock_target
        self.import_profile = import_profile
        self._prefill = dict(prefill) if prefill is not None else None
        self._extra_values: dict[str, str] = {}
        self._mode: str = "1"
        self._loaded_target: Path | None = None

    def _is_global_selected(self) -> bool:
        try:
            return self.target_path.resolve() == self.global_path.resolve()
        except OSError:
            return self.target_path == self.global_path

    def _format_target_label(self, path: Path) -> str:
        tag = "[existing]" if path.is_file() else "[new]"
        return f"Path: {path} {tag}"

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        with VerticalScroll(id="form-scroll"):
            with Vertical(classes="section", id="section-target"):
                yield Static("Target .env File", classes="section-title")
                if not self.lock_target:
                    is_global = self._is_global_selected()
                    with RadioSet(id="target-radio"):
                        yield RadioButton("Local (./.env)", value=not is_global, id="target-local")
                        yield RadioButton("Global (%APPDATA%)", value=is_global, id="target-global")
                yield Static(
                    self._format_target_label(self.target_path),
                    id="target-path-label",
                    classes="hint",
                )

            with Vertical(classes="section", id="section-connection"):
                yield Static("Connection & Onboarding Method", classes="section-title")
                yield Label(
                    "Tunnel Profile Name (VPN_CONNECTION_NAME)", classes="field-label-first"
                )
                yield Input(placeholder="vpn_ipsec", id="input-connection-name")

                yield Label("Onboarding Method", classes="field-label")
                with RadioSet(id="mode-radio"):
                    yield RadioButton(
                        "1) Gateway + Preshared Key (standard)",
                        value=True,
                        id="mode-1",
                    )
                    yield RadioButton(
                        "2) Exported FortiClient XML/conf profile",
                        value=False,
                        id="mode-2",
                    )
                    yield RadioButton(
                        "3) Gateway + Encrypted PSK (Enc ...)",
                        value=False,
                        id="mode-3",
                    )

                with Vertical(id="group-gateway"):
                    yield Label("VPN Gateway (VPN_GATEWAY)", classes="field-label")
                    yield Input(placeholder="vpn.example.com", id="input-gateway")

                with Vertical(id="group-psk"):
                    yield Label("Preshared Key (PRESHARED_KEY)", classes="field-label")
                    yield Input(
                        placeholder="IKEv2 preshared key",
                        password=True,
                        id="input-psk",
                    )

                with Vertical(id="group-profile", classes="hidden"):
                    yield Label(
                        "Profile File Path (VPN_PROFILE_FILE)",
                        classes="field-label",
                    )
                    yield Input(
                        placeholder=r"C:\path\to\profile.xml",
                        id="input-profile-file",
                    )
                    yield Label(
                        "Profile Password (VPN_PROFILE_PASSWORD, optional)",
                        classes="field-label",
                    )
                    yield Input(
                        placeholder="Optional export password",
                        password=True,
                        id="input-profile-password",
                    )

                with Vertical(id="group-psk-enc", classes="hidden"):
                    yield Label(
                        "Encrypted PSK (FORTICLIENT_PSK_ENC)",
                        classes="field-label",
                    )
                    yield Input(
                        placeholder="Enc ...",
                        password=True,
                        id="input-psk-enc",
                    )

            with Vertical(classes="section", id="section-credentials"):
                yield Static("Credentials & OTP", classes="section-title")
                yield Label("Username (VPN_USERNAME, optional)", classes="field-label-first")
                yield Input(
                    placeholder="Optional username (recommended for FC 7.4)",
                    id="input-username",
                )
                yield Label("Password (VPN_PASSWORD, optional)", classes="field-label")
                yield Input(
                    placeholder="Optional password",
                    password=True,
                    id="input-password",
                )
                yield Checkbox(
                    "Always prompt OTP suffix (VPN_PROMPT_OTP)",
                    value=False,
                    id="cb-prompt-otp",
                )
                yield Checkbox(
                    "Show secrets (Ctrl+R)",
                    value=False,
                    id="cb-show-secrets",
                )

            with Collapsible(
                id="advanced-section",
                title="Advanced IKE/ESP & Connection Options",
                collapsed=True,
            ):
                with Vertical(id="advanced-body"):
                    yield Label("IKE Proposals (VPN_IKE_PROPOSALS)", classes="field-label-first")
                    yield Input(
                        placeholder=ENV_DEFAULTS["VPN_IKE_PROPOSALS"],
                        id="input-ike-proposals",
                    )
                    yield Label("ESP Proposals (VPN_ESP_PROPOSALS)", classes="field-label")
                    yield Input(
                        placeholder=ENV_DEFAULTS["VPN_ESP_PROPOSALS"],
                        id="input-esp-proposals",
                    )
                    yield Label("DH Group (VPN_DH_GROUP)", classes="field-label")
                    yield Input(
                        placeholder=ENV_DEFAULTS["VPN_DH_GROUP"],
                        id="input-dh-group",
                    )
                    yield Label(
                        "IKE Rekey Time in seconds (VPN_IKE_REKEY_TIME)",
                        classes="field-label",
                    )
                    yield Input(
                        placeholder=ENV_DEFAULTS["VPN_IKE_REKEY_TIME"],
                        id="input-ike-rekey-time",
                    )
                    yield Label(
                        "ESP Rekey Time in seconds (VPN_ESP_REKEY_TIME)",
                        classes="field-label",
                    )
                    yield Input(
                        placeholder=ENV_DEFAULTS["VPN_ESP_REKEY_TIME"],
                        id="input-esp-rekey-time",
                    )
                    yield Checkbox(
                        "Dead Peer Detection (VPN_DPD)",
                        value=True,
                        id="cb-dpd",
                    )
                    yield Label("Connect Timeout in seconds (VPN_TIMEOUT)", classes="field-label")
                    yield Input(
                        placeholder=ENV_DEFAULTS["VPN_TIMEOUT"],
                        id="input-timeout",
                    )
                    yield Checkbox(
                        "Save password in SendXAuthResponse (VPN_SAVE_PASSWORD)",
                        value=False,
                        id="cb-save-password",
                    )
                    yield Label("FortiClient Directory (FORTICLIENT_DIR)", classes="field-label")
                    yield Input(
                        placeholder=ENV_DEFAULTS["FORTICLIENT_DIR"],
                        id="input-forticlient-dir",
                    )

        with Vertical(id="section-actions"):
            yield Static("", id="status-message", classes="hidden")
            yield Checkbox(
                "Import profile into FortiClient after saving (UAC once)",
                value=self.import_profile,
                id="cb-import-after-save",
            )
            with Horizontal(id="action-bar"):
                yield Button("Save (Ctrl+S)", id="btn-save", variant="primary")
                yield Button("Save & Import", id="btn-save-import", variant="success")
                yield Button("Cancel (Ctrl+Q)", id="btn-cancel", variant="default")
        yield Footer()

    def on_mount(self) -> None:
        self._load_into_form(self.target_path, apply_prefill=True)

    def _apply_mode_visibility(self, mode: str) -> None:
        self._mode = mode
        gw_group = self.query_one("#group-gateway")
        psk_group = self.query_one("#group-psk")
        profile_group = self.query_one("#group-profile")
        psk_enc_group = self.query_one("#group-psk-enc")

        gw_group.set_class(mode not in {"1", "3"}, "hidden")
        psk_group.set_class(mode != "1", "hidden")
        profile_group.set_class(mode != "2", "hidden")
        psk_enc_group.set_class(mode != "3", "hidden")

    def _set_secrets_visible(self, visible: bool) -> None:
        for widget_id in _SECRET_INPUT_IDS:
            self.query_one(f"#{widget_id}", Input).password = not visible

    def _set_status(self, message: str, *, level: str = "") -> None:
        status = self.query_one("#status-message", Static)
        status.update(message)
        status.remove_class("error", "warning")
        status.set_class(not message, "hidden")
        if level:
            status.add_class(level)

    def _load_into_form(self, target_path: Path, *, apply_prefill: bool = False) -> None:
        self.target_path = target_path
        self._loaded_target = target_path
        existing, extra_values = load_existing_env(target_path)
        self._extra_values = dict(extra_values)
        values = dict(existing)

        prefill_mode: str | None = None
        if apply_prefill and self._prefill:
            for key, raw in self._prefill.items():
                if raw is None:
                    continue
                if isinstance(raw, bool):
                    values[key] = "true" if raw else "false"
                else:
                    values[key] = str(raw)
            if self._prefill.get("VPN_PROFILE_FILE"):
                prefill_mode = "2"
            elif self._prefill.get("FORTICLIENT_PSK_ENC"):
                prefill_mode = "3"
            elif self._prefill.get("PRESHARED_KEY"):
                prefill_mode = "1"

        mode = prefill_mode or detect_onboarding_mode(values)

        self.query_one("#target-path-label", Static).update(self._format_target_label(target_path))
        self.query_one("#input-connection-name", Input).value = values.get(
            "VPN_CONNECTION_NAME", ENV_DEFAULTS["VPN_CONNECTION_NAME"]
        )
        self.query_one("#input-gateway", Input).value = values.get("VPN_GATEWAY", "")
        self.query_one("#input-psk", Input).value = values.get("PRESHARED_KEY", "")
        self.query_one("#input-profile-file", Input).value = values.get("VPN_PROFILE_FILE", "")
        self.query_one("#input-profile-password", Input).value = values.get(
            "VPN_PROFILE_PASSWORD", ""
        )
        self.query_one("#input-psk-enc", Input).value = values.get("FORTICLIENT_PSK_ENC", "")
        self.query_one("#input-username", Input).value = values.get("VPN_USERNAME", "")
        self.query_one("#input-password", Input).value = values.get("VPN_PASSWORD", "")
        self.query_one("#cb-prompt-otp", Checkbox).value = _to_bool(
            values.get("VPN_PROMPT_OTP"), False
        )

        self.query_one("#input-ike-proposals", Input).value = values.get(
            "VPN_IKE_PROPOSALS", ENV_DEFAULTS["VPN_IKE_PROPOSALS"]
        )
        self.query_one("#input-esp-proposals", Input).value = values.get(
            "VPN_ESP_PROPOSALS", ENV_DEFAULTS["VPN_ESP_PROPOSALS"]
        )
        self.query_one("#input-dh-group", Input).value = values.get(
            "VPN_DH_GROUP", ENV_DEFAULTS["VPN_DH_GROUP"]
        )
        self.query_one("#input-ike-rekey-time", Input).value = values.get(
            "VPN_IKE_REKEY_TIME", ENV_DEFAULTS["VPN_IKE_REKEY_TIME"]
        )
        self.query_one("#input-esp-rekey-time", Input).value = values.get(
            "VPN_ESP_REKEY_TIME", ENV_DEFAULTS["VPN_ESP_REKEY_TIME"]
        )
        self.query_one("#cb-dpd", Checkbox).value = _to_bool(values.get("VPN_DPD"), True)
        self.query_one("#input-timeout", Input).value = values.get(
            "VPN_TIMEOUT", ENV_DEFAULTS["VPN_TIMEOUT"]
        )
        self.query_one("#cb-save-password", Checkbox).value = _to_bool(
            values.get("VPN_SAVE_PASSWORD"), False
        )
        self.query_one("#input-forticlient-dir", Input).value = values.get(
            "FORTICLIENT_DIR", ENV_DEFAULTS["FORTICLIENT_DIR"]
        )

        self.query_one("#advanced-section", Collapsible).collapsed = not _has_non_default_advanced(
            values
        )

        self.query_one(f"#mode-{mode}", RadioButton).value = True
        self._apply_mode_visibility(mode)
        self._set_status("")

    def _collect_values(self) -> dict[str, str]:
        return {
            "VPN_CONNECTION_NAME": self.query_one("#input-connection-name", Input).value.strip(),
            "VPN_GATEWAY": self.query_one("#input-gateway", Input).value.strip(),
            "PRESHARED_KEY": self.query_one("#input-psk", Input).value,
            "VPN_PROFILE_FILE": self.query_one("#input-profile-file", Input).value.strip(),
            "VPN_PROFILE_PASSWORD": self.query_one("#input-profile-password", Input).value,
            "FORTICLIENT_PSK_ENC": self.query_one("#input-psk-enc", Input).value,
            "VPN_USERNAME": self.query_one("#input-username", Input).value.strip(),
            "VPN_PASSWORD": self.query_one("#input-password", Input).value,
            "VPN_PROMPT_OTP": "true"
            if self.query_one("#cb-prompt-otp", Checkbox).value
            else "false",
            "VPN_IKE_PROPOSALS": self.query_one("#input-ike-proposals", Input).value.strip(),
            "VPN_ESP_PROPOSALS": self.query_one("#input-esp-proposals", Input).value.strip(),
            "VPN_DH_GROUP": self.query_one("#input-dh-group", Input).value.strip(),
            "VPN_IKE_REKEY_TIME": self.query_one("#input-ike-rekey-time", Input).value.strip(),
            "VPN_ESP_REKEY_TIME": self.query_one("#input-esp-rekey-time", Input).value.strip(),
            "VPN_DPD": "true" if self.query_one("#cb-dpd", Checkbox).value else "false",
            "VPN_TIMEOUT": self.query_one("#input-timeout", Input).value.strip(),
            "VPN_SAVE_PASSWORD": "true"
            if self.query_one("#cb-save-password", Checkbox).value
            else "false",
            "FORTICLIENT_DIR": self.query_one("#input-forticlient-dir", Input).value.strip(),
        }

    def _focus_first_error(self, errors: list[str]) -> None:
        for err in errors:
            for key, widget_id in _ERROR_WIDGET_MAP:
                if err.startswith(key):
                    if key in {
                        "VPN_IKE_PROPOSALS",
                        "VPN_ESP_PROPOSALS",
                        "VPN_DH_GROUP",
                        "VPN_IKE_REKEY_TIME",
                        "VPN_ESP_REKEY_TIME",
                        "VPN_TIMEOUT",
                        "FORTICLIENT_DIR",
                    }:
                        self.query_one("#advanced-section", Collapsible).collapsed = False
                    self.query_one(f"#{widget_id}", Input).focus()
                    return

    def _attempt_save(self, *, force_import: bool = False) -> None:
        raw_values = self._collect_values()
        values = normalize_mode_values(raw_values, self._mode)
        errors, warnings = validate_env_values(values, self._mode)
        if not values.get("FORTICLIENT_DIR"):
            errors.append("FORTICLIENT_DIR cannot be empty.")

        if errors:
            lines = [f"• {err}" for err in errors]
            self._set_status("\n".join(lines), level="error")
            self._focus_first_error(errors)
            return

        if warnings:
            self._set_status("\n".join(f"• {w}" for w in warnings), level="warning")

        save_env_file(self.target_path, values, extra_values=self._extra_values)
        run_import = force_import or self.query_one("#cb-import-after-save", Checkbox).value
        self.exit(
            TuiResult(
                saved=True,
                target_path=self.target_path,
                run_import=run_import,
                mode=self._mode,
                values=values,
            )
        )

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        pressed_id = event.pressed.id or ""
        if event.radio_set.id == "mode-radio":
            if pressed_id in {"mode-1", "mode-2", "mode-3"}:
                self._apply_mode_visibility(pressed_id.split("-")[1])
        elif event.radio_set.id == "target-radio" and not self.lock_target:
            new_target = self.local_path if pressed_id == "target-local" else self.global_path
            if new_target != self._loaded_target:
                self._load_into_form(new_target, apply_prefill=False)

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id == "cb-show-secrets":
            self._set_secrets_visible(event.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "btn-save":
            self._attempt_save(force_import=False)
        elif button_id == "btn-save-import":
            self._attempt_save(force_import=True)
        elif button_id == "btn-cancel":
            self.action_cancel()

    def action_save(self) -> None:
        self._attempt_save(force_import=False)

    def action_toggle_secrets(self) -> None:
        cb = self.query_one("#cb-show-secrets", Checkbox)
        new_value = not cb.value
        cb.value = new_value
        self._set_secrets_visible(new_value)

    def action_cancel(self) -> None:
        self.exit(None)


def run_config_tui(
    target_path: Path,
    *,
    local_path: Path | None = None,
    global_path: Path | None = None,
    lock_target: bool = False,
    import_profile: bool = False,
    prefill: Mapping[str, str | bool | int | None] | None = None,
    print_fn: Callable[[str], None] | None = None,
    import_runner: Callable[[Path], int] | None = None,
) -> int:
    """Launch the fullscreen Textual configuration editor and handle post-save output."""
    emit = print_fn if print_fn is not None else print
    app = ConfigTuiApp(
        target_path,
        local_path=local_path,
        global_path=global_path,
        lock_target=lock_target,
        import_profile=import_profile,
        prefill=prefill,
    )
    try:
        result = app.run()
    except KeyboardInterrupt:
        emit("Cancelled. No changes were written.")
        return 130

    if result is None or not result.saved:
        emit("Cancelled. No changes were written.")
        return 0

    emit(f"Saved configuration to {result.target_path}")
    print_config_summary(result.values, result.mode, print_fn=emit)

    if result.run_import and import_runner is not None:
        emit("")
        emit("Importing profile into FortiClient...")
        return import_runner(result.target_path)

    emit("Next steps: run `fcvpn show-config` to verify, then `fcvpn up` to connect.")
    return 0
