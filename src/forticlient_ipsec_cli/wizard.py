"""Interactive CLI wizard for creating or updating `.env` VPN configuration."""

from __future__ import annotations

import getpass
import re
from collections.abc import Callable, Mapping
from pathlib import Path

from dotenv import dotenv_values

from forticlient_ipsec_cli.config import DEFAULT_FORTICLIENT_DIR, ConfigError

_SAFE_BARE_RE = re.compile(r"^[A-Za-z0-9_./:@+-]+$")
_TRUE_VALUES = {"1", "true", "yes", "on", "y"}
_FALSE_VALUES = {"0", "false", "no", "off", "n"}

_ALIAS_MAP: dict[str, str] = {
    "VPN_PSK": "PRESHARED_KEY",
    "VPN_USER": "VPN_USERNAME",
    "VPN_PASS": "VPN_PASSWORD",
}

_DEFAULTS: dict[str, str] = {
    "VPN_CONNECTION_NAME": "vpn_ipsec",
    "VPN_IKE_PROPOSALS": "aes256-sha256-modp2048",
    "VPN_ESP_PROPOSALS": "aes256-sha256-modp2048",
    "VPN_IKE_REKEY_TIME": "86400",
    "VPN_ESP_REKEY_TIME": "43200",
    "VPN_DH_GROUP": "14",
    "VPN_DPD": "true",
    "VPN_TIMEOUT": "30",
    "VPN_PROMPT_OTP": "false",
    "VPN_SAVE_PASSWORD": "false",
    "FORTICLIENT_DIR": str(DEFAULT_FORTICLIENT_DIR),
}

_OPTIONAL_ONBOARDING_KEYS = (
    "FORTICLIENT_PSK_ENC",
    "VPN_PROFILE_FILE",
    "VPN_PROFILE_PASSWORD",
)

_ADVANCED_KEYS = (
    "VPN_IKE_PROPOSALS",
    "VPN_ESP_PROPOSALS",
    "VPN_IKE_REKEY_TIME",
    "VPN_ESP_REKEY_TIME",
    "VPN_DH_GROUP",
    "VPN_DPD",
    "VPN_TIMEOUT",
    "VPN_PROMPT_OTP",
    "VPN_SAVE_PASSWORD",
    "FORTICLIENT_DIR",
)

_KNOWN_KEYS = frozenset(
    {
        "VPN_CONNECTION_NAME",
        "VPN_GATEWAY",
        "PRESHARED_KEY",
        "VPN_USERNAME",
        "VPN_PASSWORD",
        *_OPTIONAL_ONBOARDING_KEYS,
        *_ADVANCED_KEYS,
        *_ALIAS_MAP.keys(),
    }
)


def format_dotenv_value(value: str) -> str:
    """Format a value for `.env` so `dotenv_values(..., interpolate=False)` round-trips."""
    if "\r" in value or "\n" in value:
        raise ConfigError("Configuration values cannot contain newline characters.")
    if value == "":
        return ""
    if _SAFE_BARE_RE.fullmatch(value):
        return value
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _format_assignment(key: str, value: str) -> str:
    return f"{key}={format_dotenv_value(value)}"


def _normalize_bool_str(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    lowered = raw.strip().lower()
    if lowered in _TRUE_VALUES:
        return True
    if lowered in _FALSE_VALUES:
        return False
    return default


def _strip_wrapping_quotes(raw: str) -> str:
    text = raw.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {"'", '"'}:
        return text[1:-1].strip()
    return text


def _load_existing_env(target_path: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Load existing `.env`, normalizing known aliases and preserving custom keys."""
    if not target_path.is_file():
        return {}, {}

    raw = dotenv_values(target_path, interpolate=False)
    known: dict[str, str] = {}
    extra: dict[str, str] = {}

    for key, value in raw.items():
        if value is None:
            continue
        if key in _KNOWN_KEYS:
            canonical = _ALIAS_MAP.get(key, key)
            # Prefer canonical key over alias when both are present and non-empty.
            if key == canonical or canonical not in known or known[canonical] == "":
                known[canonical] = value
        else:
            extra[key] = value

    return known, extra


def render_env_file(
    values: Mapping[str, str],
    *,
    extra_values: Mapping[str, str] | None = None,
) -> str:
    """Render `.env` content matching `.env.example` sections."""
    lines: list[str] = [
        "# Target FortiClient IPsec tunnel profile name",
        _format_assignment(
            "VPN_CONNECTION_NAME",
            values.get("VPN_CONNECTION_NAME") or _DEFAULTS["VPN_CONNECTION_NAME"],
        ),
        "",
        "# Required for new PC onboarding (`fcvpn up` / `fcvpn setup` auto-imports)",
        _format_assignment("VPN_GATEWAY", values.get("VPN_GATEWAY", "")),
        _format_assignment("PRESHARED_KEY", values.get("PRESHARED_KEY", "")),
        "",
        "# Recommended for FortiClient 7.4 IKEv2 EAP headless `fcvpn up` (encrypted on import)",
        "# Required if your VPN requires saved credentials (`SavePass=1`) without GUI prompts",
        _format_assignment("VPN_USERNAME", values.get("VPN_USERNAME", "")),
        _format_assignment("VPN_PASSWORD", values.get("VPN_PASSWORD", "")),
        "",
        "# Optional FortiClient onboarding alternatives (if plaintext PRESHARED_KEY fails):",
    ]

    for key in _OPTIONAL_ONBOARDING_KEYS:
        val = values.get(key, "")
        if val:
            lines.append(_format_assignment(key, val))
        else:
            lines.append(f"# {key}=")

    lines.extend(
        [
            "",
            "# Optional overrides (standard IKEv2 AES256/SHA256/DH14 defaults)",
        ]
    )

    for key in _ADVANCED_KEYS:
        default_val = _DEFAULTS[key]
        raw_val = values.get(key, "")
        if raw_val and raw_val != default_val:
            lines.append(_format_assignment(key, raw_val))
        else:
            lines.append(f"# {_format_assignment(key, default_val)}")

    if extra_values:
        lines.extend(["", "# Preserved custom variables"])
        for key, val in extra_values.items():
            lines.append(_format_assignment(key, val))

    return "\n".join(lines) + "\n"


def _detect_default_mode(existing: Mapping[str, str]) -> str:
    if existing.get("VPN_PROFILE_FILE"):
        return "2"
    if existing.get("FORTICLIENT_PSK_ENC") and not existing.get("PRESHARED_KEY"):
        return "3"
    return "1"


def _prompt_text(
    label: str,
    *,
    current: str = "",
    default: str = "",
    required: bool = False,
    allow_whitespace: bool = True,
    input_fn: Callable[[str], str],
    print_fn: Callable[[str], None],
) -> str:
    shown = current or default
    while True:
        suffix = f" [{shown}]" if shown else ""
        raw = input_fn(f"{label}{suffix}: ").strip()
        if raw == "":
            value = current or default
            if required and not value:
                print_fn(f"  [!] {label} is required.")
                continue
            return value
        if raw == "-":
            if required:
                print_fn(f"  [!] {label} is required and cannot be cleared.")
                continue
            return ""
        if not allow_whitespace and any(ch.isspace() for ch in raw):
            print_fn(f"  [!] {label} cannot contain whitespace.")
            continue
        return raw


def _prompt_secret(
    label: str,
    *,
    current: str = "",
    required: bool = False,
    secret_fn: Callable[[str], str],
    print_fn: Callable[[str], None],
) -> str:
    while True:
        hint = " [Enter to keep current]" if current else ""
        raw = secret_fn(f"{label}{hint}: ")
        if raw == "":
            if current:
                return current
            if required:
                print_fn(f"  [!] {label} is required.")
                continue
            return ""
        if raw == "-":
            if required:
                print_fn(f"  [!] {label} is required and cannot be cleared.")
                continue
            return ""
        return raw


def _prompt_bool(
    label: str,
    *,
    default: bool,
    input_fn: Callable[[str], str],
    print_fn: Callable[[str], None],
) -> bool:
    hint = "Y/n" if default else "y/N"
    while True:
        raw = input_fn(f"{label} [{hint}]: ").strip().lower()
        if raw == "":
            return default
        if raw in _TRUE_VALUES:
            return True
        if raw in _FALSE_VALUES:
            return False
        print_fn("  [!] Please enter y or n.")


def _prompt_positive_int(
    label: str,
    *,
    current: str,
    default: str,
    input_fn: Callable[[str], str],
    print_fn: Callable[[str], None],
) -> str:
    shown = current or default
    while True:
        raw = input_fn(f"{label} [{shown}]: ").strip()
        if raw == "":
            return shown
        try:
            num = int(raw)
        except ValueError:
            print_fn("  [!] Please enter a positive integer.")
            continue
        if num <= 0:
            print_fn("  [!] Value must be greater than 0.")
            continue
        return str(num)


def _prompt_mode(
    default_mode: str,
    *,
    input_fn: Callable[[str], str],
    print_fn: Callable[[str], None],
) -> str:
    print_fn("")
    print_fn("Onboarding method:")
    print_fn("  1) Gateway + Preshared Key (standard)")
    print_fn("  2) Exported FortiClient XML/conf profile")
    print_fn("  3) Gateway + encrypted PSK (Enc ...)")
    while True:
        raw = input_fn(f"Select method [1-3] (default {default_mode}): ").strip()
        if raw == "":
            return default_mode
        if raw in {"1", "2", "3"}:
            return raw
        print_fn("  [!] Please enter 1, 2, or 3.")


def _redact(value: str, *, empty: str = "<unset>") -> str:
    return "<REDACTED>" if value else empty


def _print_summary(
    values: Mapping[str, str],
    mode: str,
    *,
    print_fn: Callable[[str], None],
) -> None:
    print_fn("")
    print_fn("--- Configuration Summary (secrets redacted) ---")
    print_fn(f"  VPN_CONNECTION_NAME:  {values.get('VPN_CONNECTION_NAME', '')}")
    if mode == "1":
        print_fn("  Mode:                 Gateway + Preshared Key")
        print_fn(f"  VPN_GATEWAY:          {values.get('VPN_GATEWAY', '')}")
        print_fn(f"  PRESHARED_KEY:        {_redact(values.get('PRESHARED_KEY', ''))}")
    elif mode == "2":
        print_fn("  Mode:                 Exported FortiClient profile")
        print_fn(f"  VPN_PROFILE_FILE:     {values.get('VPN_PROFILE_FILE', '')}")
        print_fn(f"  VPN_PROFILE_PASSWORD: {_redact(values.get('VPN_PROFILE_PASSWORD', ''))}")
    else:
        print_fn("  Mode:                 Gateway + Encrypted PSK")
        print_fn(f"  VPN_GATEWAY:          {values.get('VPN_GATEWAY', '')}")
        print_fn(f"  FORTICLIENT_PSK_ENC:  {_redact(values.get('FORTICLIENT_PSK_ENC', ''))}")
    print_fn(f"  VPN_USERNAME:         {values.get('VPN_USERNAME') or '<prompt>'}")
    print_fn(f"  VPN_PASSWORD:         {_redact(values.get('VPN_PASSWORD', ''), empty='<prompt>')}")
    print_fn(f"  VPN_PROMPT_OTP:       {values.get('VPN_PROMPT_OTP', _DEFAULTS['VPN_PROMPT_OTP'])}")
    for key in _ADVANCED_KEYS:
        if key == "VPN_PROMPT_OTP":
            continue
        val = values.get(key, "")
        if val and val != _DEFAULTS[key]:
            print_fn(f"  {key + ':':<21} {val}")


def run_init_wizard(
    target_path: Path,
    *,
    advanced: bool = False,
    import_profile: bool = False,
    input_fn: Callable[[str], str] | None = None,
    secret_fn: Callable[[str], str] | None = None,
    print_fn: Callable[[str], None] | None = None,
    import_runner: Callable[[Path], int] | None = None,
) -> int:
    """Interactively create or update a `.env` file for `forticlient-ipsec-cli`."""
    read_input = input_fn if input_fn is not None else input
    read_secret = secret_fn if secret_fn is not None else getpass.getpass
    emit = print_fn if print_fn is not None else print
    try:
        existing, extra_values = _load_existing_env(target_path)
        action = "Updating" if target_path.is_file() else "Creating"
        emit(f"{action} VPN config: {target_path}")
        emit("Press Enter to keep the current/default value; enter '-' to clear optional values.")

        values: dict[str, str] = dict(existing)

        values["VPN_CONNECTION_NAME"] = _prompt_text(
            "VPN_CONNECTION_NAME",
            current=existing.get("VPN_CONNECTION_NAME", ""),
            default=_DEFAULTS["VPN_CONNECTION_NAME"],
            required=True,
            allow_whitespace=False,
            input_fn=read_input,
            print_fn=emit,
        )

        mode = _prompt_mode(
            _detect_default_mode(existing),
            input_fn=read_input,
            print_fn=emit,
        )

        emit("")
        if mode == "1":
            values["VPN_GATEWAY"] = _prompt_text(
                "VPN_GATEWAY (hostname or IP)",
                current=existing.get("VPN_GATEWAY", ""),
                required=True,
                allow_whitespace=False,
                input_fn=read_input,
                print_fn=emit,
            )
            values["PRESHARED_KEY"] = _prompt_secret(
                "PRESHARED_KEY",
                current=existing.get("PRESHARED_KEY", ""),
                required=True,
                secret_fn=read_secret,
                print_fn=emit,
            )
            values["VPN_PROFILE_FILE"] = ""
            values["VPN_PROFILE_PASSWORD"] = ""
            values["FORTICLIENT_PSK_ENC"] = ""
        elif mode == "2":
            profile_raw = _prompt_text(
                "VPN_PROFILE_FILE (.xml / .conf path)",
                current=existing.get("VPN_PROFILE_FILE", ""),
                required=True,
                input_fn=read_input,
                print_fn=emit,
            )
            profile_path_str = _strip_wrapping_quotes(profile_raw)
            if not Path(profile_path_str).expanduser().is_file():
                emit(f"  [WARN] File not found yet: {profile_path_str}")
            values["VPN_PROFILE_FILE"] = profile_path_str
            values["VPN_PROFILE_PASSWORD"] = _prompt_secret(
                "VPN_PROFILE_PASSWORD (optional)",
                current=existing.get("VPN_PROFILE_PASSWORD", ""),
                required=False,
                secret_fn=read_secret,
                print_fn=emit,
            )
            values["VPN_GATEWAY"] = ""
            values["PRESHARED_KEY"] = ""
            values["FORTICLIENT_PSK_ENC"] = ""
        else:
            values["VPN_GATEWAY"] = _prompt_text(
                "VPN_GATEWAY (hostname or IP)",
                current=existing.get("VPN_GATEWAY", ""),
                required=True,
                allow_whitespace=False,
                input_fn=read_input,
                print_fn=emit,
            )
            values["FORTICLIENT_PSK_ENC"] = _prompt_secret(
                "FORTICLIENT_PSK_ENC (Enc ...)",
                current=existing.get("FORTICLIENT_PSK_ENC", ""),
                required=True,
                secret_fn=read_secret,
                print_fn=emit,
            )
            values["PRESHARED_KEY"] = ""
            values["VPN_PROFILE_FILE"] = ""
            values["VPN_PROFILE_PASSWORD"] = ""

        emit("")
        emit("Credentials (recommended for FortiClient 7.4 headless `fcvpn up` with SavePass=1):")
        values["VPN_USERNAME"] = _prompt_text(
            "VPN_USERNAME (optional)",
            current=existing.get("VPN_USERNAME", ""),
            required=False,
            input_fn=read_input,
            print_fn=emit,
        )
        values["VPN_PASSWORD"] = _prompt_secret(
            "VPN_PASSWORD (optional)",
            current=existing.get("VPN_PASSWORD", ""),
            required=False,
            secret_fn=read_secret,
            print_fn=emit,
        )
        prompt_otp = _prompt_bool(
            "VPN_PROMPT_OTP (always prompt OTP suffix)",
            default=_normalize_bool_str(existing.get("VPN_PROMPT_OTP"), False),
            input_fn=read_input,
            print_fn=emit,
        )
        values["VPN_PROMPT_OTP"] = "true" if prompt_otp else "false"

        configure_advanced = advanced or _prompt_bool(
            "Configure advanced IKE/ESP & connection options?",
            default=False,
            input_fn=read_input,
            print_fn=emit,
        )
        if configure_advanced:
            emit("")
            values["VPN_IKE_PROPOSALS"] = _prompt_text(
                "VPN_IKE_PROPOSALS",
                current=existing.get("VPN_IKE_PROPOSALS", ""),
                default=_DEFAULTS["VPN_IKE_PROPOSALS"],
                required=True,
                allow_whitespace=False,
                input_fn=read_input,
                print_fn=emit,
            )
            values["VPN_ESP_PROPOSALS"] = _prompt_text(
                "VPN_ESP_PROPOSALS",
                current=existing.get("VPN_ESP_PROPOSALS", ""),
                default=_DEFAULTS["VPN_ESP_PROPOSALS"],
                required=True,
                allow_whitespace=False,
                input_fn=read_input,
                print_fn=emit,
            )
            values["VPN_DH_GROUP"] = _prompt_positive_int(
                "VPN_DH_GROUP",
                current=existing.get("VPN_DH_GROUP", ""),
                default=_DEFAULTS["VPN_DH_GROUP"],
                input_fn=read_input,
                print_fn=emit,
            )
            values["VPN_IKE_REKEY_TIME"] = _prompt_positive_int(
                "VPN_IKE_REKEY_TIME (seconds)",
                current=existing.get("VPN_IKE_REKEY_TIME", ""),
                default=_DEFAULTS["VPN_IKE_REKEY_TIME"],
                input_fn=read_input,
                print_fn=emit,
            )
            values["VPN_ESP_REKEY_TIME"] = _prompt_positive_int(
                "VPN_ESP_REKEY_TIME (seconds)",
                current=existing.get("VPN_ESP_REKEY_TIME", ""),
                default=_DEFAULTS["VPN_ESP_REKEY_TIME"],
                input_fn=read_input,
                print_fn=emit,
            )
            dpd = _prompt_bool(
                "VPN_DPD (Dead Peer Detection)",
                default=_normalize_bool_str(existing.get("VPN_DPD"), True),
                input_fn=read_input,
                print_fn=emit,
            )
            values["VPN_DPD"] = "true" if dpd else "false"
            values["VPN_TIMEOUT"] = _prompt_positive_int(
                "VPN_TIMEOUT (seconds)",
                current=existing.get("VPN_TIMEOUT", ""),
                default=_DEFAULTS["VPN_TIMEOUT"],
                input_fn=read_input,
                print_fn=emit,
            )
            save_pw = _prompt_bool(
                "VPN_SAVE_PASSWORD (SendXAuthResponse save_password flag)",
                default=_normalize_bool_str(existing.get("VPN_SAVE_PASSWORD"), False),
                input_fn=read_input,
                print_fn=emit,
            )
            values["VPN_SAVE_PASSWORD"] = "true" if save_pw else "false"
            values["FORTICLIENT_DIR"] = _prompt_text(
                "FORTICLIENT_DIR",
                current=existing.get("FORTICLIENT_DIR", ""),
                default=_DEFAULTS["FORTICLIENT_DIR"],
                required=True,
                input_fn=read_input,
                print_fn=emit,
            )

        _print_summary(values, mode, print_fn=emit)
        if not _prompt_bool(
            f"Save configuration to {target_path}?",
            default=True,
            input_fn=read_input,
            print_fn=emit,
        ):
            emit("Aborted. No changes were written.")
            return 0

        rendered = render_env_file(values, extra_values=extra_values)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(rendered, encoding="utf-8", newline="\n")
        emit(f"Saved configuration to {target_path}")

        if import_profile and import_runner is not None:
            emit("")
            emit("Importing profile into FortiClient...")
            return import_runner(target_path)

        emit("Next steps: run `fcvpn show-config` to verify, then `fcvpn up` to connect.")
        return 0
    except (KeyboardInterrupt, EOFError):
        emit("\nCancelled. No changes were written.")
        return 130
