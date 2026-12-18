"""Configuration loading and validation for forticlient-ipsec-cli."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}
DEFAULT_FORTICLIENT_DIR = Path(r"C:\Program Files\Fortinet\FortiClient")


class ConfigError(RuntimeError):
    """Raised when required configuration is missing or invalid."""


@dataclass(frozen=True)
class VpnConfig:
    """Validated Windows FortiClient IKEv2 IPsec VPN configuration."""

    connection_name: str = "vpn_ipsec"
    gateway: str = ""
    preshared_key: str = ""
    preshared_key_enc: str = ""
    profile_file: Path | None = None
    profile_password: str = ""
    username: str | None = None
    password: str | None = None
    ike_proposals: str = "aes256-sha256-modp2048"
    esp_proposals: str = "aes256-sha256-modp2048"
    ike_rekey_time: int = 86400
    esp_rekey_time: int = 43200
    dh_group: int = 14
    dpd: bool = True
    timeout: int = 30
    prompt_otp: bool = False
    save_password: bool = False
    forticlient_dir: Path = DEFAULT_FORTICLIENT_DIR

    @property
    def has_profile_source(self) -> bool:
        """Return True if `.env` has enough info to import a FortiClient profile."""
        return bool(
            self.profile_file or (self.gateway and (self.preshared_key or self.preshared_key_enc))
        )


def _first_non_empty(env: Mapping[str, str], *keys: str) -> str | None:
    for key in keys:
        value = env.get(key)
        if value is not None and value.strip() != "":
            return value.strip()
    return None


def _parse_bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = _first_non_empty(env, key)
    if raw is None:
        return default
    lowered = raw.lower()
    if lowered in _TRUE_VALUES:
        return True
    if lowered in _FALSE_VALUES:
        return False
    raise ConfigError(f"{key} must be a boolean (true/false), got: {raw!r}")


def _parse_positive_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = _first_non_empty(env, key)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{key} must be a positive integer, got: {raw!r}") from exc
    if value <= 0:
        raise ConfigError(f"{key} must be greater than 0, got: {value}")
    return value


def load_config(
    env_file: Path | None = None,
    *,
    require_gateway: bool = False,
    require_psk: bool = False,
) -> VpnConfig:
    """Load VPN configuration from `.env` overlaid with process environment."""
    target_env = env_file if env_file is not None else Path.cwd() / ".env"
    merged: dict[str, str] = {}

    if target_env.is_file():
        for key, value in dotenv_values(target_env).items():
            if value is not None:
                merged[key] = value

    for key, value in os.environ.items():
        if value.strip() != "":
            merged[key] = value

    profile_file_raw = _first_non_empty(merged, "VPN_PROFILE_FILE")
    profile_file = Path(profile_file_raw) if profile_file_raw else None

    gateway = _first_non_empty(merged, "VPN_GATEWAY") or ""
    if require_gateway and not profile_file and not gateway:
        raise ConfigError("VPN_GATEWAY is not set in .env or environment")

    psk = _first_non_empty(merged, "PRESHARED_KEY", "VPN_PSK") or ""
    psk_enc = _first_non_empty(merged, "FORTICLIENT_PSK_ENC") or ""
    if require_psk and not profile_file and not (psk or psk_enc):
        raise ConfigError(
            "PRESHARED_KEY (or FORTICLIENT_PSK_ENC) is not set in .env or environment"
        )

    forticlient_raw = _first_non_empty(merged, "FORTICLIENT_DIR")
    forticlient_dir = Path(forticlient_raw) if forticlient_raw else DEFAULT_FORTICLIENT_DIR

    return VpnConfig(
        connection_name=_first_non_empty(merged, "VPN_CONNECTION_NAME") or "vpn_ipsec",
        gateway=gateway,
        preshared_key=psk,
        preshared_key_enc=psk_enc,
        profile_file=profile_file,
        profile_password=_first_non_empty(merged, "VPN_PROFILE_PASSWORD") or "",
        username=_first_non_empty(merged, "VPN_USERNAME", "VPN_USER"),
        password=_first_non_empty(merged, "VPN_PASSWORD", "VPN_PASS"),
        ike_proposals=_first_non_empty(merged, "VPN_IKE_PROPOSALS") or "aes256-sha256-modp2048",
        esp_proposals=_first_non_empty(merged, "VPN_ESP_PROPOSALS") or "aes256-sha256-modp2048",
        ike_rekey_time=_parse_positive_int(merged, "VPN_IKE_REKEY_TIME", 86400),
        esp_rekey_time=_parse_positive_int(merged, "VPN_ESP_REKEY_TIME", 43200),
        dh_group=_parse_positive_int(merged, "VPN_DH_GROUP", 14),
        dpd=_parse_bool(merged, "VPN_DPD", True),
        timeout=_parse_positive_int(merged, "VPN_TIMEOUT", 30),
        prompt_otp=_parse_bool(merged, "VPN_PROMPT_OTP", False),
        save_password=_parse_bool(merged, "VPN_SAVE_PASSWORD", False),
        forticlient_dir=forticlient_dir,
    )
