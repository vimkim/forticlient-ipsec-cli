"""FortiClient registry profile inspection and FCConfig XML rendering/import."""

from __future__ import annotations

import base64
import ctypes
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from forticlient_ipsec_cli.config import VpnConfig

_REDACTED = "<REDACTED>"
_HKLM_TUNNELS_BASE = r"SOFTWARE\Fortinet\FortiClient\IPSec\Tunnels"
_HKCU_TUNNELS_BASE = r"SOFTWARE\Fortinet\FortiClient\IPSec\Tunnels"
_ENCRYPTED_PREFIXES = ("EncLM ", "EncCU ", "Enc2 ", "Enc ")

_CIPHER_MAP = {
    "aes256": "AES256",
    "aes192": "AES192",
    "aes128": "AES128",
    "aes256gcm": "AES256GCM",
    "aes256gcm16": "AES256GCM",
    "aes128gcm": "AES128GCM",
    "aes128gcm16": "AES128GCM",
    "3des": "3DES",
    "des": "DES",
}
_HASH_MAP = {
    "sha512": "SHA512",
    "sha384": "SHA384",
    "sha256": "SHA256",
    "sha1": "SHA1",
    "md5": "MD5",
}


@dataclass(frozen=True)
class RegistryTunnelProfile:
    """Non-secret FortiClient IPsec tunnel metadata read from Windows Registry."""

    name: str
    remote_gw: str = ""
    ike_version: int | None = None
    auth_method: int | None = None
    xauth: int | None = None
    modecfg: int | None = None
    udp_port: int | None = None
    key_life_p1: int | None = None
    key_life_p2: int | None = None
    dh_group_p1: int | None = None
    dh_group_p2: int | None = None
    dpd: int | None = None
    prompt_username: int | None = None
    sso_enabled: int | None = None
    has_auth_key: bool = False
    save_username: int | None = None
    save_password: int | None = None
    has_hklm_saved_creds: bool = False
    has_hkcu_saved_creds: bool = False
    p1_proposals: tuple[tuple[str, str], ...] = ()
    p2_proposals: tuple[tuple[str, str], ...] = ()

    @property
    def has_usable_hkcu_credentials(self) -> bool:
        """Return True if HKCU has both saved credentials and `SavePass=1`."""
        return self.has_hkcu_saved_creds and self.save_password == 1


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _winreg_read_tree(tunnel_name: str) -> dict[str, Any] | None:
    import winreg

    def read_values(root: int, subkey: str) -> dict[str, Any] | None:
        try:
            with winreg.OpenKey(root, subkey) as key:
                _, num_values, _ = winreg.QueryInfoKey(key)
                result: dict[str, Any] = {}
                for i in range(num_values):
                    name, val, _ = winreg.EnumValue(key, i)
                    result[name] = val
                return result
        except FileNotFoundError:
            return None

    def read_proposals(root: int, base_subkey: str) -> list[tuple[str, str]]:
        proposals: list[tuple[str, str]] = []
        try:
            with winreg.OpenKey(root, base_subkey) as parent:
                num_subkeys, _, _ = winreg.QueryInfoKey(parent)
                subnames = [winreg.EnumKey(parent, i) for i in range(num_subkeys)]
        except FileNotFoundError:
            return proposals

        for sub in sorted(subnames):
            vals = read_values(root, f"{base_subkey}\\{sub}")
            if vals:
                proposals.append((str(vals.get("Enc", "")), str(vals.get("Auth", ""))))
        return proposals

    tunnel_key = f"{_HKLM_TUNNELS_BASE}\\{tunnel_name}"
    p1 = read_values(winreg.HKEY_LOCAL_MACHINE, f"{tunnel_key}\\P1")
    p2 = read_values(winreg.HKEY_LOCAL_MACHINE, f"{tunnel_key}\\P2")
    hkcu = read_values(winreg.HKEY_CURRENT_USER, f"{_HKCU_TUNNELS_BASE}\\{tunnel_name}")
    hkcu_p1 = read_values(winreg.HKEY_CURRENT_USER, f"{_HKCU_TUNNELS_BASE}\\{tunnel_name}\\P1")

    if p1 is None and p2 is None and hkcu is None and hkcu_p1 is None:
        return None

    return {
        "p1": p1 or {},
        "p2": p2 or {},
        "hkcu": hkcu or {},
        "hkcu_p1": hkcu_p1 or {},
        "p1_proposals": read_proposals(winreg.HKEY_LOCAL_MACHINE, f"{tunnel_key}\\P1\\Proposals"),
        "p2_proposals": read_proposals(winreg.HKEY_LOCAL_MACHINE, f"{tunnel_key}\\P2\\Proposals"),
    }


def read_registry_tunnel_profile(
    tunnel_name: str,
    *,
    reg_reader: Callable[[str], dict[str, Any] | None] | None = None,
) -> RegistryTunnelProfile | None:
    """Read non-secret tunnel settings from the FortiClient registry tree."""
    reader = reg_reader or _winreg_read_tree
    raw = reader(tunnel_name)
    if raw is None:
        return None

    p1 = raw.get("p1", {})
    p2 = raw.get("p2", {})
    hkcu = raw.get("hkcu", {})
    hkcu_p1 = raw.get("hkcu_p1", {})
    has_auth_key = bool(p1.get("AuthKey"))
    has_hklm_saved_creds = bool(p1.get("User")) and bool(p1.get("Pass"))
    has_hkcu_saved_creds = bool(hkcu_p1.get("User")) and bool(hkcu_p1.get("Pass"))
    save_password = _as_int(hkcu_p1.get("SavePass"))
    if save_password is None:
        save_password = _as_int(p1.get("SavePass"))

    return RegistryTunnelProfile(
        name=tunnel_name,
        remote_gw=str(p1.get("RemoteGW", "") or ""),
        ike_version=_as_int(p1.get("ikeversion")),
        auth_method=_as_int(p1.get("AuthMethod")),
        xauth=_as_int(p1.get("XAuth")),
        modecfg=_as_int(p1.get("Modecfg")),
        udp_port=_as_int(p1.get("udp_port")),
        key_life_p1=_as_int(p1.get("KeyLife")),
        key_life_p2=_as_int(p2.get("KeyLifeSec")),
        dh_group_p1=_as_int(p1.get("DHGroup")),
        dh_group_p2=_as_int(p2.get("DHGroup")),
        dpd=_as_int(p1.get("DPD")),
        prompt_username=_as_int(p1.get("promptusername")),
        sso_enabled=_as_int(p1.get("sso_enabled")),
        has_auth_key=has_auth_key,
        save_username=_as_int(hkcu.get("save_username")),
        save_password=save_password,
        has_hklm_saved_creds=has_hklm_saved_creds,
        has_hkcu_saved_creds=has_hkcu_saved_creds,
        p1_proposals=tuple((str(e), str(a)) for e, a in raw.get("p1_proposals", ())),
        p2_proposals=tuple((str(e), str(a)) for e, a in raw.get("p2_proposals", ())),
    )


def _winreg_write_hkcu_credentials(tunnel_name: str, username: str, encrypted_pass: str) -> None:
    import winreg

    tunnel_key = f"{_HKCU_TUNNELS_BASE}\\{tunnel_name}"
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, tunnel_key, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "save_username", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "show_remember_password", 0, winreg.REG_DWORD, 1)

    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, f"{tunnel_key}\\P1", 0, winreg.KEY_SET_VALUE
    ) as p1_key:
        winreg.SetValueEx(p1_key, "User", 0, winreg.REG_SZ, username)
        winreg.SetValueEx(p1_key, "Pass", 0, winreg.REG_SZ, encrypted_pass)
        winreg.SetValueEx(p1_key, "SavePass", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(p1_key, "promptusername", 0, winreg.REG_DWORD, 0)


def sync_hkcu_credentials_from_hklm(
    tunnel_name: str,
    *,
    reg_reader: Callable[[str], dict[str, Any] | None] | None = None,
    hkcu_writer: Callable[[str, str, str], None] | None = None,
) -> bool:
    """Copy FortiClient-encrypted credentials from HKLM to HKCU without elevation."""
    reader = reg_reader or _winreg_read_tree
    raw = reader(tunnel_name)
    if raw is None:
        return False

    p1 = raw.get("p1", {})
    hklm_user = str(p1.get("User") or "").strip()
    hklm_pass = str(p1.get("Pass") or "").strip()
    hklm_save_pass = _as_int(p1.get("SavePass"))

    if (
        not hklm_user
        or not hklm_pass
        or hklm_save_pass != 1
        or not hklm_pass.startswith(_ENCRYPTED_PREFIXES)
    ):
        return False

    writer = hkcu_writer or _winreg_write_hkcu_credentials
    writer(tunnel_name, hklm_user, hklm_pass)
    return True


def format_forticlient_proposals(proposal_spec: str) -> list[str]:
    """Convert strongSwan or FortiClient proposal strings to `<proposal>ENC|HASH</proposal>`."""
    results: list[str] = []
    for raw_item in proposal_spec.replace(";", ",").split(","):
        item = raw_item.strip()
        if not item:
            continue
        if "|" in item:
            parts = [p.strip().upper() for p in item.split("|") if p.strip()]
            if len(parts) >= 2:
                results.append(f"{parts[0]}|{parts[1]}")
            continue

        tokens = [t.strip().lower() for t in item.split("-") if t.strip()]
        cipher = next((_CIPHER_MAP[t] for t in tokens if t in _CIPHER_MAP), None)
        digest = next((_HASH_MAP[t] for t in tokens if t in _HASH_MAP), None)
        if cipher and digest:
            results.append(f"{cipher}|{digest}")
        elif cipher:
            results.append(f"{cipher}|SHA256")
    return results or ["AES256|SHA256"]


def render_forticlient_ipsec_xml(
    cfg: VpnConfig,
    *,
    redact: bool = False,
    forticlient_version: str = "7.4.0.0",
    export_date: str | None = None,
) -> str:
    """Render a FortiClient 7.4 IPsec IKEv2 XML profile for `FCConfig.exe -m vpn`."""
    name = escape(cfg.connection_name)
    gateway = escape(cfg.gateway or ("<VPN_GATEWAY>" if redact else ""))
    raw_psk = cfg.preshared_key_enc or cfg.preshared_key
    psk = _REDACTED if redact else escape(raw_psk)
    dpd_flag = 1 if cfg.dpd else 0
    rendered_date = escape(export_date or date.today().strftime("%Y/%m/%d"))
    rendered_ver = escape(forticlient_version)

    ike_props = format_forticlient_proposals(cfg.ike_proposals)
    esp_props = format_forticlient_proposals(cfg.esp_proposals)
    embed_creds = bool(cfg.username and cfg.password)
    xauth_lines = [
        "              <enabled>1</enabled>",
        f"              <prompt_username>{0 if embed_creds else 1}</prompt_username>",
        f"              <username>{escape(cfg.username or '')}</username>",
    ]
    if embed_creds:
        rendered_pw = _REDACTED if redact else escape(cfg.password or "")
        xauth_lines.append(f"              <password>{rendered_pw}</password>")

    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        "<forticlient_configuration>",
        f"  <forticlient_version>{rendered_ver}</forticlient_version>",
        f"  <exported_by_version>{rendered_ver}</exported_by_version>",
        f"  <date>{rendered_date}</date>",
        "  <partial_configuration>1</partial_configuration>",
        "  <os_version>windows</os_version>",
        "  <os_architecture>x64</os_architecture>",
        "  <vpn>",
        "    <ipsecvpn>",
        "      <options>",
        "        <enabled>1</enabled>",
        "      </options>",
        "      <connections>",
        "        <connection>",
        f"          <name>{name}</name>",
        "          <type>manual</type>",
        "          <ike_settings>",
        "            <version>2</version>",
        f"            <server>{gateway}</server>",
        "            <authentication_method>Preshared Key</authentication_method>",
        f"            <auth_data><preshared_key>{psk}</preshared_key></auth_data>",
        "            <mode>aggressive</mode>",
        "            <udp_port>500</udp_port>",
        "            <mode_config>1</mode_config>",
        f"            <dhgroup>{cfg.dh_group}</dhgroup>",
        f"            <key_life>{cfg.ike_rekey_time}</key_life>",
        "            <nat_traversal>1</nat_traversal>",
        "            <nat_alive_freq>5</nat_alive_freq>",
        f"            <dpd>{dpd_flag}</dpd>",
        "            <proposals>",
        *[f"              <proposal>{escape(p)}</proposal>" for p in ike_props],
        "            </proposals>",
        "            <xauth>",
        *xauth_lines,
        "            </xauth>",
        "          </ike_settings>",
        "          <ipsec_settings>",
        "            <remote_networks>",
        "              <network>",
        "                <addr>0.0.0.0</addr>",
        "                <mask>0.0.0.0</mask>",
        "              </network>",
        "            </remote_networks>",
        f"            <dhgroup>{cfg.dh_group}</dhgroup>",
        "            <key_life_type>seconds</key_life_type>",
        f"            <key_life_seconds>{cfg.esp_rekey_time}</key_life_seconds>",
        "            <pfs>1</pfs>",
        "            <replay_detection>1</replay_detection>",
        "            <use_vip>1</use_vip>",
        "            <proposals>",
        *[f"              <proposal>{escape(p)}</proposal>" for p in esp_props],
        "            </proposals>",
        "          </ipsec_settings>",
        "          <ui>",
        "            <show_remember_password>1</show_remember_password>",
        "            <save_username>1</save_username>",
        f"            <save_password>{1 if embed_creds else 0}</save_password>",
        "          </ui>",
        "        </connection>",
        "      </connections>",
        "    </ipsecvpn>",
        "  </vpn>",
        "</forticlient_configuration>",
        "",
    ]
    return "\n".join(lines)


def is_admin() -> bool:
    """Return True if the current process has Windows Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return False


def build_fcconfig_args(
    profile_path: Path,
    *,
    operation: str = "import",
    password: str = "",
    debug: bool = True,
) -> list[str]:
    """Build argument list for `FCConfig.exe`."""
    args = ["-m", "vpn", "-f", str(profile_path), "-o", operation, "-q"]
    if operation in {"import", "importvpn"}:
        args.extend(["-i", "1"])
    if debug:
        args.append("-d")
    if password:
        args.extend(["-p", password])
    return args


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _powershell_exe() -> str:
    return shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"


def run_fcconfig(
    forticlient_dir: Path,
    profile_path: Path,
    *,
    operation: str = "import",
    password: str = "",
    debug: bool = True,
    elevate: bool = True,
    admin_checker: Callable[[], bool] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Execute `FCConfig.exe` directly or via elevated UAC prompt (`RunAs`)."""
    fcconfig = forticlient_dir / "FCConfig.exe"
    if not fcconfig.is_file():
        raise FileNotFoundError(f"FCConfig.exe not found at {fcconfig}")

    args = build_fcconfig_args(profile_path, operation=operation, password=password, debug=debug)
    check_admin = admin_checker or is_admin
    exec_fn = runner or subprocess.run

    if check_admin() or not elevate:
        return exec_fn(
            [str(fcconfig), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    ps_exe = _powershell_exe()
    joined_args = " ".join(_ps_quote(a) for a in args)
    with tempfile.TemporaryDirectory(
        prefix="forticlient-fclog-", ignore_cleanup_errors=True
    ) as log_dir:
        log_path = Path(log_dir) / "fcconfig.log"
        # Pre-create the log file under the non-elevated user so the elevated
        # process overwrites its contents without changing ownership/ACLs.
        log_path.write_text("", encoding="utf-8")
        inner_ps = (
            f"$out = (& {_ps_quote(str(fcconfig))} {joined_args} *>&1 | Out-String); "
            "$rc = $LASTEXITCODE; "
            f"[System.IO.File]::WriteAllText({_ps_quote(str(log_path))}, $out, "
            "[System.Text.UTF8Encoding]::new($false)); "
            "exit $rc"
        )
        encoded = base64.b64encode(inner_ps.encode("utf-16-le")).decode("ascii")
        ps_script = (
            "try { "
            f"$p = Start-Process -FilePath {_ps_quote(ps_exe)} "
            f"-ArgumentList @('-NoLogo','-NoProfile','-EncodedCommand',{_ps_quote(encoded)}) "
            "-Verb RunAs -Wait -PassThru -WindowStyle Hidden -ErrorAction Stop; "
            "exit $p.ExitCode "
            "} catch { "
            "Write-Error $_.Exception.Message; "
            "exit 1223 "
            "}"
        )
        res = exec_fn(
            [ps_exe, "-NoLogo", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            check=False,
        )
        captured = res.stdout
        if log_path.is_file():
            try:
                captured = log_path.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                captured = res.stdout
        stderr = res.stderr
        if res.returncode == 1223 and not stderr.strip():
            stderr = "UAC elevation was canceled or blocked."
        return subprocess.CompletedProcess(
            res.args,
            res.returncode,
            stdout=captured,
            stderr=stderr,
        )


def import_profile_file(
    forticlient_dir: Path,
    profile_path: Path,
    *,
    password: str = "",
    elevate: bool = True,
    admin_checker: Callable[[], bool] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Import an existing FortiClient XML/conf profile file via `FCConfig.exe`."""
    return run_fcconfig(
        forticlient_dir,
        profile_path,
        operation="import",
        password=password,
        elevate=elevate,
        admin_checker=admin_checker,
        runner=runner,
    )


def export_profile_file(
    forticlient_dir: Path,
    output_path: Path,
    *,
    password: str = "",
    elevate: bool = True,
    admin_checker: Callable[[], bool] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Export current FortiClient VPN configuration via `FCConfig.exe`."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    return run_fcconfig(
        forticlient_dir,
        output_path,
        operation="exportvpn",
        password=password,
        elevate=elevate,
        admin_checker=admin_checker,
        runner=runner,
    )


def import_profile_xml(
    forticlient_dir: Path,
    xml_content: str,
    *,
    elevate: bool = True,
    admin_checker: Callable[[], bool] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Import a generated VPN XML profile via `FCConfig.exe -m vpn -o importvpn`."""
    with tempfile.TemporaryDirectory(prefix="forticlient-fcconfig-") as tmp_dir:
        xml_path = Path(tmp_dir) / "vpn-import.xml"
        xml_path.write_text(xml_content, encoding="utf-8")
        return import_profile_file(
            forticlient_dir,
            xml_path,
            elevate=elevate,
            admin_checker=admin_checker,
            runner=runner,
        )
