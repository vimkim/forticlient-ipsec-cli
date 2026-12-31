"""Windows system inspection, diagnostics, logs, and VPN CLI command handlers."""

from __future__ import annotations

import getpass
import json
import locale
import os
import platform
import shutil
import socket
import subprocess
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from dotenv import dotenv_values

from forticlient_ipsec_cli.config import VpnConfig, find_invisible_chars, get_user_env_path
from forticlient_ipsec_cli.forticom import FortiComError, FortiVpnComClient, TunnelStatus
from forticlient_ipsec_cli.profile import (
    RegistryTunnelProfile,
    export_profile_file,
    import_profile_file,
    import_profile_xml,
    read_registry_tunnel_profile,
    render_forticlient_ipsec_xml,
    sync_hkcu_credentials_from_hklm,
)

_LOG_PATTERNS = (
    "ipsec.exe_FortiAuth.log",
    "FortiIKE_*.log",
    "FortiVPN_*.log",
    "ipsecproxy_*.log",
)
_HEADLESS_PROCS = {"fccomint", "ipsec", "fortivpn"}
_GUI_PROCS = {"forticlient", "forticlientconsole", "fortigui", "fortitray"}


_PS_UTF8_PREAMBLE = (
    "try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } "
    "catch {}; $OutputEncoding = [System.Text.UTF8Encoding]::new($false)"
)


def _powershell_exe() -> str:
    return shutil.which("pwsh") or shutil.which("powershell") or "powershell.exe"


def _run_powershell(script: str) -> subprocess.CompletedProcess[str]:
    exe = _powershell_exe()
    return subprocess.run(
        [exe, "-NoLogo", "-NoProfile", "-Command", f"{_PS_UTF8_PREAMBLE}\n{script}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _run_powershell_json(script: str) -> Any:
    res = _run_powershell(script)
    if res.returncode != 0:
        return None
    raw = res.stdout.strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _as_list(data: Any) -> list[dict[str, Any]]:
    if data is None:
        return []
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        return [data]
    return []


def get_service_info(name: str = "FA_Scheduler") -> dict[str, Any] | None:
    """Query Windows service status and start type via PowerShell."""
    script = (
        f"Get-Service -Name '{name}' -ErrorAction SilentlyContinue | "
        "Select-Object Name, DisplayName, "
        "@{n='Status';e={$_.Status.ToString()}}, "
        "@{n='StartType';e={$_.StartType.ToString()}} | ConvertTo-Json -Compress"
    )
    data = _run_powershell_json(script)
    return data if isinstance(data, dict) else None


def get_forticlient_processes() -> list[dict[str, Any]]:
    """Return currently running FortiClient-related processes."""
    script = (
        "Get-Process -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Name -match '^(Forti|FCCOM|ipsec)' } | "
        "Select-Object Name, Id, MainWindowTitle | ConvertTo-Json -Compress"
    )
    return _as_list(_run_powershell_json(script))


def get_vpn_adapter_status() -> dict[str, Any] | None:
    """Return Fortinet IPsec virtual adapter IPv4, routes, and DNS details."""
    script = r"""
$adapter = Get-NetAdapter -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceDescription -like 'Fortinet Virtual Ethernet Adapter*' } |
    Select-Object -First 1
if (-not $adapter) { exit 0 }
$idx = $adapter.ifIndex
$ips = @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Select-Object IPAddress, PrefixLength, @{n='AddressState';e={$_.AddressState.ToString()}})
$routes = @(Get-NetRoute -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.NextHop -ne '0.0.0.0' } |
    Select-Object DestinationPrefix, NextHop, RouteMetric, InterfaceMetric)
$dns = @(Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 `
    -ErrorAction SilentlyContinue |
    Select-Object -ExpandProperty ServerAddresses)
[PSCustomObject]@{
    Name = $adapter.Name
    InterfaceDescription = $adapter.InterfaceDescription
    Status = $adapter.Status.ToString()
    ifIndex = $idx
    IPv4 = $ips
    Routes = $routes
    DnsServers = $dns
} | ConvertTo-Json -Depth 4 -Compress
"""
    data = _run_powershell_json(script)
    return data if isinstance(data, dict) else None


def get_forticlient_version(forticlient_dir: Path) -> str | None:
    """Read ProductVersion from `FortiClient.exe` or `FCCOMInt.exe`."""
    for exe_name in ("FortiClient.exe", "FCCOMInt.exe", "FortiVPN.exe"):
        candidate = forticlient_dir / exe_name
        if candidate.is_file():
            escaped = str(candidate).replace("'", "''")
            script = f"(Get-Item -LiteralPath '{escaped}').VersionInfo.ProductVersion"
            res = _run_powershell(script)
            version = res.stdout.strip()
            if res.returncode == 0 and version:
                return version
    return None


def get_autostart_entries() -> list[dict[str, str]]:
    """Inspect HKCU/HKLM Run keys for FortiClient autostart entries (read-only)."""
    script = r"""
$items = @()
foreach ($path in @(
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
)) {
    if (Test-Path $path) {
        $props = Get-ItemProperty $path
        foreach ($p in $props.PSObject.Properties) {
            $isForti = $p.Name -match 'Forti' -or [string]$p.Value -match 'Forti'
            if ($p.Name -notmatch '^PS' -and $isForti) {
                $items += [PSCustomObject]@{
                    Hive = $path; Name = $p.Name; Value = [string]$p.Value
                }
            }
        }
    }
}
$items | ConvertTo-Json -Compress
"""
    return _as_list(_run_powershell_json(script))


def find_trace_log_files(forticlient_dir: Path) -> list[Path]:
    """Return existing IPsec-relevant trace log files sorted newest first."""
    trace_dir = forticlient_dir / "logs" / "trace"
    if not trace_dir.is_dir():
        return []
    seen: set[Path] = set()
    files: list[Path] = []
    for pattern in _LOG_PATTERNS:
        for path in trace_dir.glob(pattern):
            if path.is_file() and path not in seen and path.stat().st_size > 0:
                seen.add(path)
                files.append(path)
    files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return files


def _resolve_gateway(cfg: VpnConfig, profile: RegistryTunnelProfile | None) -> str:
    return cfg.gateway or (profile.remote_gw if profile else "")


def cmd_doctor(
    cfg: VpnConfig,
    env_file: Path,
    *,
    client: FortiVpnComClient | None = None,
) -> int:
    """Run read-only environment diagnostics (no elevation required)."""
    issues = 0
    vpn_client = client or FortiVpnComClient()

    print(
        f"[INFO] OS: {platform.system()} {platform.release()} | Python: {platform.python_version()}"
    )

    fc_dir = cfg.forticlient_dir
    com_dll = fc_dir / "fccomintdll.dll"
    version = get_forticlient_version(fc_dir)
    if fc_dir.is_dir() and com_dll.is_file():
        ver_label = version or "unknown version"
        print(f"[OK] FortiClient: {fc_dir} ({ver_label})")
    else:
        print(
            f"[FAIL] FortiClient not found at {fc_dir} (missing fccomintdll.dll)\n"
            "       Install FortiClient VPN first: https://www.fortinet.com/support/product-downloads"
        )
        issues += 1

    svc = get_service_info("FA_Scheduler")
    if svc and svc.get("Status") == "Running":
        print(f"[OK] Service FA_Scheduler: {svc['Status']} (StartType={svc.get('StartType')})")
    elif svc:
        print(
            f"[WARN] Service FA_Scheduler: {svc.get('Status')} (StartType={svc.get('StartType')})"
        )
    else:
        print("[FAIL] Service FA_Scheduler: not installed")
        issues += 1

    tunnels: list[str] = []
    com_ok = False
    try:
        tunnels = vpn_client.get_tunnel_list()
        active = vpn_client.get_active_tunnel()
        com_ok = True
        print(
            f"[OK] COM FortiClient.VPN: tunnels={tunnels or ['<none>']}, "
            f"active={active or '<none>'}"
        )
    except FortiComError as exc:
        print(f"[FAIL] COM FortiClient.VPN: {exc}")
        issues += 1

    target = cfg.connection_name
    reg_profile = read_registry_tunnel_profile(target)
    in_com = any(t.casefold() == target.casefold() for t in tunnels)
    if in_com and reg_profile:
        gw_label = reg_profile.remote_gw or "<unset>"
        hkcu_ready = reg_profile.has_usable_hkcu_credentials
        saved_pass_label = (
            "yes" if hkcu_ready else ("hklm-only" if reg_profile.has_hklm_saved_creds else "no")
        )
        print(
            f"[OK] Target tunnel `{target}`: registered (gateway={gw_label}, "
            f"ikev={reg_profile.ike_version}, modecfg={reg_profile.modecfg}, "
            f"psk={'set' if reg_profile.has_auth_key else 'unset'}, "
            f"saved_pass={saved_pass_label})"
        )
        if reg_profile.ike_version != 2:
            print(
                f"[WARN] Target tunnel `{target}`: expected ikev=2, got {reg_profile.ike_version}"
            )
        if not reg_profile.has_auth_key:
            print(
                f"[WARN] Target tunnel `{target}`: AuthKey is unset -> "
                "run `just setup-import` to re-import PSK"
            )
        if reg_profile.ike_version == 2 and not hkcu_ready:
            if reg_profile.has_hklm_saved_creds:
                print(
                    f"[WARN] Target tunnel `{target}`: HKLM has encrypted credentials but HKCU "
                    "is not synced yet -> `just up` or `just setup-import` will sync them to "
                    "HKCU without UAC"
                )
            else:
                print(
                    f"[WARN] Target tunnel `{target}`: FortiClient 7.4 IKEv2 EAP headless COM "
                    "connect requires saved credentials -> set VPN_USERNAME & VPN_PASSWORD in "
                    ".env and run `just setup-import`, or check 'Save Password' once in "
                    "FortiClient GUI"
                )
    elif in_com:
        print(f"[OK] Target tunnel `{target}`: present in COM GetTunnelList()")
    elif com_ok:
        if cfg.has_profile_source:
            print(
                f"[WARN] Target tunnel `{target}`: not registered yet; "
                "`just up` will auto-import it from .env (UAC prompt once)"
            )
        else:
            print(
                f"[FAIL] Target tunnel `{target}`: not found in FortiClient -> "
                "copy .env.example to .env, set VPN_GATEWAY & PRESHARED_KEY "
                "(or VPN_PROFILE_FILE), and run `just up`"
            )
            issues += 1

    adapter = get_vpn_adapter_status()
    if adapter:
        ipv4s = [f"{item['IPAddress']}/{item['PrefixLength']}" for item in adapter.get("IPv4", [])]
        print(
            f"[OK] Virtual adapter: {adapter['Name']} ({adapter['Status']}) "
            f"ip={', '.join(ipv4s) if ipv4s else 'none'}"
        )
    else:
        print("[WARN] Virtual adapter: Fortinet Virtual Ethernet Adapter not found")

    gateway = _resolve_gateway(cfg, reg_profile)
    if gateway:
        try:
            infos = socket.getaddrinfo(gateway, 500, type=socket.SOCK_DGRAM)
            ips = sorted({str(item[4][0]) for item in infos})
            print(f"[OK] DNS {gateway}: {', '.join(ips)}")
        except OSError as exc:
            print(f"[FAIL] DNS {gateway}: lookup failed ({exc})")
            issues += 1
    else:
        print("[WARN] VPN_GATEWAY: not set in .env and no RemoteGW in registry profile")

    if env_file.is_file():
        values = dotenv_values(env_file, interpolate=False)
        has_gw = bool((values.get("VPN_GATEWAY") or os.environ.get("VPN_GATEWAY", "")).strip())
        has_psk = bool(
            (
                values.get("PRESHARED_KEY")
                or values.get("VPN_PSK")
                or values.get("FORTICLIENT_PSK_ENC")
                or values.get("VPN_PROFILE_FILE")
                or os.environ.get("PRESHARED_KEY", "")
                or os.environ.get("VPN_PSK", "")
                or os.environ.get("FORTICLIENT_PSK_ENC", "")
                or os.environ.get("VPN_PROFILE_FILE", "")
            ).strip()
        )
        has_user = bool((values.get("VPN_USERNAME") or os.environ.get("VPN_USERNAME", "")).strip())
        has_pass = bool((values.get("VPN_PASSWORD") or os.environ.get("VPN_PASSWORD", "")).strip())
        print(
            f"[OK] Env file {env_file}: "
            f"VPN_GATEWAY={'set' if has_gw else 'from-profile'}, "
            f"PRESHARED_KEY={'set' if has_psk else 'from-profile'}, "
            f"VPN_USERNAME={'set' if has_user else 'prompt'}, "
            f"VPN_PASSWORD={'set' if has_pass else 'prompt'}"
        )
        for key, raw_val in values.items():
            if raw_val is None:
                continue
            codes = find_invisible_chars(raw_val)
            if codes:
                print(
                    f"[WARN] Env file {env_file}: {key} contains invisible Unicode "
                    f"character(s) ({', '.join(codes)}); stripped at runtime - "
                    "re-save .env and run `just setup-import` to clean it."
                )
    elif in_com:
        print(
            f"[WARN] Env file {env_file}: missing (optional when `{target}` exists in FortiClient; "
            f"copy .env.example to .env or {get_user_env_path()} to store username/overrides)"
        )
    else:
        print(
            f"[FAIL] Env file {env_file}: missing and `{target}` is not in FortiClient "
            f"(checked ./.env and {get_user_env_path()})"
        )
        issues += 1

    procs = get_forticlient_processes()
    if procs:
        gui_running = [p["Name"] for p in procs if str(p["Name"]).lower() in _GUI_PROCS]
        headless_running = [p["Name"] for p in procs if str(p["Name"]).lower() in _HEADLESS_PROCS]
        print(
            f"[INFO] Running processes: headless={headless_running or ['none']}, "
            f"gui/tray={gui_running or ['none']}"
        )

    return 0 if issues == 0 else 1


def cmd_list(cfg: VpnConfig, *, client: FortiVpnComClient | None = None) -> int:
    """List FortiClient IPsec tunnels via COM."""
    vpn_client = client or FortiVpnComClient()
    try:
        tunnels = vpn_client.get_tunnel_list()
        active = vpn_client.get_active_tunnel()
    except FortiComError as exc:
        print(f"Error: {exc}")
        return 1

    if not tunnels:
        print("No FortiClient IPsec tunnels configured.")
        return 0

    for name in tunnels:
        connected = vpn_client.is_connected(name)
        profile = read_registry_tunnel_profile(name)
        gw = f" ({profile.remote_gw})" if profile and profile.remote_gw else ""
        tags: list[str] = []
        if name == cfg.connection_name:
            tags.append("default")
        if connected:
            tags.append("connected")
        elif active and name.casefold() == active.casefold():
            tags.append("active")
        suffix = f" [{', '.join(tags)}]" if tags else ""
        print(f"- {name}{gw}{suffix}")
    return 0


def _has_fcconfig_error(res: subprocess.CompletedProcess[str]) -> bool:
    combined = f"{res.stdout}\n{res.stderr}".casefold()
    return "failed to " in combined or "error in " in combined


def _print_fcconfig_output(res: subprocess.CompletedProcess[str]) -> None:
    if res.stdout.strip():
        print(res.stdout.strip())
    if res.stderr.strip():
        print(res.stderr.strip())


def _import_profile_from_config(
    cfg: VpnConfig, *, elevate: bool = True
) -> subprocess.CompletedProcess[str] | None:
    """Import FortiClient VPN profile from `.env` file or `VPN_PROFILE_FILE`."""
    try:
        if cfg.profile_file is not None:
            if not cfg.profile_file.is_file():
                print(f"Error: VPN_PROFILE_FILE not found: {cfg.profile_file}")
                return None
            print(
                f"Importing FortiClient profile from `{cfg.profile_file}` "
                "(UAC prompt may appear once)..."
            )
            res = import_profile_file(
                cfg.forticlient_dir,
                cfg.profile_file,
                password=cfg.profile_password,
                elevate=elevate,
            )
        else:
            if not cfg.gateway or not (cfg.preshared_key or cfg.preshared_key_enc):
                print(
                    "Error: VPN_GATEWAY and PRESHARED_KEY (or FORTICLIENT_PSK_ENC / "
                    "VPN_PROFILE_FILE) must be set in .env to import a profile."
                )
                return None
            print(
                f"Importing FortiClient IPsec profile `{cfg.connection_name}` from .env "
                "(UAC prompt may appear once)..."
            )
            fc_ver = get_forticlient_version(cfg.forticlient_dir) or "7.4.0.0"
            xml_text = render_forticlient_ipsec_xml(cfg, redact=False, forticlient_version=fc_ver)
            res = import_profile_xml(cfg.forticlient_dir, xml_text, elevate=elevate)
    except FileNotFoundError as exc:
        print(f"Error: {exc}")
        return None

    if res.returncode != 0 or _has_fcconfig_error(res):
        print(f"FCConfig.exe import failed (exit={res.returncode}).")
        _print_fcconfig_output(res)
        return None

    if sync_hkcu_credentials_from_hklm(cfg.connection_name):
        print(f"Synced encrypted FortiClient credentials for `{cfg.connection_name}` to HKCU.")

    return res


def cmd_setup(
    cfg: VpnConfig,
    *,
    import_profile: bool = False,
    export_profile: Path | None = None,
    client: FortiVpnComClient | None = None,
) -> int:
    """Verify FortiClient readiness and import or export an IPsec XML profile."""
    if not (cfg.forticlient_dir / "fccomintdll.dll").is_file():
        print(f"FortiClient not found at {cfg.forticlient_dir}. Install FortiClient first.")
        return 1

    if export_profile is not None:
        print(f"Exporting FortiClient VPN profile to `{export_profile}` (UAC prompt may appear)...")
        try:
            res = export_profile_file(
                cfg.forticlient_dir,
                export_profile,
                password=cfg.profile_password,
                elevate=True,
            )
        except FileNotFoundError as exc:
            print(f"Error: {exc}")
            return 1
        if res.returncode != 0:
            print(f"FCConfig.exe export failed (exit={res.returncode}).")
            if res.stderr.strip():
                print(res.stderr.strip())
            return 1
        print(
            f"Exported VPN profile to `{export_profile}`. "
            "Keep this file private (it contains gateway/PSK data)."
        )
        return 0

    svc = get_service_info("FA_Scheduler")
    if not svc or svc.get("Status") != "Running":
        print(
            "Service `FA_Scheduler` is not running. Start it in an elevated PowerShell:\n"
            "  Start-Service FA_Scheduler"
        )
    else:
        print(f"Service `FA_Scheduler` is running (StartType={svc.get('StartType')}).")

    vpn_client = client or FortiVpnComClient()
    try:
        tunnels = vpn_client.get_tunnel_list()
    except FortiComError as exc:
        print(f"COM check failed: {exc}")
        return 1

    import_res: subprocess.CompletedProcess[str] | None = None
    should_import = import_profile or (
        cfg.connection_name not in tunnels and cfg.has_profile_source
    )
    if should_import:
        import_res = _import_profile_from_config(cfg, elevate=True)
        if import_res is None:
            return 1
        try:
            tunnels = vpn_client.get_tunnel_list()
        except FortiComError as exc:
            print(f"COM check after import failed: {exc}")
            return 1
        if cfg.connection_name in tunnels:
            print(f"Imported FortiClient IPsec profile `{cfg.connection_name}`.")

    if cfg.connection_name in tunnels:
        print(f"Tunnel `{cfg.connection_name}` is ready in FortiClient.")
    else:
        if import_res is not None:
            _print_fcconfig_output(import_res)
        print(
            f"Tunnel `{cfg.connection_name}` not found in FortiClient (found: {tunnels}).\n"
            "Copy .env.example to .env, set VPN_GATEWAY and PRESHARED_KEY "
            "(or VPN_PROFILE_FILE), and run `just setup-import`."
        )
        return 1

    autostart = get_autostart_entries()
    if autostart:
        print("Detected FortiClient startup entries (GUI tray autostart):")
        for entry in autostart:
            print(f"  - {entry['Hive']} :: {entry['Name']} = {entry['Value']}")
        print(
            "Tip: Disable FortiClient Tray in Task Manager -> Startup apps if you want "
            "pure headless CLI control."
        )
    return 0


def _prompt_credentials(
    cfg: VpnConfig,
    *,
    prompt_otp: bool,
    input_fn: Callable[[str], str] = input,
    getpass_fn: Callable[[str], str] = getpass.getpass,
) -> tuple[str, str]:
    username = cfg.username or input_fn("VPN Username: ").strip()
    if not username:
        raise ValueError("VPN username cannot be empty.")

    password = cfg.password or getpass_fn("VPN Password: ")
    if not password:
        raise ValueError("VPN password cannot be empty.")

    if prompt_otp or cfg.prompt_otp:
        otp = getpass_fn("OTP Code (leave blank if none): ").strip()
        if otp:
            password = f"{password}{otp}"

    return username, password


def _print_status_summary(status: TunnelStatus, adapter: dict[str, Any] | None) -> None:
    print(f"Tunnel: {status.tunnel_name}")
    print(f"Connected: {status.connected} | Idle: {status.idle}")
    if status.active_tunnel:
        print(f"Active Tunnel: {status.active_tunnel}")
    if status.remaining_secs is not None:
        print(f"Remaining Key Life: {status.remaining_secs}s ({status.remaining_kbytes} KB)")
    if adapter:
        ipv4s = [f"{ip['IPAddress']}/{ip['PrefixLength']}" for ip in adapter.get("IPv4", [])]
        print(
            f"Adapter: {adapter['Name']} ({adapter['Status']}) "
            f"IPv4={', '.join(ipv4s) if ipv4s else 'none'}"
        )
        dns = adapter.get("DnsServers") or []
        if dns:
            print(f"DNS: {', '.join(dns)}")
        routes = adapter.get("Routes") or []
        if routes:
            print(f"VPN Routes ({len(routes)}):")
            for route in routes:
                print(
                    f"  - {route['DestinationPrefix']} via {route['NextHop']} "
                    f"(metric {route['RouteMetric']})"
                )


def _is_status_established(status: TunnelStatus) -> bool:
    """Return True if tunnel status reports connected with a valid Phase-2 key life."""
    if not status.connected:
        return False
    if (
        status.remaining_secs is not None
        and status.remaining_secs <= 0
        and (status.remaining_kbytes is None or status.remaining_kbytes <= 0)
    ):
        return False
    return True


def _is_adapter_connected(adapter: dict[str, Any] | None) -> bool:
    """Return True if the Fortinet virtual adapter is Up with a non-APIPA IPv4 (or absent)."""
    if adapter is None:
        return True
    if str(adapter.get("Status", "")).casefold() != "up":
        return False
    ipv4_entries = adapter.get("IPv4") or []
    if not ipv4_entries:
        return True
    return any(
        not str(item.get("IPAddress", "")).startswith("169.254.")
        for item in ipv4_entries
        if isinstance(item, dict) and item.get("IPAddress")
    )


def _decode_log_bytes(raw: bytes) -> str:
    """Decode FortiClient trace log bytes as UTF-8, falling back to OS encoding (e.g. CP949)."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        fallback = locale.getencoding() or "cp949"
        return raw.decode(fallback, errors="replace")


def cmd_up(
    cfg: VpnConfig,
    *,
    tunnel: str | None = None,
    prompt_otp: bool = False,
    no_prompt: bool = False,
    auto_setup: bool = True,
    save_password: bool | None = None,
    timeout: int | None = None,
    client: FortiVpnComClient | None = None,
    input_fn: Callable[[str], str] = input,
    getpass_fn: Callable[[str], str] = getpass.getpass,
    sleep_fn: Callable[[float], None] = time.sleep,
    adapter_settle_polls: int = 10,
    adapter_poll_interval: float = 0.5,
) -> int:
    """Connect to the configured FortiClient IPsec tunnel via COM without GUI."""
    effective_cfg = replace(
        cfg,
        connection_name=tunnel or cfg.connection_name,
        save_password=cfg.save_password if save_password is None else save_password,
        timeout=timeout if timeout is not None else cfg.timeout,
    )
    target = effective_cfg.connection_name
    vpn_client = client or FortiVpnComClient()

    try:
        tunnels = vpn_client.get_tunnel_list()
    except FortiComError as exc:
        print(f"Error: {exc}")
        return 1

    if target not in tunnels:
        import_res: subprocess.CompletedProcess[str] | None = None
        if auto_setup and effective_cfg.has_profile_source:
            import_res = _import_profile_from_config(effective_cfg, elevate=True)
            if import_res is None:
                return 1
            try:
                tunnels = vpn_client.get_tunnel_list()
            except FortiComError as exc:
                print(f"Error checking tunnels after import: {exc}")
                return 1
            if target in tunnels:
                print(f"Imported FortiClient IPsec profile `{target}`.")
        if target not in tunnels:
            if import_res is not None:
                _print_fcconfig_output(import_res)
            print(
                f"Tunnel `{target}` not found in FortiClient (available: {tunnels}).\n"
                "Copy .env.example to .env, set VPN_GATEWAY and PRESHARED_KEY "
                "(or VPN_PROFILE_FILE), and run `just up` again."
            )
            return 1

    if vpn_client.is_connected(target):
        existing_status = vpn_client.get_status(target)
        existing_adapter = get_vpn_adapter_status()
        if _is_status_established(existing_status) and _is_adapter_connected(existing_adapter):
            print(f"Tunnel `{target}` is already connected.")
            _print_status_summary(existing_status, existing_adapter)
            return 0

    reg_profile = read_registry_tunnel_profile(target)
    if (
        auto_setup
        and reg_profile is not None
        and reg_profile.has_hklm_saved_creds
        and not reg_profile.has_usable_hkcu_credentials
    ):
        if sync_hkcu_credentials_from_hklm(target):
            print(f"Synced encrypted FortiClient credentials for `{target}` from HKLM to HKCU.")
            reg_profile = read_registry_tunnel_profile(target)

    has_saved_password = reg_profile is not None and reg_profile.save_password == 1
    needs_prompt_upfront = (
        not no_prompt
        and not (has_saved_password and not prompt_otp and not effective_cfg.prompt_otp)
        and (
            bool(effective_cfg.username)
            or bool(effective_cfg.password)
            or prompt_otp
            or effective_cfg.prompt_otp
            or (reg_profile is not None and reg_profile.prompt_username == 1)
        )
    )

    cached_creds: tuple[str, str] | None = None
    if no_prompt:
        if effective_cfg.username and effective_cfg.password:
            cached_creds = (effective_cfg.username, effective_cfg.password)
    elif needs_prompt_upfront:
        try:
            cached_creds = _prompt_credentials(
                effective_cfg,
                prompt_otp=prompt_otp,
                input_fn=input_fn,
                getpass_fn=getpass_fn,
            )
        except ValueError as exc:
            print(f"Error: {exc}")
            return 1

    def credential_provider(_tunnel_name: str) -> tuple[str, str] | None:
        nonlocal cached_creds
        if cached_creds is not None:
            return cached_creds
        if no_prompt:
            return None
        cached_creds = _prompt_credentials(
            effective_cfg,
            prompt_otp=prompt_otp,
            input_fn=input_fn,
            getpass_fn=getpass_fn,
        )
        return cached_creds

    print(f"Connecting `{target}` via FortiClient COM...")
    try:
        connected = vpn_client.connect(
            target,
            credential_provider=credential_provider,
            save_password=effective_cfg.save_password,
            timeout=effective_cfg.timeout,
            on_event=lambda msg: print(f"  [COM] {msg}"),
        )
    except FortiComError as exc:
        print(f"VPN connection failed: {exc}")
        return 1

    if not connected:
        print(
            f"VPN connection failed or timed out ({effective_cfg.timeout}s). "
            "FortiClient 7.4 IKEv2 EAP COM connect requires saved credentials "
            "(set VPN_USERNAME & VPN_PASSWORD in .env and run `just setup-import`, "
            "or check 'Save Password' once in FortiClient GUI), then check `just logs`."
        )
        return 1

    status = vpn_client.get_status(target)
    adapter = get_vpn_adapter_status()
    for _ in range(max(adapter_settle_polls, 0)):
        if not _is_status_established(status) or _is_adapter_connected(adapter):
            break
        sleep_fn(adapter_poll_interval)
        status = vpn_client.get_status(target)
        adapter = get_vpn_adapter_status()

    if not _is_status_established(status) or not _is_adapter_connected(adapter):
        print(
            f"VPN tunnel `{target}` did not finish establishing "
            "(no active Phase-2 SA or virtual adapter stayed disconnected / APIPA). "
            "Check `just logs`, FortiClient alerts, or re-run `just setup-import`."
        )
        _print_status_summary(status, adapter)
        return 1

    print("VPN connected:")
    _print_status_summary(status, adapter)
    return 0


def cmd_down(
    cfg: VpnConfig,
    *,
    tunnel: str | None = None,
    timeout: int = 15,
    client: FortiVpnComClient | None = None,
) -> int:
    """Disconnect an active FortiClient IPsec tunnel via COM."""
    vpn_client = client or FortiVpnComClient()
    target = tunnel or cfg.connection_name
    try:
        active = vpn_client.get_active_tunnel()
        connected = vpn_client.is_connected(target)
        if not tunnel and active and not connected:
            target = active
            connected = vpn_client.is_connected(target)
        is_active = bool(active) and active.casefold() == target.casefold()
        idle = vpn_client.is_idle(target)
        if not connected and not is_active and not idle:
            print(f"Tunnel `{target}` is already disconnected.")
            return 0
        disconnected = vpn_client.disconnect(
            target,
            timeout=timeout,
            on_event=lambda msg: print(f"  [COM] {msg}"),
        )
        still_connected = vpn_client.is_connected(target) if disconnected else True
    except FortiComError as exc:
        print(f"Error: {exc}")
        return 1

    if disconnected and not still_connected:
        print(f"VPN `{target}` disconnected.")
        return 0
    print(f"Disconnect timed out for `{target}`; check `just status`.")
    return 1


def cmd_status(
    cfg: VpnConfig,
    *,
    tunnel: str | None = None,
    client: FortiVpnComClient | None = None,
) -> int:
    """Show COM tunnel status, Fortinet virtual adapter IPv4, routes, and DNS."""
    vpn_client = client or FortiVpnComClient()
    target = tunnel or cfg.connection_name
    try:
        status = vpn_client.get_status(target)
    except FortiComError as exc:
        print(f"COM status error: {exc}")
        return 1

    _print_status_summary(status, get_vpn_adapter_status())
    return 0


def cmd_logs(
    cfg: VpnConfig,
    *,
    lines: int = 80,
    follow: bool = False,
    file_filter: str | None = None,
) -> int:
    """Display recent FortiClient IPsec trace logs."""
    files = find_trace_log_files(cfg.forticlient_dir)
    if file_filter:
        needle = file_filter.casefold()
        files = [f for f in files if needle in f.name.casefold()]

    if not files:
        print(f"No IPsec trace logs found in {cfg.forticlient_dir / 'logs' / 'trace'}.")
        return 0

    target_file = files[0]
    print(f"=== {target_file} ===")
    content = _decode_log_bytes(target_file.read_bytes()).splitlines()
    for line in content[-max(lines, 1) :]:
        print(line)

    if not follow:
        return 0

    try:
        with target_file.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            while True:
                chunk = handle.readline()
                if chunk:
                    print(_decode_log_bytes(chunk), end="", flush=True)
                else:
                    time.sleep(0.4)
    except KeyboardInterrupt:
        return 0


def cmd_show_config(cfg: VpnConfig, *, xml: bool = False, env_file: Path | None = None) -> int:
    """Print redacted .env/registry config summary or FCConfig XML."""
    if xml:
        fc_ver = get_forticlient_version(cfg.forticlient_dir) or "7.4.0.0"
        print(
            render_forticlient_ipsec_xml(cfg, redact=True, forticlient_version=fc_ver),
            end="",
        )
        return 0

    profile = read_registry_tunnel_profile(cfg.connection_name)
    print(f"Connection Name: {cfg.connection_name}")
    print(f"Env File:        {env_file if (env_file and env_file.is_file()) else '<none>'}")
    print(f"FortiClient Dir: {cfg.forticlient_dir}")
    print(f".env Gateway:    {cfg.gateway or '<unset>'}")
    psk_state = "<REDACTED>" if (cfg.preshared_key or cfg.preshared_key_enc) else "<unset>"
    print(f".env PSK:        {psk_state}")
    if cfg.profile_file:
        print(f".env Profile:    {cfg.profile_file}")
    print(f".env Username:   {cfg.username or '<prompt>'}")
    print(f".env Password:   {'<REDACTED>' if cfg.password else '<prompt>'}")
    print(f"Timeout:         {cfg.timeout}s | Prompt OTP: {cfg.prompt_otp}")
    if profile:
        print("--- Registry Profile (HKLM) ---")
        print(f"RemoteGW:        {profile.remote_gw or '<unset>'}")
        print(
            f"IKE Version:     {profile.ike_version} | AuthMethod: {profile.auth_method} | "
            f"XAuth: {profile.xauth} | Modecfg: {profile.modecfg}"
        )
        print(
            f"UDP Port:        {profile.udp_port} | DPD: {profile.dpd} | "
            f"PromptUsername: {profile.prompt_username} | SavePass: {profile.save_password}"
        )
        print(
            "Creds HKLM/HKCU: "
            f"{'set' if profile.has_hklm_saved_creds else 'unset'} / "
            f"{'set' if profile.has_hkcu_saved_creds else 'unset'}"
        )
        print(
            f"KeyLife P1/P2:   {profile.key_life_p1}s / {profile.key_life_p2}s | "
            f"AuthKey: {'<REDACTED>' if profile.has_auth_key else '<unset>'}"
        )
        if profile.p1_proposals:
            print(f"P1 Proposals:    {list(profile.p1_proposals)}")
        if profile.p2_proposals:
            print(f"P2 Proposals:    {list(profile.p2_proposals)}")
    else:
        print("--- Registry Profile (HKLM) ---")
        print(f"Not found for `{cfg.connection_name}`.")
    return 0
