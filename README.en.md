<p align="right">
  <a href="README.md">한국어</a> · <strong>English</strong>
</p>

<p align="center">
  <img src="./assets/readme/hero-en.svg" width="100%" alt="forticlient-ipsec-cli — Control FortiClient IKEv2 IPsec VPN from your Windows terminal via official COM API">
</p>

<p align="center">
  A native Windows CLI wrapper that controls FortiClient IKEv2 IPsec VPN through the official <strong>IPsec COM Automation API (<code>FortiClient.VPN</code>)</strong> without launching the FortiClient Electron GUI (<code>FortiClient.exe</code>).<br>
  <a href="#quick-start-first-time-setup">Quick Start</a> · <a href="#daily-commands">Commands</a> · <a href="#configuration-env">Configuration</a> · <a href="#troubleshooting--wsl2">Troubleshooting</a>
</p>

---

## Why This Exists

<p align="center">
  <img src="./assets/readme/how-it-works-en.svg" width="100%" alt="How It Works — Direct headless COM control path bypassing FortiClient.exe and FortiTray.exe through FortiClient.VPN COM API and FA_Scheduler">
</p>

- **Windows built-in IKEv2 limitation**: The native Windows IKEv2 client (`IKEEXT`) only supports server certificate + EAP and does not support **Preshared Key (PSK) + EAP** commonly required by FortiGate gateways.
- **Headless control without daily UAC or GUI**: FortiClient's official COM interface (`FortiClient.VPN` / `fccomintdll.dll`) talks directly to the `FA_Scheduler` background service. Once a profile is registered once, you can connect, disconnect, and inspect tunnel state from a standard non-elevated terminal.

## Quick Start (First-Time Setup)

> **Prerequisites**: Windows with **FortiClient VPN** installed (for the `FA_Scheduler` service and COM registration), plus `uv` and `just`.

1. **Install `uv` and `just`**
   ```powershell
   winget install astral-sh.uv Casey.Just
   ```

2. **Clone the repository and configure `.env`**
   ```powershell
   git clone https://github.com/vimkim/forticlient-ipsec-cli.git
   cd forticlient-ipsec-cli
   just init
   ```
   The interactive wizard (`just init` / `fcvpn init`) prompts for `VPN_CONNECTION_NAME`, `VPN_GATEWAY`, `PRESHARED_KEY`, credentials, and optional settings to write `.env` (or copy `.env.example` to `.env` manually). For **FortiClient 7.4 IKEv2 EAP** headless `just up`, also set `VPN_USERNAME` and `VPN_PASSWORD` so `FCConfig.exe` stores encrypted saved credentials (`SavePass=1`) on import (or check **Save Password** once in the FortiClient GUI).

3. **Sync dependencies and connect**
   ```powershell
   just sync
   just up
   ```
   - If the profile is not registered yet, `just up` generates a FortiClient XML profile from `.env`, triggers **one UAC elevation prompt** for `FCConfig.exe`, and connects immediately.
   - **From the second run onward, no UAC prompt or GUI is needed**—just use `just up`, `just down`, and `just status`.

4. **(Optional) Install as a global CLI (`fcvpn`)**
   To run `fcvpn up`, `fcvpn down`, and `fcvpn status` from any directory:
   ```powershell
   just install
   New-Item -ItemType Directory -Force "$env:APPDATA\forticlient-ipsec-cli" | Out-Null
   Copy-Item .env "$env:APPDATA\forticlient-ipsec-cli\.env"
   ```
   - `just install` runs `uv tool install --force --reinstall .` and `uv tool update-shell` to install `fcvpn.exe` and `forticlient-ipsec.exe` into `%USERPROFILE%\.local\bin` and add it to your Windows User `PATH`. **Open a new terminal** to pick up the updated `PATH`.
   - Use `just install-editable` while developing to reflect local code changes immediately, and `just uninstall` to remove the global installation.
   - Remote install without cloning is also supported: `uv tool install git+https://github.com/vimkim/forticlient-ipsec-cli.git`

5. **(Optional) Disable FortiClient Tray autostart**
   - Disable **FortiClient Tray** in `Task Manager → Startup apps` for a pure CLI workflow using only `FA_Scheduler` + `fcvpn`/`just`.

## Daily Commands

All commands work via the global CLI (`fcvpn` or `forticlient-ipsec`) and via `just` (including interactive selection with `just --choose`):

| Command (`just`) | Global CLI | Description |
| --- | --- | --- |
| `just init` | `fcvpn init` | Interactively create or update `.env` (`--global`, `--local`, `--advanced`, `--import-profile`) |
| `just up` | `fcvpn up` | Connect headlessly to the IPsec tunnel (auto-imports profile if missing) |
| `just up-otp` | `fcvpn up --otp` | Prompt for an OTP suffix appended to the password before connecting |
| `just up-saved` | `fcvpn up --no-prompt` | Connect non-interactively using `.env` or saved FortiClient credentials |
| `just down` | `fcvpn down` | Disconnect the active IPsec tunnel |
| `just status` | `fcvpn status` | Show COM status (`IsConnected`, `GetRemainingKeyLife`), virtual adapter IPv4, routes, and DNS |
| `just list` | `fcvpn list` | List configured FortiClient IPsec tunnels |
| `just doctor` | `fcvpn doctor` | Verify FortiClient install, `FA_Scheduler` service, COM API, virtual adapter, DNS, and `.env` |
| `just logs` / `just logs-follow` | `fcvpn logs` / `fcvpn logs -f` | View or tail recent `FortiClient\logs\trace\` IPsec/IKE logs |
| `just setup` / `just setup-import` | `fcvpn setup` / `fcvpn setup --import-profile` | Check readiness and auto-import or force re-import the XML profile |
| `just show-config` / `just show-config-xml` | `fcvpn show-config` / `fcvpn show-config --xml` | Print redacted configuration summary or `FCConfig` XML preview |

## Configuration (`.env`)

`.env` files are searched in the following order:
1. Explicit `--env-file <path>`
2. `./.env` in the current working directory
3. `%APPDATA%\forticlient-ipsec-cli\.env`
4. `~/.config/forticlient-ipsec-cli/.env`

### Essential Variables

| Variable | Default | Description |
| --- | --- | --- |
| `VPN_CONNECTION_NAME` | `vpn_ipsec` | Target FortiClient IPsec tunnel profile name |
| `VPN_GATEWAY` | _(required for XML import)_ | VPN gateway hostname or IP |
| `PRESHARED_KEY` | _(required for XML import)_ | IKEv2 preshared key (`VPN_PSK` alias supported) |
| `VPN_USERNAME` / `VPN_PASSWORD` | _(prompted)_ | Credentials (`VPN_USER` / `VPN_PASS` aliases supported; recommended for FortiClient 7.4 headless connect) |

<details>
<summary>Show all advanced IKE/ESP & connection options</summary>

| Variable | Default | Description |
| --- | --- | --- |
| `FORTICLIENT_PSK_ENC` | _(empty)_ | Pre-encrypted `Enc ...` PSK from an exported FortiClient XML |
| `VPN_PROFILE_FILE` | _(empty)_ | Path to an exported FortiClient `.xml` / `.conf` profile |
| `VPN_PROFILE_PASSWORD` | _(empty)_ | Password for encrypted profile import/export |
| `VPN_IKE_PROPOSALS` | `aes256-sha256-modp2048` | Phase 1 IKE proposals |
| `VPN_ESP_PROPOSALS` | `aes256-sha256-modp2048` | Phase 2 IPsec/ESP proposals |
| `VPN_IKE_REKEY_TIME` | `86400` | Phase 1 key life in seconds |
| `VPN_ESP_REKEY_TIME` | `43200` | Phase 2 key life in seconds |
| `VPN_DH_GROUP` | `14` | Diffie-Hellman group number |
| `VPN_DPD` | `true` | Enable Dead Peer Detection |
| `VPN_TIMEOUT` | `30` | Connection timeout in seconds |
| `VPN_PROMPT_OTP` | `false` | Always prompt for an OTP suffix appended to the password |
| `VPN_SAVE_PASSWORD` | `false` | Pass `save_password` flag to `SendXAuthResponse` |
| `FORTICLIENT_DIR` | `C:\Program Files\Fortinet\FortiClient` | FortiClient installation directory |

</details>

<details>
<summary>Alternative Profile Import / Export (for builds rejecting plaintext PSK)</summary>

If your FortiClient build does not accept a plaintext `PRESHARED_KEY` during XML import, export a working profile once and share it over a secure channel:

```powershell
# Export existing FortiClient VPN profile (contains secrets; share only via secure channels)
just setup --export-profile .\vpn_ipsec.xml
```

Then set one of the following in `.env` and run `just up` or `just setup-import`:
- `VPN_PROFILE_FILE=C:\path\to\vpn_ipsec.xml` (and optional `VPN_PROFILE_PASSWORD=...`), or
- `FORTICLIENT_PSK_ENC=Enc ...` copied from the exported XML `<preshared_key>` element.

</details>

## Troubleshooting & WSL2

- **FortiClient 7.4 IKEv2 EAP fails immediately with `OnDisconnect` (`Failed Unknown`)**: Headless COM `Connect()` requires saved credentials (`SavePass=1`) in the profile (`OnXAuthRequest` does not fire when credentials are unsaved). Add `VPN_USERNAME` + `VPN_PASSWORD` to `.env` and run `just setup-import`, or connect once in the FortiClient GUI with **Save Password** checked.
- **`OnXAuthRequest` vs `FortiTray.exe` popup**: Depending on profile or gateway settings, `FortiTray.exe` may intercept the IKEv2 EAP prompt instead of triggering the `OnXAuthRequest` COM callback. Run `just logs` to inspect `ipsec.exe_FortiAuth.log` and `FortiIKE_1.log`.
- **Invoking from WSL2**: Windows COM automation only binds from native Windows Python. Call it via PowerShell from WSL2:
  ```bash
  powershell.exe -Command "cd C:\path\to\forticlient-ipsec-cli; just status"
  ```

## Security & License

- **Never commit `.env` or exported XML profiles** (`.env` is gitignored, and `just show-config` / `just show-config-xml` redact secrets).
- Before posting `just doctor`, `just status`, or `just logs` output to public issues or PRs, **redact real gateway hostnames/IPs, internal routes, DNS servers, and usernames**.

This project is licensed under the [MIT License](LICENSE).
