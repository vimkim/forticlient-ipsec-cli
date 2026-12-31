<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/readme/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/readme/hero-light.svg">
    <img src="./assets/readme/hero-light.svg" width="100%" alt="forticlient-ipsec-cli: control FortiClient IKEv2 IPsec VPN from your Windows terminal via the official COM API">
  </picture>
</p>

<p align="center"><strong>English</strong> · <a href="./README.ko.md">한국어</a></p>

`forticlient-ipsec-cli` is a Windows CLI wrapper that connects, disconnects, and inspects FortiClient IKEv2 IPsec VPN tunnels through the official `FortiClient.VPN` COM Automation API (`fccomintdll.dll`) without opening the FortiClient Electron GUI (`FortiClient.exe`).

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/readme/how-it-works-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./assets/readme/how-it-works-light.svg">
    <img src="./assets/readme/how-it-works-light.svg" width="100%" alt="Workflow diagram showing CLI entry, .env loading, optional one-time FCConfig.exe profile import, FortiClient.VPN COM control, FA_Scheduler, and active IPsec tunnel">
  </picture>
</p>

Windows' built-in IKEv2 client (`IKEEXT`) supports server certificate + EAP, not the preshared key (PSK) + EAP authentication commonly required by FortiGate gateways. `fcvpn` loads `.env` settings, talks directly to the `FA_Scheduler` background service through `FortiClient.VPN` COM events, and bypasses `FortiClient.exe` and `FortiTray.exe`. If a tunnel profile is missing, the CLI runs `FCConfig.exe` once with UAC elevation to import it and copies encrypted credentials from HKLM to HKCU when needed; later runs need neither UAC nor the GUI.

## Quickstart

Requires Windows with **FortiClient VPN** installed (for `FA_Scheduler` and COM registration), plus `uv` and `just`.

```powershell
winget install astral-sh.uv Casey.Just
git clone https://github.com/vimkim/forticlient-ipsec-cli.git
cd forticlient-ipsec-cli
just tui
just sync
just up
```

`just tui` opens a fullscreen Textual configuration form to edit all `.env` fields at once (toggle local vs. global target, switch onboarding mode, show/hide secrets with `Ctrl+R`, validate, save, and optionally import into FortiClient). You can also use the sequential `just init` wizard (`fcvpn init`), pass non-interactive CLI flags (`fcvpn init --gateway ... --psk ...`), or copy `.env.example` to `.env`. For **FortiClient 7.4 IKEv2 EAP** headless connects, set `VPN_USERNAME` and `VPN_PASSWORD` so `FCConfig.exe` stores encrypted credentials (`SavePass=1`) on import, or connect once in the FortiClient GUI with **Save Password** checked. Run `just --choose` to browse all recipes interactively.

To install `fcvpn` globally from any directory:

```powershell
just install
New-Item -ItemType Directory -Force "$env:APPDATA\forticlient-ipsec-cli" | Out-Null
Copy-Item .env "$env:APPDATA\forticlient-ipsec-cli\.env"
```

Open a new terminal after `just install` so the updated User `PATH` (`%USERPROFILE%\.local\bin`) takes effect. You can also install without cloning: `uv tool install git+https://github.com/vimkim/forticlient-ipsec-cli.git`. Use `just install-editable` during development and `just uninstall` to remove the global tool. Optionally disable **FortiClient Tray** under `Task Manager -> Startup apps`.

## Daily commands

All commands work through the global CLI (`fcvpn` or `forticlient-ipsec`) and through `just` (`just --choose` for interactive selection).

| Command (`just`) | Global CLI | Description |
| --- | --- | --- |
| `just tui` / `just tui-global` | `fcvpn tui` / `fcvpn tui --global` | Open fullscreen Textual TUI form to edit local or global `.env` |
| `just init` / `just init-global` | `fcvpn init` / `fcvpn init --global` | Create or update `.env` via wizard, `--tui`, or flags (`--gateway`, `--psk`, `--non-interactive`, `--import-profile`) |
| `just up` | `fcvpn up` | Connect to the IPsec tunnel without the GUI (auto-imports profile if missing) |
| `just up-otp` | `fcvpn up --otp` | Prompt for an OTP suffix appended to the password before connecting |
| `just up-saved` | `fcvpn up --no-prompt` | Connect non-interactively using `.env` or saved FortiClient credentials |
| `just down` | `fcvpn down` | Disconnect the active IPsec tunnel |
| `just status` | `fcvpn status` | Show COM state (`IsConnected`, `GetRemainingKeyLife`), virtual adapter IPv4, routes, and DNS |
| `just list` | `fcvpn list` | List configured FortiClient IPsec tunnels |
| `just doctor` | `fcvpn doctor` | Check FortiClient install, `FA_Scheduler`, COM API, virtual adapter, DNS, and `.env` |
| `just logs` / `just logs-follow` | `fcvpn logs` / `fcvpn logs -f` | View or follow recent `FortiClient\logs\trace\` IPsec/IKE logs |
| `just setup` / `just setup-import` | `fcvpn setup` / `fcvpn setup --import-profile` | Check readiness and auto-import or force re-import the XML profile |
| `just show-config` / `just show-config-xml` | `fcvpn show-config` / `fcvpn show-config --xml` | Print redacted config summary or `FCConfig` XML preview |

## Configuration

`.env` files are searched in this order:

1. Explicit `--env-file <path>`
2. `./.env` in the current working directory
3. `%APPDATA%\forticlient-ipsec-cli\.env`
4. `~/.config/forticlient-ipsec-cli/.env`

### Essential variables

| Variable | Default | Description |
| --- | --- | --- |
| `VPN_CONNECTION_NAME` | `vpn_ipsec` | Target FortiClient IPsec tunnel profile name |
| `VPN_GATEWAY` | *(required for XML import)* | VPN gateway hostname or IP |
| `PRESHARED_KEY` | *(required for XML import)* | IKEv2 preshared key (`VPN_PSK` alias supported) |
| `VPN_USERNAME` / `VPN_PASSWORD` | *(prompted)* | Credentials (`VPN_USER` / `VPN_PASS` aliases supported; recommended for FortiClient 7.4 headless connect) |

<details>
<summary>All advanced IKE/ESP and connection options</summary>

| Variable | Default | Description |
| --- | --- | --- |
| `FORTICLIENT_PSK_ENC` | *(empty)* | Pre-encrypted `Enc ...` PSK from an exported FortiClient XML |
| `VPN_PROFILE_FILE` | *(empty)* | Path to an exported FortiClient `.xml` / `.conf` profile |
| `VPN_PROFILE_PASSWORD` | *(empty)* | Password for encrypted profile import/export |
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
<summary>Alternative profile import/export (for builds rejecting plaintext PSK)</summary>

If your FortiClient build rejects a plaintext `PRESHARED_KEY` during XML import, export a working profile once and transfer it over a secure channel:

```powershell
# Export existing FortiClient VPN profile (contains secrets; share only via secure channels)
just setup --export-profile .\vpn_ipsec.xml
```

Then set either `VPN_PROFILE_FILE=C:\path\to\vpn_ipsec.xml` (with optional `VPN_PROFILE_PASSWORD=...`) or `FORTICLIENT_PSK_ENC=Enc ...` from the exported `<preshared_key>` element, and run `just up` or `just setup-import`.

</details>

## Troubleshooting and WSL2

- **FortiClient 7.4 IKEv2 EAP exits immediately with `OnDisconnect` (`Failed Unknown`):** Headless COM `Connect()` requires saved credentials (`SavePass=1`) in the profile because `OnXAuthRequest` does not fire when credentials are unsaved. Add `VPN_USERNAME` and `VPN_PASSWORD` to `.env` and run `just setup-import`, or connect once in the FortiClient GUI with **Save Password** checked.
- **`FortiTray.exe` popup instead of COM `OnXAuthRequest`:** Depending on profile or gateway settings, `FortiTray.exe` may intercept the EAP prompt. Run `just logs` to inspect `ipsec.exe_FortiAuth.log` and `FortiIKE_1.log`.
- **Calling from WSL2:** Windows COM automation binds only in native Windows Python. Invoke it through PowerShell:
  ```bash
  powershell.exe -Command "cd C:\path\to\forticlient-ipsec-cli; just status"
  ```

## Security

- Never commit `.env` or exported XML profiles (`.env` is gitignored, and `just show-config` / `just show-config-xml` redact secrets).
- Before sharing `just doctor`, `just status`, or `just logs` output in public issues or PRs, redact real gateway hostnames/IPs, internal routes, DNS servers, and usernames.

## Development and license

```powershell
just check   # runs ruff check, ruff format --check, and pytest
```

Licensed under the [MIT License](LICENSE).
