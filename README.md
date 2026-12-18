English | [한국어](README.ko.md)

# forticlient-ipsec-cli

A headless Windows CLI wrapper for FortiClient IKEv2 IPsec VPN built with Python (`uv` + `just`). Instead of opening the FortiClient Electron GUI (`FortiClient.exe` / `FortiGui.exe`), it controls FortiClient's official **IPsec COM Automation API (`FortiClient.VPN` / `fccomintdll.dll`)** directly from your terminal.

## Why This Exists

- **Windows built-in IKEv2 limitation**: The native Windows IKEv2 client (`IKEEXT`) only supports server certificate + EAP and does not support **Preshared Key (PSK) + EAP** authentication commonly required by FortiGate IPsec VPN gateways.
- **Headless COM control**: FortiClient provides an official IPsec COM automation interface (`FortiClient.VPN` / `FCCOMInt.XVPN`). Once a tunnel profile is registered, you can connect, disconnect, and inspect tunnel state from a standard non-elevated terminal without launching the GUI.

## Quick Start (First-Time Setup)

Even on a fresh Windows PC with no FortiClient tunnel configured yet, you do not need to open the FortiClient GUI.

1. **Install prerequisites**
   - Install **FortiClient VPN** (required for the `FA_Scheduler` Windows service and `fccomintdll.dll` COM registration).
   - Install `uv` and `just`:
     ```powershell
     winget install astral-sh.uv Casey.Just
     ```

2. **Clone the repository and configure `.env`**
   ```powershell
   git clone https://github.com/vimkim/forticlient-ipsec-cli.git
   cd forticlient-ipsec-cli
   Copy-Item .env.example .env
   ```
   Fill in `VPN_CONNECTION_NAME`, `VPN_GATEWAY`, and `PRESHARED_KEY` in `.env` with your VPN gateway details. For **FortiClient 7.4 IKEv2 EAP** headless `just up`, also set `VPN_USERNAME` and `VPN_PASSWORD` so `FCConfig.exe` stores encrypted saved credentials (`SavePass=1`) during profile import (or check **Save Password** once in FortiClient GUI).

3. **Sync dependencies and connect**
   ```powershell
   just sync
   just up
   ```
   - If the target profile does not exist in FortiClient yet, `just up` automatically generates a FortiClient XML profile from `.env` and triggers **one UAC elevation prompt** to register it via `FCConfig.exe`.
   - **From the second run onward, no UAC prompt or GUI is needed**—just use `just up`, `just down`, and `just status`.

4. **(Optional) Disable FortiClient Tray autostart**
   - Disable **FortiClient Tray** in `Task Manager → Startup apps` if you want a pure CLI workflow using only `FA_Scheduler` + `just`.

## Alternative Profile Import / Export

If your FortiClient build does not accept a plaintext `PRESHARED_KEY` during XML import, an administrator or existing setup can export a working profile once and distribute it securely:

```powershell
# Export existing FortiClient VPN profile (contains secrets; share only via secure channels)
just setup --export-profile .\vpn_ipsec.xml
```

Other users can then configure `.env` with either:
- `VPN_PROFILE_FILE=C:\path\to\vpn_ipsec.xml` (and optional `VPN_PROFILE_PASSWORD=...`), or
- `FORTICLIENT_PSK_ENC=Enc ...` copied from the exported XML `<preshared_key>` element.

Then run `just up` or `just setup-import` to register the profile automatically.

## Daily Commands

All recipes support interactive selection via `just --choose`:

- `just sync` — Sync Python dependencies with `uv sync`
- `just setup` / `just setup-import` — Check service/profile readiness and auto-import or force re-import the XML profile
- `just doctor` — Check FortiClient installation, `FA_Scheduler` service, COM API, virtual adapter, DNS resolution, and `.env`
- `just list` — List configured FortiClient IPsec tunnels
- `just up` / `just up-otp` / `just up-saved` — Connect headlessly (with optional OTP prompt or non-interactive credentials)
- `just down` — Disconnect the active IPsec tunnel
- `just status` — Show COM status (`IsConnected`, `GetRemainingKeyLife`), `Fortinet Virtual Ethernet Adapter` IPv4, routes, and DNS
- `just logs` / `just logs-follow` — View or tail recent `FortiClient\logs\trace\` IPsec/IKE logs
- `just show-config` / `just show-config-xml` — Print redacted configuration summary or `FCConfig` XML preview
- `just check` / `just lint` / `just test` / `just fmt` — Run Ruff lint/format checks and pytest unit tests

## Configuration Reference (`.env`)

| Variable | Default | Description |
| --- | --- | --- |
| `VPN_CONNECTION_NAME` | `vpn_ipsec` | Target FortiClient IPsec tunnel profile name |
| `VPN_GATEWAY` | _(required for XML import)_ | VPN gateway hostname or IP |
| `PRESHARED_KEY` | _(required for XML import)_ | IKEv2 preshared key (`VPN_PSK` alias supported) |
| `VPN_USERNAME` / `VPN_PASSWORD` | _(prompted)_ | Optional credentials (`VPN_USER` / `VPN_PASS` aliases supported) |
| `FORTICLIENT_PSK_ENC` | _(empty)_ | Pre-encrypted `Enc ...` PSK from an exported FortiClient XML |
| `VPN_PROFILE_FILE` | _(empty)_ | Path to an exported FortiClient `.xml`/`.conf` profile |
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

## Troubleshooting

- **FortiClient 7.4 IKEv2 EAP fails immediately with `OnDisconnect` (`Failed Unknown`)**: On FortiClient 7.4 IKEv2 EAP, headless COM `Connect()` requires saved credentials (`SavePass=1`) in the FortiClient profile (`OnXAuthRequest` is not fired when credentials are unsaved). Either add `VPN_USERNAME` + `VPN_PASSWORD` to `.env` and run `just setup-import`, or connect once in FortiClient GUI with **Save Password** checked (afterward, `just up` / `just down` work without GUI or prompts).
- **`OnXAuthRequest` vs `FortiTray.exe` popup**: Depending on your FortiClient profile or gateway settings, `FortiTray.exe` may intercept the IKEv2 EAP credential prompt instead of triggering the `OnXAuthRequest` COM callback. Run `just logs` to inspect `ipsec.exe_FortiAuth.log` and `FortiIKE_1.log`.
- **Invoking from WSL2**: Windows COM automation can only bind from native Windows Python. From a WSL2 shell, call it via PowerShell:
  ```bash
  powershell.exe -Command "cd C:\path\to\forticlient-ipsec-cli; just status"
  ```

## Security & Privacy Note

- **Never commit `.env` or exported XML profiles** (`.env` is gitignored, and `just show-config` / `just show-config-xml` redact secrets).
- Before pasting output from `just doctor`, `just status`, or `just logs` into public GitHub issues or PRs, **redact real gateway hostnames/IPs, internal routes, DNS servers, and usernames**.

## License

This project is licensed under the [MIT License](LICENSE).
