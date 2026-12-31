set windows-shell := ["pwsh.exe", "-NoLogo", "-NoProfile", "-Command"]

# Print available recipes
[private]
default:
    @just --list

# Sync Python dependencies with uv
sync:
    uv sync

# Install CLI globally (`fcvpn`, `forticlient-ipsec`) via uv and add to Windows PATH
install:
    uv tool install --force --reinstall .
    uv tool update-shell

# Install CLI globally in editable mode (reflects local code changes immediately)
install-editable:
    uv tool install --force --editable .
    uv tool update-shell

# Uninstall globally installed CLI
uninstall:
    uv tool uninstall forticlient-ipsec-cli

# Open fullscreen TUI form to create or update .env configuration
tui *args:
    uv run forticlient-ipsec tui {{args}}

# Open fullscreen TUI form for user-level global .env (%APPDATA%)
tui-global *args:
    uv run forticlient-ipsec tui --global {{args}}

# Interactively create or update .env configuration (or pass flags like --gateway)
init *args:
    uv run forticlient-ipsec init {{args}}

# Interactively create or update user-level global .env (%APPDATA%)
init-global *args:
    uv run forticlient-ipsec init --global {{args}}

# Check FortiClient profile/service readiness (auto-imports from .env if missing)
setup *args:
    uv run forticlient-ipsec setup {{args}}

# Force import/update FortiClient IPsec profile from .env (triggers UAC once)
setup-import *args:
    uv run forticlient-ipsec setup --import-profile {{args}}

# Check FortiClient, COM API, virtual adapter, DNS, and .env readiness
doctor:
    uv run forticlient-ipsec doctor

# List configured FortiClient IPsec tunnels
list:
    uv run forticlient-ipsec list

# Connect to IPsec VPN without GUI (optional args: --tunnel, --otp, --no-prompt, --timeout)
up *args:
    uv run forticlient-ipsec up {{args}}

# Connect to IPsec VPN with an OTP prompt
up-otp *args:
    uv run forticlient-ipsec up --otp {{args}}

# Connect to IPsec VPN non-interactively using .env or saved FortiClient credentials
up-saved *args:
    uv run forticlient-ipsec up --no-prompt {{args}}

# Disconnect active IPsec VPN tunnel
down *args:
    uv run forticlient-ipsec down {{args}}

# Show COM tunnel status, virtual adapter IP, VPN routes, and DNS
status *args:
    uv run forticlient-ipsec status {{args}}

# Show FortiClient IPsec trace logs (optional args: -n 80, -f)
logs *args:
    uv run forticlient-ipsec logs {{args}}

# Follow FortiClient IPsec trace logs in real time
logs-follow *args:
    uv run forticlient-ipsec logs -f {{args}}

# Show redacted .env and FortiClient registry profile summary
show-config *args:
    uv run forticlient-ipsec show-config {{args}}

# Preview redacted FCConfig VPN import XML
show-config-xml *args:
    uv run forticlient-ipsec show-config --xml {{args}}

# Run unit tests
test *args:
    uv run pytest {{args}}

# Run ruff linter and format check
lint:
    uv run ruff check .
    uv run ruff format --check .

# Format and auto-fix code with ruff
fmt:
    uv run ruff format .
    uv run ruff check --fix .

# Run lint and unit tests
check:
    just lint
    just test
