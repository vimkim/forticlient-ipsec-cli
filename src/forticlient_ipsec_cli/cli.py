"""CLI entrypoint for forticlient-ipsec-cli."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from forticlient_ipsec_cli.config import (
    ConfigError,
    load_config,
    resolve_env_file,
    resolve_init_env_path,
)
from forticlient_ipsec_cli.system import (
    cmd_doctor,
    cmd_down,
    cmd_list,
    cmd_logs,
    cmd_setup,
    cmd_show_config,
    cmd_status,
    cmd_up,
)
from forticlient_ipsec_cli.wizard import apply_cli_config, run_init_wizard


def build_parser(prog: str | None = None) -> argparse.ArgumentParser:
    """Build argument parser for forticlient-ipsec-cli."""
    if prog is None:
        invoked = Path(sys.argv[0]).stem.lower() if sys.argv else ""
        prog = invoked if invoked in {"fcvpn", "forticlient-ipsec"} else "fcvpn"
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Manage FortiClient IKEv2 IPsec VPN connections headlessly via COM API.",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help=(
            "Path to .env file "
            "(default: ./.env, fallback: %%APPDATA%%/forticlient-ipsec-cli/.env "
            "or ~/.config/forticlient-ipsec-cli/.env)"
        ),
    )

    sub = parser.add_subparsers(dest="command", required=True)

    tui_parser = sub.add_parser(
        "tui",
        help="Open fullscreen TUI form to create or update .env configuration",
    )
    tui_target = tui_parser.add_mutually_exclusive_group()
    tui_target.add_argument(
        "--global",
        dest="use_global",
        action="store_true",
        help="Edit user-level %%APPDATA%%/forticlient-ipsec-cli/.env",
    )
    tui_target.add_argument(
        "--local",
        dest="use_local",
        action="store_true",
        help="Edit ./.env in the current directory",
    )
    tui_parser.add_argument(
        "--import-profile",
        action="store_true",
        help="Pre-check importing profile into FortiClient after saving",
    )

    init_parser = sub.add_parser(
        "init", help="Create or update .env VPN configuration (wizard, TUI, or CLI flags)"
    )
    init_target = init_parser.add_mutually_exclusive_group()
    init_target.add_argument(
        "--global",
        dest="use_global",
        action="store_true",
        help="Write to user-level %%APPDATA%%/forticlient-ipsec-cli/.env",
    )
    init_target.add_argument(
        "--local",
        dest="use_local",
        action="store_true",
        help="Write to ./.env in the current directory",
    )
    init_parser.add_argument(
        "--tui",
        action="store_true",
        help="Launch fullscreen Textual TUI instead of sequential prompts",
    )
    init_parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Update .env non-interactively and fail if required fields are missing",
    )
    init_parser.add_argument(
        "--advanced",
        action="store_true",
        help="Also prompt for advanced IKE/ESP and connection options",
    )
    init_parser.add_argument(
        "--import-profile",
        action="store_true",
        help="Import profile into FortiClient via FCConfig.exe immediately after saving",
    )
    init_parser.add_argument(
        "--connection-name",
        "--tunnel",
        dest="connection_name",
        default=None,
        help="Set VPN_CONNECTION_NAME",
    )
    init_parser.add_argument("--gateway", default=None, help="Set VPN_GATEWAY")
    init_parser.add_argument("--psk", default=None, help="Set PRESHARED_KEY")
    init_parser.add_argument("--psk-enc", default=None, help="Set FORTICLIENT_PSK_ENC")
    init_parser.add_argument("--profile-file", default=None, help="Set VPN_PROFILE_FILE")
    init_parser.add_argument("--profile-password", default=None, help="Set VPN_PROFILE_PASSWORD")
    init_parser.add_argument("--username", default=None, help="Set VPN_USERNAME")
    init_parser.add_argument("--password", default=None, help="Set VPN_PASSWORD")
    init_parser.add_argument(
        "--prompt-otp",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable VPN_PROMPT_OTP",
    )
    init_parser.add_argument("--ike-proposals", default=None, help="Set VPN_IKE_PROPOSALS")
    init_parser.add_argument("--esp-proposals", default=None, help="Set VPN_ESP_PROPOSALS")
    init_parser.add_argument("--dh-group", type=int, default=None, help="Set VPN_DH_GROUP")
    init_parser.add_argument(
        "--ike-rekey-time", type=int, default=None, help="Set VPN_IKE_REKEY_TIME"
    )
    init_parser.add_argument(
        "--esp-rekey-time", type=int, default=None, help="Set VPN_ESP_REKEY_TIME"
    )
    init_parser.add_argument(
        "--dpd",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable VPN_DPD",
    )
    init_parser.add_argument("--timeout", type=int, default=None, help="Set VPN_TIMEOUT")
    init_parser.add_argument(
        "--save-password",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable or disable VPN_SAVE_PASSWORD",
    )
    init_parser.add_argument("--forticlient-dir", default=None, help="Set FORTICLIENT_DIR")
    init_parser.add_argument(
        "--clear",
        action="append",
        default=[],
        metavar="KEY",
        help="Clear an optional setting (repeatable)",
    )

    sub.add_parser("doctor", help="Check FortiClient, COM API, adapter, DNS, and .env readiness")
    sub.add_parser("list", help="List configured FortiClient IPsec tunnels")

    setup_parser = sub.add_parser("setup", help="Check FortiClient setup or import/export profile")
    setup_parser.add_argument(
        "--import-profile",
        action="store_true",
        help="Import IPsec profile into FortiClient via FCConfig.exe (auto-elevates via UAC)",
    )
    setup_parser.add_argument(
        "--export-profile",
        type=Path,
        help="Export current FortiClient VPN profile to a file (for admin sharing)",
    )

    up_parser = sub.add_parser("up", help="Connect to IPsec VPN without GUI")
    up_parser.add_argument("--tunnel", help="Override FortiClient tunnel name")
    up_parser.add_argument("--otp", action="store_true", help="Prompt for an OTP code suffix")
    up_parser.add_argument(
        "--no-prompt",
        action="store_true",
        help="Do not prompt interactively; rely on .env or saved FortiClient credentials",
    )
    up_parser.add_argument(
        "--no-auto-setup",
        action="store_true",
        help="Do not auto-import missing tunnel profile from .env before connecting",
    )
    up_parser.add_argument(
        "--save-password",
        action="store_true",
        default=None,
        help="Ask FortiClient to cache credentials if SendXAuthResponse is invoked",
    )
    up_parser.add_argument("--timeout", type=int, help="Connect timeout in seconds")

    down_parser = sub.add_parser("down", help="Disconnect active IPsec VPN tunnel")
    down_parser.add_argument("--tunnel", help="Override FortiClient tunnel name")
    down_parser.add_argument(
        "--timeout", type=int, default=15, help="Disconnect timeout in seconds"
    )

    status_parser = sub.add_parser("status", help="Show tunnel status, adapter IP, routes, and DNS")
    status_parser.add_argument("--tunnel", help="Override FortiClient tunnel name")

    logs_parser = sub.add_parser("logs", help="Show FortiClient IPsec trace logs")
    logs_parser.add_argument("-n", "--lines", type=int, default=80, help="Number of lines to show")
    logs_parser.add_argument("-f", "--follow", action="store_true", help="Follow log output")
    logs_parser.add_argument("--file", dest="file_filter", help="Filter log filename substring")

    show_parser = sub.add_parser("show-config", help="Print redacted config or FCConfig XML")
    show_parser.add_argument("--xml", action="store_true", help="Render redacted FCConfig VPN XML")

    return parser


def main(argv: list[str] | None = None) -> int:
    """Run CLI command and return process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "tui":
            target_env = resolve_init_env_path(
                args.env_file,
                use_global=args.use_global,
                use_local=args.use_local,
            )
            from forticlient_ipsec_cli.tui import run_config_tui

            return run_config_tui(
                target_env,
                lock_target=args.env_file is not None,
                import_profile=args.import_profile,
                import_runner=lambda p: cmd_setup(load_config(p), import_profile=True),
            )
        if args.command == "init":
            if args.tui and args.non_interactive:
                raise ConfigError("Cannot combine --tui and --non-interactive.")
            target_env = resolve_init_env_path(
                args.env_file,
                use_global=args.use_global,
                use_local=args.use_local,
            )
            updates: dict[str, str | bool | int | None] = {
                "VPN_CONNECTION_NAME": args.connection_name,
                "VPN_GATEWAY": args.gateway,
                "PRESHARED_KEY": args.psk,
                "FORTICLIENT_PSK_ENC": args.psk_enc,
                "VPN_PROFILE_FILE": args.profile_file,
                "VPN_PROFILE_PASSWORD": args.profile_password,
                "VPN_USERNAME": args.username,
                "VPN_PASSWORD": args.password,
                "VPN_PROMPT_OTP": args.prompt_otp,
                "VPN_IKE_PROPOSALS": args.ike_proposals,
                "VPN_ESP_PROPOSALS": args.esp_proposals,
                "VPN_DH_GROUP": args.dh_group,
                "VPN_IKE_REKEY_TIME": args.ike_rekey_time,
                "VPN_ESP_REKEY_TIME": args.esp_rekey_time,
                "VPN_DPD": args.dpd,
                "VPN_TIMEOUT": args.timeout,
                "VPN_SAVE_PASSWORD": args.save_password,
                "FORTICLIENT_DIR": args.forticlient_dir,
            }
            has_cli_updates = any(v is not None for v in updates.values()) or bool(args.clear)
            import_runner = lambda p: cmd_setup(load_config(p), import_profile=True)  # noqa: E731
            if args.tui:
                from forticlient_ipsec_cli.tui import run_config_tui

                return run_config_tui(
                    target_env,
                    lock_target=args.env_file is not None,
                    import_profile=args.import_profile,
                    prefill=updates if has_cli_updates else None,
                    import_runner=import_runner,
                )
            if args.non_interactive or has_cli_updates:
                return apply_cli_config(
                    target_env,
                    updates=updates,
                    clear_keys=args.clear,
                    import_profile=args.import_profile,
                    import_runner=import_runner,
                )
            return run_init_wizard(
                target_env,
                advanced=args.advanced,
                import_profile=args.import_profile,
                import_runner=import_runner,
            )
        resolved_env_file = resolve_env_file(args.env_file)
        if args.command == "doctor":
            cfg = load_config(resolved_env_file)
            return cmd_doctor(cfg, resolved_env_file)
        if args.command == "list":
            cfg = load_config(resolved_env_file)
            return cmd_list(cfg)
        if args.command == "setup":
            cfg = load_config(resolved_env_file)
            return cmd_setup(
                cfg,
                import_profile=args.import_profile,
                export_profile=args.export_profile,
            )
        if args.command == "up":
            cfg = load_config(resolved_env_file)
            return cmd_up(
                cfg,
                tunnel=args.tunnel,
                prompt_otp=args.otp,
                no_prompt=args.no_prompt,
                auto_setup=not args.no_auto_setup,
                save_password=args.save_password,
                timeout=args.timeout,
            )
        if args.command == "down":
            cfg = load_config(resolved_env_file)
            return cmd_down(cfg, tunnel=args.tunnel, timeout=args.timeout)
        if args.command == "status":
            cfg = load_config(resolved_env_file)
            return cmd_status(cfg, tunnel=args.tunnel)
        if args.command == "logs":
            cfg = load_config(resolved_env_file)
            return cmd_logs(
                cfg,
                lines=args.lines,
                follow=args.follow,
                file_filter=args.file_filter,
            )
        if args.command == "show-config":
            cfg = load_config(resolved_env_file)
            return cmd_show_config(cfg, xml=args.xml, env_file=resolved_env_file)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 2
