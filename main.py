#!/usr/bin/env python3
"""Threat Hunter CLI entry point.

Provides command-line interface for starting the platform, checking health,
and verifying configuration.
"""

import argparse
import sys

import app
from app.constants.exit_codes import ExitCode
from app.constants.paths import ProjectPath
from app.core.application import Application
from app.exceptions.exceptions import ThreatHunterError


def create_parser() -> argparse.ArgumentParser:
    """Build command-line argument parser.

    Returns:
        Configured ArgumentParser.
    """
    parser = argparse.ArgumentParser(
        prog="threat-hunter",
        description="Threat Hunter - Modular Host-Based Threat Detection Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s v{app.__version__}",
        help="Show program version and exit.",
    )

    parser.add_argument(
        "-c",
        "--config",
        type=str,
        default=str(ProjectPath.DEFAULT_CONFIG_FILE),
        help="Path to YAML configuration file.",
    )

    subparsers = parser.add_subparsers(dest="command", help="Subcommands")

    # 'run' subcommand (default when no subcommand specified)
    run_parser = subparsers.add_parser("run", help="Start Threat Hunter application.")
    run_parser.add_argument(
        "--config",
        type=str,
        help="Path to YAML configuration file.",
    )

    # 'health' subcommand
    health_parser = subparsers.add_parser(
        "health", help="Run system health check and display status."
    )
    health_parser.add_argument(
        "--config",
        type=str,
        help="Path to YAML configuration file.",
    )

    return parser


def main() -> int:
    """CLI execution entry point.

    Returns:
        ExitCode integer.
    """
    parser = create_parser()
    args = parser.parse_args()

    # Determine config file path
    config_path = getattr(args, "config", None) or str(ProjectPath.DEFAULT_CONFIG_FILE)

    # Command execution logic
    command = args.command or "run"

    try:
        application = Application(config_path=config_path)
        application.startup()

        if command == "health":
            status = application.health_check()
            print("\n=== Threat Hunter System Status ===")
            print(f"Overall Status: {status.status.upper()}")
            print(f"Version:        {status.version}")
            print(f"Uptime:         {status.uptime_seconds:.2f} seconds")
            print("\nComponents:")
            for comp in status.components:
                symbol = "✓" if comp.status == "healthy" else "..."
                print(f"  [{symbol}] {comp.name:<15}: {comp.status:<10} - {comp.message}")
            print("===================================\n")

        elif command == "run":
            print(f"\n[+] Threat Hunter v{app.__version__} initialized.")
            print(f"[+] Environment: {application.config.environment}")
            print("[+] Phase 1 Infrastructure active. Press Ctrl+C to stop.\n")

        application.shutdown()
        return ExitCode.SUCCESS

    except ThreatHunterError as exc:
        print(f"[!] Threat Hunter Error: {exc}", file=sys.stderr)
        return ExitCode.CONFIG_ERROR
    except KeyboardInterrupt:
        print("\n[!] Operation interrupted by user.", file=sys.stderr)
        return ExitCode.KEYBOARD_INTERRUPT
    except Exception as exc:
        print(f"[!] Unexpected error: {exc}", file=sys.stderr)
        return ExitCode.GENERAL_ERROR


if __name__ == "__main__":
    sys.exit(main())
