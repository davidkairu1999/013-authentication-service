"""An explicit database and loopback-only server entry point."""

import argparse
from pathlib import Path

import uvicorn
from argon2.exceptions import Argon2Error

from . import __version__
from .app import create_app
from .database import DatabaseError, initialize_database


def port_number(value: str) -> int:
    try:
        port = int(value) if len(value) <= 5 else 0
    except ValueError:
        port = 0
    if not 1024 <= port <= 65535:
        raise argparse.ArgumentTypeError("Port must be between 1024 and 65535.")
    return port


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "auth-service: Invalid command usage; use --help for syntax.\n")


def main() -> int:
    parser = SafeParser(description="Local-only educational authentication service")
    parser.add_argument(
        "--version", action="version", version=f"auth-service {__version__}"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init-db", help="Exclusively create an owned database")
    init.add_argument("--database", type=Path, required=True)
    serve = commands.add_parser("serve", help="Serve on 127.0.0.1 only")
    serve.add_argument("--database", type=Path, required=True)
    serve.add_argument(
        "--port",
        type=port_number,
        default=8013,
        metavar="1024..65535",
    )
    args = parser.parse_args()
    try:
        if args.command == "init-db":
            initialize_database(args.database)
            print("Initialized an empty Project 013 database.")
        else:
            app = create_app(args.database)
            uvicorn.run(
                app,
                host="127.0.0.1",
                port=args.port,
                access_log=False,
                log_level="warning",
            )
    except (DatabaseError, OSError, Argon2Error):
        parser.exit(
            2,
            "error: Database or authentication startup unavailable; "
            "no existing data was adopted.\n",
        )
    return 0
