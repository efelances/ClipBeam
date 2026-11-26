"""CLI and desktop entrypoint for ClipBeam."""

from __future__ import annotations

import argparse

from clipbeam import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="clipbeam", description="ClipBeam")
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    parser.add_argument("--headless", action="store_true", help="Run local server without desktop window")
    parser.add_argument("--minimized", action="store_true", help="Start minimized in system tray")
    parser.add_argument("--port", type=int, default=None, help="Override listen port")
    parser.add_argument("--send", nargs="+", default=None, help="Stage file(s) to connected phone(s)")
    args = parser.parse_args(argv)
    if args.version:
        print(__version__)
        return 0

    from clipbeam.desktop.app import run_desktop, run_headless

    if args.headless:
        return run_headless(port_override=args.port)
    return run_desktop(
        port_override=args.port,
        minimized=bool(args.minimized),
        initial_files=args.send,
    )


if __name__ == "__main__":
    raise SystemExit(main())
