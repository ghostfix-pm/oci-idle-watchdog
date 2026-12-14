from __future__ import annotations

import argparse
import json
import logging
import sys

from .config import WatchdogConfig
from .runner import run_check


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OCI Idle Compute & Account Watchdog")
    parser.add_argument("--env-file", help="Path to .env file", default=None)
    parser.add_argument("--dry-run", action="store_true", help="Do not send Telegram message")
    parser.add_argument("--weekly", action="store_true", help="Force sending weekly summary")
    parser.add_argument("--force-notify", action="store_true", help="Always send Telegram alert/summary")
    parser.add_argument("--json", action="store_true", help="Print full JSON result to stdout")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    try:
        cfg = WatchdogConfig.from_env(args.env_file)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    result = run_check(
        cfg,
        dry_run=args.dry_run,
        force_notify=args.force_notify,
        force_weekly=args.weekly,
    )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        notif = result["notification"]
        print(
            f"Check complete | should_send={notif['should_send']} "
            f"kind={notif['kind']} sent={notif['sent']}"
        )
        if args.dry_run:
            print("\n--- Telegram Preview ---\n" + notif["message"])

    return 1 if result["report"]["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
