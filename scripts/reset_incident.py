"""Reversible recovery script for SentriOps Phase 1 incidents.

Restores:
  - db-unavailable: Starts the stopped PostgreSQL container without touching volumes.
  - config-error:   Restores .env from .env.backup and removes .env.backup.
  - all:            Runs both recovery steps cleanly.

Safety guarantees:
  - Never deletes Docker volumes or database data.
  - Never executes arbitrary shell commands (no shell=True, fixed allowlisted args).
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from compose_helper import PROJECT_ROOT, run_compose_action

DEFAULT_ENV_PATH = PROJECT_ROOT / ".env"
DEFAULT_BACKUP_PATH = PROJECT_ROOT / ".env.backup"


def restore_env_file(
    env_path: Path,
    backup_path: Path,
    dry_run: bool = False,
) -> bool:
    """Restore .env from .env.backup if a backup exists. Returns True if restored."""
    if not backup_path.exists():
        print(f"No {backup_path.name} found; {env_path.name} left unchanged.")
        return False

    if dry_run:
        print(f"[dry-run] Would restore {backup_path.name} -> {env_path.name} and remove backup.")
        return True

    shutil.copy2(backup_path, env_path)
    backup_path.unlink()
    print(f"Restored {env_path.name} from backup and removed {backup_path.name}.")
    return True


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Restore SentriOps Phase 1 after a simulated incident."
    )
    parser.add_argument(
        "--scenario",
        default="all",
        choices=["db-unavailable", "config-error", "all"],
        help="Incident scenario to recover from (default: all).",
    )
    parser.add_argument(
        "--restart-api",
        action="store_true",
        help="Recreate the api container after restoring .env.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print what would happen without modifying files or containers.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.scenario in ("config-error", "all"):
            print("Restoring configuration from backup if present...")
            restored = restore_env_file(
                env_path=DEFAULT_ENV_PATH,
                backup_path=DEFAULT_BACKUP_PATH,
                dry_run=args.dry_run,
            )
            if restored:
                if args.restart_api:
                    run_compose_action(
                        ("up", "-d", "--no-deps", "--force-recreate", "api"),
                        dry_run=args.dry_run,
                    )
                else:
                    print(
                        "Note: Recreate the api service explicitly to reload the restored .env:"
                    )
                    print("  docker-compose up -d --no-deps --force-recreate api")

        if args.scenario in ("db-unavailable", "all"):
            print("Ensuring PostgreSQL container is running...")
            run_compose_action(("start", "postgres"), dry_run=args.dry_run)

        print("Verify recovery with: curl -i http://localhost:8000/health")
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
