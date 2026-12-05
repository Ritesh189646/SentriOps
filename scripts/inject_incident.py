"""Reproducible, reversible incident injection script for SentriOps Phase 1.

Supported scenarios:
  - db-unavailable: Stops the PostgreSQL container without removing volumes/data.
  - config-error:   Backs up .env to .env.backup and introduces a controlled DB
                    connection error (invalid host or port).

Safety guarantees:
  - Never deletes Docker volumes or database data.
  - Never executes arbitrary shell commands (no shell=True, fixed allowlisted args).
  - Never overwrites an existing .env.backup file.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from compose_helper import PROJECT_ROOT, run_compose_action

DEFAULT_ENV_PATH = PROJECT_ROOT / ".env"
DEFAULT_BACKUP_PATH = PROJECT_ROOT / ".env.backup"

CONFIG_FAULTS: dict[str, tuple[str, str]] = {
    "invalid-host": ("POSTGRES_HOST", "invalid-postgres-host"),
    "invalid-port": ("POSTGRES_PORT", "5439"),
}


def inject_config_error(
    env_path: Path,
    backup_path: Path,
    fault: str = "invalid-host",
    dry_run: bool = False,
) -> tuple[str, str]:
    """Back up .env and replace a database connection setting with a faulty value."""
    if fault not in CONFIG_FAULTS:
        raise ValueError(f"Unsupported fault '{fault}'. Choose from: {', '.join(CONFIG_FAULTS)}")
    if not env_path.exists():
        raise FileNotFoundError(
            f"Environment file not found at {env_path}. "
            "Copy .env.example to .env before injecting a configuration error."
        )

    key, bad_value = CONFIG_FAULTS[fault]
    if dry_run:
        print(f"[dry-run] Would back up {env_path.name} -> {backup_path.name} (if absent)")
        print(f"[dry-run] Would set {key}={bad_value} in {env_path.name}")
        return key, bad_value

    if not backup_path.exists():
        shutil.copy2(env_path, backup_path)
        print(f"Created backup: {backup_path.name}")
    else:
        print(f"Existing backup preserved: {backup_path.name}")

    lines = env_path.read_text(encoding="utf-8").splitlines(keepends=True)
    updated_lines: list[str] = []
    replaced = False

    for line in lines:
        stripped = line.lstrip()
        if not stripped.startswith("#") and stripped.startswith(f"{key}="):
            newline = "\n" if line.endswith("\n") else ""
            updated_lines.append(f"{key}={bad_value}{newline}")
            replaced = True
        else:
            updated_lines.append(line)

    if not replaced:
        if updated_lines and not updated_lines[-1].endswith("\n"):
            updated_lines[-1] += "\n"
        updated_lines.append(f"{key}={bad_value}\n")

    env_path.write_text("".join(updated_lines), encoding="utf-8")
    print(f"Injected configuration error into {env_path.name}: {key}={bad_value}")
    return key, bad_value


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Inject a controlled Phase 1 incident into SentriOps."
    )
    parser.add_argument(
        "--scenario",
        required=True,
        choices=["db-unavailable", "config-error"],
        help="Incident scenario to inject.",
    )
    parser.add_argument(
        "--fault",
        default="invalid-host",
        choices=sorted(CONFIG_FAULTS.keys()),
        help="Configuration fault to introduce when --scenario=config-error.",
    )
    parser.add_argument(
        "--restart-api",
        action="store_true",
        help="Recreate the api container after modifying .env so it loads the broken config.",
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
        if args.scenario == "db-unavailable":
            print("Injecting Incident 1: PostgreSQL unavailable (stopping postgres container)...")
            run_compose_action(("stop", "postgres"), dry_run=args.dry_run)
            print("Verify failure with: curl -i http://localhost:8000/health")
            print("Restore with:        python scripts/reset_incident.py --scenario db-unavailable")
            return 0

        if args.scenario == "config-error":
            print(f"Injecting Incident 2: Configuration error ({args.fault})...")
            inject_config_error(
                env_path=DEFAULT_ENV_PATH,
                backup_path=DEFAULT_BACKUP_PATH,
                fault=args.fault,
                dry_run=args.dry_run,
            )
            if args.restart_api:
                run_compose_action(
                    ("up", "-d", "--no-deps", "--force-recreate", "api"),
                    dry_run=args.dry_run,
                )
            else:
                print(
                    "Note: Restart/recreate the api service explicitly to apply the broken .env:"
                )
                print("  docker-compose up -d --no-deps --force-recreate api")
            print("Verify failure with: curl -i http://localhost:8000/health")
            print(
                "Restore with:        python scripts/reset_incident.py --scenario config-error --restart-api"
            )
            return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
