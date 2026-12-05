"""Shared, allowlisted Docker Compose helper for Phase 1 incident scripts."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

ALLOWED_COMPOSE_ACTIONS: frozenset[tuple[str, ...]] = frozenset(
    {
        ("stop", "postgres"),
        ("start", "postgres"),
        ("up", "-d", "--no-deps", "--force-recreate", "api"),
    }
)


def detect_compose_command() -> list[str]:
    """Detect whether 'docker compose' or 'docker-compose' is available."""
    candidates = (
        ["docker", "compose"],
        ["docker-compose"],
    )
    for base_cmd in candidates:
        try:
            result = subprocess.run(
                [*base_cmd, "version"],
                cwd=PROJECT_ROOT,
                capture_output=True,
                text=True,
                shell=False,
                check=False,
            )
            if result.returncode == 0:
                return base_cmd
        except FileNotFoundError:
            continue
    raise RuntimeError(
        "Neither 'docker compose' nor 'docker-compose' was found. "
        "Please ensure Docker Desktop / Docker Compose is installed."
    )


def run_compose_action(args: tuple[str, ...], dry_run: bool = False) -> None:
    """Execute a fixed, allowlisted Docker Compose subcommand in PROJECT_ROOT."""
    if args not in ALLOWED_COMPOSE_ACTIONS:
        raise ValueError(f"Refused non-allowlisted compose action: {args}")

    compose_cmd = detect_compose_command()
    full_cmd = [*compose_cmd, *args]
    print(f"Command: {' '.join(full_cmd)}")
    if dry_run:
        print("[dry-run] Skipped executing Docker Compose command.")
        return

    result = subprocess.run(
        full_cmd,
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        shell=False,
        check=False,
    )
    if result.stdout.strip():
        print(result.stdout.strip())
    if result.returncode != 0:
        if result.stderr.strip():
            print(result.stderr.strip(), file=sys.stderr)
        raise RuntimeError(f"Docker Compose command failed with exit code {result.returncode}")
