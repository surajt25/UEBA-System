"""
UEBA-VELOX: Historical Identity Vault Migration CLI.

Supports strictly read-only inventory, dry-run estimation, verified backup +
atomic CAS migration (`--apply`), explicit key rotation (`--rotate-keys`),
resumable runs (`--resume`), and full cryptographic verification (`--verify`).

Exit Codes:
  0: Clean success (inventory ok, dry-run complete, apply status=completed, verify passed).
  1: Runtime migration execution failure (verification failed, canary/backup/failure-rate abort, completed_with_failures, or DB error).
  2: Invalid CLI syntax, invalid configuration, incompatible flags, or missing required --backup-path.
  3: Completed with warnings (concurrent_skipped > 0; independent --verify is mandatory).
"""

import argparse
import json
import logging
from pathlib import Path
import sys
from typing import Optional, Sequence

from entities.identity_vault_migration import (
    DEFAULT_MIGRATION_BATCH_SIZE,
    TERMINAL_WARNING_STATUS,
    IdentityVaultMigrationError,
    IdentityVaultMigrator,
    MigrationConfig,
    resolve_default_vault_db_path,
)

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE_ERROR = 2
EXIT_COMPLETED_WITH_WARNINGS = 3


def _configure_logging(json_mode: bool) -> None:
    stream = sys.stderr if json_mode else sys.stdout
    logging.basicConfig(
        level=logging.WARNING if json_mode else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
        stream=stream,
        force=True,
    )


def _non_empty_path_arg(raw_value: str) -> Path:
    """Validate raw CLI path strings before pathlib normalization (rejects '' / whitespace)."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise argparse.ArgumentTypeError(
            "path argument cannot be empty or whitespace-only."
        )
    return Path(raw_value.strip())


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.migrate_identity_vault",
        description=(
            "Safe, resumable, CAS-protected Historical Identity Vault migration "
            "and cryptographic verification CLI."
        ),
        epilog=(
            "Exit codes: 0=clean success, 1=failure/verification_failed, "
            "2=usage/argument error, 3=completed_with_warnings (run --verify)."
        ),
    )

    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--inventory",
        action="store_true",
        help="Read-only inventory of envelope versions, key IDs, and schema health.",
    )
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Read-only cryptographic classification without modifying the database.",
    )
    mode_group.add_argument(
        "--apply",
        action="store_true",
        help="Apply v1/v2 -> record-bound v3 migration (requires --backup-path).",
    )
    mode_group.add_argument(
        "--verify",
        action="store_true",
        help="Read-only full cryptographic and AAD verification of all vault rows.",
    )

    parser.add_argument(
        "--db-path",
        type=_non_empty_path_arg,
        default=None,
        help="Path to Identity Vault SQLite DB (default resolved dynamically from settings).",
    )
    parser.add_argument(
        "--rotate-keys",
        action="store_true",
        help="Explicitly re-encrypt valid previous-key v3 records under the active key (for --dry-run/--apply).",
    )
    parser.add_argument(
        "--backup-path",
        type=_non_empty_path_arg,
        default=None,
        help="Backup directory (creates verified SQLite backup) or verified backup DB path (required for --apply).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_MIGRATION_BATCH_SIZE,
        help=f"Keyset pagination batch size (default: {DEFAULT_MIGRATION_BATCH_SIZE}).",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Detect interrupted migration runs and resume idempotently (only valid with --apply).",
    )
    parser.add_argument(
        "--max-failure-rate",
        type=float,
        default=0.05,
        help="Maximum allowable non-canary failure fraction [0.0..1.0] before aborting apply (default: 0.05).",
    )
    parser.add_argument(
        "--allow-previous-key-v3",
        action="store_true",
        help="In --verify mode, permit preserved valid previous-key v3 records when no unmigrated v1/v2 remain.",
    )
    parser.add_argument(
        "--allow-preserved-failures",
        action="store_true",
        help="In --verify mode, treat intentionally preserved corrupt/mismatch rows as non-fatal if 0 unmigrated v1/v2 remain.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit sanitized machine-readable JSON summary to stdout.",
    )
    return parser


def _validate_mode_flag_combinations(
    parser: argparse.ArgumentParser, args: argparse.Namespace, mode: str
) -> None:
    """Reject incompatible flag combinations cleanly with argparse exit code 2."""
    if mode != "apply" and args.backup_path is not None:
        parser.error(f"--backup-path is only valid with --apply, not --{mode.replace('_', '-')}.")
    if mode != "apply" and args.resume:
        parser.error(f"--resume is only valid with --apply, not --{mode.replace('_', '-')}.")
    if mode in {"inventory", "verify"} and args.rotate_keys:
        parser.error(f"--rotate-keys is only valid with --dry-run or --apply, not --{mode}.")
    if mode != "verify" and (args.allow_previous_key_v3 or args.allow_preserved_failures):
        parser.error(
            f"--allow-previous-key-v3 and --allow-preserved-failures are only valid with --verify, "
            f"not --{mode.replace('_', '-')}."
        )


def _emit_output(payload: dict, *, json_output: bool) -> None:
    if json_output:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for k, v in payload.items():
            print(f"{k}: {v}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.json_output)

    if args.inventory:
        mode = "inventory"
    elif args.dry_run:
        mode = "dry_run"
    elif args.apply:
        mode = "apply"
    else:
        mode = "verify"

    _validate_mode_flag_combinations(parser, args, mode)

    if mode == "apply" and args.backup_path is None:
        _emit_output(
            {
                "status": "error",
                "mode": mode,
                "category": "backup_verification_failed",
                "detail": "--apply requires --backup-path pointing to a backup directory or verified backup file.",
            },
            json_output=args.json_output,
        )
        return EXIT_USAGE_ERROR

    try:
        db_path = (
            args.db_path.expanduser()
            if args.db_path is not None
            else resolve_default_vault_db_path()
        )
        config = MigrationConfig(
            db_path=db_path,
            batch_size=args.batch_size,
            rotate_keys=bool(args.rotate_keys),
            mode=mode,
            backup_path=args.backup_path,
            max_failure_rate=args.max_failure_rate,
            resume=bool(args.resume),
            allow_previous_key_v3_in_verify=bool(args.allow_previous_key_v3),
            allow_preserved_failures_in_verify=bool(args.allow_preserved_failures),
        )
    except ValueError as exc:
        _emit_output(
            {
                "status": "error",
                "mode": mode,
                "category": "invalid_config",
                "detail": str(exc),
            },
            json_output=args.json_output,
        )
        return EXIT_USAGE_ERROR

    try:
        migrator = IdentityVaultMigrator(config)

        if mode == "inventory":
            inv = migrator.inspect_vault_inventory()
            _emit_output(inv.to_dict(), json_output=args.json_output)
            return EXIT_SUCCESS if inv.structural_integrity_ok else EXIT_FAILURE

        if mode == "dry_run":
            rep = migrator.dry_run()
            _emit_output(rep.to_dict(), json_output=args.json_output)
            return EXIT_SUCCESS

        if mode == "apply":
            rep = migrator.apply()
            _emit_output(rep.to_dict(), json_output=args.json_output)
            if rep.status == "completed":
                return EXIT_SUCCESS
            if rep.status == TERMINAL_WARNING_STATUS:
                return EXIT_COMPLETED_WITH_WARNINGS
            return EXIT_FAILURE

        rep = migrator.verify()
        _emit_output(rep.to_dict(), json_output=args.json_output)
        return EXIT_SUCCESS if rep.verification_passed else EXIT_FAILURE

    except IdentityVaultMigrationError as exc:
        cat = getattr(exc, "category", "migration_error")
        _emit_output(
            {
                "status": "error",
                "mode": mode,
                "category": cat,
                "detail": str(exc),
            },
            json_output=args.json_output,
        )
        if cat == "invalid_config":
            return EXIT_USAGE_ERROR
        return EXIT_FAILURE
    except Exception as exc:
        # Runtime errors (including any unexpected runtime ValueError/IdentityVaultError)
        # must fail cleanly as EXIT_FAILURE (1) without misclassifying as invalid_config (2).
        _emit_output(
            {
                "status": "error",
                "mode": mode,
                "category": "unexpected_error",
                "detail": f"Migration command failed ({type(exc).__name__}).",
            },
            json_output=args.json_output,
        )
        return EXIT_FAILURE


if __name__ == "__main__":
    raise SystemExit(main())
