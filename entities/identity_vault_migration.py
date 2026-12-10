"""
UEBA-VELOX: Phase 1C (SEC-01) Batch 3 — Historical Identity Vault Migration Engine.

Provides read-only inventory, verified online WAL SQLite backup, dry-run
classification, keyset-paginated cryptographic migration (v1/v2 -> record-bound v3
and explicit key rotation), atomic SQLite checkpointing, and full cryptographic
verification without leaking plaintext labels, entity hashes, ciphertexts, or keys.
"""

from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
from typing import Any, Iterator, Optional
import uuid

import config.settings as _settings_module
from config.settings import validate_key_id
from entities.identity_vault import (
    IdentityVault,
    IdentityVaultDecryptionError,
    IdentityVaultError,
    _VALID_HASH_HEX_RE,
    _safe_diagnostic_entity_ref,
    parse_aead_envelope_parts,
    validate_v1_envelope_structure,
)

logger = logging.getLogger(__name__)

DEFAULT_MIGRATION_BATCH_SIZE = 1000
MAX_MIGRATION_BATCH_SIZE = 50000
MAX_DIAGNOSTIC_SAMPLE_REFS = 5
MIN_CANARY_AUTH_SAMPLE = 5
MIN_FAILURE_RATE_OBSERVATION_FLOOR = 100
TERMINAL_WARNING_STATUS = "completed_with_warnings"
_ACCOUNTED_BUCKET_ATTRS = (
    "migrated_v1",
    "migrated_v2",
    "rotated_v3",
    "skipped_already_v3",
    "skipped_previous_key_v3",
    "skipped_legacy_disabled",
    "skipped_unknown_key",
    "skipped_hash_mismatch",
    "skipped_corrupt",
    "concurrent_skipped",
    "failed_count",
)
INTERRUPTED_RUN_STATUSES = ("running", "failed", "interrupted")
VALID_MIGRATION_MODES = frozenset({"inventory", "dry_run", "apply", "verify"})
REQUIRED_VAULT_COLUMNS = frozenset({
    "entity_key_hash",
    "entity_type",
    "coarse_type",
    "encrypted_label",
    "metadata_json",
    "updated_at",
})
_BACKUP_TIMESTAMP_RE = re.compile(r"[^0-9T]")


class IdentityVaultMigrationError(RuntimeError):
    """Controlled exception for vault migration validation, backup, canary, and DB errors."""

    def __init__(self, message: str, *, category: str = "migration_error") -> None:
        super().__init__(message)
        self.category = category


def resolve_default_vault_db_path() -> Path:
    """Resolve the active Identity Vault SQLite path dynamically from settings."""
    analytics_db = Path(_settings_module.settings.api.analytics_db_path).expanduser()
    return analytics_db.with_name(f"{analytics_db.stem}_identity_vault.db")


@dataclass(frozen=True)
class MigrationConfig:
    """
    Validated non-secret configuration for Historical Identity Vault migration.

    Never stores or formats raw AES keys, HMAC keys, plaintext labels, or ciphertexts.
    """

    db_path: Optional[Path] = None
    batch_size: int = DEFAULT_MIGRATION_BATCH_SIZE
    active_key_id: Optional[str] = None
    rotate_keys: bool = False
    mode: str = "dry_run"
    backup_path: Optional[Path] = None
    max_failure_rate: float = 0.05
    canary_sample_size: int = 10
    resume: bool = False
    allow_previous_key_v3_in_verify: bool = False
    allow_preserved_failures_in_verify: bool = False

    def __post_init__(self) -> None:
        resolved_db = (
            Path(self.db_path).expanduser()
            if self.db_path is not None
            else resolve_default_vault_db_path()
        )
        if not str(resolved_db).strip():
            raise ValueError("db_path cannot be empty.")
        object.__setattr__(self, "db_path", resolved_db)

        if isinstance(self.batch_size, bool) or not isinstance(self.batch_size, int):
            raise ValueError("batch_size must be an integer.")
        if self.batch_size < 1 or self.batch_size > MAX_MIGRATION_BATCH_SIZE:
            raise ValueError(
                f"batch_size must be between 1 and {MAX_MIGRATION_BATCH_SIZE}."
            )

        if self.active_key_id is not None:
            validated_kid = validate_key_id(
                self.active_key_id, field_name="MigrationConfig.active_key_id"
            )
            object.__setattr__(self, "active_key_id", validated_kid)

        if not isinstance(self.rotate_keys, bool):
            raise ValueError("rotate_keys must be a boolean.")
        if not isinstance(self.resume, bool):
            raise ValueError("resume must be a boolean.")
        if not isinstance(self.allow_previous_key_v3_in_verify, bool):
            raise ValueError("allow_previous_key_v3_in_verify must be a boolean.")
        if not isinstance(self.allow_preserved_failures_in_verify, bool):
            raise ValueError("allow_preserved_failures_in_verify must be a boolean.")

        if not isinstance(self.mode, str) or self.mode not in VALID_MIGRATION_MODES:
            raise ValueError(
                f"mode must be one of {sorted(VALID_MIGRATION_MODES)}."
            )

        if self.backup_path is not None:
            bp = Path(self.backup_path).expanduser()
            if not str(bp).strip():
                raise ValueError("backup_path cannot be empty when provided.")
            object.__setattr__(self, "backup_path", bp)

        if (
            isinstance(self.max_failure_rate, bool)
            or not isinstance(self.max_failure_rate, (int, float))
            or not math.isfinite(float(self.max_failure_rate))
        ):
            raise ValueError("max_failure_rate must be a finite float.")
        rate = float(self.max_failure_rate)
        if rate < 0.0 or rate > 1.0:
            raise ValueError("max_failure_rate must be between 0.0 and 1.0.")
        object.__setattr__(self, "max_failure_rate", rate)

        if (
            isinstance(self.canary_sample_size, bool)
            or not isinstance(self.canary_sample_size, int)
            or self.canary_sample_size < 1
            or self.canary_sample_size > 1000
        ):
            raise ValueError("canary_sample_size must be an integer between 1 and 1000.")


@dataclass
class VaultInventoryReport:
    """Sanitized read-only inventory report of `entity_identity_vault`."""

    db_path: str
    inspected_at: str
    total_rows: int = 0
    version_distribution: dict[str, int] = field(default_factory=dict)
    key_id_distribution: dict[str, int] = field(default_factory=dict)
    entity_type_distribution: dict[str, int] = field(default_factory=dict)
    invalid_context_counts: dict[str, int] = field(default_factory=dict)
    empty_ciphertext_count: int = 0
    malformed_count: int = 0
    unsupported_count: int = 0
    structural_integrity_ok: bool = True
    structural_findings: list[str] = field(default_factory=list)
    active_key_id: Optional[str] = None
    key_status_distribution: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "db_path": self.db_path,
            "inspected_at": self.inspected_at,
            "total_rows": self.total_rows,
            "version_distribution": dict(self.version_distribution),
            "key_id_distribution": dict(self.key_id_distribution),
            "entity_type_distribution": dict(self.entity_type_distribution),
            "invalid_context_counts": dict(self.invalid_context_counts),
            "empty_ciphertext_count": self.empty_ciphertext_count,
            "malformed_count": self.malformed_count,
            "unsupported_count": self.unsupported_count,
            "structural_integrity_ok": self.structural_integrity_ok,
            "structural_findings": list(self.structural_findings),
            "active_key_id": self.active_key_id,
            "key_status_distribution": dict(self.key_status_distribution),
        }


@dataclass
class MigrationReport:
    """
    Complete non-sensitive migration, dry-run, or verification summary.

    Enforces exact accounting invariant:
      total_scanned == migrated_v1 + migrated_v2 + rotated_v3
        + skipped_already_v3 + skipped_previous_key_v3
        + skipped_legacy_disabled + skipped_unknown_key
        + skipped_hash_mismatch + skipped_corrupt
        + concurrent_skipped + failed_count
    """

    run_id: str
    status: str
    started_at: str
    completed_at: Optional[str] = None
    total_scanned: int = 0
    migrated_v1: int = 0
    migrated_v2: int = 0
    rotated_v3: int = 0
    skipped_already_v3: int = 0
    skipped_previous_key_v3: int = 0
    skipped_legacy_disabled: int = 0
    skipped_unknown_key: int = 0
    skipped_hash_mismatch: int = 0
    skipped_corrupt: int = 0
    concurrent_skipped: int = 0
    failed_count: int = 0
    failure_categories: dict[str, int] = field(default_factory=dict)
    mode: str = "dry_run"
    target_key_id: Optional[str] = None
    rotate_keys: bool = False
    backup_path: Optional[str] = None
    resumed_from_run_id: Optional[str] = None
    interrupted_runs_detected: int = 0
    canary_checked: int = 0
    canary_passed: Optional[bool] = None
    batches_committed: int = 0
    remaining_v1: int = 0
    remaining_v2: int = 0
    verification_passed: Optional[bool] = None
    sample_entity_refs: list[str] = field(default_factory=list)
    error_message: Optional[str] = None

    def accounted_total(self) -> int:
        return (
            self.migrated_v1
            + self.migrated_v2
            + self.rotated_v3
            + self.skipped_already_v3
            + self.skipped_previous_key_v3
            + self.skipped_legacy_disabled
            + self.skipped_unknown_key
            + self.skipped_hash_mismatch
            + self.skipped_corrupt
            + self.concurrent_skipped
            + self.failed_count
        )

    def assert_accounting_balanced(self) -> None:
        acct = self.accounted_total()
        if acct != self.total_scanned:
            raise IdentityVaultMigrationError(
                f"Migration accounting mismatch: total_scanned={self.total_scanned} != accounted={acct}.",
                category="accounting_mismatch",
            )

    def total_unresolved_failures(self) -> int:
        return (
            self.skipped_legacy_disabled
            + self.skipped_unknown_key
            + self.skipped_hash_mismatch
            + self.skipped_corrupt
            + self.failed_count
        )

    def failure_rate(self) -> float:
        if self.total_scanned <= 0:
            return 0.0
        return self.total_unresolved_failures() / float(self.total_scanned)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "status": self.status,
            "mode": self.mode,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "target_key_id": self.target_key_id,
            "rotate_keys": self.rotate_keys,
            "backup_path": self.backup_path,
            "resumed_from_run_id": self.resumed_from_run_id,
            "interrupted_runs_detected": self.interrupted_runs_detected,
            "canary_checked": self.canary_checked,
            "canary_passed": self.canary_passed,
            "batches_committed": self.batches_committed,
            "remaining_v1": self.remaining_v1,
            "remaining_v2": self.remaining_v2,
            "active_v3_count": self.skipped_already_v3,
            "previous_key_v3_count": self.skipped_previous_key_v3,
            "verification_passed": self.verification_passed,
            "total_scanned": self.total_scanned,
            "migrated_v1": self.migrated_v1,
            "migrated_v2": self.migrated_v2,
            "rotated_v3": self.rotated_v3,
            "skipped_already_v3": self.skipped_already_v3,
            "skipped_previous_key_v3": self.skipped_previous_key_v3,
            "skipped_legacy_disabled": self.skipped_legacy_disabled,
            "skipped_unknown_key": self.skipped_unknown_key,
            "skipped_hash_mismatch": self.skipped_hash_mismatch,
            "skipped_corrupt": self.skipped_corrupt,
            "concurrent_skipped": self.concurrent_skipped,
            "failed_count": self.failed_count,
            "failure_rate": round(self.failure_rate(), 6),
            "requires_verification": self.concurrent_skipped > 0,
            "failure_categories": dict(sorted(self.failure_categories.items())),
            "sample_entity_refs": list(self.sample_entity_refs),
            "error_message": self.error_message,
        }


def _validate_existing_file_path(db_path: Path, *, label: str = "Vault database") -> Path:
    resolved = Path(db_path).expanduser()
    if str(resolved) == ":memory:":
        raise IdentityVaultMigrationError(
            f"{label} must be a persisted SQLite file path, not ':memory:'.",
            category="invalid_path",
        )
    if not resolved.exists():
        raise IdentityVaultMigrationError(
            f"{label} file does not exist.", category="invalid_path"
        )
    if not resolved.is_file():
        raise IdentityVaultMigrationError(
            f"{label} path is not a regular file.", category="invalid_path"
        )
    return resolved


def _assert_vault_schema(conn: sqlite3.Connection, *, check_integrity: bool = False) -> None:
    try:
        tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'entity_identity_vault'"
        ).fetchone()
    except sqlite3.DatabaseError as exc:
        raise IdentityVaultMigrationError(
            "Database is unreadable or not a valid SQLite file.",
            category="database_integrity_failed",
        ) from exc

    if tbl is None:
        raise IdentityVaultMigrationError(
            "Expected table 'entity_identity_vault' does not exist in database.",
            category="invalid_schema",
        )

    cols = {
        str(row[1])
        for row in conn.execute("PRAGMA table_info(entity_identity_vault)").fetchall()
    }
    missing = REQUIRED_VAULT_COLUMNS - cols
    if missing:
        raise IdentityVaultMigrationError(
            f"Table 'entity_identity_vault' is missing required columns: {sorted(missing)}.",
            category="invalid_schema",
        )

    if check_integrity:
        rows = conn.execute("PRAGMA integrity_check").fetchall()
        messages = [str(r[0]) for r in rows] if rows else []
        if messages != ["ok"]:
            raise IdentityVaultMigrationError(
                "SQLite PRAGMA integrity_check failed.",
                category="database_integrity_failed",
            )


@contextmanager
def _open_readonly_sqlite(
    db_path: Path, *, label: str = "Vault database", check_integrity: bool = False
) -> Iterator[sqlite3.Connection]:
    resolved = _validate_existing_file_path(db_path, label=label)
    uri = f"{resolved.resolve().as_uri()}?mode=ro"
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA query_only = ON")
        _assert_vault_schema(conn, check_integrity=check_integrity)
        yield conn
    except sqlite3.DatabaseError as exc:
        if isinstance(exc, sqlite3.OperationalError):
            raise
        raise IdentityVaultMigrationError(
            "SQLite error while inspecting vault database.",
            category="database_integrity_failed",
        ) from exc
    finally:
        if conn is not None:
            conn.close()


def _validate_row_context(
    entity_key_hash: Any,
    entity_type: Any,
    coarse_type: Any,
    encrypted_label: Any,
) -> tuple[Optional[str], Optional[str]]:
    """
    Validate persisted row context without touching plaintext or metadata.
    Returns `(failure_category, detail_reason)` or `(None, None)` when structurally valid.
    """
    if not isinstance(entity_key_hash, str) or not _VALID_HASH_HEX_RE.fullmatch(entity_key_hash):
        return "invalid_record_context", "entity_key_hash is not a 64-char lowercase hex SHA-256 digest"
    if not isinstance(entity_type, str) or not entity_type.strip():
        return "invalid_record_context", "entity_type is empty or non-string"
    if not isinstance(coarse_type, str) or not coarse_type.strip():
        return "invalid_record_context", "coarse_type is empty or non-string"
    if not isinstance(encrypted_label, str) or not encrypted_label.strip():
        return "malformed_envelope", "encrypted_label is empty"
    return None, None


class IdentityVaultMigrator:
    """
    Coordinates Historical Identity Vault inspection, verified backup,
    dry-run estimation, transactional CAS migration, and cryptographic verification.
    """

    def __init__(
        self,
        config: MigrationConfig,
        *,
        vault: Optional[IdentityVault] = None,
    ) -> None:
        self.config = config
        self._vault = vault

    @staticmethod
    def _record_diagnostic_sample(
        sample_refs: list[str],
        entity_key_hash: Any,
        limit: int = MAX_DIAGNOSTIC_SAMPLE_REFS,
    ) -> None:
        if len(sample_refs) < limit:
            ref = _safe_diagnostic_entity_ref(entity_key_hash)
            if ref not in sample_refs:
                sample_refs.append(ref)

    @staticmethod
    def _iter_keyset_batches(
        conn: sqlite3.Connection,
        batch_size: int,
    ) -> Iterator[list[sqlite3.Row]]:
        """Yield rows in deterministic keyset order without OFFSET or full-table load."""
        last_hash = ""
        first_batch = True
        while True:
            if first_batch:
                rows = conn.execute(
                    """
                    SELECT entity_key_hash, entity_type, coarse_type, encrypted_label
                    FROM entity_identity_vault
                    ORDER BY entity_key_hash ASC
                    LIMIT ?
                    """,
                    (batch_size,),
                ).fetchall()
                first_batch = False
            else:
                rows = conn.execute(
                    """
                    SELECT entity_key_hash, entity_type, coarse_type, encrypted_label
                    FROM entity_identity_vault
                    WHERE entity_key_hash > ?
                    ORDER BY entity_key_hash ASC
                    LIMIT ?
                    """,
                    (last_hash, batch_size),
                ).fetchall()
            if not rows:
                break
            yield rows
            last_hash = str(rows[-1]["entity_key_hash"])
            if len(rows) < batch_size:
                break

    def inspect_vault_inventory(
        self,
        *,
        active_key_id: Optional[str] = None,
        known_key_ids: Optional[set[str]] = None,
    ) -> VaultInventoryReport:
        """
        Inspect `entity_identity_vault` strictly read-only without needing decryption keys.
        Reports aggregate distributions only; never exposes plaintext, hashes, metadata, or ciphertexts.
        """
        db_path = self.config.db_path
        assert db_path is not None

        resolved_active_kid = active_key_id or self.config.active_key_id
        resolved_known_kids: Optional[set[str]] = (
            set(known_key_ids) if known_key_ids is not None else None
        )
        if self._vault is not None and self._vault.enabled:
            if resolved_active_kid is None:
                resolved_active_kid = self._vault._active_key_id
            if resolved_known_kids is None:
                resolved_known_kids = set(self._vault._aead_by_id.keys())

        inspected_at = datetime.now(timezone.utc).isoformat()
        version_dist: dict[str, int] = {
            "v1": 0,
            "v2": 0,
            "v3": 0,
            "malformed": 0,
            "unsupported": 0,
        }
        key_id_dist: dict[str, int] = {}
        entity_type_dist: dict[str, int] = {}
        invalid_ctx_counts: dict[str, int] = {
            "bad_hash": 0,
            "empty_entity_type": 0,
            "empty_coarse_type": 0,
        }
        key_status_dist: dict[str, int] = {}
        structural_findings: list[str] = []
        structural_ok = True
        total_rows = 0
        empty_ct = 0
        malformed = 0
        unsupported = 0

        with _open_readonly_sqlite(db_path, label="Vault database") as conn:
            quick_rows = conn.execute("PRAGMA quick_check").fetchall()
            quick_msgs = [str(r[0]) for r in quick_rows] if quick_rows else []
            if quick_msgs != ["ok"]:
                structural_ok = False
                structural_findings.append("sqlite_quick_check_failed")

            for batch in self._iter_keyset_batches(conn, self.config.batch_size):
                for row in batch:
                    total_rows += 1
                    ehash = row["entity_key_hash"]
                    etype = row["entity_type"]
                    ctype = row["coarse_type"]
                    tok = row["encrypted_label"]

                    if not isinstance(ehash, str) or not _VALID_HASH_HEX_RE.fullmatch(ehash):
                        invalid_ctx_counts["bad_hash"] += 1
                    if not isinstance(etype, str) or not etype.strip():
                        invalid_ctx_counts["empty_entity_type"] += 1
                        etype_key = "<empty>"
                    else:
                        etype_key = etype
                    if not isinstance(ctype, str) or not ctype.strip():
                        invalid_ctx_counts["empty_coarse_type"] += 1
                    entity_type_dist[etype_key] = entity_type_dist.get(etype_key, 0) + 1

                    if not isinstance(tok, str) or not tok.strip():
                        empty_ct += 1
                        malformed += 1
                        version_dist["malformed"] += 1
                        continue

                    if tok.startswith("v1:"):
                        try:
                            validate_v1_envelope_structure(tok)
                            version_dist["v1"] += 1
                        except IdentityVaultDecryptionError:
                            malformed += 1
                            version_dist["malformed"] += 1
                    elif tok.startswith("v2:"):
                        try:
                            kid, _, _ = parse_aead_envelope_parts(tok, expected_version="v2")
                            version_dist["v2"] += 1
                            klabel = f"v2:{kid}"
                            key_id_dist[klabel] = key_id_dist.get(klabel, 0) + 1
                            if resolved_known_kids is not None:
                                status_k = (
                                    "active"
                                    if kid == resolved_active_kid
                                    else ("previous" if kid in resolved_known_kids else "unknown")
                                )
                                key_status_dist[status_k] = key_status_dist.get(status_k, 0) + 1
                        except IdentityVaultDecryptionError:
                            malformed += 1
                            version_dist["malformed"] += 1
                    elif tok.startswith("v3:"):
                        try:
                            kid, _, _ = parse_aead_envelope_parts(tok, expected_version="v3")
                            version_dist["v3"] += 1
                            klabel = f"v3:{kid}"
                            key_id_dist[klabel] = key_id_dist.get(klabel, 0) + 1
                            if resolved_known_kids is not None:
                                status_k = (
                                    "active"
                                    if kid == resolved_active_kid
                                    else ("previous" if kid in resolved_known_kids else "unknown")
                                )
                                key_status_dist[status_k] = key_status_dist.get(status_k, 0) + 1
                        except IdentityVaultDecryptionError:
                            malformed += 1
                            version_dist["malformed"] += 1
                    else:
                        unsupported += 1
                        version_dist["unsupported"] += 1

        if any(v > 0 for v in invalid_ctx_counts.values()):
            structural_findings.append("invalid_record_context_detected")
        if empty_ct > 0:
            structural_findings.append("empty_ciphertext_detected")
        if malformed > 0:
            structural_findings.append("malformed_envelope_detected")
        if unsupported > 0:
            structural_findings.append("unsupported_envelope_detected")

        return VaultInventoryReport(
            db_path=str(db_path),
            inspected_at=inspected_at,
            total_rows=total_rows,
            version_distribution=version_dist,
            key_id_distribution=dict(sorted(key_id_dist.items())),
            entity_type_distribution=dict(sorted(entity_type_dist.items())),
            invalid_context_counts=invalid_ctx_counts,
            empty_ciphertext_count=empty_ct,
            malformed_count=malformed,
            unsupported_count=unsupported,
            structural_integrity_ok=structural_ok,
            structural_findings=structural_findings,
            active_key_id=resolved_active_kid,
            key_status_distribution=dict(sorted(key_status_dist.items())),
        )

    def create_verified_backup(
        self,
        backup_dir: Optional[Path] = None,
        *,
        min_free_bytes_multiplier: float = 1.25,
    ) -> "BackupVerificationResult":
        """Create and cryptographically-free integrity-verify an online SQLite backup."""
        assert self.config.db_path is not None
        target_dir = backup_dir if backup_dir is not None else self.config.backup_path
        if target_dir is None:
            raise IdentityVaultMigrationError(
                "A backup directory path is required to create a verified vault backup.",
                category="backup_verification_failed",
            )
        return create_verified_backup(
            self.config.db_path,
            target_dir,
            min_free_bytes_multiplier=min_free_bytes_multiplier,
        )

    def _resolve_crypto_vault(self) -> IdentityVault:
        """Resolve an enabled in-memory IdentityVault instance without DB side effects."""
        if self._vault is not None:
            vault = self._vault
            if not vault.enabled or vault._active_aead is None:
                raise IdentityVaultMigrationError(
                    "Identity Vault must be enabled with a valid active encryption key.",
                    category="invalid_config",
                )
        else:
            hmac_key = _settings_module.settings.feature_store.hmac_key
            if not isinstance(hmac_key, str) or len(hmac_key.encode("utf-8")) < 32:
                raise IdentityVaultMigrationError(
                    "FEATURE_STORE_HMAC_KEY must contain at least 32 bytes.",
                    category="invalid_config",
                )
            try:
                _settings_module.validate_identity_vault_config(require_encryption_key=True)
                vault = IdentityVault(
                    hmac_key=hmac_key,
                    db_path=None,
                    preload_known_hashes=False,
                )
            except Exception as exc:
                raise IdentityVaultMigrationError(
                    f"Identity Vault cryptographic configuration is invalid: {exc}",
                    category="invalid_config",
                ) from exc

        if self.config.active_key_id is not None and self.config.active_key_id != vault._active_key_id:
            raise IdentityVaultMigrationError(
                f"Configured active_key_id '{self.config.active_key_id}' does not match "
                f"Identity Vault active key ID '{vault._active_key_id}'.",
                category="invalid_config",
            )
        return vault

    @staticmethod
    def _classify_and_prepare_row(
        vault: IdentityVault,
        row: sqlite3.Row,
        *,
        rotate_keys: bool,
        encrypt_candidate: bool,
    ) -> tuple[str, Optional[str], Optional[str]]:
        """
        Evaluate a single vault row against existing IdentityVault primitives.

        Returns `(outcome_bucket, failure_category_or_None, candidate_v3_token_or_None)`.
        Guarantees every row maps to exactly one non-overlapping outcome bucket.
        """
        ehash = row["entity_key_hash"]
        etype = row["entity_type"]
        ctype = row["coarse_type"]
        tok = row["encrypted_label"]

        ctx_cat, _ = _validate_row_context(ehash, etype, ctype, tok)
        if ctx_cat is not None:
            return "skipped_corrupt", ctx_cat, None

        assert isinstance(ehash, str) and isinstance(etype, str) and isinstance(ctype, str)
        assert isinstance(tok, str)

        if tok.startswith("v1:"):
            if not vault.allow_legacy_v1:
                return "skipped_legacy_disabled", "legacy_v1_disabled", None
            try:
                plaintext = vault.decrypt_label(
                    tok,
                    entity_key_hash=ehash,
                    entity_type=etype,
                    coarse_type=ctype,
                )
            except IdentityVaultError as exc:
                cat = getattr(exc, "category", "other_decryption_error")
                if cat == "legacy_v1_disabled":
                    return "skipped_legacy_disabled", cat, None
                return "skipped_corrupt", cat, None

            if vault.hash_entity(plaintext) != ehash:
                return "skipped_hash_mismatch", "hash_mismatch", None

            new_tok = (
                vault.encrypt_label(
                    plaintext,
                    entity_key_hash=ehash,
                    entity_type=etype,
                    coarse_type=ctype,
                )
                if encrypt_candidate
                else None
            )
            return "migrated_v1", None, new_tok

        if tok.startswith("v2:"):
            try:
                kid, _, _ = parse_aead_envelope_parts(tok, expected_version="v2")
            except IdentityVaultError as exc:
                return "skipped_corrupt", getattr(exc, "category", "malformed_envelope"), None
            if kid not in vault._aead_by_id:
                return "skipped_unknown_key", "unknown_key_id", None

            try:
                plaintext = vault.decrypt_label(
                    tok,
                    entity_key_hash=ehash,
                    entity_type=etype,
                    coarse_type=ctype,
                )
            except IdentityVaultError as exc:
                return "skipped_corrupt", getattr(exc, "category", "other_decryption_error"), None

            if vault.hash_entity(plaintext) != ehash:
                return "skipped_hash_mismatch", "hash_mismatch", None

            new_tok = (
                vault.encrypt_label(
                    plaintext,
                    entity_key_hash=ehash,
                    entity_type=etype,
                    coarse_type=ctype,
                )
                if encrypt_candidate
                else None
            )
            return "migrated_v2", None, new_tok

        if tok.startswith("v3:"):
            try:
                kid, _, _ = parse_aead_envelope_parts(tok, expected_version="v3")
            except IdentityVaultError as exc:
                return "skipped_corrupt", getattr(exc, "category", "malformed_envelope"), None
            if kid not in vault._aead_by_id:
                return "skipped_unknown_key", "unknown_key_id", None

            try:
                plaintext = vault.decrypt_label(
                    tok,
                    entity_key_hash=ehash,
                    entity_type=etype,
                    coarse_type=ctype,
                )
            except IdentityVaultError as exc:
                return "skipped_corrupt", getattr(exc, "category", "other_decryption_error"), None

            if vault.hash_entity(plaintext) != ehash:
                return "skipped_hash_mismatch", "hash_mismatch", None

            if kid == vault._active_key_id:
                return "skipped_already_v3", None, None

            if not rotate_keys:
                return "skipped_previous_key_v3", None, None

            new_tok = (
                vault.encrypt_label(
                    plaintext,
                    entity_key_hash=ehash,
                    entity_type=etype,
                    coarse_type=ctype,
                )
                if encrypt_candidate
                else None
            )
            return "rotated_v3", None, new_tok

        return "skipped_corrupt", "unsupported_envelope", None

    def _run_preflight_canary(
        self,
        conn: sqlite3.Connection,
        vault: IdentityVault,
    ) -> tuple[int, bool]:
        """
        Verify cryptographic compatibility against a small read-only sample before writes.
        Aborts with `canary_failed` on wrong HMAC key, wrong AES key, or wrong DB keys.
        """
        rows_by_hash: dict[str, sqlite3.Row] = {}
        for r in conn.execute(
            """
            SELECT entity_key_hash, entity_type, coarse_type, encrypted_label
            FROM entity_identity_vault
            ORDER BY entity_key_hash ASC
            LIMIT ?
            """,
            (self.config.canary_sample_size,),
        ).fetchall():
            rows_by_hash[str(r["entity_key_hash"])] = r
        for prefix in ("v1:%", "v2:%", "v3:%"):
            for r in conn.execute(
                """
                SELECT entity_key_hash, entity_type, coarse_type, encrypted_label
                FROM entity_identity_vault
                WHERE encrypted_label LIKE ?
                ORDER BY entity_key_hash ASC
                LIMIT 2
                """,
                (prefix,),
            ).fetchall():
                rows_by_hash.setdefault(str(r["entity_key_hash"]), r)
        rows = list(rows_by_hash.values())
        if not rows:
            return 0, True

        checked = 0
        auth_attempted = 0
        auth_succeeded = 0
        v1_attempted = 0
        v1_succeeded = 0
        crypto_or_hash_failures = 0
        unknown_key_failures = 0

        for row in rows:
            checked += 1
            tok = row["encrypted_label"]
            is_v1 = isinstance(tok, str) and tok.startswith("v1:") and vault.allow_legacy_v1
            outcome, cat, _ = self._classify_and_prepare_row(
                vault,
                row,
                rotate_keys=self.config.rotate_keys,
                encrypt_candidate=False,
            )
            if outcome in {"migrated_v1", "migrated_v2", "rotated_v3", "skipped_already_v3", "skipped_previous_key_v3"}:
                auth_attempted += 1
                auth_succeeded += 1
                if is_v1:
                    v1_attempted += 1
                    v1_succeeded += 1
            elif outcome == "skipped_unknown_key":
                unknown_key_failures += 1
            elif outcome == "skipped_hash_mismatch":
                auth_attempted += 1
                crypto_or_hash_failures += 1
            elif outcome == "skipped_corrupt" and cat in {"authentication_failed", "other_decryption_error"}:
                auth_attempted += 1
                crypto_or_hash_failures += 1
                if is_v1:
                    v1_attempted += 1

        if auth_attempted > 0 and auth_succeeded == 0:
            raise IdentityVaultMigrationError(
                "Cryptographic canary failed: zero sampled records passed authentication/hash verification.",
                category="canary_failed",
            )
        if (
            v1_attempted > 0
            and v1_succeeded == 0
            and (auth_succeeded == 0 or v1_attempted >= MIN_CANARY_AUTH_SAMPLE)
        ):
            raise IdentityVaultMigrationError(
                "Cryptographic canary failed: legacy v1 records failed HMAC verification under current FEATURE_STORE_HMAC_KEY.",
                category="canary_failed",
            )
        if unknown_key_failures > 0 and (
            auth_succeeded == 0 or checked >= MIN_CANARY_AUTH_SAMPLE
        ) and (unknown_key_failures / checked) > self.config.max_failure_rate:
            raise IdentityVaultMigrationError(
                "Cryptographic canary failed: sampled envelopes reference unknown key IDs.",
                category="canary_failed",
            )
        if auth_attempted >= MIN_CANARY_AUTH_SAMPLE and (
            crypto_or_hash_failures / float(auth_attempted)
        ) > self.config.max_failure_rate:
            raise IdentityVaultMigrationError(
                f"Cryptographic canary failed: authentication/hash failure rate "
                f"{crypto_or_hash_failures / float(auth_attempted):.4f} exceeds max_failure_rate "
                f"{self.config.max_failure_rate:.4f}.",
                category="canary_failed",
            )
        return checked, True

    def list_migration_runs(self) -> list[dict[str, Any]]:
        """Inspect persisted checkpoint run summaries read-only without mutating the DB."""
        assert self.config.db_path is not None
        with _open_readonly_sqlite(self.config.db_path, label="Vault database") as conn:
            has_tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'identity_vault_migration_runs'"
            ).fetchone()
            if has_tbl is None:
                return []
            rows = conn.execute(
                """
                SELECT run_id, started_at, updated_at, completed_at, status,
                       target_key_id, rotate_keys, scanned, migrated_v1,
                       migrated_v2, rotated_v3, skipped, failed_count,
                       failure_categories_json
                FROM identity_vault_migration_runs
                ORDER BY started_at DESC, rowid DESC
                """
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                try:
                    meta = json.loads(r["failure_categories_json"])
                except Exception:
                    meta = {}
                out.append({
                    "run_id": r["run_id"],
                    "started_at": r["started_at"],
                    "updated_at": r["updated_at"],
                    "completed_at": r["completed_at"],
                    "status": r["status"],
                    "target_key_id": r["target_key_id"],
                    "rotate_keys": bool(r["rotate_keys"]),
                    "scanned": int(r["scanned"]),
                    "migrated_v1": int(r["migrated_v1"]),
                    "migrated_v2": int(r["migrated_v2"]),
                    "rotated_v3": int(r["rotated_v3"]),
                    "skipped": int(r["skipped"]),
                    "failed_count": int(r["failed_count"]),
                    "details": meta if isinstance(meta, dict) else {},
                })
            return out

    def detect_interrupted_runs(self) -> list[dict[str, Any]]:
        """Return any migration checkpoint runs that did not reach a terminal completed state."""
        runs = self.list_migration_runs()
        return [r for r in runs if r["status"] in INTERRUPTED_RUN_STATUSES]

    def dry_run(self) -> MigrationReport:
        """
        Execute a strictly read-only dry-run classifying every vault row without modifying the DB
        or writing checkpoint tables.
        """
        assert self.config.db_path is not None
        vault = self._resolve_crypto_vault()
        run_id = str(uuid.uuid4())
        started_at = datetime.now(timezone.utc).isoformat()
        report = MigrationReport(
            run_id=run_id,
            status="dry_run",
            started_at=started_at,
            mode="dry_run",
            target_key_id=vault._active_key_id,
            rotate_keys=self.config.rotate_keys,
        )

        with _open_readonly_sqlite(
            self.config.db_path, label="Vault database", check_integrity=True
        ) as conn:
            for batch in self._iter_keyset_batches(conn, self.config.batch_size):
                for row in batch:
                    report.total_scanned += 1
                    outcome, cat, _ = self._classify_and_prepare_row(
                        vault,
                        row,
                        rotate_keys=self.config.rotate_keys,
                        encrypt_candidate=False,
                    )
                    setattr(report, outcome, getattr(report, outcome) + 1)
                    if cat is not None:
                        report.failure_categories[cat] = report.failure_categories.get(cat, 0) + 1
                        if outcome != "skipped_legacy_disabled":
                            self._record_diagnostic_sample(
                                report.sample_entity_refs, row["entity_key_hash"]
                            )

        report.completed_at = datetime.now(timezone.utc).isoformat()
        report.assert_accounting_balanced()
        return report

    @staticmethod
    def _ensure_checkpoint_table(conn: sqlite3.Connection) -> None:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS identity_vault_migration_runs (
                run_id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                completed_at TEXT,
                status TEXT NOT NULL,
                target_key_id TEXT NOT NULL,
                rotate_keys INTEGER NOT NULL,
                scanned INTEGER NOT NULL DEFAULT 0,
                migrated_v1 INTEGER NOT NULL DEFAULT 0,
                migrated_v2 INTEGER NOT NULL DEFAULT 0,
                rotated_v3 INTEGER NOT NULL DEFAULT 0,
                skipped INTEGER NOT NULL DEFAULT 0,
                failed_count INTEGER NOT NULL DEFAULT 0,
                failure_categories_json TEXT NOT NULL
            )
        """)

    @staticmethod
    def _checkpoint_payload(report: MigrationReport) -> str:
        skipped_sum = (
            report.skipped_already_v3
            + report.skipped_previous_key_v3
            + report.skipped_legacy_disabled
            + report.skipped_unknown_key
            + report.skipped_hash_mismatch
            + report.skipped_corrupt
            + report.concurrent_skipped
        )
        _ = skipped_sum
        payload = {
            "categories": dict(sorted(report.failure_categories.items())),
            "breakdown": {
                "skipped_already_v3": report.skipped_already_v3,
                "skipped_previous_key_v3": report.skipped_previous_key_v3,
                "skipped_legacy_disabled": report.skipped_legacy_disabled,
                "skipped_unknown_key": report.skipped_unknown_key,
                "skipped_hash_mismatch": report.skipped_hash_mismatch,
                "skipped_corrupt": report.skipped_corrupt,
                "concurrent_skipped": report.concurrent_skipped,
                "failed_count": report.failed_count,
            },
            "resumed_from_run_id": report.resumed_from_run_id,
        }
        return json.dumps(payload, sort_keys=True)

    @staticmethod
    def _sync_checkpoint_row(conn: sqlite3.Connection, report: MigrationReport) -> None:
        total_skipped = (
            report.skipped_already_v3
            + report.skipped_previous_key_v3
            + report.skipped_legacy_disabled
            + report.skipped_unknown_key
            + report.skipped_hash_mismatch
            + report.skipped_corrupt
            + report.concurrent_skipped
        )
        now_iso = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            UPDATE identity_vault_migration_runs
            SET updated_at = ?,
                completed_at = ?,
                status = ?,
                scanned = ?,
                migrated_v1 = ?,
                migrated_v2 = ?,
                rotated_v3 = ?,
                skipped = ?,
                failed_count = ?,
                failure_categories_json = ?
            WHERE run_id = ?
            """,
            (
                now_iso,
                report.completed_at,
                report.status,
                report.total_scanned,
                report.migrated_v1,
                report.migrated_v2,
                report.rotated_v3,
                total_skipped,
                report.failed_count,
                IdentityVaultMigrator._checkpoint_payload(report),
                report.run_id,
            ),
        )

    def apply(self) -> MigrationReport:
        """
        Execute verified, resumable, CAS-protected historical Identity Vault migration.

        Preflight strictly enforces:
          1. Valid AES-256-GCM key, key ID, and HMAC separation.
          2. Valid source vault schema and SQLite integrity_check.
          3. Verified self-contained backup via `sqlite3.Connection.backup()` (or verified file).
          4. Read-only cryptographic canary before any write.
        """
        assert self.config.db_path is not None
        vault = self._resolve_crypto_vault()

        if self.config.backup_path is None:
            raise IdentityVaultMigrationError(
                "A backup path or verified backup file is required before applying migration.",
                category="backup_verification_failed",
            )

        # Verify source schema & integrity read-only BEFORE creating backup or writing anything
        with _open_readonly_sqlite(
            self.config.db_path, label="Vault database", check_integrity=True
        ) as ro_conn:
            canary_checked, canary_ok = self._run_preflight_canary(ro_conn, vault)

        bp = self.config.backup_path
        if bp.exists() and bp.is_file():
            backup_res = verify_existing_backup(self.config.db_path, bp)
        else:
            backup_res = create_verified_backup(self.config.db_path, bp)

        interrupted_list = self.detect_interrupted_runs()
        run_id = str(uuid.uuid4())
        started_at = datetime.now(timezone.utc).isoformat()
        report = MigrationReport(
            run_id=run_id,
            status="running",
            started_at=started_at,
            mode="apply",
            target_key_id=vault._active_key_id,
            rotate_keys=self.config.rotate_keys,
            backup_path=backup_res.backup_path,
            interrupted_runs_detected=len(interrupted_list),
            canary_checked=canary_checked,
            canary_passed=canary_ok,
        )
        if self.config.resume and interrupted_list:
            report.resumed_from_run_id = str(interrupted_list[0]["run_id"])

        resolved_db = self.config.db_path.resolve()
        conn = sqlite3.connect(str(resolved_db), timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 30000")
            _assert_vault_schema(conn, check_integrity=False)

            conn.execute("BEGIN IMMEDIATE")
            try:
                self._ensure_checkpoint_table(conn)
                if self.config.resume and interrupted_list:
                    conn.execute(
                        """
                        UPDATE identity_vault_migration_runs
                        SET status = 'resumed', updated_at = ?
                        WHERE status IN ('running', 'failed', 'interrupted')
                        """,
                        (started_at,),
                    )
                conn.execute(
                    """
                    INSERT INTO identity_vault_migration_runs (
                        run_id, started_at, updated_at, completed_at, status,
                        target_key_id, rotate_keys, scanned, migrated_v1,
                        migrated_v2, rotated_v3, skipped, failed_count,
                        failure_categories_json
                    )
                    VALUES (?, ?, ?, NULL, 'running', ?, ?, 0, 0, 0, 0, 0, 0, ?)
                    """,
                    (
                        report.run_id,
                        report.started_at,
                        report.started_at,
                        vault._active_key_id,
                        int(self.config.rotate_keys),
                        self._checkpoint_payload(report),
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

            observation_floor = max(MIN_FAILURE_RATE_OBSERVATION_FLOOR, self.config.batch_size)
            last_hash: Optional[str] = None
            while True:
                if last_hash is None:
                    batch_rows = conn.execute(
                        """
                        SELECT entity_key_hash, entity_type, coarse_type, encrypted_label
                        FROM entity_identity_vault
                        ORDER BY entity_key_hash ASC
                        LIMIT ?
                        """,
                        (self.config.batch_size,),
                    ).fetchall()
                else:
                    batch_rows = conn.execute(
                        """
                        SELECT entity_key_hash, entity_type, coarse_type, encrypted_label
                        FROM entity_identity_vault
                        WHERE entity_key_hash > ?
                        ORDER BY entity_key_hash ASC
                        LIMIT ?
                        """,
                        (last_hash, self.config.batch_size),
                    ).fetchall()

                if not batch_rows:
                    break

                # Phase A (outside write transaction): classify, decrypt, verify hash, re-encrypt
                candidate_updates: list[tuple[str, str, str, str, str, str]] = []
                batch_counts: dict[str, int] = {k: 0 for k in _ACCOUNTED_BUCKET_ATTRS}
                batch_cats: dict[str, int] = {}
                batch_samples: list[str] = []

                for row in batch_rows:
                    outcome, cat, new_tok = self._classify_and_prepare_row(
                        vault,
                        row,
                        rotate_keys=self.config.rotate_keys,
                        encrypt_candidate=True,
                    )
                    if outcome in {"migrated_v1", "migrated_v2", "rotated_v3"}:
                        assert new_tok is not None
                        candidate_updates.append((
                            outcome,
                            new_tok,
                            str(row["entity_key_hash"]),
                            str(row["encrypted_label"]),
                            str(row["entity_type"]),
                            str(row["coarse_type"]),
                        ))
                    else:
                        batch_counts[outcome] += 1
                        if cat is not None:
                            batch_cats[cat] = batch_cats.get(cat, 0) + 1
                            if outcome != "skipped_legacy_disabled":
                                self._record_diagnostic_sample(
                                    batch_samples, row["entity_key_hash"]
                                )

                # Build staged cumulative report snapshot to persist atomically inside batch tx
                staged_scanned = report.total_scanned + len(batch_rows)
                staged = MigrationReport(
                    run_id=report.run_id,
                    status="running",
                    started_at=report.started_at,
                    completed_at=None,
                    total_scanned=staged_scanned,
                    migrated_v1=report.migrated_v1,
                    migrated_v2=report.migrated_v2,
                    rotated_v3=report.rotated_v3,
                    skipped_already_v3=report.skipped_already_v3 + batch_counts["skipped_already_v3"],
                    skipped_previous_key_v3=report.skipped_previous_key_v3 + batch_counts["skipped_previous_key_v3"],
                    skipped_legacy_disabled=report.skipped_legacy_disabled + batch_counts["skipped_legacy_disabled"],
                    skipped_unknown_key=report.skipped_unknown_key + batch_counts["skipped_unknown_key"],
                    skipped_hash_mismatch=report.skipped_hash_mismatch + batch_counts["skipped_hash_mismatch"],
                    skipped_corrupt=report.skipped_corrupt + batch_counts["skipped_corrupt"],
                    concurrent_skipped=report.concurrent_skipped,
                    failed_count=report.failed_count + batch_counts["failed_count"],
                    failure_categories=dict(report.failure_categories),
                    mode=report.mode,
                    target_key_id=report.target_key_id,
                    rotate_keys=report.rotate_keys,
                    backup_path=report.backup_path,
                    resumed_from_run_id=report.resumed_from_run_id,
                    interrupted_runs_detected=report.interrupted_runs_detected,
                    canary_checked=report.canary_checked,
                    canary_passed=report.canary_passed,
                    batches_committed=report.batches_committed + 1,
                    sample_entity_refs=list(report.sample_entity_refs),
                )
                for c_key, c_val in batch_cats.items():
                    staged.failure_categories[c_key] = staged.failure_categories.get(c_key, 0) + c_val
                for s_ref in batch_samples:
                    if len(staged.sample_entity_refs) < MAX_DIAGNOSTIC_SAMPLE_REFS and s_ref not in staged.sample_entity_refs:
                        staged.sample_entity_refs.append(s_ref)

                # Phase B (inside BEGIN IMMEDIATE): CAS updates + checkpoint update atomically
                conn.execute("BEGIN IMMEDIATE")
                try:
                    for outcome, new_tok, ehash, old_tok, etype, ctype in candidate_updates:
                        cur = conn.execute(
                            """
                            UPDATE entity_identity_vault
                            SET encrypted_label = ?
                            WHERE entity_key_hash = ?
                              AND encrypted_label = ?
                              AND entity_type = ?
                              AND coarse_type = ?
                            """,
                            (new_tok, ehash, old_tok, etype, ctype),
                        )
                        if cur.rowcount == 1:
                            setattr(staged, outcome, getattr(staged, outcome) + 1)
                        else:
                            staged.concurrent_skipped += 1
                            staged.failure_categories["concurrent_update"] = (
                                staged.failure_categories.get("concurrent_update", 0) + 1
                            )
                            self._record_diagnostic_sample(staged.sample_entity_refs, ehash)

                    staged.assert_accounting_balanced()
                    incremental_exceeded = (
                        staged.total_scanned >= observation_floor
                        and staged.total_unresolved_failures() > 0
                        and staged.failure_rate() > self.config.max_failure_rate
                    )
                    if incremental_exceeded:
                        # Roll back this threshold-breaching batch atomically (writes + counters),
                        # then persist status='failed' with the previously committed batches' counters intact.
                        conn.execute("ROLLBACK")
                        aborted_rate = staged.failure_rate()
                        aborted_at = datetime.now(timezone.utc).isoformat()
                        report.status = "failed"
                        report.completed_at = aborted_at
                        report.error_message = (
                            f"Incremental failure rate {aborted_rate:.4f} exceeded max_failure_rate "
                            f"{self.config.max_failure_rate:.4f} at {staged.total_scanned} scanned records."
                        )
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            self._sync_checkpoint_row(conn, report)
                            conn.execute("COMMIT")
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                        logger.warning(
                            "IdentityVaultMigrator apply aborted incrementally "
                            "[status=failed scanned=%d failure_rate=%.4f max_failure_rate=%.4f]",
                            staged.total_scanned,
                            aborted_rate,
                            self.config.max_failure_rate,
                        )
                        raise IdentityVaultMigrationError(
                            report.error_message,
                            category="failure_rate_exceeded",
                        )

                    self._sync_checkpoint_row(conn, staged)
                    conn.execute("COMMIT")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise

                report = staged
                last_hash = str(batch_rows[-1]["entity_key_hash"])
                if len(batch_rows) < self.config.batch_size:
                    break

            report.completed_at = datetime.now(timezone.utc).isoformat()
            unresolved = report.total_unresolved_failures()
            exceeded_rate = (
                unresolved > 0 and report.failure_rate() > self.config.max_failure_rate
            )
            if exceeded_rate:
                report.status = "failed"
                report.error_message = (
                    f"Failure rate {report.failure_rate():.4f} exceeded max_failure_rate "
                    f"{self.config.max_failure_rate:.4f}."
                )
            elif unresolved > 0:
                report.status = "completed_with_failures"
            elif report.concurrent_skipped > 0:
                report.status = TERMINAL_WARNING_STATUS
                report.error_message = (
                    f"Migration skipped {report.concurrent_skipped} concurrently modified record(s); "
                    "independent --verify is mandatory."
                )
            else:
                report.status = "completed"

            conn.execute("BEGIN IMMEDIATE")
            try:
                self._sync_checkpoint_row(conn, report)
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

            conn.execute("PRAGMA wal_checkpoint(PASSIVE)")

            if report.failure_categories:
                cats_str = ",".join(
                    f"{k}={v}" for k, v in sorted(report.failure_categories.items())
                )
                sample_part = (
                    f" sample_entity_refs={','.join(report.sample_entity_refs)}"
                    if report.sample_entity_refs
                    else ""
                )
                logger.warning(
                    "IdentityVaultMigrator apply finished with status=%s [categories=%s%s]",
                    report.status,
                    cats_str,
                    sample_part,
                )

            if exceeded_rate:
                raise IdentityVaultMigrationError(
                    report.error_message or "Migration failure rate exceeded threshold.",
                    category="failure_rate_exceeded",
                )

            report.assert_accounting_balanced()
            return report
        finally:
            conn.close()

    def verify(self) -> MigrationReport:
        """
        Execute strictly read-only full cryptographic verification of the Identity Vault.

        Checks schema, SQLite integrity, envelope syntax/canonicalization, key ID,
        AEAD GCM / v3 AAD record binding, UTF-8 validity, entity hash consistency,
        and entity context across every row without mutating or rewriting records.
        """
        assert self.config.db_path is not None
        vault = self._resolve_crypto_vault()
        run_id = str(uuid.uuid4())
        started_at = datetime.now(timezone.utc).isoformat()
        report = MigrationReport(
            run_id=run_id,
            status="verified",
            started_at=started_at,
            mode="verify",
            target_key_id=vault._active_key_id,
            rotate_keys=False,
        )

        with _open_readonly_sqlite(
            self.config.db_path, label="Vault database", check_integrity=True
        ) as conn:
            for batch in self._iter_keyset_batches(conn, self.config.batch_size):
                for row in batch:
                    report.total_scanned += 1
                    outcome, cat, _ = self._classify_and_prepare_row(
                        vault,
                        row,
                        rotate_keys=False,
                        encrypt_candidate=False,
                    )
                    if outcome == "migrated_v1":
                        report.remaining_v1 += 1
                        report.failed_count += 1
                        report.failure_categories["unmigrated_v1"] = (
                            report.failure_categories.get("unmigrated_v1", 0) + 1
                        )
                        self._record_diagnostic_sample(
                            report.sample_entity_refs, row["entity_key_hash"]
                        )
                    elif outcome == "migrated_v2":
                        report.remaining_v2 += 1
                        report.failed_count += 1
                        report.failure_categories["unmigrated_v2"] = (
                            report.failure_categories.get("unmigrated_v2", 0) + 1
                        )
                        self._record_diagnostic_sample(
                            report.sample_entity_refs, row["entity_key_hash"]
                        )
                    elif outcome == "skipped_legacy_disabled":
                        report.remaining_v1 += 1
                        report.skipped_legacy_disabled += 1
                        if cat is not None:
                            report.failure_categories[cat] = (
                                report.failure_categories.get(cat, 0) + 1
                            )
                        self._record_diagnostic_sample(
                            report.sample_entity_refs, row["entity_key_hash"]
                        )
                    else:
                        setattr(report, outcome, getattr(report, outcome) + 1)
                        if cat is not None:
                            report.failure_categories[cat] = (
                                report.failure_categories.get(cat, 0) + 1
                            )
                            self._record_diagnostic_sample(
                                report.sample_entity_refs, row["entity_key_hash"]
                            )

        report.completed_at = datetime.now(timezone.utc).isoformat()
        report.assert_accounting_balanced()

        has_unmigrated = report.remaining_v1 > 0 or report.remaining_v2 > 0
        has_disallowed_prev = (
            report.skipped_previous_key_v3 > 0
            and not self.config.allow_previous_key_v3_in_verify
        )
        preserved_failures = (
            report.skipped_unknown_key
            + report.skipped_hash_mismatch
            + report.skipped_corrupt
            + report.skipped_legacy_disabled
            + report.failed_count
        )
        has_disallowed_failures = (
            preserved_failures > 0
            and not self.config.allow_preserved_failures_in_verify
        )
        passed = not (has_unmigrated or has_disallowed_prev or has_disallowed_failures)
        report.verification_passed = passed
        report.status = "verified" if passed else "failed"

        if not passed and report.failure_categories:
            cats_str = ",".join(
                f"{k}={v}" for k, v in sorted(report.failure_categories.items())
            )
            refs_str = ",".join(report.sample_entity_refs)
            logger.warning(
                "IdentityVaultMigrator verify failed [categories=%s sample_entity_refs=%s]",
                cats_str,
                refs_str,
            )
        return report



@dataclass(frozen=True)
class BackupVerificationResult:
    """Verified online SQLite backup metadata."""

    source_path: str
    backup_path: str
    created_at: str
    source_row_count: int
    backup_row_count: int
    backup_size_bytes: int
    integrity_check_ok: bool
    self_contained: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_path": self.source_path,
            "backup_path": self.backup_path,
            "created_at": self.created_at,
            "source_row_count": self.source_row_count,
            "backup_row_count": self.backup_row_count,
            "backup_size_bytes": self.backup_size_bytes,
            "integrity_check_ok": self.integrity_check_ok,
            "self_contained": self.self_contained,
        }


def _open_backup_source_sqlite(db_path: Path) -> sqlite3.Connection:
    """
    Open an existing SQLite vault database in URI read-only mode (`?mode=ro`) with
    `PRAGMA query_only = ON` for consistent `sqlite3.Connection.backup()`.

    Includes active committed WAL frames without auto-checkpointing the source DB
    on close. Note that SQLite WAL readers may map/initialize the `-shm` shared-memory
    index on the filesystem when opening a WAL-mode database.
    """
    resolved = _validate_existing_file_path(db_path, label="Source vault database")
    uri = f"{resolved.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA query_only = ON")
        _assert_vault_schema(conn, check_integrity=False)
        return conn
    except Exception:
        conn.close()
        raise


def verify_existing_backup(
    vault_db_path: Path,
    backup_file_path: Path,
) -> BackupVerificationResult:
    """Verify an existing SQLite backup matches schema, integrity, and source row count."""
    resolved_src = _validate_existing_file_path(vault_db_path, label="Source vault database").resolve()
    resolved_bak = _validate_existing_file_path(backup_file_path, label="Backup vault database").resolve()

    if resolved_bak == resolved_src or (
        resolved_src.exists() and resolved_bak.exists() and os.path.samefile(resolved_src, resolved_bak)
    ):
        raise IdentityVaultMigrationError(
            "Backup path cannot refer to the source vault database file.",
            category="backup_verification_failed",
        )

    with closing(_open_backup_source_sqlite(resolved_src)) as src_conn:
        src_count = int(
            src_conn.execute("SELECT COUNT(*) FROM entity_identity_vault").fetchone()[0]
        )

    try:
        with _open_readonly_sqlite(
            resolved_bak, label="Backup vault database", check_integrity=True
        ) as bak_conn:
            bak_count = int(
                bak_conn.execute("SELECT COUNT(*) FROM entity_identity_vault").fetchone()[0]
            )
            jmode = str(bak_conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
    except IdentityVaultMigrationError as exc:
        raise IdentityVaultMigrationError(
            f"Backup verification failed: {exc}",
            category="backup_verification_failed",
        ) from exc
    except sqlite3.DatabaseError as exc:
        raise IdentityVaultMigrationError(
            "Backup file failed SQLite integrity verification.",
            category="backup_verification_failed",
        ) from exc

    if bak_count != src_count:
        raise IdentityVaultMigrationError(
            f"Backup row count ({bak_count}) does not match source ({src_count}).",
            category="backup_verification_failed",
        )

    wal_sidecar = Path(f"{resolved_bak}-wal")
    self_contained = (jmode != "wal") and (not wal_sidecar.exists() or wal_sidecar.stat().st_size == 0)
    if not self_contained:
        raise IdentityVaultMigrationError(
            "Backup database is not self-contained (unexpected active WAL state).",
            category="backup_verification_failed",
        )

    return BackupVerificationResult(
        source_path=str(resolved_src),
        backup_path=str(resolved_bak),
        created_at=datetime.fromtimestamp(resolved_bak.stat().st_mtime, tz=timezone.utc).isoformat(),
        source_row_count=src_count,
        backup_row_count=bak_count,
        backup_size_bytes=resolved_bak.stat().st_size,
        integrity_check_ok=True,
        self_contained=True,
    )


def create_verified_backup(
    vault_db_path: Path,
    backup_dir: Path,
    *,
    min_free_bytes_multiplier: float = 1.25,
) -> BackupVerificationResult:
    """
    Create a self-contained, verified online SQLite backup using `sqlite3.Connection.backup()`.

    Includes uncheckpointed committed WAL data, checks free disk space before writing,
    rejects source/destination collisions, and runs post-backup `PRAGMA integrity_check`
    and row-count parity verification. Never deletes created backups automatically.
    """
    resolved_src = _validate_existing_file_path(vault_db_path, label="Source vault database").resolve()
    raw_dir = Path(backup_dir).expanduser()
    if raw_dir.exists() and raw_dir.is_file():
        raise IdentityVaultMigrationError(
            "backup_dir must be a directory path, not an existing file.",
            category="backup_verification_failed",
        )
    raw_dir.mkdir(parents=True, exist_ok=True)
    resolved_dir = raw_dir.resolve()
    if resolved_dir == resolved_src:
        raise IdentityVaultMigrationError(
            "Backup destination cannot be identical to source vault database.",
            category="backup_verification_failed",
        )

    src_size = resolved_src.stat().st_size
    wal_path = Path(f"{resolved_src}-wal")
    wal_size = wal_path.stat().st_size if wal_path.exists() else 0
    required_bytes = int(max(src_size + wal_size + 1024 * 1024, (src_size + wal_size) * min_free_bytes_multiplier))
    free_bytes = int(shutil.disk_usage(str(resolved_dir))[2])
    if free_bytes < required_bytes:
        raise IdentityVaultMigrationError(
            f"Insufficient free disk space for backup (required={required_bytes} bytes, available={free_bytes} bytes).",
            category="backup_verification_failed",
        )

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    unique_suffix = secrets.token_hex(4)
    backup_file = (resolved_dir / f"{resolved_src.stem}_backup_{stamp}_{unique_suffix}.db").resolve()
    if backup_file == resolved_src or backup_file.exists():
        raise IdentityVaultMigrationError(
            "Generated backup destination collides with an existing file or source database.",
            category="backup_verification_failed",
        )

    with closing(_open_backup_source_sqlite(resolved_src)) as src_conn:
        src_count = int(
            src_conn.execute("SELECT COUNT(*) FROM entity_identity_vault").fetchone()[0]
        )
        dst_conn = sqlite3.connect(str(backup_file), timeout=30)
        try:
            src_conn.backup(dst_conn, pages=1000)
            dst_conn.execute("PRAGMA journal_mode = DELETE")
            dst_conn.commit()
        finally:
            dst_conn.close()

    verified = verify_existing_backup(resolved_src, backup_file)
    if verified.backup_row_count != src_count:
        raise IdentityVaultMigrationError(
            "Source vault changed during backup; backup row count parity failed.",
            category="backup_verification_failed",
        )
    return verified

