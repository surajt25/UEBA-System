"""
Unit & security regression tests for Phase 1C (SEC-01) Batch 3A:
Historical Identity Vault Migration Engine.
"""

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from config import settings as settings_module
from config.settings import AppConfig, FeatureStoreConfig, IdentityVaultConfig
from entities.identity_vault import IdentityVault, IdentityVaultDecryptionError, parse_aead_envelope_parts
from entities.identity_vault_migration import (
    IdentityVaultMigrationError,
    IdentityVaultMigrator,
    MigrationConfig,
    MigrationReport,
    create_verified_backup,
    verify_existing_backup,
)
from scripts.migrate_identity_vault import main as migration_cli_main

TEST_HMAC_KEY = hashlib.sha256(b"ueba-migration-test-hmac-key").digest().hex()
TEST_KEY_V1_MIG = hashlib.sha256(b"ueba-migration-test-aes-key-01").digest().hex()
TEST_KEY_PREV_A = hashlib.sha256(b"ueba-migration-test-aes-prev-a").digest().hex()
TEST_KEY_NEW_ACT = hashlib.sha256(b"ueba-migration-test-aes-new-act").digest().hex()


def _make_legacy_v1_token(hmac_key: str, label: str, nonce: bytes | None = None) -> str:
    """Deterministic test helper matching historical v1 XOR-HMAC format."""
    import base64
    import hmac
    import secrets

    raw_hmac = hmac_key.encode("utf-8")
    enc_key = hashlib.sha256(b"identity-vault-enc-v1:" + raw_hmac).digest()
    mac_key = hashlib.sha256(b"identity-vault-mac-v1:" + raw_hmac).digest()
    iv = nonce if nonce is not None else secrets.token_bytes(16)
    pt = label.encode("utf-8")
    blocks: list[bytes] = []
    cnt = 0
    gen = 0
    while gen < len(pt):
        b = hashlib.sha256(enc_key + iv + cnt.to_bytes(4, "big")).digest()
        blocks.append(b)
        gen += len(b)
        cnt += 1
    stream = b"".join(blocks)[: len(pt)]
    ct = bytes(a ^ b for a, b in zip(pt, stream))
    tag = hmac.new(mac_key, b"v1" + iv + ct, hashlib.sha256).digest()
    return "v1:" + base64.urlsafe_b64encode(iv + ct + tag).decode("ascii")


def _make_legacy_v2_token(key_hex: str, key_id: str, label: str) -> str:
    """Deterministic test helper matching historical unbound v2 AES-GCM format."""
    import base64
    import secrets
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    aead = AESGCM(bytes.fromhex(key_hex))
    nonce = secrets.token_bytes(12)
    aad = f"ueba-identity-vault:v2:{key_id}".encode("utf-8")
    ct_tag = aead.encrypt(nonce, label.encode("utf-8"), aad)
    return f"v2:{key_id}:{base64.urlsafe_b64encode(nonce + ct_tag).decode('ascii').rstrip('=')}"


def _build_vault_cfg(
    *,
    active_key_id: str = "vault-key-02",
    encryption_key: str = TEST_KEY_NEW_ACT,
    previous_keys: str = f"vault-key-01:{TEST_KEY_PREV_A}",
    allow_legacy_v1: bool = True,
    hmac_key: str = TEST_HMAC_KEY,
) -> AppConfig:
    return AppConfig(
        environment="development",
        feature_store=FeatureStoreConfig(hmac_key=hmac_key),
        identity_vault=IdentityVaultConfig(
            enabled=True,
            encryption_key=encryption_key,
            active_key_id=active_key_id,
            previous_keys=previous_keys,
            allow_legacy_v1=allow_legacy_v1,
        ),
    )


def _create_empty_vault_db(db_path: Path) -> None:
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS entity_identity_vault (
                entity_key_hash TEXT PRIMARY KEY,
                entity_type TEXT NOT NULL,
                coarse_type TEXT NOT NULL,
                encrypted_label TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_identity_vault_coarse
            ON entity_identity_vault (coarse_type)
        """)
        conn.commit()


def _hash_entity(hmac_key: str, canonical_id: str) -> str:
    import hmac

    return hmac.new(
        hmac_key.encode("utf-8"),
        f"entity:{canonical_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


class TestVaultInventoryAndConfig(unittest.TestCase):
    """Stage 2 tests: MigrationConfig validation and read-only inventory."""

    def test_config_validation_rejects_unsafe_values(self):
        with self.assertRaises(ValueError):
            MigrationConfig(batch_size=0)
        with self.assertRaises(ValueError):
            MigrationConfig(batch_size=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            MigrationConfig(mode="invalid_mode")
        with self.assertRaises(ValueError):
            MigrationConfig(max_failure_rate=1.5)
        with self.assertRaises(ValueError):
            MigrationConfig(max_failure_rate=float("nan"))
        with self.assertRaises(ValueError):
            MigrationConfig(active_key_id=" bad key id ")

    def test_inventory_invalid_path_and_invalid_schema_do_not_create_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_db = Path(tmpdir) / "does_not_exist.db"
            migrator = IdentityVaultMigrator(
                MigrationConfig(db_path=missing_db, mode="inventory")
            )
            with self.assertRaises(IdentityVaultMigrationError) as ctx:
                migrator.inspect_vault_inventory()
            self.assertEqual(ctx.exception.category, "invalid_path")
            self.assertFalse(missing_db.exists())

            wrong_schema_db = Path(tmpdir) / "other.db"
            with closing(sqlite3.connect(str(wrong_schema_db))) as conn:
                conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
                conn.commit()
            migrator2 = IdentityVaultMigrator(
                MigrationConfig(db_path=wrong_schema_db, mode="inventory")
            )
            with self.assertRaises(IdentityVaultMigrationError) as ctx2:
                migrator2.inspect_vault_inventory()
            self.assertEqual(ctx2.exception.category, "invalid_schema")

    def test_inventory_classifies_records_keyset_pagination_non_mutating(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "vault.db"
            _create_empty_vault_db(db_path)

            cfg_active = _build_vault_cfg()
            cfg_prev = _build_vault_cfg(
                active_key_id="vault-key-01",
                encryption_key=TEST_KEY_PREV_A,
                previous_keys="",
            )

            rows_to_insert: list[tuple[str, str, str, str, str, str]] = []
            ts = "2026-12-08T10:00:00+00:00"

            # Insert 25 v1 rows across entity types
            for idx in range(25):
                cid = f"C:\\Users\\alice\\file_{idx}.txt"
                rows_to_insert.append((
                    _hash_entity(TEST_HMAC_KEY, cid),
                    "file_resource",
                    "file",
                    _make_legacy_v1_token(TEST_HMAC_KEY, cid),
                    '{"ext":"txt"}',
                    ts,
                ))

            # Insert 4 v2 rows (2 active key, 2 prev key)
            for idx in range(2):
                cid = f"10.0.1.{10 + idx}"
                rows_to_insert.append((
                    _hash_entity(TEST_HMAC_KEY, cid),
                    "network_endpoint",
                    "network",
                    _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", cid),
                    '{"is_internal":true}',
                    ts,
                ))
            for idx in range(2):
                cid = f"198.51.100.{20 + idx}"
                rows_to_insert.append((
                    _hash_entity(TEST_HMAC_KEY, cid),
                    "network_endpoint",
                    "network",
                    _make_legacy_v2_token(TEST_KEY_PREV_A, "vault-key-01", cid),
                    '{"is_internal":false}',
                    ts,
                ))

            # Insert 3 v3 active rows and 2 v3 previous-key rows
            with patch.object(settings_module, "settings", cfg_active):
                v_act = IdentityVault(hmac_key=TEST_HMAC_KEY, db_path=None)
            with patch.object(settings_module, "settings", cfg_prev):
                v_prev = IdentityVault(hmac_key=TEST_HMAC_KEY, db_path=None)

            for idx in range(3):
                cid = f"velox\\user_{idx}"
                ehash = v_act.hash_entity(cid)
                rows_to_insert.append((
                    ehash,
                    "human_user",
                    "user",
                    v_act.encrypt_label(cid, entity_key_hash=ehash, entity_type="human_user", coarse_type="user"),
                    '{"secret_meta":"do_not_log_me"}',
                    ts,
                ))
            for idx in range(2):
                cid = f"wkst-{idx:02d}"
                ehash = v_prev.hash_entity(cid)
                rows_to_insert.append((
                    ehash,
                    "workstation",
                    "host",
                    v_prev.encrypt_label(cid, entity_key_hash=ehash, entity_type="workstation", coarse_type="host"),
                    "{}",
                    ts,
                ))

            # Insert 1 malformed, 1 empty, 1 unsupported envelope
            rows_to_insert.append((
                _hash_entity(TEST_HMAC_KEY, "malformed-ent"),
                "process",
                "process",
                "v3:vault-key-02:not!valid",
                "{}",
                ts,
            ))
            rows_to_insert.append((
                _hash_entity(TEST_HMAC_KEY, "empty-ent"),
                "process",
                "process",
                "",
                "{}",
                ts,
            ))
            rows_to_insert.append((
                _hash_entity(TEST_HMAC_KEY, "unsupported-ent"),
                "process",
                "process",
                "v9:future-key:abcd",
                "{}",
                ts,
            ))

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    rows_to_insert,
                )
                conn.commit()
                dv_before = conn.execute("PRAGMA data_version").fetchone()[0]

            # Non-aligned batch size = 7 across 37 rows (no active keys required for structural inventory)
            migrator = IdentityVaultMigrator(
                MigrationConfig(
                    db_path=db_path,
                    batch_size=7,
                    mode="inventory",
                    active_key_id="vault-key-02",
                )
            )
            inv = migrator.inspect_vault_inventory(known_key_ids={"vault-key-01", "vault-key-02"})

            with closing(sqlite3.connect(str(db_path))) as conn:
                dv_after = conn.execute("PRAGMA data_version").fetchone()[0]

            self.assertEqual(dv_before, dv_after)
            self.assertEqual(inv.total_rows, 37)
            self.assertEqual(inv.version_distribution["v1"], 25)
            self.assertEqual(inv.version_distribution["v2"], 4)
            self.assertEqual(inv.version_distribution["v3"], 5)
            self.assertEqual(inv.version_distribution["malformed"], 2)
            self.assertEqual(inv.version_distribution["unsupported"], 1)
            self.assertEqual(inv.empty_ciphertext_count, 1)
            self.assertEqual(inv.key_id_distribution["v2:vault-key-02"], 2)
            self.assertEqual(inv.key_id_distribution["v2:vault-key-01"], 2)
            self.assertEqual(inv.key_id_distribution["v3:vault-key-02"], 3)
            self.assertEqual(inv.key_id_distribution["v3:vault-key-01"], 2)
            self.assertEqual(inv.key_status_distribution["active"], 5)
            self.assertEqual(inv.key_status_distribution["previous"], 4)

            serialized = str(inv.to_dict())
            self.assertNotIn("do_not_log_me", serialized)
            self.assertNotIn("velox\\user_0", serialized)
            self.assertNotIn("v1:", serialized)


class TestVaultVerifiedBackup(unittest.TestCase):
    """Stage 3 tests: online SQLite WAL backup and verification."""

    def test_wal_resident_data_included_in_self_contained_verified_backup(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            backup_dir = root / "backups"
            _create_empty_vault_db(db_path)

            # Disable auto-checkpoint on writer connection so new committed rows stay in -wal only!
            writer_conn = sqlite3.connect(str(db_path), timeout=30)
            try:
                writer_conn.execute("PRAGMA wal_autocheckpoint = 0")
                ts = "2026-12-08T10:00:00+00:00"
                rows = [
                    (
                        _hash_entity(TEST_HMAC_KEY, f"wal-entity-{i}"),
                        "human_user",
                        "user",
                        _make_legacy_v1_token(TEST_HMAC_KEY, f"wal-entity-{i}"),
                        "{}",
                        ts,
                    )
                    for i in range(40)
                ]
                writer_conn.executemany(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    rows,
                )
                writer_conn.commit()

                wal_file = Path(f"{db_path}-wal")
                self.assertTrue(wal_file.exists())
                self.assertGreater(wal_file.stat().st_size, 0)

                res = create_verified_backup(db_path, backup_dir)
                self.assertTrue(res.integrity_check_ok)
                self.assertTrue(res.self_contained)
                self.assertEqual(res.source_row_count, 40)
                self.assertEqual(res.backup_row_count, 40)

                bak_path = Path(res.backup_path)
                self.assertTrue(bak_path.exists())

                # Copy backup alone to a fresh isolated directory without any sidecars and verify readability
                isolated_dir = root / "isolated"
                isolated_dir.mkdir()
                copied_bak = isolated_dir / "moved_backup.db"
                copied_bak.write_bytes(bak_path.read_bytes())
                with closing(sqlite3.connect(f"{copied_bak.resolve().as_uri()}?mode=ro", uri=True)) as ro:
                    cnt = ro.execute("SELECT COUNT(*) FROM entity_identity_vault").fetchone()[0]
                    ic = ro.execute("PRAGMA integrity_check").fetchone()[0]
                self.assertEqual(cnt, 40)
                self.assertEqual(ic, "ok")
            finally:
                writer_conn.close()

    def test_backup_rejects_same_file_corrupt_backup_and_insufficient_disk_space(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            _create_empty_vault_db(db_path)
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        _hash_entity(TEST_HMAC_KEY, "u1"),
                        "human_user",
                        "user",
                        _make_legacy_v1_token(TEST_HMAC_KEY, "u1"),
                        "{}",
                        "2026-12-08T10:00:00+00:00",
                    ),
                )
                conn.commit()

            with self.assertRaises(IdentityVaultMigrationError) as ctx_same:
                create_verified_backup(db_path, db_path)
            self.assertEqual(ctx_same.exception.category, "backup_verification_failed")

            with self.assertRaises(IdentityVaultMigrationError) as ctx_verify_same:
                verify_existing_backup(db_path, db_path)
            self.assertEqual(ctx_verify_same.exception.category, "backup_verification_failed")

            corrupt_bak = root / "corrupt.db"
            corrupt_bak.write_bytes(b"not a sqlite db at all")
            with self.assertRaises(IdentityVaultMigrationError) as ctx_corrupt:
                verify_existing_backup(db_path, corrupt_bak)
            self.assertEqual(ctx_corrupt.exception.category, "backup_verification_failed")

            # Disk space failure simulation via shutil.disk_usage mock
            with patch(
                "entities.identity_vault_migration.shutil.disk_usage",
                return_value=(1000, 999, 1),
            ):
                with self.assertRaises(IdentityVaultMigrationError) as ctx_space:
                    create_verified_backup(db_path, root / "bak_out")
                self.assertEqual(ctx_space.exception.category, "backup_verification_failed")


class TestVaultMigrationEngineAndCheckpoints(unittest.TestCase):
    """Stage 4 & 5 tests: dry-run, v1/v2->v3, key rotation, CAS, rollback, resume."""

    def test_dry_run_non_mutating_and_no_checkpoint_table(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "vault.db"
            _create_empty_vault_db(db_path)
            ts = "2026-12-08T09:00:00+00:00"
            cids = ["velox\\alice", "DESKTOP-01", "198.51.100.7"]
            rows = [
                (
                    _hash_entity(TEST_HMAC_KEY, cids[0]),
                    "human_user",
                    "user",
                    _make_legacy_v1_token(TEST_HMAC_KEY, cids[0]),
                    "{}",
                    ts,
                ),
                (
                    _hash_entity(TEST_HMAC_KEY, cids[1]),
                    "workstation",
                    "host",
                    _make_legacy_v2_token(TEST_KEY_PREV_A, "vault-key-01", cids[1]),
                    "{}",
                    ts,
                ),
                (
                    _hash_entity(TEST_HMAC_KEY, cids[2]),
                    "network_endpoint",
                    "network",
                    _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", cids[2]),
                    "{}",
                    ts,
                ),
            ]
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", rows)
                conn.commit()
                snap_before = conn.execute(
                    "SELECT entity_key_hash, encrypted_label, updated_at FROM entity_identity_vault ORDER BY entity_key_hash"
                ).fetchall()
                dv_before = conn.execute("PRAGMA data_version").fetchone()[0]

            cfg = _build_vault_cfg()
            with patch.object(settings_module, "settings", cfg):
                report = IdentityVaultMigrator(
                    MigrationConfig(db_path=db_path, batch_size=2, mode="dry_run")
                ).dry_run()

            with closing(sqlite3.connect(str(db_path))) as conn:
                snap_after = conn.execute(
                    "SELECT entity_key_hash, encrypted_label, updated_at FROM entity_identity_vault ORDER BY entity_key_hash"
                ).fetchall()
                dv_after = conn.execute("PRAGMA data_version").fetchone()[0]
                cp_tbl = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='identity_vault_migration_runs'"
                ).fetchone()

            self.assertEqual(dv_before, dv_after)
            self.assertEqual(snap_before, snap_after)
            self.assertIsNone(cp_tbl)
            self.assertEqual(report.status, "dry_run")
            self.assertEqual(report.total_scanned, 3)
            self.assertEqual(report.migrated_v1, 1)
            self.assertEqual(report.migrated_v2, 2)
            report.assert_accounting_balanced()

    def test_v1_v2_upgrade_key_rotation_toggle_timestamp_and_idempotency(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            bak_dir = root / "backups"
            _create_empty_vault_db(db_path)

            cfg_active = _build_vault_cfg()
            cfg_prev = _build_vault_cfg(
                active_key_id="vault-key-01",
                encryption_key=TEST_KEY_PREV_A,
                previous_keys="",
            )
            with patch.object(settings_module, "settings", cfg_active):
                v_act = IdentityVault(hmac_key=TEST_HMAC_KEY, db_path=None)
            with patch.object(settings_module, "settings", cfg_prev):
                v_prev = IdentityVault(hmac_key=TEST_HMAC_KEY, db_path=None)

            samples = [
                ("velox\\alice_üser", "human_user", "user", "2026-12-01T01:00:00+00:00", "v1"),
                ("WKST-ALPHA", "workstation", "host", "2026-12-02T02:00:00+00:00", "v1"),
                ("93.184.216.34", "network_endpoint", "network", "2026-12-03T03:00:00+00:00", "v2_act"),
                ("198.51.100.9", "network_endpoint", "network", "2026-12-04T04:00:00+00:00", "v2_prev"),
                ("C:\\Temp\\日本語_file.docx", "file_resource", "file", "2026-12-05T05:00:00+00:00", "v3_act"),
                ("svc_backup_01", "service_account", "user", "2026-12-06T06:00:00+00:00", "v3_prev"),
            ]
            rows = []
            tok_by_hash = {}
            ts_by_hash = {}
            label_by_hash = {}
            for cid, etype, ctype, ts_val, kind in samples:
                ehash = v_act.hash_entity(cid)
                label_by_hash[ehash] = cid
                ts_by_hash[ehash] = ts_val
                if kind == "v1":
                    tok = _make_legacy_v1_token(TEST_HMAC_KEY, cid)
                elif kind == "v2_act":
                    tok = _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", cid)
                elif kind == "v2_prev":
                    tok = _make_legacy_v2_token(TEST_KEY_PREV_A, "vault-key-01", cid)
                elif kind == "v3_act":
                    tok = v_act.encrypt_label(cid, entity_key_hash=ehash, entity_type=etype, coarse_type=ctype)
                else:
                    tok = v_prev.encrypt_label(cid, entity_key_hash=ehash, entity_type=etype, coarse_type=ctype)
                tok_by_hash[ehash] = tok
                rows.append((ehash, etype, ctype, tok, "{}", ts_val))

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", rows)
                conn.commit()

            # 1. Default apply (rotate_keys=False): upgrades v1 & v2, skips active v3, preserves prev-key v3
            with patch.object(settings_module, "settings", cfg_active):
                r1 = IdentityVaultMigrator(
                    MigrationConfig(db_path=db_path, batch_size=2, mode="apply", backup_path=bak_dir, rotate_keys=False)
                ).apply()

            self.assertEqual(r1.status, "completed")
            self.assertEqual(r1.total_scanned, 6)
            self.assertEqual(r1.migrated_v1, 2)
            self.assertEqual(r1.migrated_v2, 2)
            self.assertEqual(r1.rotated_v3, 0)
            self.assertEqual(r1.skipped_already_v3, 1)
            self.assertEqual(r1.skipped_previous_key_v3, 1)
            r1.assert_accounting_balanced()

            v3_act_hash = _hash_entity(TEST_HMAC_KEY, "C:\\Temp\\日本語_file.docx")
            v3_prev_hash = _hash_entity(TEST_HMAC_KEY, "svc_backup_01")
            with closing(sqlite3.connect(str(db_path))) as conn:
                after_r1 = {
                    r[0]: (r[1], r[2])
                    for r in conn.execute("SELECT entity_key_hash, encrypted_label, updated_at FROM entity_identity_vault").fetchall()
                }
            # Timestamps preserved everywhere; active v3 & prev v3 tokens untouched verbatim!
            for h, (_, upd) in after_r1.items():
                self.assertEqual(upd, ts_by_hash[h])
            self.assertEqual(after_r1[v3_act_hash][0], tok_by_hash[v3_act_hash])
            self.assertEqual(after_r1[v3_prev_hash][0], tok_by_hash[v3_prev_hash])

            # 2. Explicit rotate_keys=True: rotates only previous-key v3; leaves already active v3 untouched
            with patch.object(settings_module, "settings", cfg_active):
                r2 = IdentityVaultMigrator(
                    MigrationConfig(db_path=db_path, batch_size=2, mode="apply", backup_path=bak_dir, rotate_keys=True)
                ).apply()

            self.assertEqual(r2.status, "completed")
            self.assertEqual(r2.rotated_v3, 1)
            self.assertEqual(r2.skipped_already_v3, 5)
            self.assertEqual(r2.migrated_v1, 0)
            self.assertEqual(r2.migrated_v2, 0)
            r2.assert_accounting_balanced()

            # 3. Repeated completed run produces zero token rewrites!
            with closing(sqlite3.connect(str(db_path))) as conn:
                snap_before_r3 = dict(
                    conn.execute("SELECT entity_key_hash, encrypted_label FROM entity_identity_vault").fetchall()
                )
            with patch.object(settings_module, "settings", cfg_active):
                r3 = IdentityVaultMigrator(
                    MigrationConfig(db_path=db_path, batch_size=2, mode="apply", backup_path=bak_dir, rotate_keys=True)
                ).apply()
            with closing(sqlite3.connect(str(db_path))) as conn:
                snap_after_r3 = dict(
                    conn.execute("SELECT entity_key_hash, encrypted_label FROM entity_identity_vault").fetchall()
                )
            self.assertEqual(snap_before_r3, snap_after_r3)
            self.assertEqual(r3.skipped_already_v3, 6)
            self.assertEqual(r3.migrated_v1 + r3.migrated_v2 + r3.rotated_v3, 0)

            # Verify decryption of all 6 rows even with allow_legacy_v1=False and previous_keys=""
            cfg_strict = _build_vault_cfg(previous_keys="", allow_legacy_v1=False)
            with patch.object(settings_module, "settings", cfg_strict):
                v_strict = IdentityVault(hmac_key=TEST_HMAC_KEY, db_path=db_path, preload_known_hashes=False)
                resolved = v_strict.resolve_labels(label_by_hash.keys())
            self.assertEqual({h: info["label"] for h, info in resolved.items()}, label_by_hash)

    def test_trigger_rollback_interrupted_detection_and_safe_resume(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            bak_dir = root / "backups"
            _create_empty_vault_db(db_path)

            items = [(f"ent-{i:03d}", _make_legacy_v1_token(TEST_HMAC_KEY, f"ent-{i:03d}")) for i in range(12)]
            rows = [
                (_hash_entity(TEST_HMAC_KEY, cid), "human_user", "user", tok, "{}", "2026-12-08T00:00:00+00:00")
                for cid, tok in items
            ]
            # Sort lexicographically by hash so we know batch 2 starts at index 5 (batch_size=5 -> rows 0..4 in B1, 5..9 in B2)
            rows.sort(key=lambda r: r[0])
            fail_hash = rows[7][0]

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", rows)
                conn.execute(f"""
                    CREATE TRIGGER trg_fail_batch2
                    BEFORE UPDATE ON entity_identity_vault
                    WHEN NEW.entity_key_hash = '{fail_hash}'
                    BEGIN
                        SELECT RAISE(ABORT, 'injected mid-batch trigger failure');
                    END;
                """)
                conn.commit()

            cfg = _build_vault_cfg()
            migrator = IdentityVaultMigrator(
                MigrationConfig(db_path=db_path, batch_size=5, mode="apply", backup_path=bak_dir)
            )
            with patch.object(settings_module, "settings", cfg):
                with self.assertRaises(sqlite3.DatabaseError):
                    migrator.apply()

            # Batch 1 (5 rows) committed; Batch 2 rolled back completely (rows 5 & 6 MUST still be v1!)
            interrupted = migrator.detect_interrupted_runs()
            self.assertEqual(len(interrupted), 1)
            self.assertEqual(interrupted[0]["status"], "running")
            self.assertEqual(interrupted[0]["scanned"], 5)
            self.assertEqual(interrupted[0]["migrated_v1"], 5)

            with closing(sqlite3.connect(str(db_path))) as conn:
                all_toks = dict(
                    conn.execute("SELECT entity_key_hash, encrypted_label FROM entity_identity_vault").fetchall()
                )
                self.assertTrue(all(all_toks[r[0]].startswith("v3:") for r in rows[:5]))
                self.assertTrue(all(all_toks[r[0]].startswith("v1:") for r in rows[5:]))
                conn.execute("DROP TRIGGER trg_fail_batch2")
                conn.commit()

            # Resume safely
            resumed_migrator = IdentityVaultMigrator(
                MigrationConfig(db_path=db_path, batch_size=5, mode="apply", backup_path=bak_dir, resume=True)
            )
            with patch.object(settings_module, "settings", cfg):
                r_resumed = resumed_migrator.apply()

            self.assertEqual(r_resumed.status, "completed")
            self.assertEqual(r_resumed.resumed_from_run_id, interrupted[0]["run_id"])
            self.assertEqual(r_resumed.skipped_already_v3, 5)
            self.assertEqual(r_resumed.migrated_v1, 7)
            self.assertEqual(r_resumed.total_scanned, 12)
            r_resumed.assert_accounting_balanced()
            self.assertEqual(len(resumed_migrator.detect_interrupted_runs()), 0)

            runs = resumed_migrator.list_migration_runs()
            statuses = {r["run_id"]: r["status"] for r in runs}
            self.assertEqual(statuses[interrupted[0]["run_id"]], "resumed")
            self.assertEqual(statuses[r_resumed.run_id], "completed")

    def test_wrong_hmac_key_fails_canary_before_any_write(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            bak_dir = root / "backups"
            _create_empty_vault_db(db_path)

            rows = [
                (
                    _hash_entity(TEST_HMAC_KEY, f"user-{i}"),
                    "human_user",
                    "user",
                    _make_legacy_v1_token(TEST_HMAC_KEY, f"user-{i}"),
                    "{}",
                    "2026-12-08T00:00:00+00:00",
                )
                for i in range(6)
            ]
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", rows)
                conn.commit()
                dv_before = conn.execute("PRAGMA data_version").fetchone()[0]

            wrong_hmac = hashlib.sha256(b"completely-wrong-hmac-key").digest().hex()
            wrong_cfg = _build_vault_cfg(hmac_key=wrong_hmac)
            with patch.object(settings_module, "settings", wrong_cfg):
                with self.assertRaises(IdentityVaultMigrationError) as ctx:
                    IdentityVaultMigrator(
                        MigrationConfig(db_path=db_path, batch_size=3, mode="apply", backup_path=bak_dir)
                    ).apply()
            self.assertEqual(ctx.exception.category, "canary_failed")

            with closing(sqlite3.connect(str(db_path))) as conn:
                dv_after = conn.execute("PRAGMA data_version").fetchone()[0]
                cp_tbl = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='identity_vault_migration_runs'"
                ).fetchone()
            self.assertEqual(dv_before, dv_after)
            self.assertIsNone(cp_tbl)
            # Backup directory wasn't even needed/created before canary aborted
            self.assertFalse(bak_dir.exists())

    def test_failed_backup_prevents_apply_and_verified_backups_retained(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            _create_empty_vault_db(db_path)
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        _hash_entity(TEST_HMAC_KEY, "bak-guard-user"),
                        "human_user",
                        "user",
                        _make_legacy_v1_token(TEST_HMAC_KEY, "bak-guard-user"),
                        "{}",
                        "2026-12-08T00:00:00+00:00",
                    ),
                )
                conn.commit()
                dv_before = conn.execute("PRAGMA data_version").fetchone()[0]

            stale_bak = root / "stale_backup.db"
            _create_empty_vault_db(stale_bak)  # 0 rows vs 1 row in source

            cfg = _build_vault_cfg()
            with patch.object(settings_module, "settings", cfg):
                with self.assertRaises(IdentityVaultMigrationError) as ctx:
                    IdentityVaultMigrator(
                        MigrationConfig(db_path=db_path, mode="apply", backup_path=stale_bak)
                    ).apply()
            self.assertEqual(ctx.exception.category, "backup_verification_failed")

            with closing(sqlite3.connect(str(db_path))) as conn:
                dv_after = conn.execute("PRAGMA data_version").fetchone()[0]
                tok = conn.execute("SELECT encrypted_label FROM entity_identity_vault").fetchone()[0]
            self.assertEqual(dv_before, dv_after)
            self.assertTrue(tok.startswith("v1:"))

            # After real apply, the verified backup created inside backups dir is preserved automatically
            bak_dir = root / "verified_backups"
            with patch.object(settings_module, "settings", cfg):
                rep = IdentityVaultMigrator(
                    MigrationConfig(db_path=db_path, mode="apply", backup_path=bak_dir)
                ).apply()
            self.assertEqual(rep.status, "completed")
            self.assertIsNotNone(rep.backup_path)
            self.assertTrue(Path(rep.backup_path).exists())


class TestVaultMigrationEdgeCasesConcurrencyAndSecurity(unittest.TestCase):
    """Scenarios 12-16, 22, 28, 30-34, and CLI end-to-end verification."""

    def test_cross_row_swap_rejected_and_verify_detects_tampering_and_key_status(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            bak_dir = root / "backups"
            _create_empty_vault_db(db_path)

            ts = "2026-12-08T08:00:00+00:00"
            h_a = _hash_entity(TEST_HMAC_KEY, "swap-user-a")
            h_b = _hash_entity(TEST_HMAC_KEY, "swap-user-b")
            h_prev = _hash_entity(TEST_HMAC_KEY, "prev-host-1")

            cfg_active = _build_vault_cfg()
            cfg_prev = _build_vault_cfg(
                active_key_id="vault-key-01",
                encryption_key=TEST_KEY_PREV_A,
                previous_keys="",
            )
            with patch.object(settings_module, "settings", cfg_prev):
                v_prev = IdentityVault(hmac_key=TEST_HMAC_KEY, db_path=None)
            tok_prev = v_prev.encrypt_label(
                "prev-host-1", entity_key_hash=h_prev, entity_type="workstation", coarse_type="host"
            )

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (h_a, "human_user", "user", _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", "swap-user-a"), "{}", ts),
                        (h_b, "human_user", "user", _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", "swap-user-b"), "{}", ts),
                        (h_prev, "workstation", "host", tok_prev, "{}", ts),
                    ],
                )
                conn.commit()

            # Upgrade v2 -> v3 while preserving previous-key v3
            with patch.object(settings_module, "settings", cfg_active):
                IdentityVaultMigrator(
                    MigrationConfig(db_path=db_path, batch_size=2, mode="apply", backup_path=bak_dir, rotate_keys=False)
                ).apply()

            # Verify distinguishes active vs previous keys cleanly
            with patch.object(settings_module, "settings", cfg_active):
                v_rep_strict = IdentityVaultMigrator(
                    MigrationConfig(db_path=db_path, mode="verify", allow_previous_key_v3_in_verify=False)
                ).verify()
                self.assertFalse(v_rep_strict.verification_passed)
                self.assertEqual(v_rep_strict.status, "failed")
                self.assertEqual(v_rep_strict.skipped_already_v3, 2)
                self.assertEqual(v_rep_strict.skipped_previous_key_v3, 1)

                v_rep_allow_prev = IdentityVaultMigrator(
                    MigrationConfig(db_path=db_path, mode="verify", allow_previous_key_v3_in_verify=True)
                ).verify()
                self.assertTrue(v_rep_allow_prev.verification_passed)
                self.assertEqual(v_rep_allow_prev.status, "verified")

            # Cross-row ciphertext swap between migrated v3 rows h_a and h_b must fail auth
            with closing(sqlite3.connect(str(db_path))) as conn:
                tok_a = conn.execute("SELECT encrypted_label FROM entity_identity_vault WHERE entity_key_hash = ?", (h_a,)).fetchone()[0]
                tok_b = conn.execute("SELECT encrypted_label FROM entity_identity_vault WHERE entity_key_hash = ?", (h_b,)).fetchone()[0]
                conn.execute("UPDATE entity_identity_vault SET encrypted_label = ? WHERE entity_key_hash = ?", (tok_b, h_a))
                conn.execute("UPDATE entity_identity_vault SET encrypted_label = ? WHERE entity_key_hash = ?", (tok_a, h_b))
                conn.commit()

            with patch.object(settings_module, "settings", cfg_active):
                v_rt = IdentityVault(hmac_key=TEST_HMAC_KEY, db_path=db_path, preload_known_hashes=False)
                self.assertEqual(v_rt.resolve_labels([h_a, h_b]), {})
                v_tamper = IdentityVaultMigrator(
                    MigrationConfig(db_path=db_path, mode="verify", allow_previous_key_v3_in_verify=True)
                ).verify()
            self.assertFalse(v_tamper.verification_passed)
            self.assertEqual(v_tamper.status, "failed")
            self.assertEqual(v_tamper.skipped_corrupt, 2)
            self.assertEqual(v_tamper.failure_categories["authentication_failed"], 2)

    def test_preservation_of_hash_mismatch_unknown_key_corrupt_and_legacy_disabled(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            bak_dir = root / "backups"
            _create_empty_vault_db(db_path)
            ts = "2026-12-08T07:30:00+00:00"

            valid_cids = [f"valid-ent-{i}" for i in range(6)]
            rows = [
                (
                    _hash_entity(TEST_HMAC_KEY, c),
                    "human_user",
                    "user",
                    _make_legacy_v1_token(TEST_HMAC_KEY, c),
                    "{}",
                    ts,
                )
                for c in valid_cids
            ]

            # Hash mismatch row (valid v1/v2 decryption, wrong entity_key_hash)
            h_mismatch = _hash_entity(TEST_HMAC_KEY, "mismatch-expected")
            tok_mismatch = _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", "mismatch-actual-secret-label")
            rows.append((h_mismatch, "human_user", "user", tok_mismatch, '{"pii":"keep_hidden"}', ts))

            # Unknown key row (v2 & v3)
            h_unk_v2 = _hash_entity(TEST_HMAC_KEY, "unk-v2")
            tok_unk_v2 = _make_legacy_v2_token(TEST_KEY_V1_MIG, "retired-key-99", "unk-v2")
            rows.append((h_unk_v2, "workstation", "host", tok_unk_v2, "{}", ts))

            # Tampered v1 MAC + malformed v3
            h_tampered = _hash_entity(TEST_HMAC_KEY, "tampered-v1")
            valid_t = _make_legacy_v1_token(TEST_HMAC_KEY, "tampered-v1")
            tampered_t = valid_t[:-4] + ("AAAA" if valid_t[-4:] != "AAAA" else "BBBB")
            rows.append((h_tampered, "network_endpoint", "network", tampered_t, "{}", ts))

            h_malformed = _hash_entity(TEST_HMAC_KEY, "malformed-v3")
            rows.append((h_malformed, "file_resource", "file", "v3:vault-key-02:bad!chars", "{}", ts))

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", rows)
                conn.commit()

            cfg = _build_vault_cfg(allow_legacy_v1=True)
            with patch.object(settings_module, "settings", cfg):
                rep = IdentityVaultMigrator(
                    MigrationConfig(
                        db_path=db_path,
                        batch_size=4,
                        mode="apply",
                        backup_path=bak_dir,
                        max_failure_rate=0.5,
                    )
                ).apply()

            # Must NOT claim 'completed' when unresolved failures exist!
            self.assertEqual(rep.status, "completed_with_failures")
            self.assertEqual(rep.migrated_v1, 6)
            self.assertEqual(rep.skipped_hash_mismatch, 1)
            self.assertEqual(rep.skipped_unknown_key, 1)
            self.assertEqual(rep.skipped_corrupt, 2)
            rep.assert_accounting_balanced()

            # Confirm preserved rows remain byte-for-byte untouched
            with closing(sqlite3.connect(str(db_path))) as conn:
                preserved = dict(
                    conn.execute(
                        "SELECT entity_key_hash, encrypted_label FROM entity_identity_vault WHERE entity_key_hash IN (?, ?, ?, ?)",
                        (h_mismatch, h_unk_v2, h_tampered, h_malformed),
                    ).fetchall()
                )
            self.assertEqual(preserved[h_mismatch], tok_mismatch)
            self.assertEqual(preserved[h_unk_v2], tok_unk_v2)
            self.assertEqual(preserved[h_tampered], tampered_t)
            self.assertEqual(preserved[h_malformed], "v3:vault-key-02:bad!chars")

            # Verify max_failure_rate enforcement aborts cleanly
            cfg_disabled_v1 = _build_vault_cfg(allow_legacy_v1=False)
            with tempfile.TemporaryDirectory() as tmp2:
                db2 = Path(tmp2) / "v_disabled.db"
                _create_empty_vault_db(db2)
                c_v2 = _hash_entity(TEST_HMAC_KEY, "valid-v2-row")
                c_v1 = _hash_entity(TEST_HMAC_KEY, "disabled-v1-row")
                with closing(sqlite3.connect(str(db2))) as conn:
                    conn.executemany(
                        "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                        [
                            (c_v2, "human_user", "user", _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", "valid-v2-row"), "{}", ts),
                            (c_v1, "human_user", "user", _make_legacy_v1_token(TEST_HMAC_KEY, "disabled-v1-row"), "{}", ts),
                        ],
                    )
                    conn.commit()
                with patch.object(settings_module, "settings", cfg_disabled_v1):
                    rep_dis = IdentityVaultMigrator(
                        MigrationConfig(
                            db_path=db2,
                            batch_size=5,
                            mode="apply",
                            backup_path=Path(tmp2) / "bak",
                            max_failure_rate=0.6,
                        )
                    ).apply()
                self.assertEqual(rep_dis.status, "completed_with_failures")
                self.assertEqual(rep_dis.migrated_v2, 1)
                self.assertEqual(rep_dis.skipped_legacy_disabled, 1)

    def test_concurrent_cas_protection_and_independent_vault_writer(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            bak_dir = root / "backups"
            _create_empty_vault_db(db_path)
            ts = "2026-12-08T06:00:00+00:00"

            cids = [f"cas-user-{i:02d}" for i in range(6)]
            rows = [
                (_hash_entity(TEST_HMAC_KEY, c), "human_user", "user", _make_legacy_v1_token(TEST_HMAC_KEY, c), "{}", ts)
                for c in cids
            ]
            rows.sort(key=lambda r: r[0])
            raced_hash = rows[0][0]
            concurrent_marker_tok = _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", cids[0])

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", rows)
                conn.commit()

            cfg = _build_vault_cfg()
            orig_classify = IdentityVaultMigrator._classify_and_prepare_row
            race_fired = {"done": False}

            def racing_classify(vault_arg, row_arg, **kwargs):
                res = orig_classify(vault_arg, row_arg, **kwargs)
                if (
                    kwargs.get("encrypt_candidate")
                    and not race_fired["done"]
                    and row_arg["entity_key_hash"] == raced_hash
                ):
                    race_fired["done"] = True
                    # Independent connection updates the raced row right after read & before CAS!
                    with closing(sqlite3.connect(str(db_path), timeout=30)) as w_conn:
                        w_conn.execute(
                            "UPDATE entity_identity_vault SET encrypted_label = ? WHERE entity_key_hash = ?",
                            (concurrent_marker_tok, raced_hash),
                        )
                        w_conn.commit()
                    # Independent IdentityVault instance inserts a concurrent new entity mid-flight
                    with patch.object(settings_module, "settings", cfg):
                        concurrent_vault = IdentityVault(
                            hmac_key=TEST_HMAC_KEY, db_path=db_path, preload_known_hashes=False
                        )
                        concurrent_vault.record_labels_batch([
                            ("concurrent-new-host", "workstation", "host", {"live": True})
                        ])
                return res

            with patch.object(settings_module, "settings", cfg):
                with patch.object(IdentityVaultMigrator, "_classify_and_prepare_row", side_effect=racing_classify):
                    rep = IdentityVaultMigrator(
                        MigrationConfig(db_path=db_path, batch_size=3, mode="apply", backup_path=bak_dir)
                    ).apply()

            self.assertEqual(rep.status, "completed_with_warnings")
            self.assertTrue(rep.to_dict()["requires_verification"])
            self.assertEqual(rep.concurrent_skipped, 1)
            self.assertEqual(rep.migrated_v1, 5)
            # Total migrated/skipped matches accounting invariant
            rep.assert_accounting_balanced()

            # Concurrent marker token must NOT have been overwritten by migrator's CAS UPDATE!
            with closing(sqlite3.connect(str(db_path))) as conn:
                cur_tok = conn.execute(
                    "SELECT encrypted_label FROM entity_identity_vault WHERE entity_key_hash = ?",
                    (raced_hash,),
                ).fetchone()[0]
                new_host_hash = _hash_entity(TEST_HMAC_KEY, "concurrent-new-host")
                new_host_tok = conn.execute(
                    "SELECT encrypted_label FROM entity_identity_vault WHERE entity_key_hash = ?",
                    (new_host_hash,),
                ).fetchone()[0]
            self.assertEqual(cur_tok, concurrent_marker_tok)
            self.assertTrue(new_host_tok.startswith("v3:vault-key-02:"))

    def test_cli_end_to_end_and_zero_secret_or_plaintext_leakage(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            bak_dir = root / "backups"
            _create_empty_vault_db(db_path)

            secret_label = "SENSITIVE_EXEC_USER_9912"
            secret_meta = '{"dept":"TopSecretPayroll"}'
            bad_label = "MISMATCH_SECRET_LABEL_XYZ"
            ehash = _hash_entity(TEST_HMAC_KEY, secret_label)
            v1_tok = _make_legacy_v1_token(TEST_HMAC_KEY, secret_label)
            h_bad = _hash_entity(TEST_HMAC_KEY, "expected-other")
            tok_bad = _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", bad_label)

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (ehash, "human_user", "user", v1_tok, secret_meta, "2026-12-08T12:00:00+00:00"),
                        (h_bad, "human_user", "user", tok_bad, '{"secret":"meta_bad"}', "2026-12-08T12:00:00+00:00"),
                    ],
                )
                conn.commit()

            # 1. --apply without --backup-path must fail cleanly
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_no_bak = migration_cli_main(["--apply", "--db-path", str(db_path), "--json"])
            self.assertEqual(rc_no_bak, 2)
            self.assertEqual(json.loads(buf.getvalue())["category"], "backup_verification_failed")

            cfg = _build_vault_cfg()
            sensitive_needles = [
                secret_label,
                bad_label,
                "TopSecretPayroll",
                "meta_bad",
                ehash,
                h_bad,
                v1_tok,
                tok_bad,
                TEST_HMAC_KEY,
                TEST_KEY_NEW_ACT,
                TEST_KEY_PREV_A,
            ]

            with patch.object(settings_module, "settings", cfg):
                # 2. --inventory --json
                out_inv = io.StringIO()
                with patch("sys.stdout", out_inv):
                    rc_inv = migration_cli_main(["--inventory", "--db-path", str(db_path), "--json"])
                self.assertEqual(rc_inv, 0)
                inv_json = out_inv.getvalue()

                # 3. --dry-run --json
                out_dry = io.StringIO()
                with patch("sys.stdout", out_dry):
                    rc_dry = migration_cli_main(["--dry-run", "--db-path", str(db_path), "--json"])
                self.assertEqual(rc_dry, 0)
                dry_json = out_dry.getvalue()

                # 4. --verify before apply -> nonzero exit (remaining v1 + mismatch)
                out_ver1 = io.StringIO()
                with patch("sys.stdout", out_ver1):
                    rc_ver1 = migration_cli_main(["--verify", "--db-path", str(db_path), "--json"])
                self.assertEqual(rc_ver1, 1)

                # 5. --apply --backup-path --max-failure-rate 0.6 -> completed_with_failures -> nonzero exit (1), preserves bad row
                out_app = io.StringIO()
                with self.assertLogs("entities.identity_vault_migration", level="WARNING") as cm_logs:
                    with patch("sys.stdout", out_app):
                        rc_app = migration_cli_main([
                            "--apply",
                            "--db-path", str(db_path),
                            "--backup-path", str(bak_dir),
                            "--max-failure-rate", "0.6",
                            "--json",
                        ])
                self.assertEqual(rc_app, 1)
                app_data = json.loads(out_app.getvalue())
                self.assertEqual(app_data["status"], "completed_with_failures")
                self.assertEqual(app_data["migrated_v1"], 1)
                self.assertEqual(app_data["skipped_hash_mismatch"], 1)

                # 6. --verify --allow-preserved-failures passes (0 remaining v1/v2!)
                out_ver2 = io.StringIO()
                with patch("sys.stdout", out_ver2):
                    rc_ver2 = migration_cli_main([
                        "--verify",
                        "--db-path", str(db_path),
                        "--allow-preserved-failures",
                        "--json",
                    ])
                self.assertEqual(rc_ver2, 0)
                ver2_data = json.loads(out_ver2.getvalue())
                self.assertTrue(ver2_data["verification_passed"])
                self.assertEqual(ver2_data["remaining_v1"], 0)
                self.assertEqual(ver2_data["remaining_v2"], 0)
                self.assertEqual(ver2_data["active_v3_count"], 1)

            combined_outputs = "\n".join([
                inv_json,
                dry_json,
                out_ver1.getvalue(),
                out_app.getvalue(),
                out_ver2.getvalue(),
                "\n".join(cm_logs.output),
            ])
            for needle in sensitive_needles:
                self.assertNotIn(needle, combined_outputs)

            # Checkpoint table must never contain raw hashes or secrets either
            with closing(sqlite3.connect(str(db_path))) as conn:
                cp_dump = str(conn.execute("SELECT * FROM identity_vault_migration_runs").fetchall())
            for needle in sensitive_needles:
                self.assertNotIn(needle, cp_dump)

    def test_verify_and_dry_run_propagate_sqlite_errors_and_historical_backup_isolation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            hist_bak_dir = root / "backup_old"
            hist_bak_dir.mkdir()
            hist_bak = hist_bak_dir / "ueba_analytics_identity_vault.db"
            new_bak_dir = root / "new_backups"
            _create_empty_vault_db(db_path)

            row = (
                _hash_entity(TEST_HMAC_KEY, "iso-user-1"),
                "human_user",
                "user",
                _make_legacy_v1_token(TEST_HMAC_KEY, "iso-user-1"),
                "{}",
                "2026-12-08T00:00:00+00:00",
            )
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", row)
                conn.commit()

            _create_empty_vault_db(hist_bak)
            with closing(sqlite3.connect(str(hist_bak))) as hconn:
                hconn.execute("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", row)
                hconn.commit()
            hist_bytes_before = hist_bak.read_bytes()

            cfg = _build_vault_cfg()
            with patch.object(settings_module, "settings", cfg):
                migrator = IdentityVaultMigrator(MigrationConfig(db_path=db_path, mode="verify"))
                with patch.object(
                    IdentityVaultMigrator,
                    "_iter_keyset_batches",
                    side_effect=sqlite3.OperationalError("database is locked"),
                ):
                    with self.assertRaises(sqlite3.OperationalError):
                        migrator.verify()
                    with self.assertRaises(sqlite3.OperationalError):
                        migrator.dry_run()

                rep = IdentityVaultMigrator(
                    MigrationConfig(db_path=db_path, mode="apply", backup_path=new_bak_dir)
                ).apply()
                self.assertEqual(rep.status, "completed")

            # Historical backup database stays byte-for-byte untouched
            self.assertTrue(hist_bak.exists())
            self.assertEqual(hist_bak.read_bytes(), hist_bytes_before)

            # Max failure rate enforcement aborts apply cleanly
            db_fail = root / "vault_rate.db"
            _create_empty_vault_db(db_fail)
            with closing(sqlite3.connect(str(db_fail))) as conn:
                conn.executemany(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (_hash_entity(TEST_HMAC_KEY, "r-ok"), "human_user", "user", _make_legacy_v1_token(TEST_HMAC_KEY, "r-ok"), "{}", "2026-12-08T00:00:00+00:00"),
                        (_hash_entity(TEST_HMAC_KEY, "r-bad"), "human_user", "user", "v3:vault-key-02:invalid!", "{}", "2026-12-08T00:00:00+00:00"),
                    ],
                )
                conn.commit()
            with patch.object(settings_module, "settings", cfg):
                with self.assertRaises(IdentityVaultMigrationError) as ctx_rate:
                    IdentityVaultMigrator(
                        MigrationConfig(
                            db_path=db_fail,
                            mode="apply",
                            backup_path=root / "bak_rate",
                            max_failure_rate=0.1,
                        )
                    ).apply()
            self.assertEqual(ctx_rate.exception.category, "failure_rate_exceeded")


class TestVaultRemediationMED01IncrementalFailureRate(unittest.TestCase):
    """MED-01 regression tests: incremental failure-rate enforcement inside batch loop."""

    @staticmethod
    def _seed_200_row_db(db_path: Path, *, bad_in_batch2: int) -> tuple[list[tuple], list[tuple], list[tuple]]:
        """Create 200 sorted rows: Batch 1 [0..49] valid, Batch 2 [50..99] mixed, Batch 3-4 [100..199] valid."""
        _create_empty_vault_db(db_path)
        ts = "2026-12-08T11:00:00+00:00"
        hashes = sorted(_hash_entity(TEST_HMAC_KEY, f"med01-item-{i:04d}") for i in range(250))
        # We need canonical_id -> hash mapping, so build (cid, hash) and sort by hash
        pairs = [(f"med01-item-{i:04d}", _hash_entity(TEST_HMAC_KEY, f"med01-item-{i:04d}")) for i in range(200)]
        pairs.sort(key=lambda x: x[1])
        _ = hashes

        rows: list[tuple[str, str, str, str, str, str]] = []
        for idx, (cid, h) in enumerate(pairs):
            if 50 <= idx < 50 + bad_in_batch2:
                # Tampered v1 token fails MAC authentication while keeping structural prefix
                good_t = _make_legacy_v1_token(TEST_HMAC_KEY, cid)
                tok = good_t[:-4] + ("AAAA" if good_t[-4:] != "AAAA" else "BBBB")
            else:
                tok = _make_legacy_v1_token(TEST_HMAC_KEY, cid)
            rows.append((h, "human_user", "user", tok, "{}", ts))

        with closing(sqlite3.connect(str(db_path))) as conn:
            conn.executemany("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", rows)
            conn.commit()
        return rows[:50], rows[50:100], rows[100:]

    def test_failure_rate_below_threshold_continues_and_aborts_early_above_threshold(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            cfg = _build_vault_cfg()

            # 1. Below threshold (5 bad / 200 = 2.5% <= 10%): completes all 4 batches
            db_ok = root / "below.db"
            self._seed_200_row_db(db_ok, bad_in_batch2=5)
            with patch.object(settings_module, "settings", cfg):
                rep_ok = IdentityVaultMigrator(
                    MigrationConfig(
                        db_path=db_ok,
                        batch_size=50,
                        mode="apply",
                        backup_path=root / "bak_ok",
                        max_failure_rate=0.10,
                    )
                ).apply()
            self.assertEqual(rep_ok.status, "completed_with_failures")
            self.assertEqual(rep_ok.total_scanned, 200)
            self.assertEqual(rep_ok.migrated_v1, 195)
            self.assertEqual(rep_ok.skipped_corrupt, 5)
            self.assertEqual(rep_ok.batches_committed, 4)
            rep_ok.assert_accounting_balanced()

            # 2. Above threshold at floor=100 (25 bad / 100 = 25% > 10%): aborts on Batch 2!
            db_abort = root / "above.db"
            b1, b2, b34 = self._seed_200_row_db(db_abort, bad_in_batch2=25)

            classify_calls = 0
            orig_classify = IdentityVaultMigrator._classify_and_prepare_row

            def counting_classify(vault_arg, row_arg, **kwargs):
                nonlocal classify_calls
                if kwargs.get("encrypt_candidate"):
                    classify_calls += 1
                return orig_classify(vault_arg, row_arg, **kwargs)

            with patch.object(settings_module, "settings", cfg):
                with patch.object(IdentityVaultMigrator, "_classify_and_prepare_row", side_effect=counting_classify):
                    migrator = IdentityVaultMigrator(
                        MigrationConfig(
                            db_path=db_abort,
                            batch_size=50,
                            mode="apply",
                            backup_path=root / "bak_abort",
                            max_failure_rate=0.10,
                        )
                    )
                    with self.assertRaises(IdentityVaultMigrationError) as ctx:
                        migrator.apply()
            self.assertEqual(ctx.exception.category, "failure_rate_exceeded")
            # Batch 3 & 4 (rows 100..199) were NEVER processed after Batch 2 breached threshold!
            self.assertEqual(classify_calls, 100)

            with closing(sqlite3.connect(str(db_abort))) as conn:
                tok_map = dict(
                    conn.execute("SELECT entity_key_hash, encrypted_label FROM entity_identity_vault").fetchall()
                )
            # Batch 1 committed cleanly as v3
            self.assertTrue(all(tok_map[r[0]].startswith("v3:") for r in b1))
            # Batch 2 rolled back atomically (even the 25 valid rows in Batch 2 stayed v1!) & corrupt rows untouched
            for h, _, _, orig_tok, _, _ in b2:
                self.assertEqual(tok_map[h], orig_tok)
            # Batch 3 & 4 untouched
            for h, _, _, orig_tok, _, _ in b34:
                self.assertEqual(tok_map[h], orig_tok)

            # Checkpoint persisted 'failed' with exact committed Batch 1 counters
            runs = migrator.list_migration_runs()
            self.assertEqual(len(runs), 1)
            self.assertEqual(runs[0]["status"], "failed")
            self.assertEqual(runs[0]["scanned"], 50)
            self.assertEqual(runs[0]["migrated_v1"], 50)
            self.assertEqual(runs[0]["failed_count"], 0)

            # Resume with tolerant threshold skips Batch 1's 50 v3 rows and completes remaining valid rows
            with patch.object(settings_module, "settings", cfg):
                rep_resumed = IdentityVaultMigrator(
                    MigrationConfig(
                        db_path=db_abort,
                        batch_size=50,
                        mode="apply",
                        backup_path=root / "bak_abort",
                        max_failure_rate=0.25,
                        resume=True,
                    )
                ).apply()
            self.assertEqual(rep_resumed.status, "completed_with_failures")
            self.assertEqual(rep_resumed.total_scanned, 200)
            self.assertEqual(rep_resumed.skipped_already_v3, 50)
            self.assertEqual(rep_resumed.migrated_v1, 125)
            self.assertEqual(rep_resumed.skipped_corrupt, 25)
            rep_resumed.assert_accounting_balanced()


class TestVaultRemediationMED02ConcurrentWarnings(unittest.TestCase):
    """MED-02 regression tests: concurrent_skipped -> completed_with_warnings & CLI exit 3."""

    def test_concurrent_skip_sets_warning_status_cli_exit_3_and_verify_behavior(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            bak_dir = root / "backups"
            _create_empty_vault_db(db_path)
            ts = "2026-12-08T05:00:00+00:00"

            cids = [f"warn-u-{i:02d}" for i in range(4)]
            cid_by_hash = {_hash_entity(TEST_HMAC_KEY, c): c for c in cids}
            rows = [
                (h, "human_user", "user", _make_legacy_v1_token(TEST_HMAC_KEY, c), "{}", ts)
                for h, c in sorted(cid_by_hash.items())
            ]
            raced_hash = rows[0][0]
            raced_v2_tok = _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", cid_by_hash[raced_hash])

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", rows)
                conn.commit()

            cfg = _build_vault_cfg()
            orig_classify = IdentityVaultMigrator._classify_and_prepare_row
            fired = {"done": False}

            def racing_fn(vault_arg, row_arg, **kwargs):
                res = orig_classify(vault_arg, row_arg, **kwargs)
                if kwargs.get("encrypt_candidate") and not fired["done"] and row_arg["entity_key_hash"] == raced_hash:
                    fired["done"] = True
                    with closing(sqlite3.connect(str(db_path), timeout=30)) as wconn:
                        wconn.execute(
                            "UPDATE entity_identity_vault SET encrypted_label = ? WHERE entity_key_hash = ?",
                            (raced_v2_tok, raced_hash),
                        )
                        wconn.commit()
                return res

            buf = io.StringIO()
            with patch.object(settings_module, "settings", cfg):
                with patch.object(IdentityVaultMigrator, "_classify_and_prepare_row", side_effect=racing_fn):
                    with patch("sys.stdout", buf):
                        rc = migration_cli_main([
                            "--apply",
                            "--db-path", str(db_path),
                            "--backup-path", str(bak_dir),
                            "--batch-size", "2",
                            "--json",
                        ])
            self.assertEqual(rc, 3)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["status"], "completed_with_warnings")
            self.assertTrue(data["requires_verification"])
            self.assertEqual(data["concurrent_skipped"], 1)
            self.assertEqual(data["migrated_v1"], 3)

            # Independent --verify catches the remaining concurrent v2 record with exit code 1
            ver_buf = io.StringIO()
            with patch.object(settings_module, "settings", cfg):
                with patch("sys.stdout", ver_buf):
                    rc_ver = migration_cli_main(["--verify", "--db-path", str(db_path), "--json"])
            self.assertEqual(rc_ver, 1)
            self.assertEqual(json.loads(ver_buf.getvalue())["remaining_v2"], 1)

            # Clean second apply finishes migration with status='completed' and CLI exit 0
            clean_buf = io.StringIO()
            with patch.object(settings_module, "settings", cfg):
                with patch("sys.stdout", clean_buf):
                    rc_clean = migration_cli_main([
                        "--apply",
                        "--db-path", str(db_path),
                        "--backup-path", str(bak_dir),
                        "--json",
                    ])
            self.assertEqual(rc_clean, 0)
            clean_data = json.loads(clean_buf.getvalue())
            self.assertEqual(clean_data["status"], "completed")
            self.assertFalse(clean_data["requires_verification"])


class TestVaultRemediationLOW01StrictCanary(unittest.TestCase):
    """LOW-01 regression tests: strict canary max_failure_rate without 50% relaxation."""

    @staticmethod
    def _build_mixed_db(db_path: Path, valid_v1: int, bad_v1: int, valid_v2: int = 0, valid_v3: int = 0) -> None:
        _create_empty_vault_db(db_path)
        ts = "2026-12-08T10:00:00+00:00"
        rows = []
        for i in range(valid_v1):
            c = f"canary-v1-ok-{i:03d}"
            rows.append((_hash_entity(TEST_HMAC_KEY, c), "human_user", "user", _make_legacy_v1_token(TEST_HMAC_KEY, c), "{}", ts))
        for i in range(bad_v1):
            c = f"canary-v1-bad-{i:03d}"
            t = _make_legacy_v1_token(TEST_HMAC_KEY, c)
            bad_t = t[:-4] + ("AAAA" if t[-4:] != "AAAA" else "BBBB")
            rows.append((_hash_entity(TEST_HMAC_KEY, c), "human_user", "user", bad_t, "{}", ts))
        for i in range(valid_v2):
            c = f"canary-v2-ok-{i:03d}"
            rows.append((_hash_entity(TEST_HMAC_KEY, c), "workstation", "host", _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", c), "{}", ts))
        if valid_v3:
            with patch.object(settings_module, "settings", _build_vault_cfg()):
                v_act = IdentityVault(hmac_key=TEST_HMAC_KEY, db_path=None)
            for i in range(valid_v3):
                c = f"canary-v3-ok-{i:03d}"
                eh = v_act.hash_entity(c)
                rows.append((eh, "network_endpoint", "network", v_act.encrypt_label(c, entity_key_hash=eh, entity_type="network_endpoint", coarse_type="network"), "{}", ts))
        with closing(sqlite3.connect(str(db_path))) as conn:
            conn.executemany("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", rows)
            conn.commit()

    def test_canary_enforces_strict_threshold_and_boundary_and_min_sample(self):
        cfg = _build_vault_cfg()
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)

            # 1. max_failure_rate=0.05 with 40% canary failure rate -> aborts BEFORE backup or checkpoint!
            db_40 = root / "c40.db"
            bak_40 = root / "bak_40"
            self._build_mixed_db(db_40, valid_v1=6, bad_v1=4)
            with closing(sqlite3.connect(str(db_40))) as conn:
                dv_before = conn.execute("PRAGMA data_version").fetchone()[0]
            with patch.object(settings_module, "settings", cfg):
                with self.assertRaises(IdentityVaultMigrationError) as ctx_40:
                    IdentityVaultMigrator(
                        MigrationConfig(db_path=db_40, mode="apply", backup_path=bak_40, max_failure_rate=0.05)
                    ).apply()
            self.assertEqual(ctx_40.exception.category, "canary_failed")
            self.assertFalse(bak_40.exists())
            with closing(sqlite3.connect(str(db_40))) as conn:
                self.assertEqual(conn.execute("PRAGMA data_version").fetchone()[0], dv_before)
                self.assertIsNone(conn.execute("SELECT 1 FROM sqlite_master WHERE name='identity_vault_migration_runs'").fetchone())

            # 2. Failure rate strictly equal to threshold (1/10 == 0.10) passes canary (`>` comparison)
            db_eq = root / "ceq.db"
            self._build_mixed_db(db_eq, valid_v1=9, bad_v1=1)
            with patch.object(settings_module, "settings", cfg):
                rep_eq = IdentityVaultMigrator(
                    MigrationConfig(db_path=db_eq, mode="apply", backup_path=root / "bak_eq", max_failure_rate=0.10)
                ).apply()
            self.assertEqual(rep_eq.status, "completed_with_failures")
            self.assertTrue(rep_eq.canary_passed)

            # 3. Failure rate below threshold (1/20 == 0.05 < 0.10) with canary_sample_size=20 passes canary
            db_below = root / "cbelow.db"
            self._build_mixed_db(db_below, valid_v1=19, bad_v1=1)
            with patch.object(settings_module, "settings", cfg):
                rep_below = IdentityVaultMigrator(
                    MigrationConfig(
                        db_path=db_below,
                        mode="apply",
                        backup_path=root / "bak_below",
                        max_failure_rate=0.10,
                        canary_sample_size=20,
                    )
                ).apply()
            self.assertEqual(rep_below.status, "completed_with_failures")
            self.assertTrue(rep_below.canary_passed)

            # 4. Insufficient sample size (< 5 auth attempts: 3 ok + 1 bad = 4 attempts) does NOT trip canary prematurely
            db_small = root / "csmall.db"
            self._build_mixed_db(db_small, valid_v1=3, bad_v1=1)
            with patch.object(settings_module, "settings", cfg):
                with self.assertRaises(IdentityVaultMigrationError) as ctx_small:
                    IdentityVaultMigrator(
                        MigrationConfig(db_path=db_small, mode="apply", backup_path=root / "bak_small", max_failure_rate=0.05)
                    ).apply()
            # Canary passed (only 4 < 5 auth attempts with 3 valid successes), full apply caught 25% > 5%!
            self.assertEqual(ctx_small.exception.category, "failure_rate_exceeded")

            # 5. Mixed v1/v2/v3 with wrong HMAC fails canary before backup/writes
            db_mix = root / "cmix.db"
            bak_mix = root / "bak_mix"
            self._build_mixed_db(db_mix, valid_v1=2, bad_v1=0, valid_v2=2, valid_v3=10)
            wrong_cfg = _build_vault_cfg(hmac_key=hashlib.sha256(b"bad-hmac-key").digest().hex())
            with patch.object(settings_module, "settings", wrong_cfg):
                with self.assertRaises(IdentityVaultMigrationError) as ctx_mix:
                    IdentityVaultMigrator(
                        MigrationConfig(db_path=db_mix, mode="apply", backup_path=bak_mix, canary_sample_size=5)
                    ).apply()
            self.assertEqual(ctx_mix.exception.category, "canary_failed")
            self.assertFalse(bak_mix.exists())


class TestVaultRemediationLOW02StrictCLIPaths(unittest.TestCase):
    """LOW-02 regression tests: strict empty/whitespace CLI paths and invalid flag combinations."""

    def test_empty_whitespace_paths_and_invalid_flag_combinations_exit_2_without_repo_writes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            _create_empty_vault_db(db_path)
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        _hash_entity(TEST_HMAC_KEY, "cli-u1"),
                        "human_user",
                        "user",
                        _make_legacy_v1_token(TEST_HMAC_KEY, "cli-u1"),
                        "{}",
                        "2026-12-08T00:00:00+00:00",
                    ),
                )
                conn.commit()

            cwd_before = sorted(p.name for p in Path.cwd().iterdir())
            stderr_buf = io.StringIO()
            bad_cli_cases = [
                ["--inventory", "--db-path", ""],
                ["--inventory", "--db-path", "   "],
                ["--apply", "--db-path", str(db_path), "--backup-path", ""],
                ["--apply", "--db-path", str(db_path), "--backup-path", "   "],
                ["--inventory", "--db-path", str(db_path), "--rotate-keys"],
                ["--inventory", "--db-path", str(db_path), "--backup-path", str(root / "bak")],
                ["--dry-run", "--db-path", str(db_path), "--resume"],
                ["--verify", "--db-path", str(db_path), "--rotate-keys"],
                ["--apply", "--db-path", str(db_path), "--backup-path", str(root / "bak"), "--allow-preserved-failures"],
                ["--apply", "--db-path", str(db_path), "--backup-path", str(root / "bak"), "--allow-previous-key-v3"],
            ]
            for argv in bad_cli_cases:
                with self.subTest(argv=argv):
                    with patch("sys.stderr", stderr_buf):
                        with self.assertRaises(SystemExit) as sysex:
                            migration_cli_main(argv)
                    self.assertEqual(sysex.exception.code, 2)

            cwd_after = sorted(p.name for p in Path.cwd().iterdir())
            self.assertEqual(cwd_before, cwd_after)

            # Relative and absolute valid paths execute cleanly
            cfg = _build_vault_cfg()
            old_cwd = Path.cwd()
            try:
                os.chdir(root)
                rel_out = io.StringIO()
                with patch.object(settings_module, "settings", cfg):
                    with patch("sys.stdout", rel_out):
                        rc_rel = migration_cli_main(["--dry-run", "--db-path", "vault.db", "--json"])
                self.assertEqual(rc_rel, 0)
                self.assertEqual(json.loads(rel_out.getvalue())["migrated_v1"], 1)

                abs_out = io.StringIO()
                with patch.object(settings_module, "settings", cfg):
                    with patch("sys.stdout", abs_out):
                        rc_abs = migration_cli_main([
                            "--apply",
                            "--db-path", str(db_path.resolve()),
                            "--backup-path", "rel_backups",
                            "--json",
                        ])
                self.assertEqual(rc_abs, 0)
                self.assertEqual(json.loads(abs_out.getvalue())["status"], "completed")
            finally:
                os.chdir(old_cwd)


class TestVaultRemediationLOW03CoverageGaps(unittest.TestCase):
    """LOW-03 regression tests: 4-type v1 coverage, unknown v3 key, exception leakage."""

    def test_v1_to_v3_all_four_entity_types_with_non_ascii_file_resource_and_aad_binding(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            _create_empty_vault_db(db_path)
            ts = "2026-12-08T04:00:00+00:00"

            fixtures = [
                ("velox\\alice_üser", "human_user", "user"),
                ("WKST-CORP-01", "workstation", "host"),
                ("203.0.113.44", "network_endpoint", "network"),
                ("C:\\Shares\\отчет_日本語_🔒.pdf", "file_resource", "file"),
            ]
            rows = []
            expected = {}
            for cid, etype, ctype in fixtures:
                h = _hash_entity(TEST_HMAC_KEY, cid)
                expected[h] = (cid, etype, ctype)
                rows.append((h, etype, ctype, _make_legacy_v1_token(TEST_HMAC_KEY, cid), "{}", ts))

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany("INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)", rows)
                conn.commit()

            cfg = _build_vault_cfg(allow_legacy_v1=True)
            with patch.object(settings_module, "settings", cfg):
                rep = IdentityVaultMigrator(
                    MigrationConfig(db_path=db_path, mode="apply", backup_path=root / "bak")
                ).apply()
            self.assertEqual(rep.status, "completed")
            self.assertEqual(rep.migrated_v1, 4)

            # Confirm raw SQLite bytes contain zero plaintext labels
            raw_db_bytes = db_path.read_bytes()
            for cid, _, _ in fixtures:
                self.assertNotIn(cid.encode("utf-8"), raw_db_bytes)

            # Decrypt with legacy v1 disabled and assert exact v3 AAD context enforcement
            cfg_no_v1 = _build_vault_cfg(allow_legacy_v1=False)
            with patch.object(settings_module, "settings", cfg_no_v1):
                v = IdentityVault(hmac_key=TEST_HMAC_KEY, db_path=db_path, preload_known_hashes=False)
                resolved = v.resolve_labels(expected.keys())
                self.assertEqual(
                    {h: (info["label"], info["entity_type"], info["coarse_type"]) for h, info in resolved.items()},
                    expected,
                )
                with closing(sqlite3.connect(str(db_path))) as conn:
                    for h, (cid, etype, ctype) in expected.items():
                        tok = conn.execute(
                            "SELECT encrypted_label FROM entity_identity_vault WHERE entity_key_hash = ?",
                            (h,),
                        ).fetchone()[0]
                        self.assertTrue(tok.startswith("v3:vault-key-02:"))
                        self.assertEqual(v.hash_entity(cid), h)
                        with self.assertRaises(IdentityVaultDecryptionError):
                            v.decrypt_label(tok, entity_key_hash=h, entity_type="wrong_type", coarse_type=ctype)
                        with self.assertRaises(IdentityVaultDecryptionError):
                            v.decrypt_label(tok, entity_key_hash=h, entity_type=etype, coarse_type="wrong_coarse")

    def test_unknown_v3_key_preserved_no_trial_decryption_and_exception_leakage(self):
        import base64, secrets
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            _create_empty_vault_db(db_path)
            ts = "2026-12-08T03:00:00+00:00"

            unknown_key = hashlib.sha256(b"unconfigured-unknown-aes-key").digest()
            secret_unk_label = "TOP_SECRET_UNKNOWN_V3_USER"
            h_unk = _hash_entity(TEST_HMAC_KEY, secret_unk_label)
            nonce = secrets.token_bytes(12)
            aad = json.dumps(
                {
                    "protocol": "ueba-identity-vault",
                    "version": "v3",
                    "key_id": "unknown-key",
                    "entity_key_hash": h_unk,
                    "entity_type": "human_user",
                    "coarse_type": "user",
                },
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            ct = AESGCM(unknown_key).encrypt(nonce, secret_unk_label.encode("utf-8"), aad)
            unk_v3_tok = f"v3:unknown-key:{base64.urlsafe_b64encode(nonce + ct).decode('ascii').rstrip('=')}"

            secret_ok_label = "VALID_V1_MIGRATED_USER"
            h_ok = _hash_entity(TEST_HMAC_KEY, secret_ok_label)
            ok_v1_tok = _make_legacy_v1_token(TEST_HMAC_KEY, secret_ok_label)

            secret_mismatch_label = "MISMATCH_SECRET_VALUE"
            h_mm = _hash_entity(TEST_HMAC_KEY, "other-canonical")
            mm_tok = _make_legacy_v2_token(TEST_KEY_NEW_ACT, "vault-key-02", secret_mismatch_label)

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.executemany(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (h_ok, "human_user", "user", ok_v1_tok, '{"secret":"m_ok"}', ts),
                        (h_unk, "human_user", "user", unk_v3_tok, '{"secret":"m_unk"}', ts),
                        (h_mm, "human_user", "user", mm_tok, '{"secret":"m_mm"}', ts),
                    ],
                )
                conn.commit()

            cfg = _build_vault_cfg()
            inv = IdentityVaultMigrator(MigrationConfig(db_path=db_path, mode="inventory")).inspect_vault_inventory()
            self.assertEqual(inv.key_id_distribution.get("v3:unknown-key"), 1)

            # Verify no trial decryption runs for unknown-key rows even when rotate_keys=True
            with patch.object(settings_module, "settings", cfg):
                with patch.object(IdentityVault, "_decrypt_v3_token", autospec=True) as spy_v3:
                    rep = IdentityVaultMigrator(
                        MigrationConfig(
                            db_path=db_path,
                            mode="apply",
                            backup_path=root / "bak_unk",
                            rotate_keys=True,
                            max_failure_rate=0.7,
                        )
                    ).apply()
                    spy_v3.assert_not_called()

            self.assertEqual(rep.skipped_unknown_key, 1)
            self.assertEqual(rep.skipped_hash_mismatch, 1)
            self.assertEqual(rep.migrated_v1, 1)
            self.assertEqual(rep.rotated_v3, 0)
            rep.assert_accounting_balanced()

            with closing(sqlite3.connect(str(db_path))) as conn:
                row_unk = conn.execute(
                    "SELECT encrypted_label, updated_at FROM entity_identity_vault WHERE entity_key_hash = ?",
                    (h_unk,),
                ).fetchone()
            self.assertEqual(row_unk[0], unk_v3_tok)
            self.assertEqual(row_unk[1], ts)

            with patch.object(settings_module, "settings", cfg):
                ver = IdentityVaultMigrator(MigrationConfig(db_path=db_path, mode="verify")).verify()
            self.assertFalse(ver.verification_passed)
            self.assertEqual(ver.skipped_unknown_key, 1)

            # Raised exception message leakage tests across invalid config, wrong HMAC canary, and malformed/failure-rate abort
            sensitive_needles = [
                secret_unk_label,
                secret_ok_label,
                secret_mismatch_label,
                h_ok,
                h_unk,
                h_mm,
                unk_v3_tok,
                ok_v1_tok,
                mm_tok,
                TEST_HMAC_KEY,
                TEST_KEY_NEW_ACT,
                TEST_KEY_PREV_A,
                "m_ok",
                "m_unk",
                "m_mm",
            ]
            captured_errors: list[str] = []

            # Invalid config (HMAC-coupled key)
            coupled_cfg = _build_vault_cfg(encryption_key=TEST_HMAC_KEY)
            with patch.object(settings_module, "settings", coupled_cfg):
                try:
                    IdentityVaultMigrator(MigrationConfig(db_path=db_path, mode="dry_run")).dry_run()
                except Exception as exc:
                    captured_errors.append(str(exc))

            # Wrong HMAC key -> canary_failed
            wrong_cfg = _build_vault_cfg(hmac_key=hashlib.sha256(b"wrong-leakage-hmac").digest().hex())
            with patch.object(settings_module, "settings", wrong_cfg):
                try:
                    IdentityVaultMigrator(
                        MigrationConfig(db_path=db_path, mode="apply", backup_path=root / "bak_leak")
                    ).apply()
                except Exception as exc:
                    captured_errors.append(str(exc))

            # Strict failure rate abort
            with patch.object(settings_module, "settings", cfg):
                try:
                    IdentityVaultMigrator(
                        MigrationConfig(db_path=db_path, mode="apply", backup_path=root / "bak_leak2", max_failure_rate=0.01)
                    ).apply()
                except Exception as exc:
                    captured_errors.append(str(exc))

            # Malformed envelope & direct unknown key & ValueError config validation
            bad_malformed_tok = f"v3:vault-key-02:{secret_unk_label}!"
            sensitive_needles.append(bad_malformed_tok)
            with patch.object(settings_module, "settings", cfg):
                v_direct = IdentityVault(hmac_key=TEST_HMAC_KEY, db_path=None)
                for bad_tok in (bad_malformed_tok, unk_v3_tok):
                    try:
                        v_direct.decrypt_label(bad_tok, entity_key_hash=h_unk, entity_type="human_user", coarse_type="user")
                    except Exception as exc:
                        captured_errors.append(str(exc))

            # Placeholder encryption key ValueError must not echo the key string
            placeholder_secret = "your_PLACEHOLDER_SECRET_KEY_ABC123"
            sensitive_needles.append(placeholder_secret)
            bad_placeholder_cfg = _build_vault_cfg(encryption_key=placeholder_secret)
            with patch.object(settings_module, "settings", bad_placeholder_cfg):
                try:
                    IdentityVaultMigrator(MigrationConfig(db_path=db_path, mode="dry_run")).dry_run()
                except Exception as exc:
                    captured_errors.append(str(exc))

            self.assertEqual(len(captured_errors), 6)
            all_err_text = "\n".join(captured_errors)
            for needle in sensitive_needles:
                self.assertNotIn(needle, all_err_text)


class TestVaultRemediationBatch3AR2Safety(unittest.TestCase):
    """Batch 3A-R2 tests: WAL mode=ro backup source safety and CLI exit codes."""

    def test_backup_source_readonly_preserves_wal_and_main_db_hash_and_closes_handles(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "wal_src.db"
            bak_dir = root / "backups"
            _create_empty_vault_db(db_path)

            # 1. Source with committed data + active uncheckpointed WAL frames
            writer = sqlite3.connect(str(db_path), timeout=30)
            try:
                writer.execute("PRAGMA wal_autocheckpoint = 0")
                ts = "2026-12-08T10:00:00+00:00"
                # Insert initial committed row and flush cleanly, then add uncheckpointed WAL batch
                writer.execute(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        _hash_entity(TEST_HMAC_KEY, "base-0"),
                        "human_user",
                        "user",
                        _make_legacy_v1_token(TEST_HMAC_KEY, "base-0"),
                        "{}",
                        ts,
                    ),
                )
                writer.commit()
                writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")

                writer.executemany(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            _hash_entity(TEST_HMAC_KEY, f"active-wal-{i}"),
                            "human_user",
                            "user",
                            _make_legacy_v1_token(TEST_HMAC_KEY, f"active-wal-{i}"),
                            "{}",
                            ts,
                        )
                        for i in range(25)
                    ],
                )
                writer.commit()

                wal_file = Path(f"{db_path}-wal")
                self.assertGreater(wal_file.stat().st_size, 0)
                main_digest_before = hashlib.sha256(db_path.read_bytes()).hexdigest()
                wal_digest_before = hashlib.sha256(wal_file.read_bytes()).hexdigest()

                res = create_verified_backup(db_path, bak_dir)
                self.assertEqual(res.source_row_count, 26)
                self.assertEqual(res.backup_row_count, 26)
                self.assertTrue(res.integrity_check_ok)
                self.assertTrue(res.self_contained)

                # Under mode=ro source connection, neither main DB nor WAL frames were altered or checkpointed!
                self.assertEqual(hashlib.sha256(db_path.read_bytes()).hexdigest(), main_digest_before)
                self.assertEqual(hashlib.sha256(wal_file.read_bytes()).hexdigest(), wal_digest_before)
            finally:
                writer.close()

            # 2. Failure path (wrong schema) closes backup source connection cleanly with zero file handle leaks
            bad_schema_db = root / "bad_schema.db"
            with closing(sqlite3.connect(str(bad_schema_db))) as bad_conn:
                bad_conn.execute("PRAGMA journal_mode = WAL")
                bad_conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
                bad_conn.commit()
            with self.assertRaises(IdentityVaultMigrationError) as ctx_bad:
                create_verified_backup(bad_schema_db, bak_dir)
            self.assertEqual(ctx_bad.exception.category, "invalid_schema")

    def test_cli_exit_code_consistency_between_config_errors_and_runtime_failures(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            bak_dir = root / "backups"
            _create_empty_vault_db(db_path)
            ts = "2026-12-08T00:00:00+00:00"
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute(
                    "INSERT INTO entity_identity_vault VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        _hash_entity(TEST_HMAC_KEY, "exit-u1"),
                        "human_user",
                        "user",
                        _make_legacy_v1_token(TEST_HMAC_KEY, "exit-u1"),
                        "{}",
                        ts,
                    ),
                )
                conn.commit()

            cfg = _build_vault_cfg()
            # 1. Invalid CLI configuration flags -> exit 2 + JSON category='invalid_config'
            for bad_args in (
                ["--dry-run", "--db-path", str(db_path), "--batch-size", "0", "--json"],
                ["--dry-run", "--db-path", str(db_path), "--max-failure-rate", "1.5", "--json"],
                ["--apply", "--db-path", str(db_path), "--backup-path", str(bak_dir), "--max-failure-rate", "nan", "--json"],
            ):
                with self.subTest(bad_args=bad_args):
                    out = io.StringIO()
                    with patch.object(settings_module, "settings", cfg):
                        with patch("sys.stdout", out):
                            rc = migration_cli_main(bad_args)
                    self.assertEqual(rc, 2)
                    payload = json.loads(out.getvalue())
                    self.assertEqual(payload["category"], "invalid_config")

            # 2. Invalid cryptographic configuration (HMAC-coupled or missing AES key) -> exit 2 without leaking keys
            coupled_cfg = _build_vault_cfg(encryption_key=TEST_HMAC_KEY)
            missing_key_cfg = _build_vault_cfg(encryption_key="")
            for bad_cfg in (coupled_cfg, missing_key_cfg):
                out = io.StringIO()
                with patch.object(settings_module, "settings", bad_cfg):
                    with patch("sys.stdout", out):
                        rc = migration_cli_main(["--dry-run", "--db-path", str(db_path), "--json"])
                self.assertEqual(rc, 2)
                payload = json.loads(out.getvalue())
                self.assertEqual(payload["category"], "invalid_config")
                self.assertNotIn(TEST_HMAC_KEY, out.getvalue())

            # 3. Genuine runtime migration execution failures -> exit 1 (never misclassified as 2)
            # 3a. Wrong HMAC key -> canary_failed -> exit 1
            wrong_hmac_cfg = _build_vault_cfg(hmac_key=hashlib.sha256(b"wrong-cli-hmac").digest().hex())
            out_canary = io.StringIO()
            with patch.object(settings_module, "settings", wrong_hmac_cfg):
                with patch("sys.stdout", out_canary):
                    rc_canary = migration_cli_main([
                        "--apply",
                        "--db-path", str(db_path),
                        "--backup-path", str(bak_dir),
                        "--json",
                    ])
            self.assertEqual(rc_canary, 1)
            self.assertEqual(json.loads(out_canary.getvalue())["category"], "canary_failed")

            # 3b. Stale/corrupt backup file passed to --apply -> backup_verification_failed -> exit 1
            stale_bak = root / "stale.db"
            _create_empty_vault_db(stale_bak)
            out_bak = io.StringIO()
            with patch.object(settings_module, "settings", cfg):
                with patch("sys.stdout", out_bak):
                    rc_bak = migration_cli_main([
                        "--apply",
                        "--db-path", str(db_path),
                        "--backup-path", str(stale_bak),
                        "--json",
                    ])
            self.assertEqual(rc_bak, 1)
            self.assertEqual(json.loads(out_bak.getvalue())["category"], "backup_verification_failed")

            # 4. Clean completed --apply -> exit 0, and clean --verify -> exit 0
            out_ok = io.StringIO()
            with patch.object(settings_module, "settings", cfg):
                with patch("sys.stdout", out_ok):
                    rc_ok = migration_cli_main([
                        "--apply",
                        "--db-path", str(db_path),
                        "--backup-path", str(bak_dir),
                        "--json",
                    ])
            self.assertEqual(rc_ok, 0)
            self.assertEqual(json.loads(out_ok.getvalue())["status"], "completed")

            out_ver = io.StringIO()
            with patch.object(settings_module, "settings", cfg):
                with patch("sys.stdout", out_ver):
                    rc_ver = migration_cli_main(["--verify", "--db-path", str(db_path), "--json"])
            self.assertEqual(rc_ver, 0)
            self.assertTrue(json.loads(out_ver.getvalue())["verification_passed"])

    def test_runtime_value_error_not_misclassified_as_usage_error(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_path = root / "vault.db"
            bak_dir = root / "backups"
            _create_empty_vault_db(db_path)
            cfg = _build_vault_cfg()

            # 1. Runtime ValueError during apply/dry_run/verify must exit 1 (EXIT_FAILURE), NOT 2!
            runtime_secret = "RUNTIME_PLAINTEXT_NEEDLE_DO_NOT_LEAK"
            for mode_args, target_method in (
                (["--apply", "--db-path", str(db_path), "--backup-path", str(bak_dir), "--json"], "apply"),
                (["--dry-run", "--db-path", str(db_path), "--json"], "dry_run"),
                (["--verify", "--db-path", str(db_path), "--json"], "verify"),
                (["--inventory", "--db-path", str(db_path), "--json"], "inspect_vault_inventory"),
            ):
                with self.subTest(target_method=target_method):
                    out = io.StringIO()
                    with patch.object(settings_module, "settings", cfg):
                        with patch.object(
                            IdentityVaultMigrator,
                            target_method,
                            side_effect=ValueError(f"unexpected runtime failure {runtime_secret}"),
                        ):
                            with patch("sys.stdout", out):
                                rc = migration_cli_main(mode_args)
                    self.assertEqual(rc, 1)
                    payload = json.loads(out.getvalue())
                    self.assertEqual(payload["category"], "unexpected_error")
                    self.assertNotIn(runtime_secret, out.getvalue())

            # 2. Explicit IdentityVaultMigrationError(category='invalid_config') -> exit 2
            out_ic = io.StringIO()
            with patch.object(
                IdentityVaultMigrator,
                "dry_run",
                side_effect=IdentityVaultMigrationError("bad config key", category="invalid_config"),
            ):
                with patch("sys.stdout", out_ic):
                    rc_ic = migration_cli_main(["--dry-run", "--db-path", str(db_path), "--json"])
            self.assertEqual(rc_ic, 2)
            self.assertEqual(json.loads(out_ic.getvalue())["category"], "invalid_config")

            # 3. Other IdentityVaultMigrationError categories (e.g. invalid_schema / failure_rate_exceeded) -> exit 1
            for cat in ("invalid_schema", "failure_rate_exceeded", "database_integrity_failed"):
                out_err = io.StringIO()
                with patch.object(
                    IdentityVaultMigrator,
                    "apply",
                    side_effect=IdentityVaultMigrationError("runtime abort", category=cat),
                ):
                    with patch("sys.stdout", out_err):
                        rc_err = migration_cli_main([
                            "--apply",
                            "--db-path", str(db_path),
                            "--backup-path", str(bak_dir),
                            "--json",
                        ])
                self.assertEqual(rc_err, 1)
                self.assertEqual(json.loads(out_err.getvalue())["category"], cat)


if __name__ == "__main__":
    unittest.main()
