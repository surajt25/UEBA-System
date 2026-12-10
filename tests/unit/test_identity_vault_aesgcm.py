"""Comprehensive regression tests for Phase 1C (SEC-01) Batch 2R-C record-bound v3 IdentityVault."""

import base64
from contextlib import closing
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from api.main import create_app
from api.services.analysis_runner import AnalysisRunner
from config import settings as settings_module
from config.settings import AppConfig, FeatureStoreConfig, IdentityVaultConfig
from entities.identity_vault import (
    IdentityVault,
    IdentityVaultDecryptionError,
    IdentityVaultDisabledError,
    IdentityVaultError,
    _build_v2_aad,
    _build_v3_aad,
)


def _synth_hmac(tag: str = "main") -> str:
    return hashlib.sha256(f"ueba-aesgcm-test-hmac-{tag}".encode()).hexdigest()


def _synth_enc_bytes(tag: str = "k1") -> bytes:
    return hashlib.sha256(f"ueba-aesgcm-test-enc-{tag}".encode()).digest()


def _synth_enc_hex(tag: str = "k1") -> str:
    return _synth_enc_bytes(tag).hex()


def _build_legacy_v1_token(hmac_key: str, plaintext: str, nonce: bytes | None = None) -> str:
    """Build an authentic legacy v1 token strictly for backward-compatibility tests."""
    raw_hmac = hmac_key.encode("utf-8")
    v1_enc = hashlib.sha256(b"identity-vault-enc-v1:" + raw_hmac).digest()
    v1_mac = hashlib.sha256(b"identity-vault-mac-v1:" + raw_hmac).digest()
    n = nonce if nonce is not None else secrets.token_bytes(16)
    raw = plaintext.encode("utf-8")
    blocks: list[bytes] = []
    counter = 0
    generated = 0
    while generated < len(raw):
        block = hashlib.sha256(v1_enc + n + counter.to_bytes(4, "big")).digest()
        blocks.append(block)
        generated += len(block)
        counter += 1
    stream = b"".join(blocks)[: len(raw)]
    ct = bytes(a ^ b for a, b in zip(raw, stream))
    tag = hmac.new(v1_mac, b"v1" + n + ct, hashlib.sha256).digest()
    packed = base64.urlsafe_b64encode(n + ct + tag).decode("ascii")
    return f"v1:{packed}"


def _build_legacy_v2_token(key_bytes: bytes, key_id: str, plaintext: str, nonce: bytes | None = None) -> str:
    """Build an authentic legacy unbound v2 token strictly for backward-compatibility tests."""
    n = nonce if nonce is not None else secrets.token_bytes(12)
    ct_and_tag = AESGCM(key_bytes).encrypt(n, plaintext.encode("utf-8"), _build_v2_aad(key_id))
    b64 = base64.urlsafe_b64encode(n + ct_and_tag).decode("ascii").rstrip("=")
    return f"v2:{key_id}:{b64}"


def _make_cfg(
    *,
    environment: str = "development",
    hmac_key: str | None = None,
    enabled: bool = True,
    encryption_key: str | None = None,
    active_key_id: str = "vault-key-01",
    previous_keys: str = "",
    allow_legacy_v1: bool = True,
) -> AppConfig:
    return AppConfig(
        environment=environment,
        feature_store=FeatureStoreConfig(hmac_key=hmac_key if hmac_key is not None else _synth_hmac()),
        identity_vault=IdentityVaultConfig(
            enabled=enabled,
            encryption_key=encryption_key if encryption_key is not None else _synth_enc_hex("k1"),
            active_key_id=active_key_id,
            previous_keys=previous_keys,
            allow_legacy_v1=allow_legacy_v1,
        ),
    )


def _decode_aead_payload(token: str, expected_version: str = "v3") -> tuple[str, bytes]:
    version, key_id, payload_b64 = token.split(":", 2)
    assert version == expected_version
    padded = payload_b64 + "=" * ((-len(payload_b64)) % 4)
    return key_id, base64.urlsafe_b64decode(padded.encode("ascii"))


def _encode_aead_payload(version: str, key_id: str, blob: bytes) -> str:
    b64 = base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")
    return f"{version}:{key_id}:{b64}"


class TestIdentityVaultRecordBoundV3(unittest.TestCase):
    """Regression suite for record-bound v3 AES-256-GCM encryption and v1/v2 compatibility."""

    def test_a_basic_v3_functionality_and_deterministic_aad(self):
        cfg = _make_cfg(active_key_id="prod-k01")
        with patch.object(settings_module, "settings", cfg):
            vault = IdentityVault(hmac_key=cfg.feature_store.hmac_key)

            entities = [
                ("velox\\alice.admin", "human_user", "user"),
                ("WIN-WORKSTATION-01", "workstation", "host"),
                ("198.51.100.42", "network_endpoint", "network"),
                ("velox\\josé_管理员_🔒", "human_user", "user"),
            ]
            for label, etype, ctype in entities:
                ehash = vault.hash_entity(label)
                tok1 = vault.encrypt_label(
                    label,
                    entity_key_hash=ehash,
                    entity_type=etype,
                    coarse_type=ctype,
                )
                tok2 = vault.encrypt_label(
                    label,
                    entity_key_hash=ehash,
                    entity_type=etype,
                    coarse_type=ctype,
                )
                parts = tok1.split(":")
                self.assertEqual(len(parts), 3)
                self.assertEqual(parts[0], "v3")
                self.assertEqual(parts[1], "prod-k01")
                self.assertNotIn("=", parts[2])
                self.assertRegex(parts[2], r"^[A-Za-z0-9_-]+$")

                # Distinct random 12B nonces produce different ciphertexts
                self.assertNotEqual(tok1, tok2)
                _, blob1 = _decode_aead_payload(tok1, "v3")
                _, blob2 = _decode_aead_payload(tok2, "v3")
                self.assertEqual(len(blob1), 12 + len(label.encode("utf-8")) + 16)
                self.assertNotEqual(blob1[:12], blob2[:12])

                # Decrypt succeeds with matching record context
                self.assertEqual(
                    vault.decrypt_label(
                        tok1,
                        entity_key_hash=ehash,
                        entity_type=etype,
                        coarse_type=ctype,
                    ),
                    label,
                )
                self.assertEqual(
                    vault.decrypt_label(
                        tok2,
                        entity_key_hash=ehash,
                        entity_type=etype,
                        coarse_type=ctype,
                    ),
                    label,
                )

            # Empty and AES block-boundary lengths
            b_hash = vault.hash_entity("boundary-entity")
            for boundary_len in (0, 1, 15, 16, 17, 31, 32, 33, 4096):
                plain = "A" * boundary_len
                enc = vault.encrypt_label(
                    plain,
                    entity_key_hash=b_hash,
                    entity_type="human_user",
                    coarse_type="user",
                )
                _, b = _decode_aead_payload(enc, "v3")
                self.assertEqual(len(b), 12 + boundary_len + 16)
                self.assertEqual(
                    vault.decrypt_label(
                        enc,
                        entity_key_hash=b_hash,
                        entity_type="human_user",
                        coarse_type="user",
                    ),
                    plain,
                )

            # Deterministic canonical JSON AAD without delimiter ambiguity
            aad_a = _build_v3_aad("prod-k01", b_hash, "human_user", "user")
            aad_b = _build_v3_aad("prod-k01", b_hash, "human_user", "user")
            self.assertEqual(aad_a, aad_b)
            parsed = json.loads(aad_a.decode("utf-8"))
            self.assertEqual(
                list(parsed.keys()),
                ["protocol", "version", "key_id", "entity_key_hash", "entity_type", "coarse_type"],
            )
            self.assertEqual(parsed["protocol"], "ueba-identity-vault")
            self.assertEqual(parsed["version"], "v3")
            # Delimiter-like characters inside fields remain structurally separated
            self.assertNotEqual(
                _build_v3_aad("k1", "a:b", "c", "d"),
                _build_v3_aad("k1", "a", "b:c", "d"),
            )

    def test_b_cross_row_ciphertext_swapping_rejected_sqlite_and_in_memory(self):
        hmac_k = _synth_hmac("swap")
        enc_hex = _synth_enc_hex("swap-k1")
        cfg = _make_cfg(hmac_key=hmac_k, encryption_key=enc_hex, active_key_id="swap-k1")

        records = [
            ("alice@velox.local", "human_user", "user", {"dept": "sec"}),
            ("bob@velox.local", "human_user", "user", {"dept": "eng"}),
            ("198.51.100.77", "network_endpoint", "network", {"is_internal": False}),
            ("svc_backup", "service_account", "user", {"svc": True}),
            ("srv-dc01.velox.local", "server", "host", {"tier": 0}),
        ]

        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db_path = Path(tmpdir) / "swap_vault.db"
            vault = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            vault.record_labels_batch(records)

            hashes = {label: vault.hash_entity(label) for label, _, _, _ in records}
            with closing(sqlite3.connect(db_path)) as conn:
                rows = conn.execute(
                    "SELECT entity_key_hash, encrypted_label FROM entity_identity_vault"
                ).fetchall()
                tokens = {row[0]: row[1] for row in rows}
            for tok in tokens.values():
                self.assertTrue(tok.startswith("v3:swap-k1:"))

            # 1 & 5. Copy Alice's ciphertext into Bob's row (same entity_type & coarse_type, different hash)
            with closing(sqlite3.connect(db_path)) as conn, conn:
                conn.execute(
                    "UPDATE entity_identity_vault SET encrypted_label = ? WHERE entity_key_hash = ?",
                    (tokens[hashes["alice@velox.local"]], hashes["bob@velox.local"]),
                )
            self.assertNotIn(hashes["bob@velox.local"], vault.resolve_labels([hashes["bob@velox.local"]]))
            self.assertNotIn(hashes["bob@velox.local"], vault.search_hashes("alice"))

            # 2 & 4. Copy user ciphertext into IP network row (different hash, entity_type, coarse_type)
            with closing(sqlite3.connect(db_path)) as conn, conn:
                conn.execute(
                    "UPDATE entity_identity_vault SET encrypted_label = ? WHERE entity_key_hash = ?",
                    (tokens[hashes["alice@velox.local"]], hashes["198.51.100.77"]),
                )
            self.assertEqual(vault.resolve_labels([hashes["198.51.100.77"]]), {})
            self.assertNotIn(hashes["198.51.100.77"], vault.search_hashes("alice", coarse_type="network"))

            # 3. Copy ciphertext between different entity_type rows (human_user -> service_account)
            with closing(sqlite3.connect(db_path)) as conn, conn:
                conn.execute(
                    "UPDATE entity_identity_vault SET encrypted_label = ? WHERE entity_key_hash = ?",
                    (tokens[hashes["alice@velox.local"]], hashes["svc_backup"]),
                )
            self.assertEqual(vault.resolve_labels([hashes["svc_backup"]]), {})

            # 3 & 4. Mutate entity_type or coarse_type column directly on Alice's untouched ciphertext row
            with closing(sqlite3.connect(db_path)) as conn, conn:
                conn.execute(
                    "UPDATE entity_identity_vault SET entity_type = 'service_account' WHERE entity_key_hash = ?",
                    (hashes["alice@velox.local"],),
                )
            self.assertEqual(vault.resolve_labels([hashes["alice@velox.local"]]), {})
            with closing(sqlite3.connect(db_path)) as conn, conn:
                conn.execute(
                    "UPDATE entity_identity_vault SET entity_type = 'human_user', "
                    "coarse_type = 'host' WHERE entity_key_hash = ?",
                    (hashes["alice@velox.local"],),
                )
            self.assertEqual(vault.resolve_labels([hashes["alice@velox.local"]]), {})

            # Host row remains valid and untouched
            host_resolved = vault.resolve_labels([hashes["srv-dc01.velox.local"]])
            self.assertEqual(host_resolved[hashes["srv-dc01.velox.local"]]["label"], "srv-dc01.velox.local")

            # In-memory vault (db_path=None) enforces identical row binding protection
            mem_vault = IdentityVault(hmac_key=hmac_k, db_path=None)
            mem_vault.record_labels_batch(records)
            h_alice = hashes["alice@velox.local"]
            h_bob = hashes["bob@velox.local"]
            h_ip = hashes["198.51.100.77"]
            self.assertTrue(mem_vault._memory_records[h_alice]["encrypted_label"].startswith("v3:"))

            # Swap ciphertext in memory across hashes & types
            mem_vault._memory_records[h_bob]["encrypted_label"] = mem_vault._memory_records[h_alice]["encrypted_label"]
            mem_vault._memory_records[h_ip]["encrypted_label"] = mem_vault._memory_records[h_alice]["encrypted_label"]
            self.assertNotIn(h_bob, mem_vault.resolve_labels([h_bob]))
            self.assertNotIn(h_ip, mem_vault.resolve_labels([h_ip]))
            self.assertNotIn(h_bob, mem_vault.search_hashes("alice"))
            self.assertNotIn(h_ip, mem_vault.search_hashes("alice", coarse_type="network"))

    def test_c_and_d_aad_tampering_downgrade_and_fallback_protection(self):
        k1_hex = _synth_enc_hex("tamper-k1")
        k2_hex = _synth_enc_hex("tamper-k2")
        hmac_k = _synth_hmac("tamper")
        cfg = _make_cfg(
            hmac_key=hmac_k,
            active_key_id="key-v3",
            encryption_key=k2_hex,
            previous_keys=f"key-prev:{k1_hex}",
            allow_legacy_v1=True,
        )
        secret_plaintext = "sensitive.exec@velox.local"

        with patch.object(settings_module, "settings", cfg):
            vault = IdentityVault(hmac_key=hmac_k)
            ehash = vault.hash_entity(secret_plaintext)
            token = vault.encrypt_label(
                secret_plaintext,
                entity_key_hash=ehash,
                entity_type="human_user",
                coarse_type="user",
            )
            key_id, blob = _decode_aead_payload(token, "v3")

            # C. Independently tamper each AAD context dimension
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(token, entity_key_hash="b" * 64, entity_type="human_user", coarse_type="user")
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(token, entity_key_hash=ehash, entity_type="service_account", coarse_type="user")
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(token, entity_key_hash=ehash, entity_type="human_user", coarse_type="network")
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(
                    _encode_aead_payload("v3", "key-prev", blob),
                    entity_key_hash=ehash,
                    entity_type="human_user",
                    coarse_type="user",
                )
            # Even with identical key material under two IDs, key_id swap fails AAD check
            same_key_vault = IdentityVault(
                hmac_key=hmac_k,
                encryption_key=k2_hex,
                active_key_id="kid-a",
                previous_keys=f"kid-b:{k2_hex}",
            )
            tok_same = same_key_vault.encrypt_label(
                secret_plaintext, entity_key_hash=ehash, entity_type="human_user", coarse_type="user"
            )
            _, blob_same = _decode_aead_payload(tok_same, "v3")
            with self.assertRaises(IdentityVaultDecryptionError):
                same_key_vault.decrypt_label(
                    _encode_aead_payload("v3", "kid-b", blob_same),
                    entity_key_hash=ehash,
                    entity_type="human_user",
                    coarse_type="user",
                )

            # Envelope version tamper (v3 -> v2/v4/v1)
            payload_b64 = token.split(":", 2)[2]
            for bad_ver in ("v2", "v4", "v1", "v0", "v3x", "aes"):
                with self.assertRaises(IdentityVaultDecryptionError):
                    vault.decrypt_label(
                        f"{bad_ver}:{key_id}:{payload_b64}",
                        entity_key_hash=ehash,
                        entity_type="human_user",
                        coarse_type="user",
                    )

            # Ciphertext, nonce, tag, wrong-key, truncated, and malformed Base64URL tampering
            for idx in (0, 12, len(blob) - 1):
                tampered = bytearray(blob)
                tampered[idx] ^= 0x01
                with self.assertRaises(IdentityVaultDecryptionError) as ctx:
                    vault.decrypt_label(
                        _encode_aead_payload("v3", key_id, bytes(tampered)),
                        entity_key_hash=ehash,
                        entity_type="human_user",
                        coarse_type="user",
                    )
                self.assertNotIn(secret_plaintext, str(ctx.exception))
                self.assertNotIn(k2_hex, str(ctx.exception))

            other_vault = IdentityVault(
                hmac_key=hmac_k,
                encryption_key=_synth_enc_hex("unrelated"),
                active_key_id="key-v3",
            )
            with self.assertRaises(IdentityVaultDecryptionError):
                other_vault.decrypt_label(
                    token, entity_key_hash=ehash, entity_type="human_user", coarse_type="user"
                )

            for trunc in (0, 11, 12, 27, len(blob) - 1):
                with self.assertRaises(IdentityVaultDecryptionError):
                    vault.decrypt_label(
                        _encode_aead_payload("v3", key_id, blob[:trunc]),
                        entity_key_hash=ehash,
                        entity_type="human_user",
                        coarse_type="user",
                    )

            # D1-D5. Downgrade & fallback checks even when allow_legacy_v1=True and valid v2/v1 exist
            v2_tok = _build_legacy_v2_token(bytes.fromhex(k1_hex), "key-prev", secret_plaintext)
            v1_tok = _build_legacy_v1_token(hmac_k, secret_plaintext)

            # D2. Valid v2 payload relabeled or appended into v3 fails closed
            v2_payload = v2_tok.split(":", 2)[2]
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(
                    f"v3:key-prev:{v2_payload}",
                    entity_key_hash=ehash,
                    entity_type="human_user",
                    coarse_type="user",
                )
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(
                    f"{token}:{v2_tok}",
                    entity_key_hash=ehash,
                    entity_type="human_user",
                    coarse_type="user",
                )
            # Crafted v3 carrying v1 payload never falls back to v1
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(
                    f"v3:key-v3:{v1_tok[3:].rstrip('=')}",
                    entity_key_hash=ehash,
                    entity_type="human_user",
                    coarse_type="user",
                )

            # D3. Unknown v3 key ID
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(
                    _encode_aead_payload("v3", "unknown-kid-99", blob),
                    entity_key_hash=ehash,
                    entity_type="human_user",
                    coarse_type="user",
                )

            # D4. Valid previous key v3 ciphertext with wrong AAD fails closed
            prev_v3 = IdentityVault(
                hmac_key=hmac_k, encryption_key=k1_hex, active_key_id="key-prev", previous_keys=""
            ).encrypt_label(
                secret_plaintext, entity_key_hash=ehash, entity_type="human_user", coarse_type="user"
            )
            self.assertEqual(
                vault.decrypt_label(
                    prev_v3, entity_key_hash=ehash, entity_type="human_user", coarse_type="user"
                ),
                secret_plaintext,
            )
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(
                    prev_v3, entity_key_hash=ehash, entity_type="workstation", coarse_type="user"
                )

            # D5. Malformed v3 prefixes
            for malformed in ("v3", "v3:", "v3::abc", f"v3:bad key:{payload_b64}", f"v3:key-v3:{payload_b64}="):
                with self.assertRaises(IdentityVaultDecryptionError):
                    vault.decrypt_label(
                        malformed, entity_key_hash=ehash, entity_type="human_user", coarse_type="user"
                    )

    def test_e_and_f_backward_compat_previous_keys_persistence_and_rollback(self):
        hmac_k = _synth_hmac("compat")
        k1_bytes = _synth_enc_bytes("compat-k1")
        k1_hex = k1_bytes.hex()
        k2_hex = _synth_enc_hex("compat-k2")

        v1_user = "legacy.v1.user"
        v2_user = "legacy.v2.user"
        v3_prev_user = "prev.v3.user"
        v3_new_user = "active.v3.user"

        v1_tok = _build_legacy_v1_token(hmac_k, v1_user)
        v2_tok = _build_legacy_v2_token(k1_bytes, "key-01", v2_user)

        cfg_k1 = _make_cfg(hmac_key=hmac_k, encryption_key=k1_hex, active_key_id="key-01", allow_legacy_v1=True)
        cfg_k2 = _make_cfg(
            hmac_key=hmac_k,
            encryption_key=k2_hex,
            active_key_id="key-02",
            previous_keys=f"key-01:{k1_hex}",
            allow_legacy_v1=True,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "compat_vault.db"

            # Write v3 record under key-01 and pre-populate v1 + v2 rows
            with patch.object(settings_module, "settings", cfg_k1):
                w1 = IdentityVault(hmac_key=hmac_k, db_path=db_path)
                w1.record_labels_batch([(v3_prev_user, "human_user", "user", {"ver": "v3k1"})])
                h_v1 = w1.hash_entity(v1_user)
                h_v2 = w1.hash_entity(v2_user)
                h_v3_prev = w1.hash_entity(v3_prev_user)
                with closing(sqlite3.connect(db_path)) as conn, conn:
                    conn.executemany(
                        """
                        INSERT INTO entity_identity_vault (
                            entity_key_hash, entity_type, coarse_type,
                            encrypted_label, metadata_json, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (h_v1, "human_user", "user", v1_tok, '{"ver":1}', "2026-01-01T00:00:00+00:00"),
                            (h_v2, "service_account", "user", v2_tok, '{"ver":2}', "2026-01-02T00:00:00+00:00"),
                        ],
                    )
                with closing(sqlite3.connect(db_path)) as conn:
                    snapshot_v1_v2 = conn.execute(
                        "SELECT entity_key_hash, entity_type, coarse_type, encrypted_label, metadata_json "
                        "FROM entity_identity_vault WHERE entity_key_hash IN (?, ?) ORDER BY entity_key_hash",
                        (h_v1, h_v2),
                    ).fetchall()

            # E & F. Reopen under rotated key-02 (with previous key-01) and verify read/search/re-ingest
            with patch.object(settings_module, "settings", cfg_k2):
                r2 = IdentityVault(hmac_key=hmac_k, db_path=db_path)
                h_v3_new = r2.hash_entity(v3_new_user)

                # New DB writes use v3 exclusively with key-02
                inserted = r2.record_labels_batch([
                    (v3_new_user, "workstation", "host", {"ver": "v3k2"}),
                    (v2_user, "service_account", "user", {"ver": "overwrite_attempt"}),
                    (v1_user, "human_user", "user", {"ver": "overwrite_attempt"}),
                ])
                # Existing rows in _known_hashes are skipped -> only 1 new entity inserted
                self.assertEqual(inserted, 1)

                # Resolve all 4 records (v1, v2 previous key, v3 previous key, v3 active key)
                resolved = r2.resolve_labels([h_v1, h_v2, h_v3_prev, h_v3_new])
                self.assertEqual(resolved[h_v1]["label"], v1_user)
                self.assertEqual(resolved[h_v2]["label"], v2_user)
                self.assertEqual(resolved[h_v2]["metadata"], {"ver": 2})
                self.assertEqual(resolved[h_v3_prev]["label"], v3_prev_user)
                self.assertEqual(resolved[h_v3_new]["label"], v3_new_user)

                # Search resolves v1, v2, and v3 cleanly
                self.assertIn(h_v1, r2.search_hashes("legacy.v1"))
                self.assertIn(h_v2, r2.search_hashes("legacy.v2"))
                self.assertIn(h_v3_prev, r2.search_hashes("prev.v3"))
                self.assertIn(h_v3_new, r2.search_hashes("active.v3", coarse_type="host"))

                # Duplicate ingestion on a fresh IdentityVault instance (empty _known_hashes cache? No, loaded at init;
                # also force ON CONFLICT DO NOTHING by calling record_labels_batch after clearing _known_hashes)
                r2._known_hashes.clear()
                r2.record_labels_batch([
                    (v2_user, "service_account", "user", {"ver": "overwrite_via_db_conflict"}),
                ])

                with closing(sqlite3.connect(db_path)) as conn:
                    after_v1_v2 = conn.execute(
                        "SELECT entity_key_hash, entity_type, coarse_type, encrypted_label, metadata_json "
                        "FROM entity_identity_vault WHERE entity_key_hash IN (?, ?) ORDER BY entity_key_hash",
                        (h_v1, h_v2),
                    ).fetchall()
                    new_row_tok = conn.execute(
                        "SELECT encrypted_label FROM entity_identity_vault WHERE entity_key_hash = ?",
                        (h_v3_new,),
                    ).fetchone()[0]
                self.assertEqual(snapshot_v1_v2, after_v1_v2)
                self.assertTrue(new_row_tok.startswith("v3:key-02:"))

                # F4. Genuine SQLite mid-transaction rollback leaves DB & _known_hashes untouched
                # Use a two-record batch and a temporary SQLite trigger that fires ONLY if the
                # first INSERT already executed before the second record is inserted.
                fail_user_1 = "rollback.first.user"
                fail_user_2 = "rollback.second.user"
                h_fail_1 = r2.hash_entity(fail_user_1)
                h_fail_2 = r2.hash_entity(fail_user_2)
                self.assertNotIn(h_fail_1, r2._known_hashes)
                self.assertNotIn(h_fail_2, r2._known_hashes)

                with closing(sqlite3.connect(db_path)) as conn, conn:
                    conn.execute(
                        f"""
                        CREATE TRIGGER temp_fail_second_insert
                        BEFORE INSERT ON entity_identity_vault
                        FOR EACH ROW
                        WHEN NEW.entity_key_hash = '{h_fail_2}'
                        BEGIN
                            SELECT CASE
                                WHEN EXISTS (
                                    SELECT 1 FROM entity_identity_vault
                                    WHERE entity_key_hash = '{h_fail_1}'
                                )
                                THEN RAISE(ABORT, 'injected_second_record_failure')
                            END;
                        END
                        """
                    )

                try:
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "injected_second_record_failure"):
                        r2.record_labels_batch([
                            (fail_user_1, "human_user", "user", {"step": 1}),
                            (fail_user_2, "workstation", "host", {"step": 2}),
                        ])

                    # Neither record may exist in SQLite or _known_hashes after rollback
                    with closing(sqlite3.connect(db_path)) as conn:
                        persisted_after_abort = conn.execute(
                            "SELECT entity_key_hash FROM entity_identity_vault WHERE entity_key_hash IN (?, ?)",
                            (h_fail_1, h_fail_2),
                        ).fetchall()
                    self.assertEqual(persisted_after_abort, [])
                    self.assertNotIn(h_fail_1, r2._known_hashes)
                    self.assertNotIn(h_fail_2, r2._known_hashes)
                    self.assertEqual(r2.resolve_labels([h_fail_1, h_fail_2]), {})
                finally:
                    # Guarantee temporary trigger removal on both normal and failure paths
                    with closing(sqlite3.connect(db_path)) as conn, conn:
                        conn.execute("DROP TRIGGER IF EXISTS temp_fail_second_insert")

                retried_count = r2.record_labels_batch([
                    (fail_user_1, "human_user", "user", {"step": 1}),
                    (fail_user_2, "workstation", "host", {"step": 2}),
                ])
                self.assertEqual(retried_count, 2)
                self.assertIn(h_fail_1, r2._known_hashes)
                self.assertIn(h_fail_2, r2._known_hashes)

                retried_resolved = r2.resolve_labels([h_fail_1, h_fail_2])
                self.assertEqual(retried_resolved[h_fail_1]["label"], fail_user_1)
                self.assertEqual(retried_resolved[h_fail_1]["metadata"], {"step": 1})
                self.assertEqual(retried_resolved[h_fail_2]["label"], fail_user_2)
                self.assertEqual(retried_resolved[h_fail_2]["metadata"], {"step": 2})

            # E2 & E8. Removing previous key blocks both v2 & v3 encrypted under key-01; allow_legacy_v1=False blocks v1
            cfg_strict = _make_cfg(
                hmac_key=hmac_k,
                encryption_key=k2_hex,
                active_key_id="key-02",
                previous_keys="",
                allow_legacy_v1=False,
            )
            with patch.object(settings_module, "settings", cfg_strict):
                r_strict = IdentityVault(hmac_key=hmac_k, db_path=db_path)
                resolved_strict = r_strict.resolve_labels([h_v1, h_v2, h_v3_prev, h_v3_new])
                self.assertNotIn(h_v1, resolved_strict)
                self.assertNotIn(h_v2, resolved_strict)
                self.assertNotIn(h_v3_prev, resolved_strict)
                self.assertEqual(resolved_strict[h_v3_new]["label"], v3_new_user)
                with self.assertRaises(IdentityVaultDecryptionError):
                    r_strict.decrypt_label(v1_tok)

    def test_g_error_safety_missing_context_disabled_vault_and_utf8_errors(self):
        hmac_k = _synth_hmac("err")
        enc_bytes = _synth_enc_bytes("err-k1")
        enc_hex = enc_bytes.hex()
        cfg = _make_cfg(hmac_key=hmac_k, encryption_key=enc_hex, active_key_id="err-k1", allow_legacy_v1=True)

        with patch.object(settings_module, "settings", cfg):
            vault = IdentityVault(hmac_key=hmac_k)
            ehash = vault.hash_entity("valid.user")
            tok = vault.encrypt_label("valid.user", entity_key_hash=ehash, entity_type="human_user", coarse_type="user")

            # Context-free encrypt_label cannot even be invoked
            with self.assertRaises(TypeError):
                vault.encrypt_label("valid.user")  # type: ignore[call-arg]

            # Missing or invalid context fails explicitly on both encrypt & decrypt
            for bad_ctx in ("", "   ", None, 123):
                with self.assertRaises(IdentityVaultError):
                    vault.encrypt_label(
                        "valid.user",
                        entity_key_hash=bad_ctx,  # type: ignore[arg-type]
                        entity_type="human_user",
                        coarse_type="user",
                    )
                with self.assertRaises(IdentityVaultDecryptionError):
                    vault.decrypt_label(
                        tok,
                        entity_key_hash=bad_ctx,  # type: ignore[arg-type]
                        entity_type="human_user",
                        coarse_type="user",
                    )
                with self.assertRaises(IdentityVaultDecryptionError):
                    vault.decrypt_label(
                        tok,
                        entity_key_hash=ehash,
                        entity_type=bad_ctx,  # type: ignore[arg-type]
                        coarse_type="user",
                    )
                with self.assertRaises(IdentityVaultDecryptionError):
                    vault.decrypt_label(
                        tok,
                        entity_key_hash=ehash,
                        entity_type="human_user",
                        coarse_type=bad_ctx,  # type: ignore[arg-type]
                    )

            # Missing row context never performs context-free v3 decryption
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(tok)

            # Authentic AES-GCM of invalid UTF-8 bytes converts UnicodeDecodeError -> IdentityVaultDecryptionError
            bad_utf8 = b"\xff\xfe\xfa"
            n3 = secrets.token_bytes(12)
            ct3 = AESGCM(enc_bytes).encrypt(n3, bad_utf8, _build_v3_aad("err-k1", ehash, "human_user", "user"))
            bad_utf8_v3 = _encode_aead_payload("v3", "err-k1", n3 + ct3)
            with self.assertRaises(IdentityVaultDecryptionError) as ctx_u:
                vault.decrypt_label(bad_utf8_v3, entity_key_hash=ehash, entity_type="human_user", coarse_type="user")
            self.assertNotIn(bad_utf8_v3, str(ctx_u.exception))
            self.assertNotIn(enc_hex, str(ctx_u.exception))

            # Malformed record in batch fails atomically before modifying memory/DB
            with self.assertRaises(IdentityVaultError):
                vault.record_labels_batch([("valid.user", "", "user", {})])
            self.assertEqual(vault._memory_records, {})

        # Missing encryption key & disabled vault behavior preserved
        missing_cfg = _make_cfg(hmac_key=hmac_k, encryption_key="", enabled=True)
        with patch.object(settings_module, "settings", missing_cfg):
            with self.assertRaises(ValueError):
                IdentityVault(hmac_key=hmac_k)
            with tempfile.TemporaryDirectory() as tmp:
                self.assertIsNone(AnalysisRunner(analytics_db_path=Path(tmp) / "a.db", hmac_key=hmac_k).identity_vault)

        disabled_cfg = _make_cfg(hmac_key=hmac_k, encryption_key="", enabled=False)
        with tempfile.TemporaryDirectory() as tmp, patch.object(settings_module, "settings", disabled_cfg):
            v_dis = IdentityVault(hmac_key=hmac_k, db_path=Path(tmp) / "dis.db")
            self.assertEqual(len(v_dis.hash_entity("alice")), 64)
            with self.assertRaises(IdentityVaultDisabledError):
                v_dis.encrypt_label("alice", entity_key_hash=ehash, entity_type="human_user", coarse_type="user")
            with self.assertRaises(IdentityVaultDisabledError):
                v_dis.decrypt_label(tok, entity_key_hash=ehash, entity_type="human_user", coarse_type="user")
            self.assertEqual(v_dis.record_labels_batch([("alice", "human_user", "user", {})]), 0)
            self.assertEqual(v_dis.resolve_labels([ehash]), {})
            self.assertEqual(v_dis.search_hashes("alice"), set())

        missing_prod_cfg = _make_cfg(environment="production", hmac_key=hmac_k, encryption_key="", enabled=True)
        with tempfile.TemporaryDirectory() as tmp, patch.object(settings_module, "settings", missing_prod_cfg):
            with self.assertRaises(ValueError):
                create_app(
                    analytics_db_path=Path(tmp) / "prod.db",
                    hmac_key=hmac_k,
                    viewer_token="v-tok-1234567890",
                    analyst_token="a-tok-1234567890",
                    admin_token="adm-tok-1234567890",
                )

    def test_h_strict_base64url_validation_for_v2_and_v3(self):
        hmac_k = _synth_hmac("b64url-strict")
        k1_bytes = _synth_enc_bytes("b64url-k1")
        k2_bytes = _synth_enc_bytes("b64url-k2")
        k1_hex = k1_bytes.hex()
        k2_hex = k2_bytes.hex()
        cfg = _make_cfg(
            hmac_key=hmac_k,
            encryption_key=k2_hex,
            active_key_id="b64-k2",
            previous_keys=f"b64-k1:{k1_hex}",
            allow_legacy_v1=True,
        )
        b64url_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

        with patch.object(settings_module, "settings", cfg):
            vault = IdentityVault(hmac_key=hmac_k)
            ehash = vault.hash_entity("strict.b64url.user")
            ctx_kwargs = {
                "entity_key_hash": ehash,
                "entity_type": "human_user",
                "coarse_type": "user",
            }
            v1_embedded = _build_legacy_v1_token(hmac_k, "strict.v1.fallback")[3:]

            # Exercise both legacy v2 (unbound) and active/previous v3 (record-bound)
            scenarios = [
                ("v2", "b64-k1", k1_bytes, {}),
                ("v2", "b64-k2", k2_bytes, {}),
                ("v3", "b64-k1", k1_bytes, ctx_kwargs),
                ("v3", "b64-k2", k2_bytes, ctx_kwargs),
            ]
            for version, kid, key_bytes, dec_kwargs in scenarios:
                aad = _build_v2_aad(kid) if version == "v2" else _build_v3_aad(kid, **ctx_kwargs)

                # A. Canonical valid inputs across all valid mod-4 lengths (28B->38, 29B->39, 30B->40)
                valid_tokens: dict[int, tuple[str, bytes]] = {}
                for plain in ("", "X", "XY", "alice@velox.local"):
                    nonce = secrets.token_bytes(12)
                    blob = nonce + AESGCM(key_bytes).encrypt(nonce, plain.encode("utf-8"), aad)
                    tok = _encode_aead_payload(version, kid, blob)
                    self.assertEqual(vault.decrypt_label(tok, **dec_kwargs), plain)
                    valid_tokens[len(plain)] = (tok, blob)

                sample_tok, sample_blob = valid_tokens[len("alice@velox.local")]
                sample_b64 = sample_tok.split(":", 2)[2]

                # B. Malformed Base64URL
                mixed_alpha_blob = b"\xfb\xff\xbf" * 10  # canonical b64url alternates '-' and '_'
                mixed_b64url = base64.urlsafe_b64encode(mixed_alpha_blob).decode("ascii").rstrip("=")
                self.assertIn("-", mixed_b64url)
                self.assertIn("_", mixed_b64url)
                malformed_payloads = [
                    "",                                         # empty payload
                    sample_b64[:-1] + "$",                      # invalid char '$'
                    sample_b64[:8] + " " + sample_b64[8:],      # whitespace
                    sample_b64[:8] + "\n" + sample_b64[8:],     # newline
                    sample_b64 + ":",                           # delimiter char
                    "A",                                        # len % 4 == 1
                    sample_b64[:41],                            # len % 4 == 1 (non-trivial)
                    sample_b64 + "=",                           # explicit pad
                    sample_b64 + "==",                          # explicit pad
                    "=" * 40,                                   # pad only
                    sample_b64 + "===",                         # excess pad
                    mixed_b64url.replace("-", "+", 1),          # mixed std '+' and url '_'
                    mixed_b64url.replace("_", "/", 1),          # mixed url '-' and std '/'
                    base64.b64encode(mixed_alpha_blob).decode("ascii").rstrip("="),  # pure std '+' and '/'
                    "A+B/C_D-",                                 # invalid alphabet combo
                    sample_b64[:-4] + "==" + sample_b64[-2:],   # embedded '='
                ]
                for bad_payload in malformed_payloads:
                    with self.subTest(version=version, kid=kid, bad_payload=bad_payload[:16]):
                        with self.assertRaises(IdentityVaultDecryptionError):
                            vault.decrypt_label(f"{version}:{kid}:{bad_payload}", **dec_kwargs)

                # C. Non-canonical Base64URL (non-zero trailing bits decode identically, must still reject)
                for p_len in (0, 1):  # 28B -> 38 chars (4 pad bits), 29B -> 39 chars (2 pad bits)
                    nc_tok, nc_blob = valid_tokens[p_len]
                    nc_b64 = nc_tok.split(":", 2)[2]
                    last_idx = b64url_alpha.index(nc_b64[-1])
                    noncanonical_b64 = nc_b64[:-1] + b64url_alpha[last_idx ^ 1]
                    padded_nc = noncanonical_b64 + "=" * ((-len(noncanonical_b64)) % 4)
                    self.assertEqual(base64.urlsafe_b64decode(padded_nc.encode("ascii")), nc_blob)
                    with self.subTest(version=version, kid=kid, noncanonical_len=len(nc_b64)):
                        with self.assertRaises(IdentityVaultDecryptionError):
                            vault.decrypt_label(f"{version}:{kid}:{noncanonical_b64}", **dec_kwargs)

                # D. Truncated AEAD payloads (<28 bytes, exact 27 bytes, and 28 bytes with invalid tag)
                for trunc_len in (0, 1, 11, 12, 16, 27):
                    trunc_tok = _encode_aead_payload(version, kid, sample_blob[:trunc_len])
                    with self.subTest(version=version, kid=kid, trunc_len=trunc_len):
                        with self.assertRaises(IdentityVaultDecryptionError):
                            vault.decrypt_label(trunc_tok, **dec_kwargs)

                forged_28_tok = _encode_aead_payload(version, kid, secrets.token_bytes(28))
                with self.assertRaises(IdentityVaultDecryptionError):
                    vault.decrypt_label(forged_28_tok, **dec_kwargs)

                # E. Authentication tampering & no v1 fallback (even with allow_legacy_v1=True)
                for idx in (0, 12, len(sample_blob) - 1):
                    tampered = bytearray(sample_blob)
                    tampered[idx] ^= 0x01
                    with self.assertRaises(IdentityVaultDecryptionError):
                        vault.decrypt_label(_encode_aead_payload(version, kid, bytes(tampered)), **dec_kwargs)

                wrong_kid = "b64-k1" if kid == "b64-k2" else "b64-k2"
                with self.assertRaises(IdentityVaultDecryptionError):
                    vault.decrypt_label(_encode_aead_payload(version, wrong_kid, sample_blob), **dec_kwargs)

                if version == "v3":
                    with self.assertRaises(IdentityVaultDecryptionError):
                        vault.decrypt_label(
                            sample_tok,
                            entity_key_hash=ehash,
                            entity_type="workstation",
                            coarse_type="user",
                        )

                # Embedded v1 payload inside v2/v3 never triggers v1 fallback
                with self.assertRaises(IdentityVaultDecryptionError):
                    vault.decrypt_label(f"{version}:{kid}:{v1_embedded.rstrip('=')}", **dec_kwargs)

                # F. Strict key-ID envelope canonicalization (valid canonical active/previous IDs work;
                # leading/trailing/embedded whitespace, tabs, newlines, and control chars are rejected)
                self.assertEqual(
                    vault.decrypt_label(f"{version}:{kid}:{sample_b64}", **dec_kwargs),
                    "alice@velox.local",
                )
                noncanonical_kids = [
                    f" {kid}",              # leading space
                    f"{kid} ",              # trailing space
                    f" {kid} ",             # surrounding spaces
                    f"\t{kid}",             # leading tab
                    f"{kid}\t",             # trailing tab
                    f"\t{kid}\t",           # leading & trailing tabs
                    f"{kid[:3]} {kid[3:]}", # embedded space
                    f"{kid[:3]}\t{kid[3:]}",# embedded tab
                    f"\n{kid}",             # leading newline
                    f"{kid}\r\n",           # trailing CRLF
                    f"{kid[:3]}\n{kid[3:]}",# embedded newline
                    f"{kid}\x00",           # trailing NUL control char
                    f"\x0b{kid}",           # vertical tab control char
                ]
                for bad_kid in noncanonical_kids:
                    with self.subTest(version=version, kid=kid, bad_kid=repr(bad_kid)):
                        with self.assertRaises(IdentityVaultDecryptionError):
                            vault.decrypt_label(f"{version}:{bad_kid}:{sample_b64}", **dec_kwargs)


class TestIdentityVaultConcurrentPersistence(unittest.TestCase):
    """Genuine multi-threaded concurrency verification for file-backed SQLite IdentityVault."""

    @staticmethod
    def _run_workers(worker_fns):
        """Execute worker callables concurrently behind a Barrier with deterministic join/error collection."""
        barrier = threading.Barrier(len(worker_fns), timeout=10)
        results: dict[int, object] = {}
        errors: dict[int, BaseException] = {}
        thread_ids: dict[int, int] = {}
        barrier_slots: dict[int, int] = {}
        lock = threading.Lock()

        def _runner(idx, fn):
            try:
                slot = barrier.wait()
                tid = threading.get_ident()
                with lock:
                    thread_ids[idx] = tid
                    barrier_slots[idx] = slot
                out = fn()
                with lock:
                    results[idx] = out
            except BaseException as exc:  # noqa: BLE001 - captured for test reporting
                with lock:
                    errors[idx] = exc

        threads = [
            threading.Thread(target=_runner, args=(idx, fn), name=f"vault-worker-{idx}")
            for idx, fn in enumerate(worker_fns)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)
            if t.is_alive():
                raise AssertionError(f"Worker thread {t.name} timed out without exiting.")

        return results, errors, thread_ids, barrier_slots

    def test_concurrent_a_same_entity_insertion(self):
        hmac_k = _synth_hmac("conc-a")
        enc_hex = _synth_enc_hex("conc-a-k1")
        cfg = _make_cfg(hmac_key=hmac_k, encryption_key=enc_hex, active_key_id="conc-k1")
        target_label = "concurrent.same@velox.local"

        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db_path = Path(tmpdir) / "concurrent_same.db"
            v1 = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            v2 = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            self.assertEqual(v1._known_hashes, set())
            self.assertEqual(v2._known_hashes, set())
            target_hash = v1.hash_entity(target_label)

            _, errors, tids, slots = self._run_workers([
                lambda: v1.record_labels_batch([(target_label, "human_user", "user", {"writer": 0})]),
                lambda: v2.record_labels_batch([(target_label, "human_user", "user", {"writer": 1})]),
            ])
            self.assertEqual(errors, {})
            self.assertEqual(len(set(tids.values())), 2)
            self.assertEqual(sorted(slots.values()), [0, 1])

            with closing(sqlite3.connect(db_path)) as conn:
                rows = conn.execute(
                    """
                    SELECT entity_key_hash, entity_type, coarse_type, encrypted_label, metadata_json
                    FROM entity_identity_vault
                    WHERE entity_key_hash = ?
                    """,
                    (target_hash,),
                ).fetchall()
                total_count = conn.execute("SELECT COUNT(*) FROM entity_identity_vault").fetchone()[0]

            self.assertEqual(total_count, 1)
            self.assertEqual(len(rows), 1)
            row_hash, row_etype, row_ctype, row_tok, row_meta = rows[0]
            self.assertEqual(row_hash, target_hash)
            self.assertEqual(row_etype, "human_user")
            self.assertEqual(row_ctype, "user")
            self.assertTrue(row_tok.startswith("v3:conc-k1:"))
            self.assertEqual(
                v1.decrypt_label(
                    row_tok,
                    entity_key_hash=target_hash,
                    entity_type="human_user",
                    coarse_type="user",
                ),
                target_label,
            )
            self.assertIn(json.loads(row_meta), ({"writer": 0}, {"writer": 1}))

            # Second wave: two fresh instances with cleared _known_hashes race to insert conflicting data
            # against the existing row; neither losing writer may overwrite the persisted ciphertext or metadata.
            v3 = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            v4 = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            v3._known_hashes.clear()
            v4._known_hashes.clear()
            _, errors2, _, _ = self._run_workers([
                lambda: v3.record_labels_batch([(target_label, "human_user", "user", {"writer": "loser-3"})]),
                lambda: v4.record_labels_batch([(target_label, "human_user", "user", {"writer": "loser-4"})]),
            ])
            self.assertEqual(errors2, {})

            reader = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            resolved = reader.resolve_labels([target_hash])
            self.assertEqual(resolved[target_hash]["label"], target_label)
            self.assertEqual(resolved[target_hash]["metadata"], json.loads(row_meta))
            with closing(sqlite3.connect(db_path)) as conn:
                after_tok, after_meta = conn.execute(
                    "SELECT encrypted_label, metadata_json FROM entity_identity_vault WHERE entity_key_hash = ?",
                    (target_hash,),
                ).fetchone()
            self.assertEqual((after_tok, after_meta), (row_tok, row_meta))

    def test_concurrent_b_different_entities_insertion(self):
        hmac_k = _synth_hmac("conc-b")
        enc_hex = _synth_enc_hex("conc-b-k1")
        cfg = _make_cfg(hmac_key=hmac_k, encryption_key=enc_hex, active_key_id="conc-k1")

        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db_path = Path(tmpdir) / "concurrent_diff.db"
            vaults = [IdentityVault(hmac_key=hmac_k, db_path=db_path) for _ in range(4)]

            batches = []
            expected = {}
            type_cycle = [
                ("human_user", "user"),
                ("workstation", "host"),
                ("network_endpoint", "network"),
            ]
            for w_idx in range(4):
                items = []
                for item_idx in range(5):
                    etype, ctype = type_cycle[(w_idx + item_idx) % len(type_cycle)]
                    label = f"entity-w{w_idx}-i{item_idx}.velox.local"
                    meta = {"worker": w_idx, "seq": item_idx}
                    items.append((label, etype, ctype, meta))
                    expected[vaults[0].hash_entity(label)] = (label, etype, ctype, meta)
                batches.append(items)

            results, errors, tids, slots = self._run_workers([
                (lambda v=vaults[i], b=batches[i]: v.record_labels_batch(b))
                for i in range(4)
            ])
            self.assertEqual(errors, {})
            self.assertEqual(len(set(tids.values())), 4)
            self.assertEqual(sorted(slots.values()), [0, 1, 2, 3])
            for i in range(4):
                self.assertEqual(results[i], 5)

            with closing(sqlite3.connect(db_path)) as conn:
                db_rows = conn.execute(
                    "SELECT entity_key_hash, encrypted_label FROM entity_identity_vault"
                ).fetchall()
            self.assertEqual(len(db_rows), 20)
            for _, tok in db_rows:
                self.assertTrue(tok.startswith("v3:conc-k1:"))

            reader = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            resolved = reader.resolve_labels(expected.keys())
            self.assertEqual(len(resolved), 20)
            for ehash, (label, etype, ctype, meta) in expected.items():
                self.assertEqual(resolved[ehash]["label"], label)
                self.assertEqual(resolved[ehash]["entity_type"], etype)
                self.assertEqual(resolved[ehash]["coarse_type"], ctype)
                self.assertEqual(resolved[ehash]["metadata"], meta)

    def test_concurrent_c_duplicate_batch_replay(self):
        hmac_k = _synth_hmac("conc-c")
        enc_hex = _synth_enc_hex("conc-c-k1")
        cfg = _make_cfg(hmac_key=hmac_k, encryption_key=enc_hex, active_key_id="conc-k1")

        seed_items = [
            ("seed.user.1", "human_user", "user", {"origin": "seed", "id": 1}),
            ("seed.host.2", "workstation", "host", {"origin": "seed", "id": 2}),
            ("198.51.100.10", "network_endpoint", "network", {"origin": "seed", "id": 3}),
            ("seed.svc.4", "service_account", "user", {"origin": "seed", "id": 4}),
        ]
        shared_unseen = [
            ("shared.unseen.1", "human_user", "user", {"origin": "shared"}),
            ("198.51.100.99", "network_endpoint", "network", {"origin": "shared"}),
        ]

        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db_path = Path(tmpdir) / "concurrent_replay.db"
            seeder = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            self.assertEqual(seeder.record_labels_batch(seed_items), 4)

            seed_hashes = [seeder.hash_entity(item[0]) for item in seed_items]
            with closing(sqlite3.connect(db_path)) as conn:
                seed_snapshot = conn.execute(
                    "SELECT entity_key_hash, entity_type, coarse_type, encrypted_label, metadata_json "
                    "FROM entity_identity_vault ORDER BY entity_key_hash"
                ).fetchall()

            workers = [IdentityVault(hmac_key=hmac_k, db_path=db_path) for _ in range(4)]
            # Clear _known_hashes on two workers so duplicate rows hit SQLite ON CONFLICT concurrently
            workers[0]._known_hashes.clear()
            workers[2]._known_hashes.clear()

            batches = []
            all_expected_labels = {item[0]: (item[1], item[2]) for item in seed_items + shared_unseen}
            for w_idx in range(4):
                w_unique = [
                    (f"replay.uniq.w{w_idx}.a", "human_user", "user", {"w": w_idx}),
                    (f"replay.uniq.w{w_idx}.b", "workstation", "host", {"w": w_idx}),
                ]
                for item in w_unique:
                    all_expected_labels[item[0]] = (item[1], item[2])
                dup_attempts = [
                    (lbl, etype, ctype, {"origin": f"overwrite-attempt-{w_idx}"})
                    for lbl, etype, ctype, _ in seed_items
                ]
                batches.append(dup_attempts + shared_unseen + w_unique)

            _, errors, tids, slots = self._run_workers([
                (lambda v=workers[i], b=batches[i]: v.record_labels_batch(b))
                for i in range(4)
            ])
            self.assertEqual(errors, {})
            self.assertEqual(len(set(tids.values())), 4)
            self.assertEqual(sorted(slots.values()), [0, 1, 2, 3])

            with closing(sqlite3.connect(db_path)) as conn:
                total_rows = conn.execute("SELECT COUNT(*) FROM entity_identity_vault").fetchone()[0]
                distinct_hashes = conn.execute(
                    "SELECT COUNT(DISTINCT entity_key_hash) FROM entity_identity_vault"
                ).fetchone()[0]
                seed_after = conn.execute(
                    f"""
                    SELECT entity_key_hash, entity_type, coarse_type, encrypted_label, metadata_json
                    FROM entity_identity_vault
                    WHERE entity_key_hash IN ({",".join("?" for _ in seed_hashes)})
                    ORDER BY entity_key_hash
                    """,
                    tuple(seed_hashes),
                ).fetchall()
            self.assertEqual(total_rows, 14)
            self.assertEqual(distinct_hashes, 14)
            self.assertEqual(seed_snapshot, seed_after)

            reader = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            resolved = reader.resolve_labels(reader.hash_entity(lbl) for lbl in all_expected_labels)
            self.assertEqual(len(resolved), 14)
            for lbl, (etype, ctype) in all_expected_labels.items():
                h = reader.hash_entity(lbl)
                self.assertEqual(resolved[h]["label"], lbl)
                self.assertEqual(resolved[h]["entity_type"], etype)
                self.assertEqual(resolved[h]["coarse_type"], ctype)

    def test_concurrent_d_controlled_sqlite_failure_isolation(self):
        hmac_k = _synth_hmac("conc-d")
        enc_hex = _synth_enc_hex("conc-d-k1")
        cfg = _make_cfg(hmac_key=hmac_k, encryption_key=enc_hex, active_key_id="conc-k1")

        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db_path = Path(tmpdir) / "concurrent_fail.db"
            v_good = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            v_fail = IdentityVault(hmac_key=hmac_k, db_path=db_path)

            good_items = [
                ("conc.good.1", "human_user", "user", {"worker": "good"}),
                ("conc.good.2", "workstation", "host", {"worker": "good"}),
            ]
            fail_items = [
                ("conc.fail.1", "human_user", "user", {"worker": "fail"}),
                ("conc.fail.2", "network_endpoint", "network", {"worker": "fail"}),
            ]
            h_good_1 = v_good.hash_entity("conc.good.1")
            h_good_2 = v_good.hash_entity("conc.good.2")
            h_fail_1 = v_fail.hash_entity("conc.fail.1")
            h_fail_2 = v_fail.hash_entity("conc.fail.2")

            with closing(sqlite3.connect(db_path)) as conn, conn:
                conn.execute(
                    f"""
                    CREATE TRIGGER temp_fail_concurrent_worker
                    BEFORE INSERT ON entity_identity_vault
                    FOR EACH ROW
                    WHEN NEW.entity_key_hash = '{h_fail_2}'
                    BEGIN
                        SELECT CASE
                            WHEN EXISTS (
                                SELECT 1 FROM entity_identity_vault
                                WHERE entity_key_hash = '{h_fail_1}'
                            )
                            THEN RAISE(ABORT, 'worker_b_sqlite_abort')
                        END;
                    END
                    """
                )

            try:
                results, errors, tids, slots = self._run_workers([
                    lambda: v_good.record_labels_batch(good_items),
                    lambda: v_fail.record_labels_batch(fail_items),
                ])
                self.assertEqual(len(set(tids.values())), 2)
                self.assertEqual(sorted(slots.values()), [0, 1])

                # Good worker committed cleanly; failing worker raised genuine SQLite IntegrityError
                self.assertNotIn(0, errors)
                self.assertEqual(results[0], 2)
                self.assertIn(1, errors)
                self.assertIsInstance(errors[1], sqlite3.IntegrityError)
                self.assertIn("worker_b_sqlite_abort", str(errors[1]))

                # Only good worker's rows exist; failed worker's first row rolled back cleanly
                with closing(sqlite3.connect(db_path)) as conn:
                    all_rows = conn.execute(
                        "SELECT entity_key_hash FROM entity_identity_vault ORDER BY entity_key_hash"
                    ).fetchall()
                persisted_hashes = {r[0] for r in all_rows}
                self.assertEqual(persisted_hashes, {h_good_1, h_good_2})
                self.assertNotIn(h_fail_1, v_fail._known_hashes)
                self.assertNotIn(h_fail_2, v_fail._known_hashes)
            finally:
                with closing(sqlite3.connect(db_path)) as conn, conn:
                    conn.execute("DROP TRIGGER IF EXISTS temp_fail_concurrent_worker")

            # After trigger removal, failed worker's retry and subsequent writes succeed cleanly
            self.assertEqual(v_fail.record_labels_batch(fail_items), 2)
            self.assertIn(h_fail_1, v_fail._known_hashes)
            self.assertIn(h_fail_2, v_fail._known_hashes)

            reader = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            resolved = reader.resolve_labels([h_good_1, h_good_2, h_fail_1, h_fail_2])
            self.assertEqual(resolved[h_good_1]["label"], "conc.good.1")
            self.assertEqual(resolved[h_good_2]["label"], "conc.good.2")
            self.assertEqual(resolved[h_fail_1]["label"], "conc.fail.1")
            self.assertEqual(resolved[h_fail_2]["label"], "conc.fail.2")


class TestIdentityVaultDiagnostics(unittest.TestCase):
    """Tests for sanitized diagnostic warnings on undecryptable Identity Vault records."""

    def test_a_through_g_diagnostic_categories_skip_neighbors_bounded_logs_and_sanitization(self):
        hmac_k = _synth_hmac("diag")
        k1_hex = _synth_enc_hex("diag-k1")
        k2_hex = _synth_enc_hex("diag-k2")
        cfg = _make_cfg(
            hmac_key=hmac_k,
            encryption_key=k2_hex,
            active_key_id="diag-k2",
            previous_keys=f"diag-k1:{k1_hex}",
            allow_legacy_v1=False,
        )

        valid_user = "neighbor.valid.secret@velox.local"
        malformed_user = "malformed.secret@velox.local"
        unknown_kid_user = "unknown.kid.secret@velox.local"
        auth_fail_user = "authfail.secret@velox.local"
        v1_disabled_user = "legacy.v1.secret@velox.local"
        secret_meta = {"dept": "secret-meta-value"}

        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db_path = Path(tmpdir) / "diag_vault.db"
            vault = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            vault.record_labels_batch([(valid_user, "human_user", "user", secret_meta)])

            h_valid = vault.hash_entity(valid_user)
            h_malformed = vault.hash_entity(malformed_user)
            h_unknown = vault.hash_entity(unknown_kid_user)
            h_auth = vault.hash_entity(auth_fail_user)
            h_v1 = vault.hash_entity(v1_disabled_user)

            tok_malformed = "v3:diag-k2:not$valid!b64="
            tok_unknown = _encode_aead_payload(
                "v3",
                "retired-key-99",
                _decode_aead_payload(
                    vault.encrypt_label(
                        unknown_kid_user,
                        entity_key_hash=h_unknown,
                        entity_type="human_user",
                        coarse_type="user",
                    ),
                    "v3",
                )[1],
            )
            # Authentic v3 ciphertext copied from valid_user onto auth_fail_user's row -> authentication_failed
            with closing(sqlite3.connect(db_path)) as conn:
                tok_valid = conn.execute(
                    "SELECT encrypted_label FROM entity_identity_vault WHERE entity_key_hash = ?",
                    (h_valid,),
                ).fetchone()[0]
            tok_v1 = _build_legacy_v1_token(hmac_k, v1_disabled_user)

            with closing(sqlite3.connect(db_path)) as conn, conn:
                conn.executemany(
                    """
                    INSERT INTO entity_identity_vault (
                        entity_key_hash, entity_type, coarse_type,
                        encrypted_label, metadata_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (h_malformed, "human_user", "user", tok_malformed, "{}", "2026-01-01T00:00:00+00:00"),
                        (h_unknown, "human_user", "user", tok_unknown, "{}", "2026-01-01T00:00:00+00:00"),
                        (h_auth, "human_user", "user", tok_valid, "{}", "2026-01-01T00:00:00+00:00"),
                        (h_v1, "human_user", "user", tok_v1, "{}", "2026-01-01T00:00:00+00:00"),
                    ],
                )

            all_hashes = [h_valid, h_malformed, h_unknown, h_auth, h_v1]

            # A-G via resolve_labels()
            with self.assertLogs("entities.identity_vault", level="WARNING") as cm_res:
                resolved = vault.resolve_labels(all_hashes)

            # E & F. Corrupt rows skipped cleanly; valid neighbor still resolves
            self.assertEqual(list(resolved.keys()), [h_valid])
            self.assertEqual(resolved[h_valid]["label"], valid_user)
            self.assertEqual(resolved[h_valid]["metadata"], secret_meta)

            # Bounded single summary warning with all expected failure categories
            self.assertEqual(len(cm_res.output), 1)
            res_log = cm_res.output[0]
            self.assertIn("resolve_labels", res_log)
            self.assertIn("malformed_envelope=1", res_log)
            self.assertIn("unknown_key_id=1", res_log)
            self.assertIn("authentication_failed=1", res_log)
            self.assertIn("legacy_v1_disabled=1", res_log)

            # A-G via search_hashes()
            with self.assertLogs("entities.identity_vault", level="WARNING") as cm_srch:
                found = vault.search_hashes("neighbor.valid.secret")
            self.assertIn(h_valid, found)
            self.assertNotIn(h_auth, found)
            self.assertEqual(len(cm_srch.output), 1)
            srch_log = cm_srch.output[0]
            self.assertIn("search_hashes", srch_log)
            self.assertIn("malformed_envelope=1", srch_log)
            self.assertIn("unknown_key_id=1", srch_log)
            self.assertIn("authentication_failed=1", srch_log)
            self.assertIn("legacy_v1_disabled=1", srch_log)

            # G. Sanitization: zero plaintext, keys, ciphertext tokens, or metadata in logs
            combined_logs = res_log + "\n" + srch_log
            forbidden_substrings = [
                valid_user,
                malformed_user,
                unknown_kid_user,
                auth_fail_user,
                v1_disabled_user,
                "secret-meta-value",
                k1_hex,
                k2_hex,
                hmac_k,
                tok_malformed,
                tok_unknown,
                tok_valid,
                tok_v1,
                tok_valid.split(":", 2)[2],
                "retired-key-99",
            ]
            for forbidden in forbidden_substrings:
                self.assertNotIn(forbidden, combined_logs)

            # Log-volume bounding: 12 corrupt rows still emit exactly 1 WARNING with capped sample refs
            many_hashes = []
            with closing(sqlite3.connect(db_path)) as conn, conn:
                for idx in range(12):
                    lbl = f"flood.corrupt.{idx}@velox.local"
                    h_many = vault.hash_entity(lbl)
                    many_hashes.append(h_many)
                    conn.execute(
                        """
                        INSERT INTO entity_identity_vault (
                            entity_key_hash, entity_type, coarse_type,
                            encrypted_label, metadata_json, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (h_many, "human_user", "user", tok_valid, "{}", "2026-01-01T00:00:00+00:00"),
                    )
            with self.assertLogs("entities.identity_vault", level="WARNING") as cm_vol:
                vault.resolve_labels(many_hashes)
            self.assertEqual(len(cm_vol.records), 1)
            self.assertIn("skipped 12 undecryptable record(s)", cm_vol.output[0])
            self.assertIn("authentication_failed=12", cm_vol.output[0])
            self.assertIn("...(+7)", cm_vol.output[0])

    def test_h_sqlite_and_unexpected_errors_not_swallowed(self):
        hmac_k = _synth_hmac("diag-err")
        enc_hex = _synth_enc_hex("diag-err-k1")
        cfg = _make_cfg(hmac_key=hmac_k, encryption_key=enc_hex, active_key_id="diag-err-k1")

        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db_path = Path(tmpdir) / "diag_err.db"
            vault = IdentityVault(hmac_key=hmac_k, db_path=db_path)
            vault.record_labels_batch([("user.ok", "human_user", "user", {})])
            h_ok = vault.hash_entity("user.ok")

            # SQLite errors propagate out of resolve_labels() and search_hashes()
            with patch.object(vault, "_db_session", side_effect=sqlite3.OperationalError("db unavailable")):
                with self.assertRaises(sqlite3.OperationalError):
                    vault.resolve_labels([h_ok])
                with self.assertRaises(sqlite3.OperationalError):
                    vault.search_hashes("user")

            # Unexpected programming errors inside decrypt_label are never swallowed as IdentityVaultError
            with patch.object(vault, "decrypt_label", side_effect=RuntimeError("unexpected bug")):
                with self.assertRaises(RuntimeError):
                    vault.resolve_labels([h_ok])
                with self.assertRaises(RuntimeError):
                    vault.search_hashes("user")

    def test_i_api_contract_unchanged_with_corrupt_vault_row_and_diagnostics(self):
        hmac_k = _synth_hmac("diag-api")
        enc_hex = _synth_enc_hex("diag-api-k1")
        cfg = _make_cfg(
            hmac_key=hmac_k,
            encryption_key=enc_hex,
            active_key_id="diag-api-k1",
            allow_legacy_v1=False,
        )
        valid_ip = "93.184.216.55"
        corrupt_user = "corrupt.api.user"

        mock_es = MagicMock()
        mock_es.open_point_in_time.return_value = {"id": "pit-diag-api"}
        mock_es.search.side_effect = [
            {
                "pit_id": "pit-diag-api",
                "hits": {
                    "hits": [
                        {
                            "_id": f"diag-ev-{i}",
                            "sort": [i, 0],
                            "_source": {
                                "@timestamp": f"2026-11-20T08:0{i}:00+00:00",
                                "event": {"code": "4625", "outcome": "failure", "category": ["authentication"]},
                                "host": {"name": "DC-DIAG"},
                                "winlog": {
                                    "event_data": {
                                        "TargetUserName": corrupt_user,
                                        "TargetDomainName": "VELOX",
                                        "LogonType": "10",
                                        "SubStatus": "0xc000006a",
                                        "IpAddress": valid_ip,
                                    }
                                },
                            },
                        }
                        for i in range(6)
                    ]
                },
            },
            {"pit_id": "pit-diag-api", "hits": {"hits": []}},
        ]

        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db_path = Path(tmpdir) / "api_diag.db"
            cp_path = Path(tmpdir) / "cp_diag.db"
            app = create_app(
                analytics_db_path=db_path,
                checkpoint_db_path=cp_path,
                hmac_key=hmac_k,
                viewer_token="v-diag-tok-123456",
                analyst_token="a-diag-tok-123456",
                admin_token="adm-diag-tok-123456",
                es_client=mock_es,
            )
            client = TestClient(app)
            adm_h = {"Authorization": "Bearer adm-diag-tok-123456"}
            ana_h = {"Authorization": "Bearer a-diag-tok-123456"}

            run_resp = client.post(
                "/api/v1/analysis/run",
                json={
                    "source_ids": ["authentication"],
                    "start_time": "2026-11-19T00:00:00Z",
                    "end_time": "2026-11-22T00:00:00Z",
                    "incremental": False,
                },
                headers=adm_h,
            )
            self.assertEqual(run_resp.status_code, 202)
            job_id = run_resp.json()["analysis_id"]
            import time

            for _ in range(40):
                job = client.get(f"/api/v1/analysis/{job_id}", headers=ana_h).json()
                if job["status"] in ("completed", "failed"):
                    break
                time.sleep(0.05)
            self.assertEqual(job["status"], "completed")

            # Corrupt only the user row in the vault DB while leaving valid_ip intact
            vault_db = db_path.with_name(f"{db_path.stem}_identity_vault.db")
            h_corrupt = app.state.analysis_runner.identity_vault.hash_entity(f"velox\\{corrupt_user}")
            corrupt_token = "v3:diag-api-k1:tampered$token"
            with closing(sqlite3.connect(vault_db)) as conn, conn:
                conn.execute(
                    "UPDATE entity_identity_vault SET encrypted_label = ? WHERE entity_key_hash = ?",
                    (corrupt_token, h_corrupt),
                )

            with self.assertLogs("entities.identity_vault", level="WARNING") as cm_api:
                ent_resp = client.get("/api/v1/entities", headers=ana_h)
            self.assertEqual(ent_resp.status_code, 200)
            entities_by_hash = {e["entity_key_hash"]: e for e in ent_resp.json()["entities"]}
            self.assertIn(h_corrupt, entities_by_hash)
            self.assertNotIn("display_label", entities_by_hash[h_corrupt])
            self.assertNotIn(corrupt_token, ent_resp.text)

            ip_resp = client.get("/api/v1/ips", headers=ana_h)
            self.assertEqual(ip_resp.status_code, 200)
            self.assertEqual(ip_resp.json()["ips"][0]["display_label"], valid_ip)

            self.assertEqual(len(cm_api.output), 1)
            self.assertIn("malformed_envelope=1", cm_api.output[0])
            self.assertNotIn(corrupt_user, cm_api.output[0])
            self.assertNotIn(valid_ip, cm_api.output[0])
            self.assertNotIn(corrupt_token, cm_api.output[0])
            self.assertNotIn(enc_hex, cm_api.output[0])
            self.assertNotIn(hmac_k, cm_api.output[0])


class TestIdentityVaultStartupWarning(unittest.TestCase):
    """Tests for explicit sanitized startup warnings across environments when vault key is missing."""

    def test_a_and_b_dev_and_test_missing_key_emits_single_sanitized_warning(self):
        hmac_k = _synth_hmac("startup-warn")
        for env_name in ("development", "test"):
            cfg = _make_cfg(
                environment=env_name,
                hmac_key=hmac_k,
                enabled=True,
                encryption_key="",
            )
            with self.subTest(environment=env_name):
                with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
                    # 1. create_app() emits exactly ONE warning (no duplicate from nested AnalysisRunner)
                    with self.assertLogs("entities.identity_vault", level="WARNING") as cm_app:
                        app = create_app(
                            analytics_db_path=Path(tmpdir) / "app.db",
                            checkpoint_db_path=Path(tmpdir) / "cp.db",
                            hmac_key=hmac_k,
                            viewer_token="v-warn-tok-123456",
                            analyst_token="a-warn-tok-123456",
                            admin_token="adm-warn-tok-123456",
                        )
                    self.assertIsNone(app.state.analysis_runner.identity_vault)
                    self.assertEqual(len(cm_app.records), 1)
                    app_msg = cm_app.output[0]
                    self.assertIn(env_name, app_msg)
                    self.assertIn("IDENTITY_VAULT_ENCRYPTION_KEY", app_msg)
                    self.assertIn("disabled", app_msg.lower())
                    for secret_val in (hmac_k, "v-warn-tok-123456", "a-warn-tok-123456", "adm-warn-tok-123456"):
                        self.assertNotIn(secret_val, app_msg)

                    # 2. Standalone AnalysisRunner() also emits exactly ONE sanitized warning
                    with self.assertLogs("entities.identity_vault", level="WARNING") as cm_runner:
                        runner = AnalysisRunner(
                            analytics_db_path=Path(tmpdir) / "runner.db",
                            hmac_key=hmac_k,
                        )
                    self.assertIsNone(runner.identity_vault)
                    self.assertEqual(len(cm_runner.records), 1)
                    self.assertIn(env_name, cm_runner.output[0])
                    self.assertIn("IDENTITY_VAULT_ENCRYPTION_KEY", cm_runner.output[0])
                    self.assertNotIn(hmac_k, cm_runner.output[0])

    def test_c_production_missing_key_fails_closed_without_downgrading_to_warning(self):
        hmac_k = _synth_hmac("startup-prod")
        cfg = _make_cfg(
            environment="production",
            hmac_key=hmac_k,
            enabled=True,
            encryption_key="",
        )
        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            with self.assertNoLogs("entities.identity_vault", level="WARNING"):
                with self.assertRaises(ValueError):
                    create_app(
                        analytics_db_path=Path(tmpdir) / "prod_app.db",
                        hmac_key=hmac_k,
                        viewer_token="v-tok-1234567890",
                        analyst_token="a-tok-1234567890",
                        admin_token="adm-tok-1234567890",
                    )
                with self.assertRaises(ValueError):
                    AnalysisRunner(
                        analytics_db_path=Path(tmpdir) / "prod_runner.db",
                        hmac_key=hmac_k,
                    )

    def test_d_and_e_disabled_or_valid_key_emits_no_missing_key_warning(self):
        hmac_k = _synth_hmac("startup-ok")
        enc_hex = _synth_enc_hex("startup-ok-k1")

        # D. Explicitly disabled vault emits no missing-key warning in any environment
        for env_name in ("development", "test", "production"):
            cfg_dis = _make_cfg(environment=env_name, hmac_key=hmac_k, enabled=False, encryption_key="")
            with self.subTest(mode="disabled", environment=env_name):
                with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg_dis):
                    with self.assertNoLogs("entities.identity_vault", level="WARNING"):
                        app = create_app(
                            analytics_db_path=Path(tmpdir) / "dis_app.db",
                            hmac_key=hmac_k,
                            viewer_token="v-tok-1234567890",
                            analyst_token="a-tok-1234567890",
                            admin_token="adm-tok-1234567890",
                        )
                        runner = AnalysisRunner(
                            analytics_db_path=Path(tmpdir) / "dis_runner.db",
                            hmac_key=hmac_k,
                        )
                    self.assertIsNone(app.state.analysis_runner.identity_vault)
                    self.assertIsNone(runner.identity_vault)

        # E. Valid active encryption key initializes vault cleanly with no missing-key warning
        for env_name in ("development", "test", "production"):
            cfg_ok = _make_cfg(
                environment=env_name,
                hmac_key=hmac_k,
                enabled=True,
                encryption_key=enc_hex,
                active_key_id="startup-k1",
            )
            with self.subTest(mode="enabled_valid", environment=env_name):
                with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg_ok):
                    with self.assertNoLogs("entities.identity_vault", level="WARNING"):
                        app = create_app(
                            analytics_db_path=Path(tmpdir) / "ok_app.db",
                            hmac_key=hmac_k,
                            viewer_token="v-tok-1234567890",
                            analyst_token="a-tok-1234567890",
                            admin_token="adm-tok-1234567890",
                        )
                        runner = AnalysisRunner(
                            analytics_db_path=Path(tmpdir) / "ok_runner.db",
                            hmac_key=hmac_k,
                        )
                    self.assertIsNotNone(app.state.analysis_runner.identity_vault)
                    self.assertIsNotNone(runner.identity_vault)

    def test_f_invalid_or_hmac_coupled_key_always_fails_closed(self):
        hmac_k = _synth_hmac("startup-bad")
        bad_keys = [
            "your_secret_key",
            "not!valid@base64====",
            hmac_k,  # coupled directly to FEATURE_STORE_HMAC_KEY
        ]
        for env_name in ("development", "test", "production"):
            for bad_key in bad_keys:
                cfg_bad = _make_cfg(
                    environment=env_name,
                    hmac_key=hmac_k,
                    enabled=True,
                    encryption_key=bad_key,
                )
                with self.subTest(environment=env_name, bad_key=bad_key[:10]):
                    with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg_bad):
                        with self.assertNoLogs("entities.identity_vault", level="WARNING"):
                            with self.assertRaises(ValueError) as ctx_app:
                                create_app(
                                    analytics_db_path=Path(tmpdir) / "bad_app.db",
                                    hmac_key=hmac_k,
                                    viewer_token="v-tok-1234567890",
                                    analyst_token="a-tok-1234567890",
                                    admin_token="adm-tok-1234567890",
                                )
                            self.assertNotIn(bad_key, str(ctx_app.exception))
                            with self.assertRaises(ValueError) as ctx_run:
                                AnalysisRunner(
                                    analytics_db_path=Path(tmpdir) / "bad_runner.db",
                                    hmac_key=hmac_k,
                                )
                            self.assertNotIn(bad_key, str(ctx_run.exception))


if __name__ == "__main__":
    unittest.main()
