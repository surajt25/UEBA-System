"""Comprehensive regression tests for Phase 1C (SEC-01) Batch 2 AES-256-GCM IdentityVault."""

import base64
from contextlib import closing
import hashlib
import hmac
from pathlib import Path
import secrets
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from api.main import create_app
from api.services.analysis_runner import AnalysisRunner
from config import settings as settings_module
from config.settings import AppConfig, FeatureStoreConfig, IdentityVaultConfig
from entities.identity_vault import (
    IdentityVault,
    IdentityVaultDecryptionError,
    IdentityVaultDisabledError,
    IdentityVaultError,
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


def _decode_v2_payload(token: str) -> tuple[str, bytes]:
    version, key_id, payload_b64 = token.split(":", 2)
    assert version == "v2"
    padded = payload_b64 + "=" * ((-len(payload_b64)) % 4)
    return key_id, base64.urlsafe_b64decode(padded.encode("ascii"))


def _encode_v2_payload(key_id: str, blob: bytes) -> str:
    b64 = base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")
    return f"v2:{key_id}:{b64}"


class TestIdentityVaultAESGCM(unittest.TestCase):
    """Tests for AES-256-GCM encryption, envelope validation, tampering, rotation, and legacy v1."""

    def test_v2_round_trip_envelope_structure_nonces_unicode_and_boundaries(self):
        cfg = _make_cfg(active_key_id="prod-k01")
        with patch.object(settings_module, "settings", cfg):
            vault = IdentityVault(hmac_key=cfg.feature_store.hmac_key)

            # 1 & 2. Round trip and v2 envelope format
            sample = "velox\\alice.admin"
            tok1 = vault.encrypt_label(sample)
            tok2 = vault.encrypt_label(sample)
            parts = tok1.split(":")
            self.assertEqual(len(parts), 3)
            self.assertEqual(parts[0], "v2")
            self.assertEqual(parts[1], "prod-k01")
            self.assertNotIn("=", parts[2])
            self.assertRegex(parts[2], r"^[A-Za-z0-9_-]+$")
            self.assertEqual(vault.decrypt_label(tok1), sample)
            self.assertEqual(vault.decrypt_label(tok2), sample)

            # 3 & 4. Independent nonces -> distinct ciphertexts and 12-byte nonce size
            self.assertNotEqual(tok1, tok2)
            _, blob1 = _decode_v2_payload(tok1)
            _, blob2 = _decode_v2_payload(tok2)
            self.assertEqual(len(blob1), 12 + len(sample.encode("utf-8")) + 16)
            self.assertNotEqual(blob1[:12], blob2[:12])

            # 5. Unicode plaintexts
            for uni in ("velox\\josé_管理员_🔒", "מערכת\\משתמש", "192.168.1.50 — gateway"):
                with self.subTest(unicode_len=len(uni)):
                    enc = vault.encrypt_label(uni)
                    self.assertEqual(vault.decrypt_label(enc), uni)

            # 6. Empty and AES block-boundary lengths
            for boundary_len in (0, 1, 15, 16, 17, 31, 32, 33, 4096):
                plain = "A" * boundary_len
                enc = vault.encrypt_label(plain)
                _, b = _decode_v2_payload(enc)
                self.assertEqual(len(b), 12 + boundary_len + 16)
                self.assertEqual(vault.decrypt_label(enc), plain)

    def test_tampering_and_authentication_failures_fail_closed(self):
        k1_hex = _synth_enc_hex("k1")
        k2_hex = _synth_enc_hex("k2")
        cfg = _make_cfg(
            active_key_id="key-v2",
            encryption_key=k2_hex,
            previous_keys=f"key-v1:{k1_hex}",
            allow_legacy_v1=True,
        )
        secret_plaintext = "sensitive.exec@velox.local"

        with patch.object(settings_module, "settings", cfg):
            vault = IdentityVault(hmac_key=cfg.feature_store.hmac_key)
            token = vault.encrypt_label(secret_plaintext)
            key_id, blob = _decode_v2_payload(token)

            # 7. Modified ciphertext byte
            tampered_ct = bytearray(blob)
            tampered_ct[12] ^= 0x01
            with self.assertRaises(IdentityVaultDecryptionError) as ctx:
                vault.decrypt_label(_encode_v2_payload(key_id, bytes(tampered_ct)))
            self.assertNotIn(secret_plaintext, str(ctx.exception))
            self.assertNotIn(k2_hex, str(ctx.exception))

            # 8. Modified nonce byte
            tampered_nonce = bytearray(blob)
            tampered_nonce[0] ^= 0x80
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(_encode_v2_payload(key_id, bytes(tampered_nonce)))

            # 9. Modified authentication tag byte
            tampered_tag = bytearray(blob)
            tampered_tag[-1] ^= 0x01
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(_encode_v2_payload(key_id, bytes(tampered_tag)))

            # 10. Modified key ID (even swapped to another configured valid key ID -> AAD mismatch!)
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(_encode_v2_payload("key-v1", blob))

            # Even if key-v1 holds identical bytes in a synthetic vault, AAD catches key_id swap!
            same_bytes_vault = IdentityVault(
                hmac_key=cfg.feature_store.hmac_key,
                encryption_key=k2_hex,
                active_key_id="key-a",
                previous_keys=f"key-b:{k2_hex}",
            )
            tok_a = same_bytes_vault.encrypt_label(secret_plaintext)
            _, blob_a = _decode_v2_payload(tok_a)
            with self.assertRaises(IdentityVaultDecryptionError):
                same_bytes_vault.decrypt_label(_encode_v2_payload("key-b", blob_a))

            # 11. Modified version
            _, payload_b64 = token.split(":", 2)[1:]
            for bad_ver in ("v3", "v0", "v2x", "aes"):
                with self.assertRaises(IdentityVaultDecryptionError):
                    vault.decrypt_label(f"{bad_ver}:{key_id}:{payload_b64}")

            # Raw plaintext must never pass as ciphertext
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(secret_plaintext)

            # 12. Wrong key (different 32B key using same active key_id)
            other_vault = IdentityVault(
                hmac_key=cfg.feature_store.hmac_key,
                encryption_key=_synth_enc_hex("completely-other"),
                active_key_id="key-v2",
            )
            with self.assertRaises(IdentityVaultDecryptionError):
                other_vault.decrypt_label(token)

            # 13. Truncated ciphertext / insufficient nonce+tag bytes
            for trunc_len in (0, 11, 12, 27, len(blob) - 1):
                with self.assertRaises(IdentityVaultDecryptionError):
                    vault.decrypt_label(_encode_v2_payload(key_id, blob[:trunc_len]))

            # 14. Malformed Base64URL payloads (padding '=', std alphabet '+/', non-b64, noncanonical)
            raw_b64url = token.split(":", 2)[2]
            malformed_payloads = [
                "",
                raw_b64url + "=",
                raw_b64url + "==",
                "A",  # len % 4 == 1
                raw_b64url[:-1] + "$",
                raw_b64url.replace("-", "+") + "+",
                "not/valid+std/b64",
            ]
            # Construct a non-canonical trailing pad bit in Base64URL when len % 4 in (2, 3)
            b64url_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            if len(raw_b64url) % 4 in (2, 3):
                last_idx = b64url_alpha.index(raw_b64url[-1])
                malformed_payloads.append(raw_b64url[:-1] + b64url_alpha[last_idx ^ 1])

            for bad_payload in malformed_payloads:
                with self.subTest(bad_payload=bad_payload[:16]):
                    with self.assertRaises(IdentityVaultDecryptionError):
                        vault.decrypt_label(f"v2:{key_id}:{bad_payload}")

    def test_key_rotation_previous_key_decryption_and_unknown_key_rejection(self):
        k1_hex = _synth_enc_hex("rot-k1")
        k2_hex = _synth_enc_hex("rot-k2")
        hmac_k = _synth_hmac("rot")

        cfg_v1 = _make_cfg(
            hmac_key=hmac_k,
            encryption_key=k1_hex,
            active_key_id="rot-2026-01",
        )
        cfg_v2 = _make_cfg(
            hmac_key=hmac_k,
            encryption_key=k2_hex,
            active_key_id="rot-2026-02",
            previous_keys=f"rot-2026-01:{k1_hex}",
        )

        # 15. Active-key encryption with key 1
        with patch.object(settings_module, "settings", cfg_v1):
            v_old = IdentityVault(hmac_key=hmac_k)
            old_tok = v_old.encrypt_label("svc_legacy_app")
            self.assertTrue(old_tok.startswith("v2:rot-2026-01:"))

        # 16. After rotation, encrypt uses rot-2026-02 and decrypt supports rot-2026-01
        with patch.object(settings_module, "settings", cfg_v2):
            v_new = IdentityVault(hmac_key=hmac_k)
            new_tok = v_new.encrypt_label("svc_new_app")
            self.assertTrue(new_tok.startswith("v2:rot-2026-02:"))
            self.assertEqual(v_new.decrypt_label(new_tok), "svc_new_app")
            self.assertEqual(v_new.decrypt_label(old_tok), "svc_legacy_app")

            # 17. Unknown key ID rejected (never silently retries active/previous keys)
            _, blob_new = _decode_v2_payload(new_tok)
            with self.assertRaises(IdentityVaultDecryptionError):
                v_new.decrypt_label(_encode_v2_payload("rot-unknown-99", blob_new))

        # 18. Missing previous-key material rejected both at config init and after removal
        bad_prev_cfg = _make_cfg(
            hmac_key=hmac_k,
            encryption_key=k2_hex,
            active_key_id="rot-2026-02",
            previous_keys="rot-2026-01:",
        )
        with patch.object(settings_module, "settings", bad_prev_cfg):
            with self.assertRaises(ValueError):
                IdentityVault(hmac_key=hmac_k)

        cfg_no_prev = _make_cfg(
            hmac_key=hmac_k,
            encryption_key=k2_hex,
            active_key_id="rot-2026-02",
            previous_keys="",
        )
        with patch.object(settings_module, "settings", cfg_no_prev):
            v_trimmed = IdentityVault(hmac_key=hmac_k)
            with self.assertRaises(IdentityVaultDecryptionError):
                v_trimmed.decrypt_label(old_tok)

    def test_legacy_v1_compatibility_and_no_downgrade(self):
        hmac_k = _synth_hmac("legacy")
        enc_hex = _synth_enc_hex("legacy-aes")
        legacy_label = "VELOX\\old_user"
        v1_tok = _build_legacy_v1_token(hmac_k, legacy_label)

        # 19 & 21. Legacy v1 decrypts when allow_legacy_v1=True; new writes always v2
        cfg_allow = _make_cfg(
            hmac_key=hmac_k,
            encryption_key=enc_hex,
            active_key_id="v2-main",
            allow_legacy_v1=True,
        )
        with patch.object(settings_module, "settings", cfg_allow):
            vault = IdentityVault(hmac_key=hmac_k)
            self.assertEqual(vault.decrypt_label(v1_tok), legacy_label)
            fresh_tok = vault.encrypt_label(legacy_label)
            self.assertTrue(fresh_tok.startswith("v2:v2-main:"))
            self.assertFalse(fresh_tok.startswith("v1:"))

            # 22. Tampered v2 token never falls back to v1 even when allow_legacy_v1=True
            tampered_v2_as_fake = f"v2:v2-main:{v1_tok[3:].rstrip('=')}"
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(tampered_v2_as_fake)

            # Tampered v1 token fails closed too
            flip_ch = "A" if v1_tok[10] != "A" else "B"
            bad_v1 = v1_tok[:10] + flip_ch + v1_tok[11:]
            with self.assertRaises(IdentityVaultDecryptionError):
                vault.decrypt_label(bad_v1)

        # 20. Legacy v1 explicitly rejected when allow_legacy_v1=False
        cfg_deny = _make_cfg(
            hmac_key=hmac_k,
            encryption_key=enc_hex,
            active_key_id="v2-main",
            allow_legacy_v1=False,
        )
        with patch.object(settings_module, "settings", cfg_deny):
            vault_strict = IdentityVault(hmac_key=hmac_k)
            with self.assertRaises(IdentityVaultDecryptionError):
                vault_strict.decrypt_label(v1_tok)

    def test_missing_key_disabled_vault_hmac_stability_and_existing_records_untouched(self):
        hmac_k = _synth_hmac("iso")
        enc_k1 = _synth_enc_hex("iso-k1")
        enc_k2 = _synth_enc_hex("iso-k2")

        # 23. Missing encryption key fails closed in IdentityVault and in production app/runner
        missing_dev_cfg = _make_cfg(hmac_key=hmac_k, encryption_key="", enabled=True)
        with patch.object(settings_module, "settings", missing_dev_cfg):
            with self.assertRaises(ValueError):
                IdentityVault(hmac_key=hmac_k)

            # In development mode without vault key, create_app/AnalysisRunner leave vault=None
            # rather than silently generating v1 or plaintext.
            with tempfile.TemporaryDirectory() as tmp:
                runner = AnalysisRunner(analytics_db_path=Path(tmp) / "a.db", hmac_key=hmac_k)
                self.assertIsNone(runner.identity_vault)

        missing_prod_cfg = _make_cfg(
            environment="production",
            hmac_key=hmac_k,
            encryption_key="",
            enabled=True,
        )
        with patch.object(settings_module, "settings", missing_prod_cfg):
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    create_app(
                        analytics_db_path=Path(tmp) / "p.db",
                        hmac_key=hmac_k,
                        viewer_token="v-tok-1234567890",
                        analyst_token="a-tok-1234567890",
                        admin_token="adm-tok-1234567890",
                    )
                with self.assertRaises(ValueError):
                    AnalysisRunner(analytics_db_path=Path(tmp) / "p.db", hmac_key=hmac_k)

        # 24 & 25. Disabled Identity Vault preserves hash_entity and rejects/skips vault ops
        disabled_cfg = _make_cfg(hmac_key=hmac_k, encryption_key="", enabled=False)
        with tempfile.TemporaryDirectory() as tmp:
            vault_db = Path(tmp) / "disabled_vault.db"
            with patch.object(settings_module, "settings", disabled_cfg):
                v_dis = IdentityVault(hmac_key=hmac_k, db_path=vault_db)
                expected_hash = v_dis.hash_entity("alice@velox.local")
                with self.assertRaises(IdentityVaultDisabledError):
                    v_dis.encrypt_label("alice@velox.local")
                with self.assertRaises(IdentityVaultDisabledError):
                    v_dis.decrypt_label("v2:any:AAAA")
                self.assertEqual(
                    v_dis.record_labels_batch([("alice@velox.local", "human_user", "user", {})]),
                    0,
                )
                self.assertFalse(vault_db.exists())
                self.assertEqual(v_dis.resolve_labels([expected_hash]), {})
                self.assertEqual(v_dis.search_hashes("alice"), set())

            # 25 & 26. HMAC stability + existing DB records remain untouched across rotation & v1
            db_path = Path(tmp) / "existing_vault.db"
            cfg1 = _make_cfg(
                hmac_key=hmac_k,
                encryption_key=enc_k1,
                active_key_id="k1",
                allow_legacy_v1=True,
            )
            legacy_user = "legacy.user"
            v2_user = "v2.user"
            legacy_hash = IdentityVault(hmac_key=hmac_k, encryption_key=enc_k1, active_key_id="k1").hash_entity(legacy_user)
            v2_hash = IdentityVault(hmac_key=hmac_k, encryption_key=enc_k1, active_key_id="k1").hash_entity(v2_user)
            self.assertEqual(
                IdentityVault(hmac_key=hmac_k, encryption_key=enc_k1, active_key_id="k1").hash_entity("alice@velox.local"),
                expected_hash,
            )

            with patch.object(settings_module, "settings", cfg1):
                v1_writer = IdentityVault(hmac_key=hmac_k, db_path=db_path)
                v1_writer.record_labels_batch([(v2_user, "human_user", "user", {"src": "ad"})])
                # Insert an existing legacy v1 row directly to simulate pre-Batch-2 SQLite data
                v1_raw_tok = _build_legacy_v1_token(hmac_k, legacy_user)
                with closing(sqlite3.connect(db_path)) as conn, conn:
                    conn.execute(
                        """
                        INSERT INTO entity_identity_vault (
                            entity_key_hash, entity_type, coarse_type,
                            encrypted_label, metadata_json, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (legacy_hash, "human_user", "user", v1_raw_tok, "{}", "2026-01-01T00:00:00+00:00"),
                    )
                with closing(sqlite3.connect(db_path)) as conn:
                    before_rows = conn.execute(
                        "SELECT entity_key_hash, encrypted_label FROM entity_identity_vault ORDER BY entity_key_hash"
                    ).fetchall()

            # Re-open with rotated key k2 + previous k1 + allow_legacy_v1=True
            cfg2 = _make_cfg(
                hmac_key=hmac_k,
                encryption_key=enc_k2,
                active_key_id="k2",
                previous_keys=f"k1:{enc_k1}",
                allow_legacy_v1=True,
            )
            with patch.object(settings_module, "settings", cfg2):
                v2_reader = IdentityVault(hmac_key=hmac_k, db_path=db_path)
                self.assertEqual(v2_reader.hash_entity("alice@velox.local"), expected_hash)
                resolved = v2_reader.resolve_labels([legacy_hash, v2_hash])
                self.assertEqual(resolved[legacy_hash]["label"], legacy_user)
                self.assertEqual(resolved[v2_hash]["label"], v2_user)
                self.assertIn(legacy_hash, v2_reader.search_hashes("legacy.user"))
                self.assertIn(v2_hash, v2_reader.search_hashes("v2.user"))

                # Verify existing SQLite records were NOT modified or re-encrypted automatically
                with closing(sqlite3.connect(db_path)) as conn:
                    after_rows = conn.execute(
                        "SELECT entity_key_hash, encrypted_label FROM entity_identity_vault ORDER BY entity_key_hash"
                    ).fetchall()
                self.assertEqual(before_rows, after_rows)

            # Re-open with allow_legacy_v1=False -> v1 row fails closed (omitted, never ciphertext)
            cfg2_no_v1 = _make_cfg(
                hmac_key=hmac_k,
                encryption_key=enc_k2,
                active_key_id="k2",
                previous_keys=f"k1:{enc_k1}",
                allow_legacy_v1=False,
            )
            with patch.object(settings_module, "settings", cfg2_no_v1):
                v2_no_v1 = IdentityVault(hmac_key=hmac_k, db_path=db_path)
                resolved_strict = v2_no_v1.resolve_labels([legacy_hash, v2_hash])
                self.assertNotIn(legacy_hash, resolved_strict)
                self.assertEqual(resolved_strict[v2_hash]["label"], v2_user)
                self.assertNotIn(legacy_hash, v2_no_v1.search_hashes("legacy"))
                self.assertIn(v2_hash, v2_no_v1.search_hashes("v2"))


if __name__ == "__main__":
    unittest.main()
