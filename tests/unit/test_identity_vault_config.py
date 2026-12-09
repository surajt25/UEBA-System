"""Unit tests for Phase 1C (SEC-01) Batch 1 Identity Vault configuration and key validation."""

import base64
import hashlib
import secrets
import unittest
from unittest.mock import patch

from config import settings as settings_module
from config.settings import (
    AppConfig,
    FeatureStoreConfig,
    IdentityVaultConfig,
    parse_aes256_key_material,
    parse_previous_vault_keys,
    validate_app_config,
    validate_identity_vault_config,
    validate_key_id,
)


def _gen_key_bytes(tag: bytes) -> bytes:
    """Return deterministic high-entropy 32-byte synthetic test material."""
    return hashlib.sha256(b"ueba-test-key-" + tag).digest()


def _make_app_config(
    *,
    environment: str = "development",
    hmac_key: str = "",
    vault_enabled: bool = True,
    encryption_key: str = "",
    active_key_id: str = "vault-key-01",
    previous_keys: str = "",
    allow_legacy_v1: bool = True,
) -> AppConfig:
    effective_hmac = hmac_key if hmac_key != "" else secrets.token_hex(32)
    return AppConfig(
        environment=environment,
        feature_store=FeatureStoreConfig(hmac_key=effective_hmac),
        identity_vault=IdentityVaultConfig(
            enabled=vault_enabled,
            encryption_key=encryption_key,
            active_key_id=active_key_id,
            previous_keys=previous_keys,
            allow_legacy_v1=allow_legacy_v1,
        ),
    )


class TestIdentityVaultKeyParsing(unittest.TestCase):
    """Tests for AES-256 key material and key ID validation helpers."""

    def test_valid_32_byte_base64_and_base64url_keys(self):
        raw = secrets.token_bytes(32)
        std_padded = base64.b64encode(raw).decode("ascii")
        std_unpadded = std_padded.rstrip("=")
        url_padded = base64.urlsafe_b64encode(raw).decode("ascii")
        url_unpadded = url_padded.rstrip("=")

        self.assertEqual(parse_aes256_key_material(std_padded), raw)
        self.assertEqual(parse_aes256_key_material(std_unpadded), raw)
        self.assertEqual(parse_aes256_key_material(url_padded), raw)
        self.assertEqual(parse_aes256_key_material(url_unpadded), raw)

    def test_strict_base64_padding_alphabet_and_canonical_checks(self):
        # Deterministic non-weak 32 bytes guaranteed to contain '+' and '/' in standard Base64
        # (and '-' and '_' in Base64URL).
        raw = b"\xfb\xef\xbe" + hashlib.sha256(b"ueba-strict-encoding-test").digest()[:29]
        std_padded = base64.b64encode(raw).decode("ascii")
        self.assertEqual(parse_aes256_key_material(std_padded), raw)
        std_unpadded = std_padded.rstrip("=")
        url_padded = base64.urlsafe_b64encode(raw).decode("ascii")

        # 1. Mixed Base64 and Base64URL alphabets
        mixed_alphabet = std_padded.replace("+", "-", 1)
        self.assertIn("/", mixed_alphabet)
        self.assertIn("-", mixed_alphabet)
        with self.assertRaises(ValueError) as ctx:
            parse_aes256_key_material(mixed_alphabet)
        self.assertNotIn(mixed_alphabet, str(ctx.exception))

        # 2. Malformed padding (= in middle, short unpadded+pad, missing block length)
        malformed_cases = [
            std_unpadded[:20] + "=" + std_unpadded[21:],
            std_unpadded[:-1] + "=",
            std_unpadded[:-2] + "=",
            std_unpadded[:-1] + "==",
        ]
        for bad in malformed_cases:
            with self.subTest(malformed=len(bad)):
                with self.assertRaises(ValueError) as ctx:
                    parse_aes256_key_material(bad)
                self.assertNotIn(bad[:12], str(ctx.exception))

        # 3. Excess padding
        excess_cases = [
            std_padded + "=",
            std_padded + "==",
            std_unpadded + "==",
            std_unpadded[:-1] + "===",
            url_padded + "=",
        ]
        for bad in excess_cases:
            with self.subTest(excess=len(bad)):
                with self.assertRaises(ValueError) as ctx:
                    parse_aes256_key_material(bad)
                self.assertNotIn(bad[:12], str(ctx.exception))

        # 4. Invalid characters (internal spaces, newlines, $, 0x prefix, odd hex)
        invalid_chars = [
            std_padded[:10] + " " + std_padded[10:],
            std_padded[:10] + "\n" + std_padded[10:],
            std_padded[:-2] + "$=",
            "0x" + raw.hex(),
            raw.hex()[:-1],
        ]
        for bad in invalid_chars:
            with self.subTest(invalid_char_len=len(bad)):
                with self.assertRaises(ValueError) as ctx:
                    parse_aes256_key_material(bad)
                self.assertNotIn(bad[:8], str(ctx.exception))

        # 5. Noncanonical trailing bits in 43rd Base64 character (decoded len is still 32!)
        b64_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        last_char_idx = b64_alphabet.index(std_unpadded[-1])
        noncanonical_last_char = b64_alphabet[last_char_idx ^ 1]  # flip unused LSB in padding bits
        noncanonical_padded = std_unpadded[:-1] + noncanonical_last_char + "="
        self.assertEqual(len(base64.b64decode(noncanonical_padded, validate=True)), 32)
        with self.assertRaises(ValueError) as ctx:
            parse_aes256_key_material(noncanonical_padded)
        self.assertNotIn(noncanonical_padded, str(ctx.exception))

        url_alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        url_unpadded = url_padded.rstrip("=")
        url_last_idx = url_alphabet.index(url_unpadded[-1])
        noncanonical_url_unpadded = url_unpadded[:-1] + url_alphabet[url_last_idx ^ 2]
        with self.assertRaises(ValueError) as ctx:
            parse_aes256_key_material(noncanonical_url_unpadded)
        self.assertNotIn(noncanonical_url_unpadded, str(ctx.exception))

    def test_valid_32_byte_hex_key(self):
        raw = secrets.token_bytes(32)
        hex_key = raw.hex()
        self.assertEqual(parse_aes256_key_material(hex_key), raw)
        self.assertEqual(parse_aes256_key_material(hex_key.upper()), raw)

    def test_invalid_base64_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            parse_aes256_key_material("not!valid@base64#string====")
        self.assertNotIn("not!valid@base64", str(ctx.exception))

    def test_invalid_hex_rejected(self):
        bad_hex = "g" * 64
        with self.assertRaises(ValueError) as ctx:
            parse_aes256_key_material(bad_hex)
        self.assertNotIn(bad_hex, str(ctx.exception))

    def test_wrong_decoded_length_rejected(self):
        short_b64 = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        long_hex = secrets.token_bytes(48).hex()
        with self.assertRaises(ValueError):
            parse_aes256_key_material(short_b64)
        with self.assertRaises(ValueError):
            parse_aes256_key_material(long_hex)

    def test_placeholder_values_rejected_without_echoing_secret(self):
        placeholders = [
            "your_secret_key",
            "replace_with_32_byte_key",
            "change_me_now",
            "placeholder_value",
            "<put-key-here>",
            "example_encryption_key",
        ]
        for val in placeholders:
            with self.subTest(placeholder=val):
                with self.assertRaises(ValueError) as ctx:
                    parse_aes256_key_material(val)
                self.assertNotIn(val, str(ctx.exception))

    def test_weak_and_repeated_byte_keys_rejected(self):
        all_zeros_hex = (b"\x00" * 32).hex()
        all_a_b64 = base64.b64encode(b"\xaa" * 32).decode("ascii")
        repeating_4_hex = (b"\x12\x34\x56\x78" * 8).hex()
        repeating_16_hex = (secrets.token_bytes(16) * 2).hex()
        sequential_hex = bytes(range(32)).hex()

        for weak in (all_zeros_hex, all_a_b64, repeating_4_hex, repeating_16_hex, sequential_hex):
            with self.subTest(weak_len=len(weak)):
                with self.assertRaises(ValueError) as ctx:
                    parse_aes256_key_material(weak)
                self.assertNotIn(weak, str(ctx.exception))

    def test_csprng_generated_keys_never_false_positive_rejected(self):
        for i in range(100):
            raw = secrets.token_bytes(32)
            encoded = raw.hex() if i % 3 == 0 else (
                base64.b64encode(raw).decode("ascii")
                if i % 3 == 1
                else base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
            )
            self.assertEqual(parse_aes256_key_material(encoded), raw)

    def test_valid_and_invalid_active_key_ids(self):
        for good in ("vault-key-01", "v2_prod.2026", "k1"):
            self.assertEqual(validate_key_id(good), good)

        for bad in ("", "   ", "-leading-dash", ".leading-dot", "has space", "bad:colon", "a" * 65, "bad/slash"):
            with self.subTest(key_id=bad):
                with self.assertRaises(ValueError):
                    validate_key_id(bad)


class TestPreviousVaultKeysParsing(unittest.TestCase):
    """Tests for IDENTITY_VAULT_PREVIOUS_KEYS multi-key parsing."""

    def test_multiple_previous_keys_valid(self):
        k1 = _gen_key_bytes(b"prev-1")
        k2 = _gen_key_bytes(b"prev-2")
        raw = f"old-key-1:{k1.hex()}, old-key-2:{base64.urlsafe_b64encode(k2).decode('ascii')}"
        parsed = parse_previous_vault_keys(raw, active_key_id="vault-key-03")
        self.assertEqual(parsed, {"old-key-1": k1, "old-key-2": k2})

    def test_duplicate_previous_key_ids_rejected(self):
        k1 = _gen_key_bytes(b"dup-1").hex()
        k2 = _gen_key_bytes(b"dup-2").hex()
        raw = f"old-key-1:{k1},old-key-1:{k2}"
        with self.assertRaises(ValueError) as ctx:
            parse_previous_vault_keys(raw, active_key_id="vault-key-03")
        self.assertNotIn(k1, str(ctx.exception))
        self.assertNotIn(k2, str(ctx.exception))

    def test_active_key_id_duplicated_in_previous_keys_rejected(self):
        k1 = _gen_key_bytes(b"active-dup").hex()
        raw = f"vault-key-01:{k1}"
        with self.assertRaises(ValueError) as ctx:
            parse_previous_vault_keys(raw, active_key_id="vault-key-01")
        self.assertNotIn(k1, str(ctx.exception))

    def test_malformed_previous_key_entries_rejected(self):
        k1 = _gen_key_bytes(b"valid").hex()
        malformed_inputs = [
            f"missing-colon",
            f"empty-key:",
            f": {k1}",
            f"trailing-comma:{k1},",
            f"too:many:colons",
            f"bad key id:{k1}",
            f"bad-material:not-valid-hex",
        ]
        for entry in malformed_inputs:
            with self.subTest(entry=entry):
                with self.assertRaises(ValueError) as ctx:
                    parse_previous_vault_keys(entry, active_key_id="vault-key-99")
                self.assertNotIn(k1, str(ctx.exception))

    def test_invalid_types_for_raw_value_and_active_key_id_raise_value_error(self):
        valid_hex = _gen_key_bytes(b"type-check").hex()
        for bad_raw in (123, None, ["vault-key-01:" + valid_hex], b"vault-key-01:" + valid_hex.encode()):
            with self.subTest(bad_raw=type(bad_raw).__name__):
                with self.assertRaises(ValueError):
                    parse_previous_vault_keys(bad_raw, active_key_id="vault-key-02")

        for bad_active in (123, ["vault-key-02"], b"vault-key-02", {"id": "vault-key-02"}):
            with self.subTest(bad_active=type(bad_active).__name__):
                with self.assertRaises(ValueError):
                    parse_previous_vault_keys("", active_key_id=bad_active)
                with self.assertRaises(ValueError):
                    parse_previous_vault_keys(f"old-1:{valid_hex}", active_key_id=bad_active)


class TestIdentityVaultAppValidation(unittest.TestCase):
    """Tests for validate_identity_vault_config and validate_app_config integration."""

    def test_production_missing_encryption_key_rejected_when_enabled(self):
        cfg = _make_app_config(environment="production", vault_enabled=True, encryption_key="")
        with patch.object(settings_module, "settings", cfg):
            with self.assertRaises(ValueError):
                validate_identity_vault_config()
            with self.assertRaises(ValueError):
                validate_app_config()

    def test_production_disabled_vault_and_dev_mode_allow_missing_encryption_key(self):
        dev_cfg = _make_app_config(environment="development", vault_enabled=True, encryption_key="")
        with patch.object(settings_module, "settings", dev_cfg):
            active_bytes, active_id, prev = validate_identity_vault_config()
            self.assertIsNone(active_bytes)
            self.assertEqual(active_id, "vault-key-01")
            self.assertEqual(prev, {})
            validate_app_config()

        prod_disabled_cfg = _make_app_config(environment="production", vault_enabled=False, encryption_key="")
        with patch.object(settings_module, "settings", prod_disabled_cfg):
            active_bytes, _, _ = validate_identity_vault_config()
            self.assertIsNone(active_bytes)
            validate_app_config()

    def test_encryption_key_same_as_feature_store_hmac_key_rejected(self):
        shared_bytes = _gen_key_bytes(b"shared")
        shared_hex = shared_bytes.hex()
        cfg = _make_app_config(
            environment="production",
            hmac_key=shared_hex,
            encryption_key=shared_hex,
        )
        with patch.object(settings_module, "settings", cfg):
            with self.assertRaises(ValueError) as ctx:
                validate_identity_vault_config()
            self.assertNotIn(shared_hex, str(ctx.exception))

        # Also reject raw UTF-8 HMAC string == decoded 32-byte key material
        raw_hmac_32 = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
        encoded_matching_key = base64.b64encode(raw_hmac_32.encode("utf-8")).decode("ascii")
        cfg_utf8 = _make_app_config(
            environment="development",
            hmac_key=raw_hmac_32,
            encryption_key=encoded_matching_key,
        )
        with patch.object(settings_module, "settings", cfg_utf8):
            with self.assertRaises(ValueError) as ctx:
                validate_identity_vault_config()
            self.assertNotIn(raw_hmac_32, str(ctx.exception))
            self.assertNotIn(encoded_matching_key, str(ctx.exception))

        # Reject same 32-byte material represented in different encoding (hex vs Base64)
        diff_enc_b64 = base64.b64encode(shared_bytes).decode("ascii")
        cfg_diff_enc = _make_app_config(
            environment="production",
            hmac_key=shared_hex,
            encryption_key=diff_enc_b64,
        )
        with patch.object(settings_module, "settings", cfg_diff_enc):
            with self.assertRaises(ValueError) as ctx:
                validate_identity_vault_config()
            self.assertNotIn(diff_enc_b64, str(ctx.exception))

        # Reject reusing HMAC key bytes in previous_keys too
        distinct_active_hex = _gen_key_bytes(b"distinct-active").hex()
        cfg_prev_reuse = _make_app_config(
            environment="production",
            hmac_key=shared_hex,
            encryption_key=distinct_active_hex,
            active_key_id="vault-key-02",
            previous_keys=f"vault-key-01:{diff_enc_b64}",
        )
        with patch.object(settings_module, "settings", cfg_prev_reuse):
            with self.assertRaises(ValueError) as ctx:
                validate_identity_vault_config()
            self.assertNotIn(diff_enc_b64, str(ctx.exception))

        # Reject legacy v1 fixed-tag SHA-256 subkeys derived from FEATURE_STORE_HMAC_KEY
        v1_enc_hex = hashlib.sha256(b"identity-vault-enc-v1:" + shared_hex.encode("utf-8")).hexdigest()
        cfg_v1_subkey = _make_app_config(
            environment="production",
            hmac_key=shared_hex,
            encryption_key=v1_enc_hex,
        )
        with patch.object(settings_module, "settings", cfg_v1_subkey):
            with self.assertRaises(ValueError) as ctx:
                validate_identity_vault_config()
            self.assertNotIn(v1_enc_hex, str(ctx.exception))

    def test_allow_legacy_v1_default_and_explicit_false(self):
        default_cfg = IdentityVaultConfig()
        self.assertTrue(default_cfg.allow_legacy_v1)

        explicit_false_cfg = _make_app_config(
            environment="production",
            encryption_key=_gen_key_bytes(b"prod-enc").hex(),
            allow_legacy_v1=False,
        )
        self.assertFalse(explicit_false_cfg.identity_vault.allow_legacy_v1)
        with patch.object(settings_module, "settings", explicit_false_cfg):
            active_bytes, active_id, _ = validate_identity_vault_config()
            self.assertEqual(len(active_bytes), 32)
            self.assertEqual(active_id, "vault-key-01")
            validate_app_config()

    def test_existing_feature_store_hmac_key_config_preserved(self):
        hmac_val = secrets.token_hex(32)
        enc_val = base64.b64encode(_gen_key_bytes(b"separate-enc")).decode("ascii")
        cfg = _make_app_config(
            environment="production",
            hmac_key=hmac_val,
            encryption_key=enc_val,
        )
        self.assertEqual(cfg.feature_store.hmac_key, hmac_val)
        with patch.object(settings_module, "settings", cfg):
            validate_app_config()

    def test_previous_keys_validated_even_when_active_key_is_set(self):
        active_val = _gen_key_bytes(b"active-ok").hex()
        prev_ok = _gen_key_bytes(b"prev-ok").hex()
        hmac_val = secrets.token_hex(32)
        cfg = _make_app_config(
            environment="production",
            hmac_key=hmac_val,
            encryption_key=active_val,
            active_key_id="vault-key-02",
            previous_keys=f"vault-key-01:{prev_ok}",
        )
        with patch.object(settings_module, "settings", cfg):
            active_bytes, active_id, prev_map = validate_identity_vault_config()
            self.assertEqual(active_id, "vault-key-02")
            self.assertEqual(active_bytes.hex(), active_val)
            self.assertEqual(list(prev_map.keys()), ["vault-key-01"])
            validate_app_config()


if __name__ == "__main__":
    unittest.main()
