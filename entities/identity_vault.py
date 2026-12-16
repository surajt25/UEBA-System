"""
UEBA-VELOX: Encrypted Analyst Identity Vault.

Stores authenticated-encrypted display labels (usernames, hostnames, IPs,
processes) in an isolated SQLite vault so core analytics tables remain strictly
pseudonymous while Analyst/Admin users can investigate readable entities and
search by IP or username.

Envelope & Key Policy:
  - Entity pseudonymization (`hash_entity`) uses `FEATURE_STORE_HMAC_KEY`.
  - New writes ALWAYS use record-bound AES-256-GCM
    (`v3:<key_id>:<unpadded_base64url>`) with an independent 32-byte encryption
    key (`IDENTITY_VAULT_ENCRYPTION_KEY`) and a fresh 12-byte CSPRNG nonce per
    encryption.
  - v3 AAD binds the protocol, envelope version, key ID, and persisted identity
    record context (`entity_key_hash`, `entity_type`, `coarse_type`) via
    canonical UTF-8 JSON.
  - Legacy v2 (`v2:<key_id>:<unpadded_base64url>`, unbound AAD) and legacy v1
    (`v1:...`, controlled by `IDENTITY_VAULT_ALLOW_LEGACY_V1`) remain readable
    according to their original compatibility rules and are never generated for
    new writes or used as fallbacks on authentication failure.
  - Decryption resolves `<key_id>` against the active key and configured
    `IDENTITY_VAULT_PREVIOUS_KEYS` (never silently retrying unrelated keys).
"""

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
from pathlib import Path
import re
import secrets
import sqlite3
from typing import Any, Iterable, Iterator, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import config.settings as _settings_module
from config.settings import (
    _is_key_coupled_to_hmac,
    parse_aes256_key_material,
    parse_previous_vault_keys,
    validate_identity_vault_config,
    validate_key_id,
)

_AEAD_NONCE_BYTES = 12
_AEAD_TAG_BYTES = 16
_AEAD_MIN_PAYLOAD_BYTES = _AEAD_NONCE_BYTES + _AEAD_TAG_BYTES
_UNPADDED_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_V3_PROTOCOL_ID = "ueba-identity-vault"
_V3_VERSION = "v3"
_VALID_HASH_HEX_RE = re.compile(r"^[a-f0-9]{64}$")
_MAX_DIAGNOSTIC_SAMPLE_REFS = 5

logger = logging.getLogger(__name__)


def _safe_diagnostic_entity_ref(entity_key_hash: Any) -> str:
    """Return a non-sensitive truncated entity hash prefix for diagnostic logs."""
    if isinstance(entity_key_hash, str) and _VALID_HASH_HEX_RE.fullmatch(entity_key_hash):
        return entity_key_hash[:12]
    return "<noncanonical_hash>"


def _emit_decryption_diagnostic_summary(
    operation: str,
    failure_counts: dict[str, int],
    sample_refs: list[str],
) -> None:
    """Emit one bounded, sanitized WARNING summary per operation when records fail decryption."""
    if not failure_counts:
        return
    total_failed = sum(failure_counts.values())
    categories_str = ",".join(
        f"{cat}={cnt}" for cat, cnt in sorted(failure_counts.items())
    )
    refs_str = ",".join(sample_refs)
    if total_failed > len(sample_refs):
        refs_str = f"{refs_str},...(+{total_failed - len(sample_refs)})"
    logger.warning(
        "IdentityVault %s skipped %d undecryptable record(s) "
        "[categories=%s sample_entity_refs=%s]",
        operation,
        total_failed,
        categories_str,
        refs_str,
    )


class IdentityVaultError(ValueError):
    """Controlled error for Identity Vault configuration or cryptographic failures."""

    def __init__(self, message: str, *, category: str = "other_decryption_error") -> None:
        super().__init__(message)
        self.category = category


class IdentityVaultDisabledError(IdentityVaultError):
    """Raised when an operation requires an enabled Identity Vault."""

    def __init__(self, message: str) -> None:
        super().__init__(message, category="vault_disabled")


class IdentityVaultDecryptionError(IdentityVaultError):
    """Raised when Identity Vault ciphertext fails validation or authentication."""


def _validate_v3_context_field(value: Any, *, field_name: str, error_cls: type[IdentityVaultError]) -> str:
    """Validate a required non-empty v3 context string without altering its value."""
    if not isinstance(value, str) or not value.strip():
        raise error_cls(
            f"Identity Vault v3 context '{field_name}' must be a non-empty string.",
            category="invalid_record_context",
        )
    return value


def _build_v2_aad(key_id: str) -> bytes:
    """Construct legacy unbound v2 AES-GCM AAD authenticating domain, version, and key ID."""
    return f"ueba-identity-vault:v2:{key_id}".encode("utf-8")


def _build_v3_aad(
    key_id: str,
    entity_key_hash: str,
    entity_type: str,
    coarse_type: str,
    *,
    error_cls: type[IdentityVaultError] = IdentityVaultError,
) -> bytes:
    """
    Construct deterministic canonical UTF-8 JSON AAD binding the ciphertext
    to the exact protocol, version, key ID, and database identity record.
    """
    validated_key_id = _validate_v3_context_field(key_id, field_name="key_id", error_cls=error_cls)
    validated_hash = _validate_v3_context_field(
        entity_key_hash, field_name="entity_key_hash", error_cls=error_cls
    )
    validated_entity_type = _validate_v3_context_field(
        entity_type, field_name="entity_type", error_cls=error_cls
    )
    validated_coarse_type = _validate_v3_context_field(
        coarse_type, field_name="coarse_type", error_cls=error_cls
    )
    payload = {
        "protocol": _V3_PROTOCOL_ID,
        "version": _V3_VERSION,
        "key_id": validated_key_id,
        "entity_key_hash": validated_hash,
        "entity_type": validated_entity_type,
        "coarse_type": validated_coarse_type,
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def parse_aead_envelope_parts(token: str, *, expected_version: str) -> tuple[str, bytes, bytes]:
    """
    Parse and strictly validate a `v2:` or `v3:` AEAD envelope without requiring live keys.
    Returns `(canonical_key_id, nonce, ciphertext_and_tag)`.
    """
    if not isinstance(token, str) or not token:
        raise IdentityVaultDecryptionError(
            "Ciphertext token must be a non-empty string.", category="malformed_envelope"
        )
    parts = token.split(":", 2)
    if len(parts) != 3 or parts[0] != expected_version:
        raise IdentityVaultDecryptionError(
            f"Malformed {expected_version} ciphertext envelope.", category="malformed_envelope"
        )
    _, raw_key_id, payload_b64 = parts

    try:
        key_id = validate_key_id(raw_key_id, field_name="envelope key_id")
    except ValueError as exc:
        raise IdentityVaultDecryptionError(
            f"Invalid key ID in {expected_version} ciphertext envelope.", category="malformed_envelope"
        ) from exc

    if raw_key_id != key_id:
        raise IdentityVaultDecryptionError(
            f"Non-canonical key ID in {expected_version} ciphertext envelope.", category="malformed_envelope"
        )

    if not payload_b64 or not _UNPADDED_B64URL_RE.fullmatch(payload_b64):
        raise IdentityVaultDecryptionError(
            f"Malformed Base64URL payload in {expected_version} ciphertext.", category="malformed_envelope"
        )
    if len(payload_b64) % 4 == 1:
        raise IdentityVaultDecryptionError(
            f"Invalid Base64URL length in {expected_version} ciphertext.", category="malformed_envelope"
        )

    padded = payload_b64 + "=" * ((-len(payload_b64)) % 4)
    try:
        blob = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise IdentityVaultDecryptionError(
            f"Invalid Base64URL payload in {expected_version} ciphertext.", category="malformed_envelope"
        ) from exc

    canonical_b64 = base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")
    if payload_b64 != canonical_b64:
        raise IdentityVaultDecryptionError(
            f"Non-canonical Base64URL payload in {expected_version} ciphertext.", category="malformed_envelope"
        )

    if len(blob) < _AEAD_MIN_PAYLOAD_BYTES:
        raise IdentityVaultDecryptionError(
            f"Truncated {expected_version} ciphertext payload.", category="malformed_envelope"
        )

    nonce = blob[:_AEAD_NONCE_BYTES]
    ct_and_tag = blob[_AEAD_NONCE_BYTES:]
    return key_id, nonce, ct_and_tag


def validate_v1_envelope_structure(token: str) -> None:
    """Structurally validate a legacy `v1:` token without decrypting or needing keys."""
    if not isinstance(token, str) or not token.startswith("v1:"):
        raise IdentityVaultDecryptionError("Invalid v1 ciphertext prefix.", category="malformed_envelope")
    payload = token[3:]
    if not payload or not re.fullmatch(r"^[A-Za-z0-9_-]+={0,2}$", payload):
        raise IdentityVaultDecryptionError("Malformed legacy v1 Base64URL encoding.", category="malformed_envelope")
    try:
        blob = base64.urlsafe_b64decode(payload.encode("ascii"))
    except Exception as exc:
        raise IdentityVaultDecryptionError(
            "Invalid legacy v1 Base64URL encoding.", category="malformed_envelope"
        ) from exc
    if len(blob) < 48:
        raise IdentityVaultDecryptionError("Truncated legacy v1 ciphertext.", category="malformed_envelope")


class IdentityVault:
    """Isolated encrypted lookup vault mapping entity hashes to display labels."""

    def __init__(
        self,
        hmac_key: str,
        db_path: Optional[Path] = None,
        *,
        encryption_key: Optional[str] = None,
        active_key_id: Optional[str] = None,
        previous_keys: Optional[str] = None,
        allow_legacy_v1: Optional[bool] = None,
        enabled: Optional[bool] = None,
        preload_known_hashes: bool = True,
    ):
        if not isinstance(hmac_key, str) or len(hmac_key.encode("utf-8")) < 32:
            raise ValueError("HMAC key must contain at least 32 bytes.")

        raw_hmac_bytes = hmac_key.encode("utf-8")
        self._hmac_key = raw_hmac_bytes

        vault_cfg = _settings_module.settings.identity_vault
        self.enabled: bool = (
            bool(vault_cfg.enabled) if enabled is None else bool(enabled)
        )
        self.allow_legacy_v1: bool = (
            bool(vault_cfg.allow_legacy_v1)
            if allow_legacy_v1 is None
            else bool(allow_legacy_v1)
        )

        using_explicit_key_overrides = (
            encryption_key is not None
            or active_key_id is not None
            or previous_keys is not None
        )

        if not using_explicit_key_overrides:
            active_key, active_kid, prev_key_map = validate_identity_vault_config(
                require_encryption_key=self.enabled
            )
        else:
            raw_kid = (
                vault_cfg.active_key_id
                if active_key_id is None
                else active_key_id
            )
            active_kid = validate_key_id(
                raw_kid, field_name="IDENTITY_VAULT_ACTIVE_KEY_ID"
            )
            raw_prev = (
                vault_cfg.previous_keys
                if previous_keys is None
                else previous_keys
            )
            prev_key_map = parse_previous_vault_keys(
                raw_prev, active_key_id=active_kid
            )
            raw_enc = (
                vault_cfg.encryption_key
                if encryption_key is None
                else encryption_key
            )
            if raw_enc is None or (isinstance(raw_enc, str) and not raw_enc.strip()):
                if self.enabled:
                    raise IdentityVaultError(
                        "IDENTITY_VAULT_ENCRYPTION_KEY is required when Identity Vault is enabled."
                    )
                active_key = None
            else:
                active_key = parse_aes256_key_material(
                    raw_enc, field_name="IDENTITY_VAULT_ENCRYPTION_KEY"
                )

        # Enforce key separation against the actual hmac_key passed to this instance too.
        if active_key is not None and _is_key_coupled_to_hmac(active_key, "", hmac_key):
            raise IdentityVaultError(
                "IDENTITY_VAULT_ENCRYPTION_KEY must be distinct from FEATURE_STORE_HMAC_KEY."
            )
        for kid, p_bytes in prev_key_map.items():
            if _is_key_coupled_to_hmac(p_bytes, "", hmac_key):
                raise IdentityVaultError(
                    f"IDENTITY_VAULT_PREVIOUS_KEYS[{kid}] must be distinct from FEATURE_STORE_HMAC_KEY."
                )

        if self.enabled and active_key is None:
            raise IdentityVaultError(
                "IDENTITY_VAULT_ENCRYPTION_KEY is required when Identity Vault is enabled."
            )

        self._active_key_id: str = active_kid
        self._aead_by_id: dict[str, AESGCM] = {}
        self._active_aead: Optional[AESGCM] = None

        if self.enabled:
            assert active_key is not None
            self._active_aead = AESGCM(active_key)
            self._aead_by_id[active_kid] = self._active_aead
            for kid, p_bytes in prev_key_map.items():
                self._aead_by_id[kid] = AESGCM(p_bytes)

        # Read-only legacy v1 decryption subkeys (never used for encryption).
        if self.enabled and self.allow_legacy_v1:
            self._legacy_v1_enc_key: Optional[bytes] = hashlib.sha256(
                b"identity-vault-enc-v1:" + raw_hmac_bytes
            ).digest()
            self._legacy_v1_mac_key: Optional[bytes] = hashlib.sha256(
                b"identity-vault-mac-v1:" + raw_hmac_bytes
            ).digest()
        else:
            self._legacy_v1_enc_key = None
            self._legacy_v1_mac_key = None

        self.db_path = Path(db_path).expanduser() if db_path is not None else None
        self._preload_known_hashes = bool(preload_known_hashes)
        self._known_hashes: set[str] = set()
        self._memory_records: dict[str, dict[str, Any]] = {}

        if self.enabled and self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._initialize_db()

    def hash_entity(self, canonical_id: str) -> str:
        """Compute keyed HMAC-SHA256 matching FeatureStore's `entity` namespace."""

        message = f"entity:{canonical_id}".encode("utf-8")
        return hmac.new(self._hmac_key, message, hashlib.sha256).hexdigest()

    @contextmanager
    def _db_session(self) -> Iterator[sqlite3.Connection]:
        assert self.db_path is not None
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _initialize_db(self) -> None:
        with self._db_session() as conn:
            if str(self.db_path) != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = NORMAL")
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
            if self._preload_known_hashes:
                rows = conn.execute(
                    "SELECT entity_key_hash FROM entity_identity_vault"
                ).fetchall()
                self._known_hashes.update(str(r["entity_key_hash"]) for r in rows)

    def _v1_keystream(self, nonce: bytes, length: int) -> bytes:
        assert self._legacy_v1_enc_key is not None
        blocks: list[bytes] = []
        counter = 0
        generated = 0
        while generated < length:
            block = hashlib.sha256(
                self._legacy_v1_enc_key + nonce + counter.to_bytes(4, "big")
            ).digest()
            blocks.append(block)
            generated += len(block)
            counter += 1
        return b"".join(blocks)[:length]

    def _decrypt_v1_token(self, token: str) -> str:
        """Verify MAC and decrypt a legacy v1 token when allow_legacy_v1=True."""
        if not self.allow_legacy_v1 or self._legacy_v1_enc_key is None or self._legacy_v1_mac_key is None:
            raise IdentityVaultDecryptionError(
                "Legacy v1 Identity Vault ciphertext decryption is disabled.",
                category="legacy_v1_disabled",
            )
        if not token.startswith("v1:"):
            raise IdentityVaultDecryptionError("Invalid v1 ciphertext prefix.", category="malformed_envelope")
        try:
            blob = base64.urlsafe_b64decode(token[3:].encode("ascii"))
        except Exception as exc:
            raise IdentityVaultDecryptionError(
                "Invalid legacy v1 Base64URL encoding.", category="malformed_envelope"
            ) from exc
        if len(blob) < 48:
            raise IdentityVaultDecryptionError("Truncated legacy v1 ciphertext.", category="malformed_envelope")
        nonce = blob[:16]
        ciphertext = blob[16:-32]
        tag = blob[-32:]
        expected_tag = hmac.new(
            self._legacy_v1_mac_key, b"v1" + nonce + ciphertext, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise IdentityVaultDecryptionError(
                "Legacy v1 ciphertext authentication failed.", category="authentication_failed"
            )
        stream = self._v1_keystream(nonce, len(ciphertext))
        raw = bytes(a ^ b for a, b in zip(ciphertext, stream))
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IdentityVaultDecryptionError(
                "Decrypted legacy v1 payload is not valid UTF-8.", category="other_decryption_error"
            ) from exc

    def _parse_aead_envelope(self, token: str, *, expected_version: str) -> tuple[str, AESGCM, bytes, bytes]:
        """Parse and strictly validate a `v2:` or `v3:` envelope before AES-GCM decryption."""
        key_id, nonce, ct_and_tag = parse_aead_envelope_parts(
            token, expected_version=expected_version
        )

        aead = self._aead_by_id.get(key_id)
        if aead is None:
            raise IdentityVaultDecryptionError(
                f"Unknown Identity Vault key ID '{key_id}'.", category="unknown_key_id"
            )

        return key_id, aead, nonce, ct_and_tag

    def _decrypt_v2_token(self, token: str) -> str:
        """Validate envelope, authenticate legacy unbound v2 AAD + GCM tag, and decrypt."""
        key_id, aead, nonce, ct_and_tag = self._parse_aead_envelope(token, expected_version="v2")
        aad = _build_v2_aad(key_id)

        try:
            raw = aead.decrypt(nonce, ct_and_tag, aad)
        except Exception as exc:
            raise IdentityVaultDecryptionError(
                "Identity Vault v2 ciphertext authentication failed.", category="authentication_failed"
            ) from exc

        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IdentityVaultDecryptionError(
                "Decrypted v2 payload is not valid UTF-8.", category="other_decryption_error"
            ) from exc

    def _decrypt_v3_token(
        self,
        token: str,
        *,
        entity_key_hash: Optional[str],
        entity_type: Optional[str],
        coarse_type: Optional[str],
    ) -> str:
        """Validate envelope, authenticate record-bound v3 AAD + GCM tag, and decrypt."""
        key_id, aead, nonce, ct_and_tag = self._parse_aead_envelope(token, expected_version="v3")
        aad = _build_v3_aad(
            key_id,
            entity_key_hash,  # type: ignore[arg-type]
            entity_type,      # type: ignore[arg-type]
            coarse_type,      # type: ignore[arg-type]
            error_cls=IdentityVaultDecryptionError,
        )

        try:
            raw = aead.decrypt(nonce, ct_and_tag, aad)
        except Exception as exc:
            raise IdentityVaultDecryptionError(
                "Identity Vault v3 ciphertext authentication failed.", category="authentication_failed"
            ) from exc

        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IdentityVaultDecryptionError(
                "Decrypted v3 payload is not valid UTF-8.", category="other_decryption_error"
            ) from exc

    def encrypt_label(
        self,
        plaintext: str,
        *,
        entity_key_hash: str,
        entity_type: str,
        coarse_type: str,
    ) -> str:
        """Encrypt a display label into a record-bound `v3:<key_id>:<base64url>` AES-256-GCM token."""
        if not self.enabled or self._active_aead is None:
            raise IdentityVaultDisabledError("Identity Vault encryption is disabled.")
        if not isinstance(plaintext, str):
            raise ValueError("Identity Vault plaintext must be a string.")

        aad = _build_v3_aad(
            self._active_key_id,
            entity_key_hash,
            entity_type,
            coarse_type,
            error_cls=IdentityVaultError,
        )
        nonce = secrets.token_bytes(_AEAD_NONCE_BYTES)
        raw = plaintext.encode("utf-8")
        ct_and_tag = self._active_aead.encrypt(nonce, raw, aad)
        payload_b64 = base64.urlsafe_b64encode(nonce + ct_and_tag).decode("ascii").rstrip("=")
        return f"v3:{self._active_key_id}:{payload_b64}"

    def decrypt_label(
        self,
        token: str,
        *,
        entity_key_hash: Optional[str] = None,
        entity_type: Optional[str] = None,
        coarse_type: Optional[str] = None,
    ) -> str:
        """
        Authenticate and decrypt an Identity Vault token:
          - `v3:` requires and authenticates the bound `(entity_key_hash, entity_type, coarse_type)` context.
          - `v2:` decrypts legacy unbound AES-GCM records without cross-row binding.
          - `v1:` decrypts legacy XOR-HMAC records only when `allow_legacy_v1=True`.
        """
        if not self.enabled:
            raise IdentityVaultDisabledError("Identity Vault decryption is disabled.")
        if not isinstance(token, str) or not token:
            raise IdentityVaultDecryptionError(
                "Ciphertext token must be a non-empty string.", category="malformed_envelope"
            )

        if token.startswith("v3:"):
            return self._decrypt_v3_token(
                token,
                entity_key_hash=entity_key_hash,
                entity_type=entity_type,
                coarse_type=coarse_type,
            )
        if token.startswith("v2:"):
            return self._decrypt_v2_token(token)
        if token.startswith("v1:"):
            return self._decrypt_v1_token(token)
        raise IdentityVaultDecryptionError(
            "Unsupported Identity Vault ciphertext envelope version.", category="malformed_envelope"
        )

    def record_labels_batch(
        self,
        items: Iterable[tuple[str, str, str, dict[str, Any]]],
    ) -> int:
        """
        Persist record-bound v3 encrypted display labels for unseen entity hashes.
        Each item is (canonical_id, entity_type, coarse_type, metadata).
        """
        if not self.enabled:
            return 0

        pending: dict[str, tuple[str, str, str, dict[str, Any]]] = {}
        for canonical_id, entity_type, coarse_type, metadata in items:
            if not canonical_id:
                continue
            ehash = self.hash_entity(canonical_id)
            if ehash in self._known_hashes or ehash in pending:
                continue
            pending[ehash] = (canonical_id, entity_type, coarse_type, metadata or {})

        if not pending:
            return 0

        now_iso = datetime.now(timezone.utc).isoformat()
        if self.db_path is None:
            prepared_mem: dict[str, dict[str, Any]] = {}
            for ehash, (cid, etype, ctype, meta) in pending.items():
                enc_tok = self.encrypt_label(
                    cid,
                    entity_key_hash=ehash,
                    entity_type=etype,
                    coarse_type=ctype,
                )
                prepared_mem[ehash] = {
                    "entity_key_hash": ehash,
                    "entity_type": etype,
                    "coarse_type": ctype,
                    "encrypted_label": enc_tok,
                    "metadata": meta,
                    "updated_at": now_iso,
                }
            self._memory_records.update(prepared_mem)
            self._known_hashes.update(prepared_mem.keys())
            return len(prepared_mem)

        rows_to_insert = [
            (
                ehash,
                etype,
                ctype,
                self.encrypt_label(
                    cid,
                    entity_key_hash=ehash,
                    entity_type=etype,
                    coarse_type=ctype,
                ),
                json.dumps(meta, sort_keys=True),
                now_iso,
            )
            for ehash, (cid, etype, ctype, meta) in pending.items()
        ]
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.executemany("""
                INSERT INTO entity_identity_vault (
                    entity_key_hash, entity_type, coarse_type,
                    encrypted_label, metadata_json, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (entity_key_hash) DO NOTHING
            """, rows_to_insert)

        self._known_hashes.update(pending.keys())
        return len(pending)

    def resolve_labels(self, hashes: Iterable[str]) -> dict[str, dict[str, Any]]:
        """Decrypt display labels and metadata for a batch of entity hashes."""
        if not self.enabled:
            return {}

        unique_hashes = [h for h in dict.fromkeys(hashes) if isinstance(h, str) and h]
        if not unique_hashes:
            return {}

        resolved: dict[str, dict[str, Any]] = {}
        failure_counts: dict[str, int] = {}
        sample_refs: list[str] = []

        def _record_failure(ehash: Any, err: IdentityVaultError) -> None:
            cat = getattr(err, "category", "other_decryption_error")
            failure_counts[cat] = failure_counts.get(cat, 0) + 1
            if len(sample_refs) < _MAX_DIAGNOSTIC_SAMPLE_REFS:
                sample_refs.append(_safe_diagnostic_entity_ref(ehash))

        if self.db_path is None:
            for h in unique_hashes:
                rec = self._memory_records.get(h)
                if rec is None:
                    continue
                if rec.get("entity_key_hash") != h:
                    _record_failure(
                        h,
                        IdentityVaultDecryptionError(
                            "In-memory record key hash mismatch.", category="invalid_record_context"
                        ),
                    )
                    continue
                try:
                    label = self.decrypt_label(
                        rec["encrypted_label"],
                        entity_key_hash=h,
                        entity_type=rec["entity_type"],
                        coarse_type=rec["coarse_type"],
                    )
                except IdentityVaultError as exc:
                    _record_failure(h, exc)
                    continue
                resolved[h] = {
                    "label": label,
                    "entity_type": rec["entity_type"],
                    "coarse_type": rec["coarse_type"],
                    "metadata": dict(rec["metadata"]),
                }
            _emit_decryption_diagnostic_summary("resolve_labels", failure_counts, sample_refs)
            return resolved

        # Chunk IN queries safely under SQLite parameter limit
        with self._db_session() as conn:
            for i in range(0, len(unique_hashes), 400):
                chunk = unique_hashes[i : i + 400]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"""
                    SELECT entity_key_hash, entity_type, coarse_type,
                           encrypted_label, metadata_json
                    FROM entity_identity_vault
                    WHERE entity_key_hash IN ({placeholders})
                    """,
                    tuple(chunk),
                ).fetchall()
                for row in rows:
                    try:
                        label = self.decrypt_label(
                            row["encrypted_label"],
                            entity_key_hash=row["entity_key_hash"],
                            entity_type=row["entity_type"],
                            coarse_type=row["coarse_type"],
                        )
                    except IdentityVaultError as exc:
                        _record_failure(row["entity_key_hash"], exc)
                        continue
                    try:
                        meta = json.loads(row["metadata_json"])
                    except Exception:
                        meta = {}
                    resolved[row["entity_key_hash"]] = {
                        "label": label,
                        "entity_type": row["entity_type"],
                        "coarse_type": row["coarse_type"],
                        "metadata": meta if isinstance(meta, dict) else {},
                    }
        _emit_decryption_diagnostic_summary("resolve_labels", failure_counts, sample_refs)
        return resolved

    def search_hashes(
        self,
        query: str,
        coarse_type: Optional[str] = None,
        limit: int = 200,
    ) -> set[str]:
        """Find entity hashes whose decrypted display label matches query."""
        if not self.enabled:
            return set()

        cleaned = query.strip().casefold()
        if not cleaned:
            return set()

        matches: set[str] = {self.hash_entity(query.strip()), self.hash_entity(cleaned)}
        failure_counts: dict[str, int] = {}
        sample_refs: list[str] = []

        def _record_failure(ehash: Any, err: IdentityVaultError) -> None:
            cat = getattr(err, "category", "other_decryption_error")
            failure_counts[cat] = failure_counts.get(cat, 0) + 1
            if len(sample_refs) < _MAX_DIAGNOSTIC_SAMPLE_REFS:
                sample_refs.append(_safe_diagnostic_entity_ref(ehash))

        if self.db_path is None:
            for h, rec in self._memory_records.items():
                if coarse_type and rec["coarse_type"] != coarse_type:
                    continue
                if rec.get("entity_key_hash") != h:
                    _record_failure(
                        h,
                        IdentityVaultDecryptionError(
                            "In-memory record key hash mismatch.", category="invalid_record_context"
                        ),
                    )
                    continue
                try:
                    label = self.decrypt_label(
                        rec["encrypted_label"],
                        entity_key_hash=h,
                        entity_type=rec["entity_type"],
                        coarse_type=rec["coarse_type"],
                    )
                except IdentityVaultError as exc:
                    _record_failure(h, exc)
                    continue
                if cleaned in label.casefold():
                    matches.add(h)
                    if len(matches) >= limit:
                        break
            _emit_decryption_diagnostic_summary("search_hashes", failure_counts, sample_refs)
            return matches

        with self._db_session() as conn:
            if coarse_type:
                rows = conn.execute(
                    """
                    SELECT entity_key_hash, entity_type, coarse_type, encrypted_label
                    FROM entity_identity_vault
                    WHERE coarse_type = ?
                    """,
                    (coarse_type,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT entity_key_hash, entity_type, coarse_type, encrypted_label
                    FROM entity_identity_vault
                    """
                ).fetchall()

        for row in rows:
            try:
                label = self.decrypt_label(
                    row["encrypted_label"],
                    entity_key_hash=row["entity_key_hash"],
                    entity_type=row["entity_type"],
                    coarse_type=row["coarse_type"],
                )
            except IdentityVaultError as exc:
                _record_failure(row["entity_key_hash"], exc)
                continue
            if cleaned in label.casefold():
                matches.add(row["entity_key_hash"])
                if len(matches) >= limit:
                    break
        _emit_decryption_diagnostic_summary("search_hashes", failure_counts, sample_refs)
        return matches


def resolve_optional_identity_vault(
    *,
    hmac_key: Optional[str],
    db_path: Path,
    warn_if_missing_key: bool = True,
) -> Optional[IdentityVault]:
    """
    Resolve and instantiate an IdentityVault from validated configuration.

    - Fails closed in production (`APP_ENV=production`) when enabled without a key.
    - Fails closed in any environment on invalid or HMAC-coupled key configuration.
    - Returns None without warning when explicitly disabled (`IDENTITY_VAULT_ENABLED=false`).
    - In non-production environments with vault enabled and key unset, returns None
      and emits a sanitized startup warning once (when `warn_if_missing_key=True`).
    """
    vault_cfg = _settings_module.settings.identity_vault
    active_vault_key, _, _ = validate_identity_vault_config()
    if not vault_cfg.enabled:
        return None
    if active_vault_key is None:
        if warn_if_missing_key:
            env_name = (_settings_module.settings.environment or "development").strip() or "development"
            logger.warning(
                "Identity Vault is unavailable in environment '%s' because "
                "IDENTITY_VAULT_ENCRYPTION_KEY is not configured; display label "
                "persistence and resolution are disabled.",
                env_name,
            )
        return None
    if isinstance(hmac_key, str) and len(hmac_key.encode("utf-8")) >= 32:
        return IdentityVault(hmac_key=hmac_key, db_path=db_path)
    return None
