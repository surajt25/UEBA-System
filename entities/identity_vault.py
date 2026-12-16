"""
UEBA-VELOX: Encrypted Analyst Identity Vault.

Stores authenticated-encrypted display labels (usernames, hostnames, IPs,
processes) in an isolated SQLite vault keyed from FEATURE_STORE_HMAC_KEY so
core analytics tables remain strictly pseudonymous while Analyst/Admin users
can investigate readable entities and search by IP or username.
"""

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
from typing import Any, Iterable, Iterator, Optional


class IdentityVault:
    """Isolated encrypted lookup vault mapping entity hashes to display labels."""

    def __init__(self, hmac_key: str, db_path: Optional[Path] = None):
        if not isinstance(hmac_key, str) or len(hmac_key.encode("utf-8")) < 32:
            raise ValueError("HMAC key must contain at least 32 bytes.")

        raw_key = hmac_key.encode("utf-8")
        self._hmac_key = raw_key
        self._enc_key = hashlib.sha256(b"identity-vault-enc-v1:" + raw_key).digest()
        self._mac_key = hashlib.sha256(b"identity-vault-mac-v1:" + raw_key).digest()
        self.db_path = Path(db_path).expanduser() if db_path is not None else None
        self._known_hashes: set[str] = set()
        self._memory_records: dict[str, dict[str, Any]] = {}

        if self.db_path is not None:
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
            rows = conn.execute(
                "SELECT entity_key_hash FROM entity_identity_vault"
            ).fetchall()
            self._known_hashes.update(str(r["entity_key_hash"]) for r in rows)

    def _keystream(self, nonce: bytes, length: int) -> bytes:
        blocks: list[bytes] = []
        counter = 0
        generated = 0
        while generated < length:
            block = hashlib.sha256(
                self._enc_key + nonce + counter.to_bytes(4, "big")
            ).digest()
            blocks.append(block)
            generated += len(block)
            counter += 1
        return b"".join(blocks)[:length]

    def encrypt_label(self, plaintext: str) -> str:
        """Encrypt a label into authenticated v1 token (nonce || ciphertext || tag)."""

        nonce = secrets.token_bytes(16)
        raw = plaintext.encode("utf-8")
        stream = self._keystream(nonce, len(raw))
        ciphertext = bytes(a ^ b for a, b in zip(raw, stream))
        tag = hmac.new(self._mac_key, b"v1" + nonce + ciphertext, hashlib.sha256).digest()
        packed = base64.urlsafe_b64encode(nonce + ciphertext + tag).decode("ascii")
        return f"v1:{packed}"

    def decrypt_label(self, token: str) -> Optional[str]:
        """Verify MAC and decrypt an authenticated v1 token."""

        if not isinstance(token, str) or not token.startswith("v1:"):
            return None
        try:
            blob = base64.urlsafe_b64decode(token[3:].encode("ascii"))
        except Exception:
            return None
        if len(blob) < 48:
            return None
        nonce = blob[:16]
        ciphertext = blob[16:-32]
        tag = blob[-32:]
        expected_tag = hmac.new(
            self._mac_key, b"v1" + nonce + ciphertext, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(tag, expected_tag):
            return None
        stream = self._keystream(nonce, len(ciphertext))
        raw = bytes(a ^ b for a, b in zip(ciphertext, stream))
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def record_labels_batch(
        self,
        items: Iterable[tuple[str, str, str, dict[str, Any]]],
    ) -> int:
        """
        Persist encrypted display labels for unseen entity hashes.
        Each item is (canonical_id, entity_type, coarse_type, metadata).
        """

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
            for ehash, (cid, etype, ctype, meta) in pending.items():
                self._memory_records[ehash] = {
                    "entity_key_hash": ehash,
                    "entity_type": etype,
                    "coarse_type": ctype,
                    "encrypted_label": self.encrypt_label(cid),
                    "metadata": meta,
                    "updated_at": now_iso,
                }
                self._known_hashes.add(ehash)
            return len(pending)

        rows_to_insert = [
            (
                ehash,
                etype,
                ctype,
                self.encrypt_label(cid),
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

        unique_hashes = [h for h in dict.fromkeys(hashes) if isinstance(h, str) and h]
        if not unique_hashes:
            return {}

        resolved: dict[str, dict[str, Any]] = {}
        if self.db_path is None:
            for h in unique_hashes:
                rec = self._memory_records.get(h)
                if rec is None:
                    continue
                label = self.decrypt_label(rec["encrypted_label"])
                if label is not None:
                    resolved[h] = {
                        "label": label,
                        "entity_type": rec["entity_type"],
                        "coarse_type": rec["coarse_type"],
                        "metadata": dict(rec["metadata"]),
                    }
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
                    label = self.decrypt_label(row["encrypted_label"])
                    if label is None:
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
        return resolved

    def search_hashes(
        self,
        query: str,
        coarse_type: Optional[str] = None,
        limit: int = 200,
    ) -> set[str]:
        """Find entity hashes whose decrypted display label matches query."""

        cleaned = query.strip().casefold()
        if not cleaned:
            return set()

        matches: set[str] = {self.hash_entity(query.strip()), self.hash_entity(cleaned)}
        if self.db_path is None:
            for h, rec in self._memory_records.items():
                if coarse_type and rec["coarse_type"] != coarse_type:
                    continue
                label = self.decrypt_label(rec["encrypted_label"])
                if label and cleaned in label.casefold():
                    matches.add(h)
                    if len(matches) >= limit:
                        break
            return matches

        with self._db_session() as conn:
            if coarse_type:
                rows = conn.execute(
                    "SELECT entity_key_hash, encrypted_label FROM entity_identity_vault WHERE coarse_type = ?",
                    (coarse_type,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT entity_key_hash, encrypted_label FROM entity_identity_vault"
                ).fetchall()

        for row in rows:
            label = self.decrypt_label(row["encrypted_label"])
            if label and cleaned in label.casefold():
                matches.add(row["entity_key_hash"])
                if len(matches) >= limit:
                    break
        return matches
