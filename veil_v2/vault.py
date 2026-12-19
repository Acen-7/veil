"""Scoped, expiring, authenticated placeholder storage."""

import base64
import binascii
from hashlib import sha256
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import sys
from time import time

from .authority import LATTICE, Rejected, require
from .engine import DIRECT_IDS
from .private_files import PrivateDir, PrivateSQLite, open_at

KEY_FILE = "vault.key"
DB_FILE = "vault.sqlite3"


class VaultIntegrityError(Rejected):
    """Authentication of the vault or one of its records failed."""


def mac(key, message):
    return hmac.digest(key, message, "sha256")


def derive(master, salt, purpose):
    # HKDF extract and one expand block (RFC 5869).
    return mac(mac(salt, master), b"veil-v2/v1/" + purpose + b"\x01")


def encode(*parts):
    return json.dumps(parts, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def crypt(key, nonce, value):
    result = bytearray()
    for offset in range(0, len(value), 32):
        stream = sha256(key + nonce + (offset // 32).to_bytes(8, "big")).digest()
        result.extend(a ^ b for a, b in zip(value[offset:offset + 32], stream))
    return bytes(result)


class EncryptedVault:
    """Implements the Authority vault interface with a persistent or in-memory DB."""

    def __init__(self, vault_dir=None, *, ttl_seconds=86400, key=None, clock=time):
        if type(ttl_seconds) not in (int, float) or not 0 < ttl_seconds <= sys.float_info.max:
            raise ValueError("invalid vault TTL")
        if key is not None and (vault_dir is not None or type(key) is not bytes or len(key) != 32):
            raise ValueError("injected keys require an in-memory vault and 32 bytes")
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        pinned = vault_dir if isinstance(vault_dir, PrivateDir) else None
        directory = pinned.path if pinned is not None else vault_dir
        path = Path(directory) / DB_FILE if directory is not None else None
        if directory is None:
            self.key = key if key is not None else secrets.token_bytes(32)
        self.storage = PrivateSQLite(path, ".vault.lock", private_dir=pinned, before_connect=self._load_key)
        self.path = self.storage.path
        self.private_dir = self.storage.private_dir
        try:
            with self._connection() as db:
                self._initialize(db)
        except BaseException:
            self.close()
            raise

    @property
    def dir_fd(self):
        return self.private_dir.dir_fd if self.private_dir is not None else None

    def _load_key(self, dir_fd, db_info):
        try:
            fd = open_at(dir_fd, KEY_FILE, os.O_RDONLY)
        except FileNotFoundError:
            # A missing key for an existing DB requires operator recovery.
            if db_info.st_size:
                raise VaultIntegrityError("vault_key_missing") from None
            fd = open_at(dir_fd, KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            with os.fdopen(fd, "wb") as handle:
                handle.write(secrets.token_bytes(32))
                handle.flush()
                os.fsync(handle.fileno())
            os.fsync(dir_fd)
            fd = open_at(dir_fd, KEY_FILE, os.O_RDONLY)
        with os.fdopen(fd, "rb") as handle:
            key = handle.read(33)
        if len(key) != 32:
            raise VaultIntegrityError("invalid_vault_key")
        self.key = key

    def _initialize(self, db):
        self.index_key = derive(self.key, bytes(32), b"blind-index")
        verifier = derive(self.key, bytes(32), b"database-check")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS vault_metadata (
                singleton INTEGER PRIMARY KEY CHECK (singleton=1), verifier BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vault_policy (
                singleton INTEGER PRIMARY KEY CHECK (singleton=1), epoch INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS mappings (
                token TEXT PRIMARY KEY, case_hash BLOB NOT NULL,
                lookup BLOB NOT NULL UNIQUE, expires REAL NOT NULL, ciphertext TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS mappings_cases ON mappings(case_hash);
            CREATE INDEX IF NOT EXISTS mappings_expiration ON mappings(expires);
            CREATE TABLE IF NOT EXISTS counters (label TEXT PRIMARY KEY, next INTEGER NOT NULL);
        """)
        db.execute("INSERT OR IGNORE INTO vault_metadata VALUES (1, ?)", (verifier,))
        saved = db.execute("SELECT verifier FROM vault_metadata WHERE singleton=1").fetchone()[0]
        if not isinstance(saved, bytes) or not hmac.compare_digest(saved, verifier):
            raise VaultIntegrityError("invalid_vault_key")

    def _connection(self, *, write=False):
        return self.storage.transaction(write=write)

    def _scope(self, scope):
        return (scope.case_id, scope.recipient_id, scope.entity_context)

    def _case(self, case_id):
        return mac(self.index_key, encode("case", case_id))

    def _associated(self, scope, token, case_hash, lookup, expires):
        return encode("v1", *self._scope(scope), token, case_hash.hex(), lookup.hex(), expires)

    def _seal(self, value, associated):
        nonce = secrets.token_bytes(16)
        ciphertext = crypt(derive(self.key, nonce, b"enc"), nonce, value.encode("utf-8", "surrogatepass"))
        tag = mac(derive(self.key, nonce, b"mac"), associated + b"\0" + nonce + ciphertext)
        return "v1:" + base64.b64encode(nonce + ciphertext + tag).decode("ascii")

    def _open(self, scope, token, case_hash, lookup, expires, sealed):
        try:
            associated = self._associated(scope, token, case_hash, lookup, expires)
            if not sealed.startswith("v1:"):
                raise ValueError
            data = base64.b64decode(sealed[3:], validate=True)
            nonce, ciphertext, tag = data[:16], data[16:-32], data[-32:]
            if len(data) < 48 or not hmac.compare_digest(
                tag, mac(derive(self.key, nonce, b"mac"), associated + b"\0" + nonce + ciphertext)
            ):
                raise ValueError
            return crypt(derive(self.key, nonce, b"enc"), nonce, ciphertext).decode("utf-8", "surrogatepass")
        except (ValueError, TypeError, AttributeError, binascii.Error):
            raise VaultIntegrityError("invalid_vault_record") from None

    def issue(self, scope, label, value):
        require(label in DIRECT_IDS or label in LATTICE, "unknown_entity")
        lookup = mac(self.index_key, encode("lookup", *self._scope(scope), label, value))
        case_hash = self._case(scope.case_id)
        with self._connection(write=True) as db:
            now = self.clock()
            row = db.execute("SELECT token, case_hash, expires, ciphertext FROM mappings WHERE lookup=?",
                             (lookup,)).fetchone()
            if row:
                token, saved_case, expires, sealed = row
                if self._open(scope, token, saved_case, lookup, expires, sealed) != value:
                    raise VaultIntegrityError("vault_lookup_mismatch")
                if expires > now:
                    return token
                db.execute("DELETE FROM mappings WHERE token=?", (token,))
            serial = db.execute("""
                INSERT INTO counters VALUES (?, 1)
                ON CONFLICT(label) DO UPDATE SET next=next+1 RETURNING next
            """, (label,)).fetchone()[0]
            token = f"[[{label}_{serial:03d}]]"
            expires = float(now + self.ttl_seconds)
            if not math.isfinite(expires):
                raise ValueError("invalid vault expiration")
            sealed = self._seal(value, self._associated(scope, token, case_hash, lookup, expires))
            db.execute("INSERT INTO mappings VALUES (?, ?, ?, ?, ?)", (token, case_hash, lookup, expires, sealed))
            return token

    def resolve(self, scope, token):
        with self._connection() as db:
            row = db.execute("SELECT case_hash, lookup, expires, ciphertext FROM mappings WHERE token=?",
                             (token,)).fetchone()
            require(row is not None and self._case(scope.case_id) == row[0], "unknown_placeholder")
            value = self._open(scope, token, *row)
            require(row[2] > self.clock(), "expired_placeholder")
            return value

    def purge_expired(self, now=None):
        now = self.clock() if now is None else now
        with self._connection(write=True) as db:
            return db.execute("DELETE FROM mappings WHERE expires<=?", (now,)).rowcount

    def revoke_case(self, case_id):
        with self._connection(write=True) as db:
            return db.execute("DELETE FROM mappings WHERE case_hash=?", (self._case(case_id),)).rowcount

    def activate_epoch(self, epoch):
        # Recover a revocation interrupted after the ledger advanced.
        with self._connection(write=True) as db:
            row = db.execute("SELECT epoch FROM vault_policy WHERE singleton=1").fetchone()
            if row:
                require(epoch >= row[0], "vault_epoch_rollback")
                if epoch == row[0]:
                    return
                db.execute("DELETE FROM mappings")
            db.execute("INSERT OR REPLACE INTO vault_policy VALUES (1, ?)", (epoch,))

    def retire(self):
        with self._connection(write=True) as db:
            db.execute("DELETE FROM mappings")

    def stats(self):
        with self._connection() as db:
            active, expired, cases = db.execute("""
                SELECT count(*) FILTER (WHERE expires>?),
                       count(*) FILTER (WHERE expires<=?), count(DISTINCT case_hash)
                FROM mappings
            """, (now := self.clock(), now)).fetchone()
        return {"active": active, "expired": expired, "cases": cases}

    def close(self):
        self.storage.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
