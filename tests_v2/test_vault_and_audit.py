"""Storage integration and fail-closed behavior for Gate 3."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from veil_v2 import AuditLog, EncryptedVault, VaultIntegrityError
from veil_v2.authority import Ledger, Rejected, Scope
from veil_v2.private_files import PrivateDir
from veil_v2.vault import DB_FILE, KEY_FILE

ROOT = Path(__file__).resolve().parents[1]
VALUE = "synthetic-vault-marker@example.invalid"


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(TemporaryDirectory(dir=ROOT)))
        self.directory = self.scratch / "vault"
        self.now = 100.0
        self.scope = Scope("synthetic-case", "synthetic-recipient", "synthetic-context")
        self.vault = self.open_vault()

    def open_vault(self):
        vault = EncryptedVault(self.directory, ttl_seconds=10, clock=lambda: self.now)
        self.addCleanup(vault.close)
        return vault

    def test_private_wal_and_reopen_without_plaintext(self):
        token = self.vault.issue(self.scope, "EMAIL", VALUE)
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)
        for filename in (KEY_FILE, DB_FILE):
            self.assertEqual(stat.S_IMODE((self.directory / filename).stat().st_mode), 0o600)
        with self.vault._connection() as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(), ("wal",))
            self.assertEqual(db.execute("PRAGMA synchronous").fetchone(), (2,))
            for path in self.directory.glob(DB_FILE + "*"):
                for value in (VALUE, *vars(self.scope).values()):
                    self.assertNotIn(value.encode(), path.read_bytes())
        reopened = self.open_vault()
        self.assertEqual(reopened.resolve(self.scope, token), VALUE)
        self.assertEqual(reopened.issue(self.scope, "EMAIL", VALUE), token)

    def test_tamper_and_wrong_key(self):
        token = self.vault.issue(self.scope, "EMAIL", VALUE)
        with self.vault._connection(write=True) as db:
            db.execute("UPDATE mappings SET expires=expires+1")
        with self.assertRaises(VaultIntegrityError):
            self.vault.resolve(self.scope, token)
        with self.vault._connection(write=True) as db:
            db.execute("UPDATE mappings SET ciphertext='v1:tampered'")
        with self.assertRaises(VaultIntegrityError):
            self.vault.issue(self.scope, "EMAIL", VALUE)
        (self.directory / KEY_FILE).write_bytes(bytes(32))
        with self.assertRaises(VaultIntegrityError):
            self.open_vault()

    def test_scope_collision_expiry_and_purge(self):
        scopes = [self.scope, Scope(self.scope.case_id, self.scope.recipient_id, "another-row"),
                  Scope(self.scope.case_id, "another-recipient", self.scope.entity_context),
                  Scope("another-case", self.scope.recipient_id, self.scope.entity_context)]
        tokens = [self.vault.issue(scope, "PERSON", VALUE) for scope in scopes]
        self.assertEqual(len(set(tokens)), 4)
        for i, scope in enumerate(scopes):
            for j, token in enumerate(tokens):
                if i == j:
                    self.assertEqual(self.vault.resolve(scope, token), VALUE)
                else:
                    with self.assertRaises(Rejected):
                        self.vault.resolve(scope, token)
        self.assertEqual(self.vault.revoke_case("another-case"), 1)
        self.now = 110
        with self.assertRaisesRegex(Rejected, "expired_placeholder"):
            self.vault.resolve(self.scope, tokens[0])
        self.assertEqual(self.vault.stats(), {"active": 0, "expired": 3, "cases": 1})
        self.assertEqual(self.vault.purge_expired(now=109), 0)
        self.assertEqual(self.vault.purge_expired(), 3)
        new = self.vault.issue(self.scope, "PERSON", VALUE)
        self.vault.retire()
        self.assertNotIn(new, tokens)
        self.assertNotEqual(new, self.vault.issue(self.scope, "PERSON", VALUE))

    def test_epoch_binding_recovers_revocation_after_restart(self):
        self.vault.activate_epoch(1)
        token = self.vault.issue(self.scope, "EMAIL", VALUE)
        reopened = self.open_vault()
        reopened.activate_epoch(1)
        self.assertEqual(reopened.resolve(self.scope, token), VALUE)
        reopened.activate_epoch(2)
        with self.assertRaises(Rejected):
            reopened.resolve(self.scope, token)
        with self.assertRaisesRegex(Rejected, "vault_epoch_rollback"):
            reopened.activate_epoch(1)
        self.assertNotEqual(reopened.issue(self.scope, "EMAIL", VALUE), token)

    def test_symlinks_rejected_and_ephemeral_key(self):
        link = self.scratch / "link"
        link.symlink_to(self.directory, target_is_directory=True)
        with self.assertRaises(OSError):
            EncryptedVault(link)
        for name in (KEY_FILE, DB_FILE, ".vault.lock", DB_FILE + "-wal", DB_FILE + "-shm"):
            with self.subTest(name=name):
                directory = self.scratch / name
                directory.mkdir(mode=0o700)
                (directory / name).symlink_to(self.directory / KEY_FILE)
                with self.assertRaises(OSError):
                    EncryptedVault(directory)
        memory = EncryptedVault(key=bytes(32))
        self.addCleanup(memory.close)
        token = memory.issue(self.scope, "EMAIL", VALUE)
        self.assertEqual(memory.resolve(self.scope, token), VALUE)

    def test_unsafe_ancestor_and_storage_modes_are_rejected(self):
        target = self.scratch / "target"
        target.mkdir(mode=0o700)
        link = self.scratch / "link-parent"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(OSError):
            EncryptedVault(link / "vault")
        self.assertFalse((target / "vault").exists())

        writable = self.scratch / "writable-parent"
        writable.mkdir(mode=0o700)
        writable.chmod(0o777)
        with self.assertRaises(PermissionError):
            EncryptedVault(writable / "vault")

        self.directory.chmod(0o755)
        with self.assertRaises(PermissionError):
            self.vault.stats()
        with self.assertRaises(PermissionError):
            self.open_vault()
        self.directory.chmod(0o700)

        for name in (KEY_FILE, ".vault.lock", DB_FILE, DB_FILE + "-wal", DB_FILE + "-shm"):
            path = self.directory / name
            created = not path.exists()
            if created:
                path.touch()
            path.chmod(0o644)
            with self.subTest(name=name), patch("veil_v2.private_files.sqlite3.connect") as connect:
                with self.assertRaises(PermissionError):
                    self.open_vault()
                connect.assert_not_called()
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
            if created:
                path.unlink()
            else:
                path.chmod(0o600)

    def test_pinned_vault_rejects_directory_replacement_before_sqlite_open(self):
        token = self.vault.issue(self.scope, "EMAIL", VALUE)
        original = self.scratch / "original"
        self.directory.rename(original)
        self.directory.mkdir(mode=0o700)
        self.assertEqual(os.fstat(self.vault.dir_fd).st_ino, original.stat().st_ino)
        with patch("veil_v2.private_files.sqlite3.connect") as connect:
            with self.assertRaises(PermissionError):
                self.vault.resolve(self.scope, token)
            connect.assert_not_called()
        self.assertEqual(list(self.directory.iterdir()), [])


class PinnedSQLiteTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(TemporaryDirectory(dir=ROOT)))

    def test_ledger_and_vault_share_a_pinned_directory_with_one_connection_each(self):
        scope = Scope("fixture-case", "fixture-recipient", "fixture-record")
        with (
            PrivateDir(self.scratch / "shared") as directory,
            patch("veil_v2.private_files.sqlite3.connect", wraps=sqlite3.connect) as connect,
            Ledger(directory.path / "ledger.sqlite3", private_dir=directory) as ledger,
            EncryptedVault(directory) as vault,
        ):
            self.assertIs(ledger.private_dir, directory)
            self.assertIs(vault.private_dir, directory)
            self.assertEqual(ledger.epoch(), 1)
            self.assertEqual(ledger.revoke(), 2)
            self.assertEqual(ledger.entries(), [])
            token = vault.issue(scope, "EMAIL", VALUE)
            self.assertEqual(vault.resolve(scope, token), VALUE)
            self.assertEqual(connect.call_count, 2)
            for database in (ledger.path, vault.path):
                for suffix in ("", "-wal", "-shm"):
                    info = database.with_name(database.name + suffix).lstat()
                    self.assertTrue(stat.S_ISREG(info.st_mode))
                    self.assertEqual(info.st_uid, os.getuid())
                    self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
            with self.assertRaises(BlockingIOError):
                Ledger(ledger.path)
        for read in (ledger.epoch, vault.stats):
            with self.assertRaises(ValueError):
                read()

    def test_ledger_rejects_unsafe_ancestors_and_storage_before_connect(self):
        target = self.scratch / "target"
        target.write_bytes(b"fixture")
        target.chmod(0o600)
        untrusted = self.scratch / "untrusted"
        untrusted.mkdir(mode=0o700)
        untrusted.chmod(0o777)
        with self.assertRaises(PermissionError):
            Ledger(untrusted / "private" / "ledger.sqlite3")
        untrusted.chmod(0o1777)
        with Ledger(untrusted / "private" / "ledger.sqlite3") as ledger:
            self.assertEqual(ledger.epoch(), 1)
        link = self.scratch / "link"
        link.symlink_to(untrusted, target_is_directory=True)
        with self.assertRaises(OSError):
            Ledger(link / "private" / "ledger.sqlite3")
        for index, suffix in enumerate(("", ".owner", "-wal", "-shm", "-journal")):
            with self.subTest(suffix=suffix):
                database = self.scratch / f"db-{index}"
                path = database.with_name(database.name + suffix)
                path.symlink_to(target)
                with patch("veil_v2.private_files.sqlite3.connect") as connect:
                    with self.assertRaises(OSError):
                        Ledger(database)
                    path.unlink()
                    path.touch(mode=0o644)
                    path.chmod(0o644)
                    with self.assertRaises(PermissionError):
                        Ledger(database)
                    connect.assert_not_called()
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
                path.unlink()
        self.assertEqual(target.read_bytes(), b"fixture")

    def test_both_connections_reject_inode_replacements_and_rollback(self):
        with (
            PrivateDir(self.scratch / "shared") as directory,
            Ledger(directory.path / "ledger.sqlite3", private_dir=directory) as ledger,
            EncryptedVault(directory) as vault,
        ):
            for storage, transaction, update, read, expected in (
                (ledger, ledger.transaction, "UPDATE policy SET epoch=7", ledger.epoch, 1),
                (vault, lambda: vault._connection(write=True), "INSERT INTO vault_policy VALUES (1, 7)",
                 vault.stats, {"active": 0, "expired": 0, "cases": 0}),
            ):
                with self.subTest(database=storage.path.name):
                    for suffix in ("", "-wal", "-shm"):
                        path = storage.path.with_name(storage.path.name + suffix)
                        original = path.with_name(path.name + ".original")
                        path.rename(original)
                        path.write_bytes(b"fixture")
                        path.chmod(0o600)
                        try:
                            with self.assertRaises(PermissionError):
                                read()
                            self.assertEqual(path.read_bytes(), b"fixture")
                        finally:
                            original.replace(path)

                    original = storage.path.with_suffix(".original")
                    try:
                        with self.assertRaises(PermissionError), transaction() as db:
                            db.execute(update)
                            storage.path.rename(original)
                            storage.path.touch(mode=0o600)
                    finally:
                        if original.exists():
                            original.replace(storage.path)
                    self.assertEqual(read(), expected)
            with vault._connection() as db:
                self.assertIsNone(db.execute("SELECT epoch FROM vault_policy").fetchone())

    def test_both_connections_reject_replaced_directory(self):
        directory = self.scratch / "shared"
        with (
            PrivateDir(directory) as pinned,
            Ledger(directory / "ledger.sqlite3", private_dir=pinned) as ledger,
            EncryptedVault(pinned) as vault,
        ):
            directory.rename(directory.with_name("original"))
            directory.mkdir(mode=0o700)
            for read in (ledger.epoch, vault.stats):
                with self.assertRaises(PermissionError):
                    read()
        self.assertEqual(list(directory.iterdir()), [])

    def test_storage_checks_precede_wal_cleanup_on_close(self):
        with Ledger(self.scratch / "db") as ledger:
            if not hasattr(sqlite3.Connection, "setconfig"):
                return
            sidecar = self.scratch / "db-wal"
            sidecar.rename(self.scratch / "db-wal.original")
            sidecar.write_bytes(b"fixture")
            sidecar.chmod(0o600)
        self.assertEqual(sidecar.read_bytes(), b"fixture")


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(TemporaryDirectory(dir=ROOT)))
        self.path = self.scratch / "audit.jsonl"

    def test_atomic_rotation_and_summary(self):
        log = AuditLog(self.path, max_lines=3)
        self.addCleanup(log.close)
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda n: log.log("EGRESS_ALLOW", latency_ms=n, entity_counts={"EMAIL": 1}), range(6)))
        self.assertEqual(len(self.path.read_bytes().splitlines()), 3)
        self.assertEqual(len(log.previous.read_bytes().splitlines()), 3)
        log.log("EGRESS_BLOCK", reason_code="detector_failed", status_code=503, latency_ms=20)
        summary = log.summarize(limit=2)
        self.assertEqual(summary["events"], {"EGRESS_ALLOW": 3, "EGRESS_BLOCK": 1})
        self.assertEqual(summary["entity_counts"], {"EMAIL": 3})
        self.assertEqual(summary["blocked"], 1)
        self.assertEqual(summary["p95_latency_ms"], 20)
        self.assertEqual(len(summary["recent"]), 2)
        self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in self.scratch.iterdir()))

    def test_reject_unknown_fields_plaintext_nested_keys_and_symlinks(self):
        log = AuditLog(self.path)
        self.addCleanup(log.close)
        for fields in ({"body": VALUE}, {"recipient": VALUE}, {"request_id": VALUE},
                       {"reason_code": "synthetic-name"}, {"reason_code": VALUE},
                       {"entity_counts": {VALUE: 1}}, {"entity_counts": {"EMAIL": True}},
                       {"status_code": "403"}, {"ts": VALUE}, {"payload_sha256": VALUE},
                       {"latency_ms": float("nan")}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                log.log("EGRESS_ALLOW", **fields)
        with self.assertRaises(ValueError):
            log.log("UNKNOWN")
        self.assertEqual(self.path.read_bytes(), b"")
        self.path.write_text(json.dumps({"event": "EGRESS_ALLOW", "recipient": VALUE}) + "\n")
        self.assertEqual(log.summarize()["recent"], [])
        link = self.scratch / "symlink.jsonl"
        link.symlink_to(self.path)
        with self.assertRaises(OSError):
            AuditLog(link)


    def test_pinned_audit_rejects_directory_replacement(self):
        directory = self.scratch / "audit"
        log = AuditLog(directory / "events", max_lines=1)
        self.addCleanup(log.close)
        log.log("EGRESS_ALLOW")
        original = self.scratch / "original"
        directory.rename(original)
        directory.mkdir(mode=0o700)
        self.assertEqual(os.fstat(log.dir_fd).st_ino, original.stat().st_ino)
        with self.assertRaises(PermissionError):
            log.log("EGRESS_ALLOW")
        with self.assertRaises(PermissionError):
            log.summarize()
        self.assertEqual(list(directory.iterdir()), [])
        self.assertEqual(len((original / "events").read_bytes().splitlines()), 1)

    def test_audit_rejects_insecure_file_and_rotates_relative_to_pinned_fd(self):
        log = AuditLog(self.path, max_lines=1)
        self.addCleanup(log.close)
        log.log("EGRESS_ALLOW")
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            log.log("EGRESS_ALLOW")
        self.path.chmod(0o600)
        with patch("veil_v2.private_files.os.replace", wraps=os.replace) as replace:
            log.log("EGRESS_ALLOW")
        self.assertEqual(replace.call_count, 2)
        for call in replace.call_args_list:
            self.assertEqual(call.kwargs, {"src_dir_fd": log.dir_fd, "dst_dir_fd": log.dir_fd})
