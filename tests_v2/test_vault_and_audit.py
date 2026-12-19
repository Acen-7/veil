"""Storage integration and fail-closed behavior for Gate 3."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from veil_v2 import AuditLog, EncryptedVault, VaultIntegrityError
from veil_v2.authority import Rejected, Scope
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
            with self.subTest(name=name), patch("veil_v2.vault.sqlite3.connect") as connect:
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
        with patch("veil_v2.vault.sqlite3.connect") as connect:
            with self.assertRaises(PermissionError):
                self.vault.resolve(self.scope, token)
            connect.assert_not_called()
        self.assertEqual(list(self.directory.iterdir()), [])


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
