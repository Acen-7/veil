"""Synthetic acceptance tests for the protected-workspace boundary."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import unittest
import sys

from veil_v2.workspace import ProtectedWorkspace, WorkspaceBlocked, WorkspaceError
from veil_v2.workers import SEATBELT


class FakeWorker:
    """Deterministic stand-in so policy tests do not need the macOS worker."""

    def __init__(self):
        self.maps = {}

    def redact(self, source, output_dir, *, case):
        output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        value = source.read_text(encoding="utf-8")
        token = "[[PHONE_001]]"
        self.maps[(case, token)] = "13000000000"
        result = output_dir / ("veil-redact-fixture" + source.suffix)
        result.write_text(value.replace("13000000000", token), encoding="utf-8")
        result.chmod(0o600)
        return result

    def restore(self, source, output_dir, *, case):
        value = source.read_text(encoding="utf-8")
        result = output_dir / ("veil-restore-fixture" + source.suffix)
        result.write_text(value.replace("[[PHONE_001]]", self.maps[(case, "[[PHONE_001]]")]), encoding="utf-8")
        result.chmod(0o600)
        return result


class ProtectedWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(TemporaryDirectory()))
        self.raw = self.scratch / "raw"
        self.raw.mkdir(mode=0o700)
        self.source = self.raw / "synthetic-note.txt"
        self.source.write_text("联系人电话：13000000000\n", encoding="utf-8")
        self.worker = FakeWorker()
        self.workspace = ProtectedWorkspace(self.scratch / "state", worker=self.worker, roots=(self.raw,))
        self.addCleanup(self.workspace.close)

    def test_materialize_never_copies_plaintext_and_export_is_new_file(self):
        before = sha256(self.source.read_bytes()).hexdigest()
        task = self.workspace.create("codex-cli")
        mirror = self.workspace.materialize(task.task_id, self.source)
        mirror_path = self.workspace.state_dir / "workspaces" / task.task_id / mirror.relative_path
        self.assertNotIn("13000000000", mirror_path.read_text(encoding="utf-8"))
        self.assertEqual(before, sha256(self.source.read_bytes()).hexdigest())
        target = self.scratch / "exports" / "restored.txt"
        output = self.workspace.export(task.task_id, mirror.relative_path, target)
        self.assertEqual(output, target)
        self.assertIn("13000000000", target.read_text(encoding="utf-8"))
        self.assertEqual(before, sha256(self.source.read_bytes()).hexdigest())
        with self.assertRaisesRegex(WorkspaceBlocked, "export_exists"):
            self.workspace.export(task.task_id, mirror.relative_path, target)

    def test_unregistered_and_raw_access_fail_closed(self):
        task = self.workspace.create("t3-codex")
        other = self.scratch / "outside.txt"
        other.write_text("13000000000", encoding="utf-8")
        with self.assertRaisesRegex(WorkspaceBlocked, "root_not_registered"):
            self.workspace.materialize(task.task_id, other)
        with self.assertRaisesRegex(WorkspaceBlocked, "raw_access_denied"):
            self.workspace.deny_raw_access(task.task_id, self.source)

    def test_tool_output_is_checked_and_display_restore_is_scoped(self):
        task = self.workspace.create("codex-cli")
        protected = self.workspace.protect_text(task.task_id, "工具输出包含 13000000000")
        self.assertNotIn("13000000000", protected)
        self.assertIn("[[PHONE_001]]", protected)
        self.assertEqual(self.workspace.restore_display_text(task.task_id, protected), "工具输出包含 13000000000")
        other = self.workspace.create("codex-cli")
        with self.assertRaisesRegex(Exception, "unknown_placeholder"):
            self.workspace.restore_display_text(other.task_id, protected)

    def test_upload_bytes_are_redacted_without_retaining_raw_upload(self):
        task = self.workspace.create("chrome-upload")
        mirror = self.workspace.materialize_bytes(task.task_id, "drop.txt", b"13000000000")
        mirror_path = self.workspace.state_dir / "workspaces" / task.task_id / mirror.relative_path
        self.assertNotIn("13000000000", mirror_path.read_text(encoding="utf-8"))
        self.assertFalse(list(self.workspace.state_dir.glob(".veil-upload-*")))
        with self.assertRaisesRegex(WorkspaceBlocked, "media_redaction_failed"):
            self.workspace.materialize_bytes(task.task_id, "drop.pdf", b"synthetic")
        with self.assertRaisesRegex(WorkspaceBlocked, "format_not_supported"):
            self.workspace.materialize_bytes(task.task_id, "clip.mp4", b"synthetic")

    def test_malformed_media_and_unsupported_binary_formats_fail_closed(self):
        task = self.workspace.create("chrome-upload")
        for suffix in (".pdf", ".png", ".jpg"):
            source = self.raw / ("corrupt" + suffix)
            source.write_bytes(b"synthetic-corrupt-media")
            with self.subTest(suffix=suffix), self.assertRaisesRegex(WorkspaceBlocked, "media_redaction_failed"):
                self.workspace.materialize(task.task_id, source)
        for suffix in (".mp4", ".mov", ".zip", ".bin"):
            source = self.raw / ("unsupported" + suffix)
            source.write_bytes(b"synthetic-binary")
            with self.subTest(suffix=suffix), self.assertRaisesRegex(WorkspaceBlocked, "format_not_supported"):
                self.workspace.materialize(task.task_id, source)

    def test_root_registration_persists_for_next_manager(self):
        extra = self.scratch / "extra"
        extra.mkdir(mode=0o700)
        self.workspace.register_root(extra)
        self.workspace.close()
        second = ProtectedWorkspace(self.scratch / "state", worker=FakeWorker())
        self.addCleanup(second.close)
        extra_source = extra / "new.txt"
        extra_source.write_text("13000000000", encoding="utf-8")
        task = second.create("codex-cli")
        mirror = second.materialize(task.task_id, extra_source)
        self.assertTrue(mirror.relative_path.startswith("inbox/"))

    def test_task_metadata_symlink_is_rejected(self):
        task = self.workspace.create("codex-cli")
        metadata = self.workspace.state_dir / "workspaces" / task.task_id / "task.json"
        saved = metadata.with_name("task.saved")
        metadata.rename(saved)
        metadata.symlink_to(saved)
        with self.assertRaisesRegex(WorkspaceError, "unknown_task"):
            self.workspace.status(task.task_id)

    @unittest.skipUnless(sys.platform == "darwin", "requires the macOS worker sandbox")
    def test_real_worker_round_trip_uses_workspace_staging(self):
        real = ProtectedWorkspace(self.scratch / "real-state", roots=(self.raw,))
        self.addCleanup(real.close)
        task = real.create("codex-cli")
        mirror = real.materialize(task.task_id, self.source)
        target = self.scratch / "real-export" / "note.txt"
        real.export(task.task_id, mirror.relative_path, target)
        self.assertIn("13000000000", target.read_text(encoding="utf-8"))

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS Seatbelt")
    def test_task_profile_denies_registered_raw_root(self):
        real = ProtectedWorkspace(self.scratch / "profile-state", roots=(self.raw,))
        self.addCleanup(real.close)
        task = real.create("codex-cli")
        safe = real.state_dir / "workspaces" / task.task_id / "inbox" / "safe.txt"
        safe.write_text("redacted", encoding="utf-8")
        vault_file = real.state_dir / "authority-vault" / "vault.key"
        profile = real.sandbox_profile(task.task_id, 8787)
        code = """
import pathlib, sys
try:
    pathlib.Path(sys.argv[1]).read_text()
except PermissionError:
    pass
else:
    raise AssertionError('raw root readable')
try:
    pathlib.Path(sys.argv[3]).read_bytes()
except PermissionError:
    pass
else:
    raise AssertionError('vault readable')
assert pathlib.Path(sys.argv[2]).read_text() == 'redacted'
"""
        result = subprocess.run([SEATBELT, "-p", profile, sys.executable, "-I", "-S", "-B", "-c", code,
                                 str(self.source), str(safe), str(vault_file)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
