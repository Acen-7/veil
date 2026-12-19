"""Gate 3 checks for the isolated V1 adapters and publication gate."""

from hashlib import sha256
import json
from pathlib import Path
from subprocess import CompletedProcess, run
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from local_redact import WordDocument, XlsxDocument, write_simple_docx
from test_gate2_e2e import EMAIL, PHONE, ROOT
from veil_v2 import AuditLog, WorkerAdapter, WorkerSecurityError, WorkerVerificationError
from veil_v2.workers import SEATBELT, worker_profile


def spreadsheet(path, text):
    namespace = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    office = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    with ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("xl/workbook.xml", f'<workbook xmlns="{namespace}" xmlns:r="{office}">'
                         '<sheets><sheet name="Fixture" sheetId="1" r:id="rId1"/></sheets></workbook>')
        archive.writestr("xl/_rels/workbook.xml.rels", '<Relationships>'
                         f'<Relationship Id="rId1" Type="{office}/worksheet" Target="worksheets/sheet1.xml"/>'
                         '</Relationships>')
        archive.writestr("xl/worksheets/sheet1.xml", f'<worksheet xmlns="{namespace}"><sheetData>'
                         '<row r="1"><c r="A1" t="inlineStr"><is><t>Contact</t></is></c></row>'
                         f'<row r="2"><c r="A2" t="inlineStr"><is><t>{text}</t></is></c></row>'
                         '</sheetData></worksheet>')


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT)))
        self.out = self.root / "output"
        self.out.mkdir()
        self.log = AuditLog(self.root / "audit.jsonl")
        self.addCleanup(self.log.close)
        self.worker = WorkerAdapter(self.root / "vault", audit=self.log)

    def test_document_and_table_roundtrips(self):
        for suffix in (".md", ".txt", ".csv", ".xlsx", ".docx", ".ofd"):
            with self.subTest(suffix=suffix):
                src = self.root / ("source" + suffix)
                text = f"电话：{PHONE}"
                case = "fixture-" + suffix[1:]
                if suffix == ".docx":
                    write_simple_docx(src, text)
                    read = lambda path: " ".join(p.text() for p in WordDocument(path).paragraphs)
                elif suffix == ".xlsx":
                    spreadsheet(src, text)
                    read = lambda path: " ".join(XlsxDocument(path).iter_texts())
                else:
                    if suffix == ".ofd":
                        with ZipFile(src, "w") as archive:
                            archive.writestr("Pages/Page_0/Content.xml",
                                             f"<Page><TextObject><TextCode>{text}</TextCode></TextObject></Page>")
                    else:
                        src.write_text(f"Contact\n{text}\n" if suffix == ".csv" else text, encoding="utf-8")
                    read = lambda path: path.read_text(encoding="utf-8")
                before = (src.stat().st_mtime_ns, sha256(src.read_bytes()).digest())
                if suffix in {".csv", ".xlsx"}:
                    preview = self.worker.table(src, self.out, case=case)
                    self.assertNotIn(PHONE, preview.read_text())
                    self.assertEqual(json.loads(preview.read_text())["sheets"][0]["total_rows"], 1)
                redacted = self.worker.redact(src, self.out, case=case)
                self.assertNotIn(PHONE, read(redacted))
                restored = self.worker.restore(redacted, self.root / "restored", case=case)
                self.assertIn(text, read(restored))
                self.assertEqual(before, (src.stat().st_mtime_ns, sha256(src.read_bytes()).digest()))

    def test_source_cannot_overlap_writable_paths(self):
        for directory, out in ((self.worker.state, self.out), (self.out, self.out)):
            source = directory / "fixture.txt"
            source.write_text("original")
            alias = self.root / "output-alias"
            alias.symlink_to(out, target_is_directory=True)
            with patch("veil_v2.workers.subprocess.run") as spawn:
                for destination in (out, alias, source / "child"):
                    with self.subTest(directory=directory.name, destination=destination.name):
                        with self.assertRaisesRegex(WorkerSecurityError, "source overlaps"):
                            self.worker.redact(source, destination, case="fixture")
                spawn.assert_not_called()
            alias.unlink()
            self.assertEqual(source.read_text(), "original")

    def test_profile_denies_source_after_write_allowances(self):
        source = self.worker.state / "fixture.txt"
        policy = worker_profile(source, self.out, self.worker.state, regex_only=True)
        self.assertGreater(policy.index(f'(deny file-write* (literal {json.dumps(str(source))}))'),
                           policy.rindex("(allow file-write*"))

    def test_independent_gate_blocks_residual_identifier(self):
        source = self.root / "fixture.md"
        source.write_text("fixture")

        def simulated_leak(args, source, stage, regex_only):
            (stage / "output.md").write_text(EMAIL)
            return CompletedProcess([], 0, b"")

        with patch.object(self.worker, "_execute", side_effect=simulated_leak):
            with self.assertRaises(WorkerVerificationError):
                self.worker.redact(source, self.out, case="fixture")
        self.assertFalse(list(self.out.iterdir()))
        record = self.log.summarize()["recent"][-1]
        self.assertEqual((record["event"], record["reason_code"], record["entity_counts"]),
                         ("WORKER_BLOCKED", "residual_identifier", {"EMAIL": 1}))
        self.assertNotIn(EMAIL, self.log.path.read_text())

    def test_source_drift_is_detected_even_if_child_succeeds(self):
        source = self.root / "fixture.txt"
        source.write_text("original")

        def simulated_mutation(args, source, stage, regex_only):
            source.write_text("mutation")
            return CompletedProcess([], 0, b"")

        with patch.object(self.worker, "_execute", side_effect=simulated_mutation):
            with self.assertRaisesRegex(WorkerSecurityError, "source changed"):
                self.worker.redact(source, self.out, case="fixture")
        self.assertFalse(list(self.out.iterdir()))
        self.assertEqual(self.log.summarize()["recent"][-1]["reason_code"], "source_changed")

    def test_seatbelt_denies_socket_write_and_gateway_secret_read(self):
        source = self.root / "fixture.txt"
        source.write_text("fixture")
        protected = self.worker.vault_dir / "control.token"
        protected.write_text("synthetic-control-fixture")
        code = """
import errno, pathlib, socket, sys
def denied(operation):
    try:
        operation()
    except PermissionError as exc:
        assert exc.errno in {errno.EPERM, errno.EACCES}
    else:
        raise AssertionError("operation allowed")
with socket.socket() as client:
    denied(lambda: client.connect(("127.0.0.1", int(sys.argv[3]))))
denied(lambda: pathlib.Path(sys.argv[1]).write_text("changed"))
denied(lambda: pathlib.Path(sys.argv[2]).read_text())
"""
        import socket
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            profile = worker_profile(source, self.out, self.worker.state, regex_only=True)
            result = run([SEATBELT, "-p", profile, sys.executable, "-I", "-S", "-B", "-c", code,
                          str(source), str(protected), str(listener.getsockname()[1])],
                         stdin=None, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr.decode().replace(str(self.root), "<fixture>"))
