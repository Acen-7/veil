"""Real macOS Seatbelt PDFKit + Vision OCR media worker acceptance tests."""

from hashlib import sha256
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from veil_v2.hooks import HookGuard
from veil_v2.media_worker import MediaWorker, MediaWorkerError, verify_zero_residual
from veil_v2.workers import WorkerVerificationError
from veil_v2.workspace import ProtectedWorkspace, WorkspaceBlocked


FIXTURE_GEN_SWIFT = r"""
import AppKit
import CoreGraphics
import Foundation
import PDFKit

func renderTextImage(_ text: String, width: Int = 1100, height: Int = 260) -> CGImage {
    let cs = CGColorSpaceCreateDeviceRGB()
    let ctx = CGContext(
        data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
        space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    )!
    ctx.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)
    ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
    let graphics = NSGraphicsContext(cgContext: ctx, flipped: false)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = graphics
    let attrs: [NSAttributedString.Key: Any] = [
        .font: NSFont.systemFont(ofSize: 34),
        .foregroundColor: NSColor.black,
    ]
    (text as NSString).draw(at: NSPoint(x: 40, y: 95), withAttributes: attrs)
    NSGraphicsContext.restoreGraphicsState()
    return ctx.makeImage()!
}

let args = CommandLine.arguments
guard args.count == 5 else { exit(2) }
let outPng = URL(fileURLWithPath: args[1])
let outJpg = URL(fileURLWithPath: args[2])
let outScannedPdf = URL(fileURLWithPath: args[3])
let outTextPdf = URL(fileURLWithPath: args[4])

// 1. PNG image with synthetic Chinese contact + phone + email.
let pngImg = renderTextImage("联系人：张三 13800138000 demo@example.com")
let pngRep = NSBitmapImageRep(cgImage: pngImg)
try pngRep.representation(using: .png, properties: [:])!.write(to: outPng)

// 2. JPEG image with synthetic phone.
let jpgImg = renderTextImage("Phone 13900139000")
let jpgRep = NSBitmapImageRep(cgImage: jpgImg)
try jpgRep.representation(using: .jpeg, properties: [.compressionFactor: 0.95])!.write(to: outJpg)

// 3. Image-only scanned PDF (no embedded text layer) + sensitive PDF metadata.
let scanDoc = PDFDocument()
let nsScanImg = NSImage(cgImage: pngImg, size: NSSize(width: 550, height: 130))
let scanPage = PDFPage(image: nsScanImg)!
scanDoc.insert(scanPage, at: 0)
scanDoc.documentAttributes = [
    PDFDocumentAttribute.titleAttribute: "Case Notice 13700137000",
    PDFDocumentAttribute.authorAttribute: "alice@example.com",
]
guard scanDoc.write(to: outScannedPdf) else { exit(3) }

// 4. Text-layer PDF generated via CoreGraphics CGPDFContext.
var box = CGRect(x: 0, y: 0, width: 612, height: 300)
let pdfData = NSMutableData()
let consumer = CGDataConsumer(data: pdfData as CFMutableData)!
let meta: [CFString: Any] = [
    kCGPDFContextTitle: "Synthetic Brief",
    kCGPDFContextAuthor: "bob@example.com",
]
let pdfCtx = CGContext(consumer: consumer, mediaBox: &box, meta as CFDictionary)!
pdfCtx.beginPDFPage(nil)
let pdfGraphics = NSGraphicsContext(cgContext: pdfCtx, flipped: false)
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = pdfGraphics
let attrs: [NSAttributedString.Key: Any] = [
    .font: NSFont.systemFont(ofSize: 22),
    .foregroundColor: NSColor.black,
]
("Brief for 13600136000 / bob@example.com" as NSString).draw(at: NSPoint(x: 40, y: 180), withAttributes: attrs)
NSGraphicsContext.restoreGraphicsState()
pdfCtx.endPDFPage()
pdfCtx.closePDF()
try (pdfData as Data).write(to: outTextPdf)
"""


@unittest.skipUnless(sys.platform == "darwin", "requires macOS PDFKit + Vision + Seatbelt")
class MediaWorkerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = TemporaryDirectory()
        cls.fixture_dir = Path(cls._tmp.name)
        gen_src = cls.fixture_dir / "gen_fixtures.swift"
        gen_bin = cls.fixture_dir / "gen_fixtures"
        gen_src.write_text(FIXTURE_GEN_SWIFT, encoding="utf-8")
        subprocess.run(["/usr/bin/swiftc", str(gen_src), "-o", str(gen_bin)], check=True, timeout=60)
        cls.png = cls.fixture_dir / "contact.png"
        cls.jpg = cls.fixture_dir / "phone.jpg"
        cls.scanned_pdf = cls.fixture_dir / "scanned.pdf"
        cls.text_pdf = cls.fixture_dir / "brief.pdf"
        subprocess.run(
            [str(gen_bin), str(cls.png), str(cls.jpg), str(cls.scanned_pdf), str(cls.text_pdf)],
            check=True,
            timeout=30,
        )

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def setUp(self):
        self.scratch = Path(self.enterContext(TemporaryDirectory()))
        self.raw = self.scratch / "raw"
        self.raw.mkdir(mode=0o700)
        self.workspace = ProtectedWorkspace(self.scratch / "state", roots=(self.raw,))
        self.addCleanup(self.workspace.close)

    def _copy_fixture(self, src, name):
        dst = self.raw / name
        dst.write_bytes(src.read_bytes())
        return dst

    def test_png_jpeg_scanned_pdf_and_text_pdf_materialize_redact_and_restore(self):
        task = self.workspace.create("codex-cli")
        cases = [
            ("contact.png", self.png, ("13800138000", "demo@example.com")),
            ("phone.jpg", self.jpg, ("13900139000",)),
            ("scanned.pdf", self.scanned_pdf, ("13800138000", "13700137000", "alice@example.com")),
            ("brief.pdf", self.text_pdf, ("13600136000", "bob@example.com")),
        ]
        for filename, fixture, secrets in cases:
            with self.subTest(filename=filename):
                source = self._copy_fixture(fixture, filename)
                before_sha = sha256(source.read_bytes()).hexdigest()
                mirror = self.workspace.materialize(task.task_id, source)
                self.assertEqual(mirror.suffix, ".md")
                self.assertEqual(before_sha, sha256(source.read_bytes()).hexdigest())
                mirror_text = self.workspace.read_mirror(task.task_id, mirror.relative_path).decode("utf-8")
                for secret in secrets:
                    self.assertNotIn(secret, mirror_text, f"{secret} leaked in redacted mirror for {filename}")
                self.assertIn("[[PHONE_", mirror_text)

                exported = self.scratch / f"restored-{filename}.md"
                out = self.workspace.export(task.task_id, mirror.relative_path, exported)
                restored_text = out.read_text(encoding="utf-8")
                for secret in secrets:
                    self.assertIn(secret, restored_text, f"{secret} missing in restored export for {filename}")

    def test_malformed_media_and_residual_gate_fail_closed(self):
        worker = MediaWorker(self.scratch / "media-vault")
        corrupt = self.raw / "broken.pdf"
        corrupt.write_bytes(b"%PDF-1.4\nnot-a-valid-pdf")
        with self.assertRaises(MediaWorkerError):
            worker.extract(corrupt)

        # Independent verification gate must reject any surviving direct identifier.
        with self.assertRaises(WorkerVerificationError):
            verify_zero_residual("Unredacted phone 13800138000 survived!")
        # Properly tokenized output passes.
        verify_zero_residual("Phone [[PHONE_001]] and [[EMAIL_001]] are safe.")

    def test_hook_redirects_valid_pdf_and_denies_corrupt_pdf(self):
        normal_dir = self.scratch / "desktop"
        normal_dir.mkdir(mode=0o700)
        desktop_pdf = normal_dir / "brief.pdf"
        desktop_pdf.write_bytes(self.text_pdf.read_bytes())
        broken_pdf = normal_dir / "broken.pdf"
        broken_pdf.write_bytes(b"%PDF-1.4\ntruncated")

        clips = []
        guard = HookGuard(
            self.scratch / "hook-state",
            clipboard=lambda text: (clips.append(text), True)[1],
            roots=(self.raw,),
        )
        self.addCleanup(guard.close)

        # Valid sensitive PDF outside strict roots is auto-redirected to a redacted .md mirror.
        rewritten = guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-pdf",
            "tool_name": "Read",
            "tool_input": {"file_path": str(desktop_pdf)},
            "cwd": str(normal_dir),
        })
        out = rewritten["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "allow")
        mirror_path = Path(out["updatedInput"]["file_path"])
        self.assertEqual(mirror_path.suffix, ".md")
        mirror_text = mirror_path.read_text(encoding="utf-8")
        self.assertNotIn("13600136000", mirror_text)
        self.assertNotIn("bob@example.com", mirror_text)

        # Malformed PDF fails closed.
        denied = guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-pdf",
            "tool_name": "Read",
            "tool_input": {"file_path": str(broken_pdf)},
            "cwd": str(normal_dir),
        })
        self.assertEqual(denied["hookSpecificOutput"]["permissionDecision"], "deny")


if __name__ == "__main__":
    unittest.main()
