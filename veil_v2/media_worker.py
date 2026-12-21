"""Isolated macOS PDF and image OCR worker behind Seatbelt + zero-residual gate.

This worker runs a compiled Apple PDFKit + Vision OCR helper strictly inside a
zero-network, zero-write, no-fork macOS Seatbelt sandbox, extracts text layers,
PDF annotations, document/image metadata, and OCR text, redacts every layer via
Veil's Engine + scoped Vault, and independently verifies zero residual direct
identifiers before publishing a redacted Markdown mirror.
"""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from .engine import DIRECT_IDS, rules
from .private_files import private_directory
from .workers import SEATBELT, WorkerSecurityError, WorkerVerificationError, _fingerprint, inside_seatbelt


MEDIA_FORMATS = frozenset({".pdf", ".png", ".jpg", ".jpeg", ".webp", ".tif", ".tiff", ".heic"})
MAX_MEDIA_BYTES = 64 * 1024 * 1024
MAX_JSON_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_PAGES = 64
PLACEHOLDER = re.compile(r"(?:\[\[[A-Z][A-Z_]*_[0-9]{3,}\]\]|<<[A-Z][A-Z_]*_[0-9]{2,}>>)")
SWIFT_SOURCE = Path(__file__).resolve().with_name("media_ocr.swift")
SWIFTC = "/usr/bin/swiftc"

# Non-sensitive structural metadata keys that only describe dimensions/color.
SAFE_STRUCTURAL_KEYS = frozenset({
    "PixelWidth", "PixelHeight", "DPIWidth", "DPIHeight", "Depth", "ColorModel",
    "Orientation", "HasAlpha", "ProfileName", "{PNG}.InterlaceType",
})


class MediaWorkerError(WorkerSecurityError):
    """A media extraction, isolation, or verification step failed."""


def _media_profile(vault_dir, binary_path):
    resolved_vault = Path(vault_dir).resolve()
    parent_path = resolved_vault.parent
    vault = json.dumps(str(resolved_vault), ensure_ascii=False)
    auth_vault = json.dumps(str(parent_path / "authority-vault"), ensure_ascii=False)
    worker_vault = json.dumps(str(parent_path / "worker-vault"), ensure_ascii=False)
    binary = json.dumps(str(Path(binary_path).resolve()), ensure_ascii=False)
    return (
        "(version 1)\n"
        "(allow default)\n"
        "(deny network*)\n"
        "(deny file-write*)\n"
        "(deny process-fork)\n"
        f"(deny file-read-data (subpath {vault}))\n"
        f"(deny file-read-metadata (subpath {vault}))\n"
        f"(deny file-read-data (subpath {auth_vault}))\n"
        f"(deny file-read-data (subpath {worker_vault}))\n"
        f"(allow file-read-data (literal {binary}))\n"
        f"(allow file-read-metadata (literal {binary}))\n"
    )


def _source_hash():
    return sha256(SWIFT_SOURCE.read_bytes()).hexdigest()[:16]


def ensure_binary(cache_root=None):
    """Locate a prebuilt veil-media-ocr binary or compile it into a private cache."""
    override = os.environ.get("VEIL_MEDIA_OCR_BIN", "").strip()
    if override:
        candidate = Path(override).expanduser()
        if candidate.is_file() and not candidate.is_symlink() and os.access(candidate, os.X_OK):
            return candidate
        raise MediaWorkerError("configured media worker binary unavailable")

    repo_bin = Path(__file__).resolve().parent / "bin" / "veil-media-ocr"
    if repo_bin.is_file() and not repo_bin.is_symlink() and os.access(repo_bin, os.X_OK):
        return repo_bin

    if sys.platform != "darwin" or not os.access(SWIFTC, os.X_OK) or not SWIFT_SOURCE.is_file():
        raise MediaWorkerError("macOS Swift media worker unavailable")

    shared_root = os.environ.get("VEIL_MEDIA_OCR_CACHE_DIR", "").strip()
    if shared_root:
        bin_dir = private_directory(Path(shared_root).expanduser())
    else:
        bin_dir = private_directory(Path.home() / ".cache/veil/media-ocr")
    target = bin_dir / f"veil-media-ocr-{_source_hash()}"
    if target.is_file() and not target.is_symlink() and os.access(target, os.X_OK):
        return target

    tmp = bin_dir / f".veil-media-ocr.{os.getpid()}.tmp"
    cache_dir = bin_dir / f".swift-cache.{os.getpid()}"
    cache_dir.mkdir(mode=0o700, exist_ok=True)
    try:
        completed = subprocess.run(
            [
                SWIFTC,
                "-swift-version", "6",
                "-O",
                "-module-cache-path", str(cache_dir),
                str(SWIFT_SOURCE),
                "-o", str(tmp),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
            check=False,
        )
        if completed.returncode != 0 or not tmp.is_file():
            raise MediaWorkerError("failed to compile media OCR helper")
        tmp.chmod(0o700)
        os.replace(tmp, target)
        return target
    finally:
        shutil.rmtree(cache_dir, ignore_errors=True)
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def _render_markdown(extracted):
    fmt = str(extracted.get("format", "media")).upper()
    page_count = int(extracted.get("page_count", 0))
    metadata = extracted.get("metadata") or {}
    pages = extracted.get("pages") or []

    lines = [f"# Veil Redacted Media Extract ({fmt}, {page_count} page(s))", ""]
    meta_items = [
        (k, str(v).strip())
        for k, v in sorted(metadata.items())
        if k not in SAFE_STRUCTURAL_KEYS and str(v).strip()
    ]
    if meta_items:
        lines.append("## Metadata")
        for key, value in meta_items:
            lines.append(f"- {key}: {value}")
        lines.append("")

    for page in pages:
        number = page.get("page", 1)
        text = str(page.get("text") or "").strip()
        annotations = str(page.get("annotations") or "").strip()
        ocr = str(page.get("ocr") or "").strip()
        lines.append(f"## Page {number}")
        if text:
            lines.append(text)
        if annotations:
            lines.append("")
            lines.append("### Annotations")
            lines.append(annotations)
        if ocr and ocr != text:
            if text or annotations:
                lines.append("")
                lines.append("### OCR")
            lines.append(ocr)
        if not text and not annotations and not ocr:
            lines.append("(no extractable text)")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def verify_zero_residual(text, *, engine=None):
    """Independently verify that no direct identifiers survive in the redacted mirror."""
    protected = [m.span() for m in PLACEHOLDER.finditer(text)]
    spans = list(rules(text))
    if engine is not None:
        spans.extend(engine.detect(text))
    for span in spans:
        if span.label not in DIRECT_IDS:
            continue
        if any(span.start < pe and ps < span.end for ps, pe in protected):
            continue
        raise WorkerVerificationError(f"residual_media_identifier:{span.label}")


class MediaWorker:
    """Isolated Seatbelt PDF/image OCR extractor and verified Markdown redactor."""

    def __init__(self, vault_dir, *, timeout=120, max_pages=DEFAULT_MAX_PAGES):
        self.vault_dir = private_directory(vault_dir)
        self.timeout = timeout
        self.max_pages = max_pages

    def extract(self, source):
        original = Path(source).expanduser().absolute()
        suffix = original.suffix.lower()
        if suffix not in MEDIA_FORMATS:
            raise MediaWorkerError("unsupported_media_format")
        if sys.platform != "darwin" or not os.access(SEATBELT, os.X_OK) or inside_seatbelt():
            raise MediaWorkerError("media_isolation_unavailable")
        resolved = original.resolve(strict=True)
        if resolved.stat().st_size <= 0 or resolved.stat().st_size > MAX_MEDIA_BYTES:
            raise MediaWorkerError("media_size_invalid")
        if resolved.is_relative_to(self.vault_dir.resolve(strict=True)):
            raise MediaWorkerError("media_source_in_vault")

        binary = ensure_binary(self.vault_dir)
        before = _fingerprint(original)
        try:
            completed = subprocess.run(
                [SEATBELT, "-p", _media_profile(self.vault_dir, binary), str(binary), str(resolved),
                 "--max-pages", str(self.max_pages)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.timeout,
                check=False,
            )
        finally:
            try:
                unchanged = _fingerprint(original) == before
            except (OSError, WorkerSecurityError):
                unchanged = False
            if not unchanged:
                raise MediaWorkerError("worker_source_changed") from None

        if completed.returncode != 0:
            raise MediaWorkerError("media_extraction_failed")
        if not completed.stdout or len(completed.stdout) > MAX_JSON_BYTES:
            raise MediaWorkerError("media_output_invalid")
        try:
            data = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise MediaWorkerError("media_output_malformed") from exc
        if not isinstance(data, dict) or not isinstance(data.get("pages"), list) or not data["pages"]:
            raise MediaWorkerError("media_output_malformed")
        return data

    def redact_to_markdown(self, source, protect_fn, *, engine=None):
        """Extract all layers inside Seatbelt, redact via protect_fn, and verify zero residuals."""
        extracted = self.extract(source)
        raw_markdown = _render_markdown(extracted)
        redacted = protect_fn(raw_markdown)
        verify_zero_residual(redacted, engine=engine)
        return redacted
