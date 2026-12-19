"""Run legacy document transformations behind a local worker boundary."""

from collections import Counter
import ctypes
from hashlib import file_digest
import csv
import io
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import sysconfig
import tempfile
from time import monotonic
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile

from .engine import rules
from .private_files import private_directory, sync_directory

DIRECT = {"ID_CARD", "PHONE", "EMAIL", "PAYMENT_CARD", "SECRET"}
FORMATS = {".md", ".txt", ".csv", ".xlsx", ".docx", ".ofd"}
TABLES = {".csv", ".xlsx"}
PACKAGE_LIMIT = 128 * 1024 * 1024
SEATBELT = "/usr/bin/sandbox-exec"
LEGACY = Path(__file__).resolve().parent.parent / "local_redact.py"


class WorkerSecurityError(RuntimeError):
    """The worker's security boundary could not be established or maintained."""


class WorkerVerificationError(WorkerSecurityError):
    """A redacted artifact failed independent verification."""


def _fingerprint(path):
    def identity(info):
        return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise WorkerSecurityError("regular worker source required")
        digest = file_digest(handle, "sha256").digest()
        if identity(before) != identity(path.lstat()) or identity(before) != identity(os.fstat(fd)):
            raise WorkerSecurityError("worker source changed")
        return (*identity(before), digest)


def worker_profile(source, staging, state, *, regex_only):
    # Use canonical paths because Seatbelt resolves aliases such as the
    # system temporary directory before comparing them with filters.
    def filters(kind, paths):
        return " ".join(f"({kind} {json.dumps(str(Path(path).resolve()), ensure_ascii=False)})" for path in paths)

    stdlib = sysconfig.get_path("stdlib")
    fixed = filters("literal", (source, LEGACY, sys.executable, "/", "/dev/null", "/dev/urandom"))
    runtime = filters("subpath", (stdlib, sys.base_prefix, "/System/Library", "/usr/lib", "/usr/share/locale"))
    writable = filters("subpath", (staging, state))
    source_write_denial = filters("literal", (source,))
    vault = filters("subpath", (state.parent,))
    local_model = "" if regex_only else '(allow network-outbound (remote ip "127.0.0.1:11434"))'
    return f"""
(version 1)
(allow default)
(deny network*)
{local_model}
(deny file-read-data)
(allow file-read-data {fixed} {runtime})
(deny file-read-data {vault})
(allow file-read-data {writable})
(deny file-write*)
(allow file-write* {writable})
(deny file-write* {source_write_denial})
(deny process-fork)
(deny process-info*)
(deny mach-lookup)
"""


def inside_seatbelt():
    check = ctypes.CDLL(None).sandbox_check
    check.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int)
    check.restype = ctypes.c_int
    return check(os.getpid(), None, 0) != 0


def _content(path):
    suffix = path.suffix
    if suffix == ".json":
        def strings(item):
            if isinstance(item, str):
                yield item
            elif isinstance(item, dict):
                yield from item
                for value in item.values():
                    yield from strings(value)
            elif isinstance(item, list):
                for value in item:
                    yield from strings(value)

        yield from strings(json.loads(path.read_text(encoding="utf-8")))
    elif suffix in {".docx", ".xlsx"}:
        yield path.read_bytes().decode("utf-8", errors="replace")
        with ZipFile(path) as package:
            if package.comment:
                raise WorkerVerificationError("opaque worker package comment")
            members = package.infolist()
            if sum(item.file_size for item in members) > PACKAGE_LIMIT or len(members) > 4096:
                raise WorkerVerificationError("worker package exceeds verification limits")
            if len({item.filename for item in members}) != len(members):
                raise WorkerVerificationError("duplicate worker package entry")
            for item in members:
                if item.comment or item.extra:
                    raise WorkerVerificationError("opaque worker package metadata")
                yield item.filename
                if item.is_dir():
                    continue
                if not item.filename.lower().endswith((".xml", ".rels")):
                    raise WorkerVerificationError("opaque worker package entry")
                data = package.read(item)
                # Reject entity expansion and scan decoded nodes, including
                # adjacent runs and attributes in document metadata.
                xml = data.decode("utf-8-sig") if not data.startswith((b"\xff\xfe", b"\xfe\xff")) else data.decode("utf-16")
                if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", xml, re.IGNORECASE):
                    raise WorkerVerificationError("unsupported worker XML declaration")
                parser = ElementTree.XMLParser(target=ElementTree.TreeBuilder(insert_comments=True, insert_pis=True))
                root = ElementTree.fromstring(xml, parser=parser)
                yield xml
                yield "".join(root.itertext())
                for node in root.iter():
                    if node.text:
                        yield node.text
                    if node.tail:
                        yield node.tail
                    yield from node.attrib.values()
                    if isinstance(node.tag, str) and node.tag.rsplit("}", 1)[-1] in {"p", "si", "is", "r", "c"}:
                        yield "".join(node.itertext())
    else:
        data = path.read_bytes()
        for encoding in (("utf-8-sig", "gb18030") if suffix == ".csv" else ("utf-8-sig",)):
            try:
                decoded = data.decode(encoding)
            except UnicodeDecodeError:
                continue
            yield decoded
            if suffix == ".csv":
                for row in csv.reader(io.StringIO(decoded, newline=""), strict=True):
                    yield from row
            return
        raise WorkerVerificationError("unsupported worker output encoding")


class WorkerAdapter:
    def __init__(self, vault_dir, *, audit=None, timeout=180):
        self.vault_dir = private_directory(vault_dir)
        self.state = private_directory(self.vault_dir / "worker-state")
        self.audit = audit
        self.timeout = timeout

    def redact(self, source, output_dir, *, case, regex_only=True):
        return self._run("redact", source, output_dir, case, regex_only)

    def table(self, source, output_dir, *, case, regex_only=True, sample_rows=5):
        if type(sample_rows) is not int or not 0 <= sample_rows <= 5:
            raise ValueError("invalid table sample count")
        return self._run("table", source, output_dir, case, regex_only, sample_rows)

    def restore(self, source, output_dir, *, case):
        return self._run("restore", source, output_dir, case, True)

    def read(self, source, output_dir, *, case, regex_only=True):
        operation = self.table if Path(source).suffix.lower() in TABLES else self.redact
        return operation(source, output_dir, case=case, regex_only=regex_only)

    def _execute(self, arguments, source, stage, regex_only):
        if sys.platform != "darwin" or not os.access(SEATBELT, os.X_OK) or inside_seatbelt():
            raise WorkerSecurityError("worker isolation unavailable")
        env = {"NO_PROXY": "127.0.0.1,localhost", "VEIL_HOME": str(self.state),
               "TMPDIR": str(stage), "LANG": "en_US.UTF-8", "HOME": str(Path.home())}
        runner = [SEATBELT, "-p", worker_profile(source, stage, self.state, regex_only=regex_only),
                  sys.executable, "-I", "-S", "-B", str(LEGACY), *arguments]
        return subprocess.run(runner, cwd=stage, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=self.timeout, check=False)

    def _run(self, operation, source, output_dir, case, regex_only, sample_rows=5):
        original = Path(source).absolute()
        suffix = original.suffix.lower()
        if (suffix not in FORMATS or operation == "table" and suffix not in TABLES
                or operation == "restore" and suffix == ".ofd"):
            raise ValueError("unsupported worker input")
        if type(case) is not str or not case.strip():
            raise ValueError("worker case required")
        if type(regex_only) is not bool:
            raise ValueError("invalid worker detector flag")
        started = monotonic()
        request = secrets.token_hex(16)
        reason = "worker_failed"
        counts = Counter()
        try:
            source = original.resolve(strict=True)
            output_dir = Path(output_dir).resolve()
            state = self.state.resolve(strict=True)
            if (source.is_relative_to(state) or source.is_relative_to(output_dir)
                    or output_dir.is_relative_to(source)):
                raise WorkerSecurityError("worker source overlaps a writable directory")
            if output_dir.is_relative_to(self.vault_dir.resolve(strict=True)):
                raise WorkerSecurityError("invalid worker output directory")
            before = _fingerprint(original)
            output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".veil-worker-", dir=output_dir) as directory:
                stage = Path(directory)
                output_suffix = ".json" if operation == "table" else ".md" if suffix == ".ofd" else suffix
                staged = stage / ("output" + output_suffix)
                args = [operation, str(source), "--case=" + case]
                if operation == "table":
                    args += ["--sample-rows", str(sample_rows)]
                elif operation == "redact" and suffix in TABLES:
                    # V1's full-table editing entry point lives under clip-redact.
                    args = ["clip-redact", str(source), "--case=" + case, "--to-dir", str(stage)]
                else:
                    args += ["--output", str(staged)]
                    if operation == "redact" and suffix == ".docx":
                        args.append("--keep-docx")
                if operation != "restore" and regex_only:
                    args.append("--regex-only")
                if operation != "restore" and not regex_only:
                    args += ["--ollama-url", "http://127.0.0.1:11434"]
                try:
                    completed = self._execute(args, source, stage, regex_only)
                finally:
                    try:
                        unchanged = _fingerprint(original) == before
                    except (OSError, WorkerSecurityError):
                        unchanged = False
                    if not unchanged:
                        reason = "source_changed"
                        raise WorkerSecurityError("worker source changed") from None
                if completed.returncode:
                    raise WorkerSecurityError("legacy worker failed")
                reason = "invalid_worker_output"
                if operation == "table":
                    staged.write_bytes(completed.stdout)
                elif operation == "redact" and suffix in TABLES:
                    candidates = list(stage.glob("veil-safe-*" + suffix))
                    if len(candidates) != 1:
                        raise WorkerVerificationError("invalid worker artifact count")
                    staged = candidates[0]
                info = staged.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > PACKAGE_LIMIT:
                    raise WorkerVerificationError("invalid worker artifact")
                if operation != "restore":
                    for fragment in _content(staged):
                        counts.update(span.label for span in rules(fragment) if span.label in DIRECT)
                    if counts:
                        reason = "residual_identifier"
                        raise WorkerVerificationError("residual direct identifier")
                staged.chmod(0o600)
                destination = output_dir / f"veil-{operation}-{request}{output_suffix}"
                if self.audit is not None:
                    self.audit.log("WORKER_VERIFIED", request_id=request, latency_ms=(monotonic() - started) * 1000)
                os.link(staged, destination)
                try:
                    sync_directory(output_dir)
                except OSError:
                    destination.unlink()
                    raise
                return destination
        except (OSError, UnicodeError, WorkerSecurityError, ValueError, RecursionError, BadZipFile, csv.Error,
                ElementTree.ParseError, subprocess.SubprocessError) as exc:
            if self.audit is not None:
                self.audit.log("WORKER_BLOCKED", request_id=request, reason_code=reason, entity_counts=dict(counts),
                               latency_ms=(monotonic() - started) * 1000)
            if isinstance(exc, WorkerSecurityError):
                raise
            if reason == "invalid_worker_output":
                raise WorkerVerificationError("worker output could not be verified") from None
            raise WorkerSecurityError("worker execution failed") from None
