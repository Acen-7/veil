"""Protected local workspaces for V2 adapters.

The workspace is the small, enforceable boundary shared by local adapters. A
task receives a private directory containing only verified redacted mirrors.
Original files are never copied into that directory and exports are always
new files. This module deliberately does not launch or route an agent.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import tempfile

from .authority import Scope
from .engine import DIRECT_IDS, rules
from .media_worker import MEDIA_FORMATS, MediaWorker, MediaWorkerError
from .private_files import PrivateDir, atomic_replace_at, open_at, private_directory, sync_directory
from .vault import EncryptedVault
from .workers import FORMATS, WorkerAdapter, WorkerSecurityError


TASK_ID = re.compile(r"[a-f0-9]{32}")
RECIPIENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
MIRROR_ID = re.compile(r"[a-f0-9]{16}")
EXISTING_PLACEHOLDER = re.compile(r"(?:\[\[[A-Z][A-Z_]*_[0-9]{3,}\]\]|<<[A-Z][A-Z_]*_[0-9]{2,}>>)")
V2_TOKEN_PATTERN = re.compile(r"\[\[[A-Z][A-Z_]*_[0-9]{3,}\]\]")
V1_TOKEN_PATTERN = re.compile(r"<<[A-Z][A-Z_]*_[0-9]{2,}>>")
# V2's protected workspace advertises V2_FORMATS for lossless round-trip
# workflows, V2_READONLY_FORMATS (OFD) for read-only text extraction, and
# V2_MEDIA_FORMATS (PDF/images) for Seatbelt PDFKit+Vision OCR extraction.
V2_FORMATS = frozenset(FORMATS - {".ofd"})
V2_READONLY_FORMATS = frozenset({".ofd"})
V2_MEDIA_FORMATS = MEDIA_FORMATS
V2_MATERIALIZE_FORMATS = V2_FORMATS | V2_READONLY_FORMATS | V2_MEDIA_FORMATS


class WorkspaceError(ValueError):
    """A protected-workspace operation was rejected."""


class WorkspaceBlocked(WorkspaceError):
    """The requested path or operation cannot be protected."""


@dataclass(frozen=True)
class Mirror:
    task_id: str
    relative_path: str
    suffix: str
    source_sha256: str

    @property
    def name(self):
        return Path(self.relative_path).name


@dataclass(frozen=True)
class Task:
    task_id: str
    case_id: str
    recipient_id: str
    status: str
    mirrors: tuple[Mirror, ...]


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _digest(path):
    digest = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _private_json(path, value):
    path = Path(path)
    with PrivateDir(path.parent) as directory:
        atomic_replace_at(directory.dir_fd, path.name,
                          json.dumps(value, ensure_ascii=True, separators=(",", ":"),
                                     allow_nan=False).encode("ascii"))


def _read_private_json(path):
    path = Path(path)
    with PrivateDir(path.parent) as directory:
        fd = open_at(directory.dir_fd, path.name, os.O_RDONLY)
        with os.fdopen(fd, "rb") as handle:
            return json.loads(handle.read().decode("ascii"))


class ProtectedWorkspace:
    """Manage task-scoped redacted mirrors and safe local exports."""

    def __init__(self, state_dir=None, *, worker=None, media_worker=None, roots=(), audit=None, engine=None):
        configured = state_dir or os.environ.get("VEIL_V2_WORKSPACE_DIR")
        configured = Path(configured).expanduser() if configured else Path.home() / ".local/state/veil/v2"
        self.state_dir = private_directory(configured)
        self.workspace_dir = private_directory(self.state_dir / "workspaces")
        self.worker = worker or WorkerAdapter(self.state_dir / "worker-vault", audit=audit)
        self.media_worker = media_worker or MediaWorker(self.state_dir / "media-worker")
        self.engine = engine
        self.vault = EncryptedVault(self.state_dir / "authority-vault")
        for stale in self.state_dir.glob(".veil-upload-*"):
            if stale.is_dir() and not stale.is_symlink():
                shutil.rmtree(stale)
        saved_roots = []
        root_file = self.state_dir / "roots.json"
        try:
            saved_roots = _read_private_json(root_file)
            if not isinstance(saved_roots, list):
                saved_roots = []
        except FileNotFoundError:
            saved_roots = []
        except (OSError, UnicodeError, json.JSONDecodeError):
            raise WorkspaceBlocked("invalid_root_registry") from None
        candidates = [*saved_roots, *roots]
        env_roots = os.environ.get("VEIL_V2_DEFAULT_ROOTS", "")
        for raw_root in env_roots.split(os.pathsep):
            raw_root = raw_root.strip()
            if not raw_root:
                continue
            candidate = Path(raw_root).expanduser()
            if candidate.is_dir():
                candidates.append(candidate)
        self.roots = tuple(dict.fromkeys(self._root(path) for path in candidates))

    def close(self):
        close = getattr(self.vault, "close", None)
        if close:
            close()
        close = getattr(self.worker, "close", None)
        if close:
            close()

    def _root(self, path):
        if not isinstance(path, (str, Path)):
            raise WorkspaceBlocked("invalid_registered_root")
        root = Path(path).expanduser().absolute()
        if root.is_symlink():
            raise WorkspaceBlocked("registered_root_symlink")
        if not root.is_dir():
            raise WorkspaceBlocked("registered_root_missing")
        return root.resolve()

    def register_root(self, path):
        root = self._root(path)
        if root not in self.roots:
            self.roots = (*self.roots, root)
            _private_json(self.state_dir / "roots.json", [str(item) for item in self.roots])
        return str(root)

    def _task_path(self, task_id):
        if type(task_id) is not str or TASK_ID.fullmatch(task_id) is None:
            raise WorkspaceError("invalid_task_id")
        path = (self.workspace_dir / task_id).resolve()
        if not path.is_relative_to(self.workspace_dir):
            raise WorkspaceBlocked("workspace_path_escape")
        return path

    def _metadata_path(self, task_id):
        return self._task_path(task_id) / "task.json"

    def _load(self, task_id):
        path = self._metadata_path(task_id)
        try:
            data = _read_private_json(path)
        except (FileNotFoundError, OSError, UnicodeError, json.JSONDecodeError):
            raise WorkspaceError("unknown_task") from None
        saved_task = data.get("task_id")
        case_id = data.get("case_id")
        recipient_id = data.get("recipient_id")
        if (data.get("version") != 1 or saved_task != task_id
                or type(saved_task) is not str or TASK_ID.fullmatch(saved_task) is None
                or type(case_id) is not str or type(recipient_id) is not str
                or RECIPIENT.fullmatch(recipient_id) is None):
            raise WorkspaceError("invalid_task_metadata")
        return data

    @staticmethod
    def _public_task(data):
        mirrors = tuple(Mirror(data["task_id"], item["relative_path"], item["suffix"], item["source_sha256"])
                        for item in data.get("mirrors", ()))
        return Task(data["task_id"], data["case_id"], data["recipient_id"], data["status"], mirrors)

    def create(self, recipient_id):
        if type(recipient_id) is not str or RECIPIENT.fullmatch(recipient_id) is None:
            raise WorkspaceError("invalid_recipient_id")
        for _ in range(8):
            task_id = secrets.token_hex(16)
            task_dir = self.workspace_dir / task_id
            try:
                task_dir.mkdir(mode=0o700)
                (task_dir / "inbox").mkdir(mode=0o700)
                (task_dir / "exports").mkdir(mode=0o700)
                data = {
                    "version": 1, "task_id": task_id, "case_id": "veil-" + task_id,
                    "recipient_id": recipient_id, "status": "PROTECTED",
                    "created_at": _now(), "mirrors": [],
                }
                _private_json(task_dir / "task.json", data)
                sync_directory(task_dir)
                return self._public_task(data)
            except FileExistsError:
                continue
        raise WorkspaceError("task_id_collision")

    def task(self, task_id):
        return self._public_task(self._load(task_id))

    def _assert_registered(self, source):
        if not self.roots or not any(source == root or source.is_relative_to(root) for root in self.roots):
            raise WorkspaceBlocked("root_not_registered")

    def _assert_source(self, source, *, require_registered=True):
        source = Path(source).expanduser().absolute()
        if source.is_symlink():
            raise WorkspaceBlocked("source_symlink")
        try:
            source = source.resolve(strict=True)
        except FileNotFoundError:
            raise WorkspaceBlocked("source_missing") from None
        info = source.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise WorkspaceBlocked("regular_source_required")
        if source == self.state_dir or source.is_relative_to(self.state_dir):
            raise WorkspaceBlocked("workspace_source_forbidden")
        if require_registered:
            self._assert_registered(source)
        return source

    @staticmethod
    def _extension_supported(source):
        return source.suffix.lower() in V2_MATERIALIZE_FORMATS

    def _refine_text_mirror(self, task_id, output):
        if self.engine is None or output.suffix.lower() not in {".md", ".txt"}:
            return
        try:
            text = output.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            return
        protected = self.protect_text(task_id, text)
        if protected != text:
            output.write_text(protected, encoding="utf-8")
            output.chmod(0o600)

    def _verify_office_mirror_with_engine(self, source, inbox, output, case_id):
        if self.engine is None or output.suffix.lower() not in {".docx", ".xlsx"}:
            return output
        if not isinstance(self.worker, WorkerAdapter):
            return output
        import zipfile
        xml_tag = re.compile(r"<[^>]+>")
        chunks = []
        total = 0
        try:
            with zipfile.ZipFile(output, "r") as archive:
                for name in archive.namelist():
                    if not name.endswith(".xml") or not (name.startswith("word/") or name.startswith("xl/")):
                        continue
                    part = xml_tag.sub(" ", archive.read(name).decode("utf-8", errors="ignore"))
                    chunks.append(part)
                    total += len(part)
                    if total >= 65536:
                        break
        except (OSError, zipfile.BadZipFile, KeyError):
            return output
        sample = "\n".join(chunks)[:65536]
        if not sample.strip():
            return output
        protected_ranges = [m.span() for m in EXISTING_PLACEHOLDER.finditer(sample)]
        residual = [
            s for s in self.engine.detect(sample)
            if s.label in DIRECT_IDS and not any(s.start < pe and ps < s.end for ps, pe in protected_ranges)
        ]
        if not residual:
            return output
        try:
            deep_output = self.worker.redact(source, inbox, case=case_id, regex_only=False)
        except Exception as exc:
            try:
                output.unlink()
            except OSError:
                pass
            raise WorkspaceBlocked("residual_sensitive_entity_deep_pass_failed") from exc
        try:
            output.unlink()
        except OSError:
            pass
        return deep_output

    def materialize(self, task_id, source, *, require_registered=True):
        data = self._load(task_id)
        source = self._assert_source(source, require_registered=require_registered)
        return self._materialize_path(data, source)

    def _materialize_path(self, data, source):
        task_id = data["task_id"]
        if not self._extension_supported(source):
            raise WorkspaceBlocked("format_not_supported")
        task_dir = self._task_path(task_id)
        inbox = task_dir / "inbox"
        before = _digest(source)
        if source.suffix.lower() in V2_MEDIA_FORMATS:
            try:
                redacted_md = self.media_worker.redact_to_markdown(
                    source,
                    lambda text: self.protect_text(task_id, text),
                    engine=self.engine,
                )
            except (MediaWorkerError, WorkerSecurityError, WorkspaceError) as exc:
                raise WorkspaceBlocked("media_redaction_failed") from exc
            except Exception as exc:
                raise WorkspaceBlocked("media_redaction_failed") from exc
            after = _digest(source)
            if before != after:
                raise WorkspaceBlocked("source_changed")
            mirror_id = sha256((before + data["case_id"]).encode()).hexdigest()[:16]
            destination = inbox / (mirror_id + ".md")
            tmp = inbox / f".media-{secrets.token_hex(6)}.md"
            tmp.write_text(redacted_md, encoding="utf-8")
            tmp.chmod(0o600)
            os.replace(tmp, destination)
            sync_directory(inbox)
            item = {"relative_path": str(destination.relative_to(task_dir)), "suffix": ".md",
                    "source_sha256": before, "created_at": _now(), "vault_restorable": True}
            data["mirrors"] = [old for old in data.get("mirrors", []) if old.get("relative_path") != item["relative_path"]]
            data["mirrors"].append(item)
            _private_json(task_dir / "task.json", data)
            return Mirror(data["task_id"], item["relative_path"], ".md", before)
        try:
            output = self.worker.redact(source, inbox, case=data["case_id"])
        except Exception as exc:
            raise WorkspaceBlocked("redaction_failed") from exc
        after = _digest(source)
        if before != after:
            try:
                output.unlink()
            except OSError:
                pass
            raise WorkspaceBlocked("source_changed")
        self._refine_text_mirror(task_id, output)
        output = self._verify_office_mirror_with_engine(source, inbox, output, data["case_id"])
        suffix = output.suffix.lower()
        mirror_id = sha256((before + data["case_id"]).encode()).hexdigest()[:16]
        destination = inbox / (mirror_id + suffix)
        if destination.exists():
            output.unlink()
        else:
            os.replace(output, destination)
            destination.chmod(0o600)
            sync_directory(inbox)
        item = {"relative_path": str(destination.relative_to(task_dir)), "suffix": suffix,
                "source_sha256": before, "created_at": _now()}
        data["mirrors"] = [old for old in data.get("mirrors", []) if old.get("relative_path") != item["relative_path"]]
        data["mirrors"].append(item)
        _private_json(task_dir / "task.json", data)
        return Mirror(data["task_id"], item["relative_path"], suffix, before)

    def materialize_bytes(self, task_id, filename, content):
        """Materialize a browser upload without retaining its raw path."""
        data = self._load(task_id)
        if (type(filename) is not str or not 1 <= len(filename) <= 255
                or any(ord(char) < 32 for char in filename)
                or "/" in filename or "\\" in filename):
            raise WorkspaceBlocked("invalid_upload_filename")
        if type(content) is not bytes or not content or len(content) > 64 * 1024 * 1024:
            raise WorkspaceBlocked("upload_size_limit")
        suffix = Path(filename).suffix.lower()
        if suffix not in (V2_FORMATS | V2_MEDIA_FORMATS):
            raise WorkspaceBlocked("format_not_supported")
        temporary_root = Path(tempfile.mkdtemp(prefix=".veil-upload-", dir=self.state_dir))
        source = temporary_root / ("upload" + suffix)
        try:
            source.write_bytes(content)
            source.chmod(0o600)
            return self._materialize_path(data, source)
        finally:
            try:
                source.unlink()
            except FileNotFoundError:
                pass
            try:
                temporary_root.rmdir()
            except OSError:
                pass

    def _mirror_path(self, data, mirror):
        if type(mirror) is not str or not mirror or "\\" in mirror:
            raise WorkspaceError("invalid_mirror")
        task_dir = self._task_path(data["task_id"])
        path = (task_dir / mirror).resolve()
        if not path.is_relative_to(task_dir / "inbox"):
            raise WorkspaceBlocked("mirror_path_escape")
        if not path.is_file() or path.is_symlink():
            raise WorkspaceBlocked("mirror_missing")
        if not any(item.get("relative_path") == str(path.relative_to(task_dir)) for item in data.get("mirrors", [])):
            raise WorkspaceBlocked("unregistered_mirror")
        return path

    def export(self, task_id, mirror, output):
        data = self._load(task_id)
        source = self._mirror_path(data, mirror)
        task_dir = self._task_path(task_id)
        rel = str(source.relative_to(task_dir))
        entry = next((item for item in data.get("mirrors", []) if item.get("relative_path") == rel), {})
        target = Path(output).expanduser().absolute()
        if target.exists() or target.is_symlink():
            raise WorkspaceBlocked("export_exists")
        if target.is_relative_to(self.state_dir):
            raise WorkspaceBlocked("export_inside_workspace")
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            staging_root = self.state_dir / "restore-staging"
            staging_root.mkdir(mode=0o700, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="task-", dir=staging_root) as staging:
                if entry.get("vault_restorable") and source.suffix.lower() in {".md", ".txt"}:
                    text = source.read_text(encoding="utf-8")
                    if V2_TOKEN_PATTERN.search(text):
                        text = self.restore_display_text(task_id, text)
                    if V1_TOKEN_PATTERN.search(text):
                        staged_in = Path(staging) / ("input" + source.suffix.lower())
                        staged_in.write_text(text, encoding="utf-8")
                        staged_in.chmod(0o600)
                        restored = self.worker.restore(staged_in, Path(staging), case=data["case_id"])
                        os.replace(restored, target)
                    else:
                        staged_out = Path(staging) / ("restored" + source.suffix.lower())
                        staged_out.write_text(text, encoding="utf-8")
                        staged_out.chmod(0o600)
                        os.replace(staged_out, target)
                else:
                    restored = self.worker.restore(source, Path(staging), case=data["case_id"])
                    os.replace(restored, target)
                target.chmod(0o600)
                sync_directory(target.parent)
        except Exception as exc:
            raise WorkspaceBlocked("restore_failed") from exc
        return target

    def read_mirror(self, task_id, mirror):
        """Read a verified redacted mirror for a local upload adapter."""
        data = self._load(task_id)
        path = self._mirror_path(data, mirror)
        if path.stat().st_size > 64 * 1024 * 1024:
            raise WorkspaceBlocked("mirror_size_limit")
        return path.read_bytes()

    def deny_raw_access(self, task_id, path):
        data = self._load(task_id)
        source = Path(path).expanduser().absolute().resolve()
        self._assert_registered(source)
        raise WorkspaceBlocked("raw_access_denied")

    def authorize(self, task_id, adapter_id):
        """Authorize an adapter header without exposing task metadata."""
        data = self._load(task_id)
        if type(adapter_id) is not str or adapter_id != data["recipient_id"]:
            raise WorkspaceBlocked("adapter_task_mismatch")
        if data.get("status") != "PROTECTED":
            raise WorkspaceBlocked("task_not_protected")
        return True

    def sandbox_profile(self, task_id, gateway_port):
        """Return a macOS Seatbelt profile for a protected adapter process."""
        if type(gateway_port) is not int or not 0 < gateway_port <= 65535:
            raise WorkspaceBlocked("invalid_gateway_port")
        self._load(task_id)
        if not self.roots:
            raise WorkspaceBlocked("no_registered_root")
        task_dir = self._task_path(task_id)
        lines = [
            "(version 1)", "(allow default)", "(deny network-outbound)", "(deny network-inbound)",
            f'(allow network-outbound (remote ip "localhost:{gateway_port}"))',
            f'(deny file-read-data (subpath {json.dumps(str(self.state_dir.resolve()), ensure_ascii=False)}))',
            f'(deny file-read-metadata (subpath {json.dumps(str(self.state_dir.resolve()), ensure_ascii=False)}))',
            f'(deny file-write* (subpath {json.dumps(str(self.state_dir.resolve()), ensure_ascii=False)}))',
        ]
        for root in self.roots:
            root = root.resolve()
            lines.extend((f'(deny file-read-data (subpath {json.dumps(str(root), ensure_ascii=False)}))',
                          f'(deny file-read-metadata (subpath {json.dumps(str(root), ensure_ascii=False)}))',
                          f'(deny file-write* (subpath {json.dumps(str(root), ensure_ascii=False)}))'))
        lines.extend((f'(allow file-read-data (subpath {json.dumps(str(task_dir), ensure_ascii=False)}))',
                      f'(allow file-read-metadata (subpath {json.dumps(str(task_dir), ensure_ascii=False)}))',
                      f'(allow file-write* (subpath {json.dumps(str(task_dir), ensure_ascii=False)}))'))
        return "\n".join(lines) + "\n"

    def app_server_profile(self, task_id):
        """Seatbelt profile for a local app-server protocol proxy.

        The app-server keeps its own vendor connection, so this profile leaves
        outbound networking available while denying registered raw roots and
        Veil's private state. It is a narrower guarantee than gateway mode and
        is only advertised for the explicit app-server adapter.
        """
        self._load(task_id)
        if not self.roots:
            raise WorkspaceBlocked("no_registered_root")
        task_dir = self._task_path(task_id)
        lines = ["(version 1)", "(allow default)", "(deny network-inbound)"]
        lines.extend((f'(deny file-read-data (subpath {json.dumps(str(self.state_dir.resolve()), ensure_ascii=False)}))',
                      f'(deny file-read-metadata (subpath {json.dumps(str(self.state_dir.resolve()), ensure_ascii=False)}))',
                      f'(deny file-write* (subpath {json.dumps(str(self.state_dir.resolve()), ensure_ascii=False)}))'))
        for root in self.roots:
            root = root.resolve()
            lines.extend((f'(deny file-read-data (subpath {json.dumps(str(root), ensure_ascii=False)}))',
                          f'(deny file-read-metadata (subpath {json.dumps(str(root), ensure_ascii=False)}))',
                          f'(deny file-write* (subpath {json.dumps(str(root), ensure_ascii=False)}))'))
        lines.extend((f'(allow file-read-data (subpath {json.dumps(str(task_dir), ensure_ascii=False)}))',
                      f'(allow file-read-metadata (subpath {json.dumps(str(task_dir), ensure_ascii=False)}))',
                      f'(allow file-write* (subpath {json.dumps(str(task_dir), ensure_ascii=False)}))'))
        return "\n".join(lines) + "\n"

    def protect_text(self, task_id, text):
        """Check tool output or typed content before it re-enters a session."""
        if type(text) is not str:
            raise WorkspaceError("text_required")
        data = self._load(task_id)
        scope = Scope(data["case_id"], data["recipient_id"], "workspace-text")
        try:
            spans = self.engine.detect(text) if self.engine is not None else rules(text)
        except Exception as exc:
            raise WorkspaceBlocked("detector_failed") from exc
        existing = [m.span() for m in EXISTING_PLACEHOLDER.finditer(text)]
        result = text
        for span in sorted(spans, key=lambda item: (item.start, item.end), reverse=True):
            if any(span.start < pe and ps < span.end for ps, pe in existing):
                continue
            token = self.vault.issue(scope, span.label, text[span.start:span.end])
            result = result[:span.start] + token + result[span.end:]
        return result

    def restore_display_text(self, task_id, text):
        data = self._load(task_id)
        scope = Scope(data["case_id"], data["recipient_id"], "workspace-text")
        for token in re.findall(r"\[\[[A-Z][A-Z_]*_[0-9]{3,}\]\]", text):
            text = text.replace(token, self.vault.resolve(scope, token))
        return text

    def status(self, task_id):
        data = self._load(task_id)
        task = self._public_task(data)
        return {
            "task_id": task.task_id, "case_id": task.case_id, "recipient_id": task.recipient_id,
            "status": task.status, "failure_policy": "block", "raw_access": "denied",
            "mirrors": [mirror.relative_path for mirror in task.mirrors],
        }
