"""Zero-risk native client hooks for Codex CLI and Claude Code.

This module implements official lifecycle hooks without proxying private OAuth
channels, without TLS MITM, and without modifying Codex's default provider:
- UserPromptSubmit: fast-pass clean prompts; block prompts containing direct
  identifiers before cloud egress and copy a redacted draft to the clipboard.
- PreToolUse: silently redirect supported reads under registered sensitive
  roots to verified redacted mirrors via `updatedInput`, and fail-closed on
  unsupported/opaque formats, complex shell access, or Veil vault access.
- PostToolUse: redact sensitive entities in third-party MCP tool outputs via
  `updatedMCPToolOutput`, and save local restored sibling copies for agent
  file writes containing Veil placeholders.
- Stop: restore Veil placeholders in the final assistant reply locally into an
  owner-only file (and optionally clipboard) without leaking plaintext back
  into hook stdout/transcript metadata.
"""

from collections import Counter
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
import zipfile

from .config import LOOPBACK
from .engine import DetectionError, Engine, Span, rules
from .gateway import CLIENT_FILE, CONTROL_FILE
from .media_worker import MEDIA_FORMATS, MediaWorkerError, _render_markdown
from .private_files import PrivateDir, atomic_replace_at, open_at, private_directory
from .workspace import ProtectedWorkspace, V2_MATERIALIZE_FORMATS, WorkspaceError


V2_PLACEHOLDER = re.compile(r"\[\[[A-Z][A-Z_]*_[0-9]{3,}\]\]")
V1_PLACEHOLDER = re.compile(r"<<[A-Z][A-Z_]*_[0-9]{2,}>>")
PLACEHOLDER = re.compile(r"(?:\[\[[A-Z][A-Z_]*_[0-9]{3,}\]\]|<<[A-Z][A-Z_]*_[0-9]{2,}>>)")
SAFE_READ_COMMANDS = frozenset({"cat", "head", "tail", "nl", "less", "more"})
FILE_READ_TOOLS = frozenset({"Read", "View", "read_file", "view_file"})
FILE_WRITE_TOOLS = frozenset({"Write", "Edit", "write_file", "edit_file"})
SHELL_TOOLS = frozenset({"Bash", "bash", "exec_command", "shell", "run_command"})
SHELL_META = re.compile(r"[|;&><`$()\n\r]")
SESSION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
VEIL_MCP_PREFIXES = ("mcp__safe-redact__", "mcp__veil__", "safe-redact:", "veil:")
AUTO_SCAN_TEXT_FORMATS = frozenset({".md", ".txt", ".csv"})
AUTO_SCAN_OFFICE_FORMATS = frozenset({".docx", ".xlsx", ".ofd"})
AUTO_SCAN_FORMATS = AUTO_SCAN_TEXT_FORMATS | AUTO_SCAN_OFFICE_FORMATS
AUTO_SCAN_MAX_BYTES = 16 * 1024 * 1024
AUTO_SCAN_XML_MAX_BYTES = 2 * 1024 * 1024
AUTO_SCAN_NER_SAMPLE_CHARS = 65536
AUTO_SCAN_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "build", "dist", ".build"})
XML_TAG = re.compile(r"<[^>]+>")
SHELL_DOC_PATH = re.compile(
    r"""(?:^|[\s'"`(=,:;])([^\s'"`()\[\]{};|&<>]+?\.(?:md|txt|csv|docx|xlsx|ofd))(?=$|[\s'"`),:;])""",
    re.IGNORECASE,
)
DEFAULT_GATEWAY_URL = "http://127.0.0.1:8787"
TOKEN_HEX = re.compile(r"[0-9a-f]{48}")


class GatewayDetectEngine:
    """Loopback client for the running gateway's warm POST /v2/detect endpoint."""

    def __init__(self, url, token, *, header_name="X-Veil-Control-Token", timeout=2.0):
        parsed = urlsplit(url)
        if (parsed.scheme != "http" or parsed.hostname not in LOOPBACK or not parsed.port
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ValueError("invalid loopback gateway URL")
        self.host = "127.0.0.1" if parsed.hostname == "localhost" else parsed.hostname
        self.port = parsed.port
        self.token = token
        self.header_name = header_name
        self.timeout = timeout

    def detect(self, text):
        if not text or not text.strip():
            return ()
        payload = json.dumps({"text": text}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        connection = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            connection.request(
                "POST",
                "/v2/detect",
                body=payload,
                headers={
                    "Content-Type": "application/json",
                    "Content-Length": str(len(payload)),
                    "Connection": "close",
                    self.header_name: self.token,
                },
            )
            response = connection.getresponse()
            raw = response.read(2 * 1024 * 1024 + 1)
            if response.status in (429, 503):
                raise DetectionError(f"gateway_detect_unavailable:{response.status}")
            if response.status != 200 or len(raw) > 2 * 1024 * 1024:
                raise DetectionError(f"gateway_detect_rejected:{response.status}")
            data = json.loads(raw.decode("utf-8"))
            spans = data.get("spans")
            if not isinstance(spans, list):
                raise DetectionError("gateway_detect_malformed")
            result = []
            for item in spans:
                if (not isinstance(item, dict)
                        or type(item.get("start")) is not int
                        or type(item.get("end")) is not int
                        or type(item.get("label")) is not str):
                    raise DetectionError("gateway_detect_malformed")
                result.append(Span(item["start"], item["end"], item["label"]))
            return tuple(result)
        finally:
            connection.close()


def _read_local_token(directory, filename):
    try:
        with PrivateDir(directory, create=False) as private_dir:
            fd = open_at(private_dir.dir_fd, filename, os.O_RDONLY)
            with os.fdopen(fd, "rb") as handle:
                raw = handle.read(64).decode("ascii").strip()
        return raw if TOKEN_HEX.fullmatch(raw) else None
    except (FileNotFoundError, OSError, PermissionError, UnicodeError, ValueError):
        return None


def _discover_gateway_engine(state_dir=None):
    url = os.environ.get("VEIL_V2_GATEWAY_URL", DEFAULT_GATEWAY_URL).strip() or DEFAULT_GATEWAY_URL
    explicit_control = os.environ.get("VEIL_V2_CONTROL_TOKEN", "").strip()
    if explicit_control:
        return GatewayDetectEngine(url, explicit_control, header_name="X-Veil-Control-Token")
    explicit_client = os.environ.get("VEIL_V2_CLIENT_TOKEN", "").strip()
    if explicit_client:
        return GatewayDetectEngine(url, explicit_client, header_name="X-Veil-Client-Token")
    candidates = []
    env_vault = os.environ.get("VEIL_V2_VAULT_DIR")
    if env_vault:
        candidates.append(Path(env_vault).expanduser())
    if state_dir is not None:
        candidates.append(Path(state_dir).expanduser())
    candidates.extend([
        Path.home() / ".local/state/veil/v2",
        Path.home() / ".local/state/veil-v2",
    ])
    seen = set()
    for directory in candidates:
        key = str(directory)
        if key in seen or not directory.is_dir():
            continue
        seen.add(key)
        for filename, header in ((CONTROL_FILE, "X-Veil-Control-Token"), (CLIENT_FILE, "X-Veil-Client-Token")):
            token = _read_local_token(directory, filename)
            if token:
                return GatewayDetectEngine(url, token, header_name=header)
    return None


class AutoHookEngine:
    """Lazy hook detector: prefers warm gateway NER, falls back to local INT8, then rules."""

    def __init__(self, state_dir=None, *, mode="auto", gateway_engine=None, strict_ner=False):
        self.state_dir = state_dir
        self.mode = mode
        self._gateway_engine = gateway_engine
        self._gateway_checked = gateway_engine is not None
        self._gateway_dead = False
        self._local_engine = None
        self._local_attempted = False
        self.strict_ner = strict_ner

    def _get_gateway(self):
        if not self._gateway_checked:
            self._gateway_checked = True
            try:
                self._gateway_engine = _discover_gateway_engine(self.state_dir)
            except ValueError:
                self._gateway_engine = None
        return self._gateway_engine

    def _get_local(self):
        if not self._local_attempted:
            self._local_attempted = True
            try:
                self._local_engine = Engine(
                    use_ner=True,
                    enable_has_fallback=os.environ.get("VEIL_HOOK_NO_HAS") != "1",
                )
            except DetectionError:
                if self.strict_ner or self.mode == "local":
                    raise
                self._local_engine = None
        return self._local_engine

    def detect(self, text):
        if not text or not text.strip():
            return ()
        if self.mode == "rules":
            return tuple(rules(text))
        if self.mode in ("auto", "gateway") and not self._gateway_dead:
            gw = self._get_gateway()
            if gw is not None:
                try:
                    return gw.detect(text)
                except DetectionError:
                    raise
                except (OSError, http.client.HTTPException):
                    self._gateway_dead = True
                    if self.mode == "gateway":
                        raise DetectionError("gateway_unreachable") from None
            elif self.mode == "gateway":
                raise DetectionError("gateway_token_missing")
        if self.mode in ("auto", "local"):
            local = self._get_local()
            if local is not None:
                return local.detect(text)
        return tuple(rules(text))


def _copy_clipboard(text):
    if os.environ.get("VEIL_HOOK_NO_CLIPBOARD") == "1":
        return False
    sink = os.environ.get("VEIL_HOOK_CLIPBOARD_FILE")
    if sink:
        target = Path(sink).expanduser()
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        target.chmod(0o600)
        return True
    pbcopy = shutil.which("pbcopy")
    if not pbcopy:
        return False
    try:
        subprocess.run([pbcopy], input=text.encode("utf-8"), check=True,
                       stdin=None, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def _detect(text, engine=None):
    if not text:
        return ()
    return tuple(engine.detect(text) if engine is not None else rules(text))


def _file_contains_sensitive(path, engine=None):
    """Fast local pre-scan for arbitrary documents outside strict roots."""
    try:
        if path.is_symlink() or not path.is_file():
            return False
        suffix = path.suffix.lower()
        if suffix not in AUTO_SCAN_FORMATS:
            return False
        if any(part in AUTO_SCAN_SKIP_DIRS for part in path.parts):
            return False
        size = path.stat().st_size
        if size <= 0 or size > AUTO_SCAN_MAX_BYTES:
            return False
        if suffix in AUTO_SCAN_TEXT_FORMATS:
            text = path.read_bytes().decode("utf-8", errors="ignore")
            if rules(text):
                return True
            if engine is not None:
                return bool(_detect(text[:AUTO_SCAN_NER_SAMPLE_CHARS], engine))
            return False
        if suffix in AUTO_SCAN_OFFICE_FORMATS:
            read_bytes = 0
            ner_chunks = []
            ner_chars = 0
            with zipfile.ZipFile(path, "r") as archive:
                for info in archive.infolist():
                    name = info.filename
                    if not name.lower().endswith(".xml"):
                        continue
                    if suffix != ".ofd" and not (name.startswith("word/") or name.startswith("xl/")):
                        continue
                    if read_bytes + info.file_size > AUTO_SCAN_XML_MAX_BYTES:
                        continue
                    read_bytes += info.file_size
                    plain = XML_TAG.sub(" ", archive.read(info).decode("utf-8", errors="ignore"))
                    if rules(plain):
                        return True
                    if engine is not None and ner_chars < AUTO_SCAN_NER_SAMPLE_CHARS:
                        snippet = plain[:AUTO_SCAN_NER_SAMPLE_CHARS - ner_chars]
                        ner_chunks.append(snippet)
                        ner_chars += len(snippet)
            if engine is not None and ner_chunks:
                return bool(_detect("\n".join(ner_chunks), engine))
    except (OSError, zipfile.BadZipFile, KeyError, RuntimeError):
        return False
    return False


def _resolve_candidate(raw_path, cwd):
    if type(raw_path) is not str or not raw_path or "\x00" in raw_path:
        return None
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        base = Path(cwd).expanduser() if cwd else Path.cwd()
        candidate = base / candidate
    try:
        return candidate.resolve(strict=False)
    except OSError:
        return None


def _is_under(path, root):
    try:
        return path == root or path.is_relative_to(root)
    except ValueError:
        return False


class HookGuard:
    """Stateless-per-invocation hook dispatcher backed by ProtectedWorkspace."""

    def __init__(self, state_dir=None, *, engine=None, clipboard=None, roots=()):
        self.workspace = ProtectedWorkspace(state_dir, engine=engine, roots=roots)
        self.engine = engine
        self.clipboard = _copy_clipboard if clipboard is None else clipboard
        self.sessions_file = self.workspace.state_dir / "hook-sessions.json"
        self.restored_dir = private_directory(self.workspace.state_dir / "hook-restored")
        self.private_roots = self._private_roots()

    def close(self):
        self.workspace.close()

    def _private_roots(self):
        candidates = [
            self.workspace.state_dir,
            Path.home() / ".local/state/veil",
        ]
        veil_home = os.environ.get("VEIL_HOME", "").strip()
        if veil_home:
            candidates.append(Path(veil_home).expanduser())
        resolved = []
        for item in candidates:
            try:
                resolved.append(item.expanduser().resolve(strict=False))
            except OSError:
                continue
        return tuple(dict.fromkeys(resolved))

    def _session_key(self, payload):
        raw = payload.get("session_id")
        if type(raw) is str and SESSION_ID.fullmatch(raw):
            return raw
        return "default"

    def _read_sessions(self):
        try:
            with PrivateDir(self.sessions_file.parent) as directory:
                fd = open_at(directory.dir_fd, self.sessions_file.name, os.O_RDONLY)
                with os.fdopen(fd, "rb") as handle:
                    data = json.loads(handle.read().decode("ascii"))
            return data if isinstance(data, dict) else {}
        except FileNotFoundError:
            return {}
        except (OSError, UnicodeError, json.JSONDecodeError):
            return {}

    def _write_sessions(self, mapping):
        with PrivateDir(self.sessions_file.parent) as directory:
            atomic_replace_at(
                directory.dir_fd,
                self.sessions_file.name,
                json.dumps(mapping, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii"),
            )

    def _task_id(self, payload, *, create=False):
        key = self._session_key(payload)
        mapping = self._read_sessions()
        existing = mapping.get(key)
        if type(existing) is str:
            try:
                self.workspace.task(existing)
                return existing
            except WorkspaceError:
                pass
        if not create:
            return None
        task = self.workspace.create("native-hook")
        mapping[key] = task.task_id
        # Bound map growth while preserving recent sessions.
        if len(mapping) > 256:
            for stale in list(mapping)[:-256]:
                mapping.pop(stale, None)
        self._write_sessions(mapping)
        return task.task_id

    def _is_private(self, path):
        return any(_is_under(path, root) for root in self.private_roots)

    def _is_sensitive_root(self, path):
        return any(_is_under(path, root) for root in self.workspace.roots)

    def handle(self, payload):
        if not isinstance(payload, dict):
            return {"decision": "block", "reason": "Veil hook rejected malformed event payload."}
        event = payload.get("hook_event_name")
        if event == "UserPromptSubmit":
            return self._user_prompt_submit(payload)
        if event == "PreToolUse":
            return self._pre_tool_use(payload)
        if event == "PostToolUse":
            return self._post_tool_use(payload)
        if event == "Stop":
            return self._stop(payload)
        return {}

    def _user_prompt_submit(self, payload):
        prompt = payload.get("prompt")
        if type(prompt) is not str or not prompt:
            return {}
        spans = _detect(prompt, self.engine)
        if not spans:
            return {}
        task_id = self._task_id(payload, create=True)
        redacted = self.workspace.protect_text(task_id, prompt)
        copied = bool(self.clipboard(redacted))
        counts = Counter(span.label for span in spans)
        summary = ", ".join(f"{label}={count}" for label, count in sorted(counts.items()))
        tail = " Redacted text copied to clipboard (Cmd+V to send safely)." if copied else \
            " Use Veil to redact before sending."
        return {
            "decision": "block",
            "reason": f"Veil blocked sensitive prompt before cloud egress ({summary}).{tail}",
        }

    def _deny_tool(self, reason):
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        }

    def _allow_rewritten_tool(self, updated_input, reason):
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "permissionDecisionReason": reason,
                "updatedInput": updated_input,
            }
        }

    def _materialize_for_hook(self, payload, source_path, *, require_registered=True):
        if not source_path.exists():
            return None, "missing"
        if source_path.is_dir():
            return None, "directory"
        if source_path.suffix.lower() not in V2_MATERIALIZE_FORMATS:
            return None, f"unsupported_format:{source_path.suffix.lower() or 'none'}"
        task_id = self._task_id(payload, create=True)
        try:
            mirror = self.workspace.materialize(task_id, source_path, require_registered=require_registered)
        except WorkspaceError as exc:
            return None, str(exc)
        mirror_abs = (self.workspace._task_path(task_id) / mirror.relative_path).resolve()
        return mirror_abs, None

    def _pre_tool_use(self, payload):
        tool_name = payload.get("tool_name")
        tool_input = payload.get("tool_input")
        cwd = payload.get("cwd") or ""
        if type(tool_name) is not str or not isinstance(tool_input, dict):
            return {}
        if any(tool_name.startswith(prefix) for prefix in VEIL_MCP_PREFIXES):
            return {}
        if tool_name in FILE_READ_TOOLS or ("file_path" in tool_input and tool_name not in SHELL_TOOLS):
            return self._pre_file_read(payload, tool_input, cwd)
        if tool_name in SHELL_TOOLS or "command" in tool_input or "cmd" in tool_input:
            return self._pre_shell(payload, tool_input, cwd)
        return {}

    def _pre_file_read(self, payload, tool_input, cwd):
        key = "file_path" if "file_path" in tool_input else ("path" if "path" in tool_input else None)
        if key is None:
            return {}
        resolved = _resolve_candidate(tool_input.get(key), cwd)
        if resolved is None:
            return {}
        if self._is_private(resolved):
            return self._deny_tool("Veil denied direct read of private Veil vault/state directory.")
        in_strict_root = self._is_sensitive_root(resolved)
        if not in_strict_root:
            if resolved.suffix.lower() == ".pdf" and resolved.is_file() and not resolved.is_symlink():
                try:
                    extracted = self.workspace.media_worker.extract(resolved)
                    markdown = _render_markdown(extracted)
                except MediaWorkerError:
                    return self._deny_tool(
                        "Veil blocked unreadable or encrypted PDF (media_extraction_failed)."
                    )
                if not _detect(markdown, self.engine):
                    return {}
            elif not _file_contains_sensitive(resolved, self.engine):
                return {}
        mirror_abs, error = self._materialize_for_hook(
            payload, resolved, require_registered=in_strict_root
        )
        if error is not None:
            return self._deny_tool(
                f"Veil blocked direct read of sensitive file ({error}). "
                "Use veil-mcp or a supported format."
            )
        updated = dict(tool_input)
        updated[key] = str(mirror_abs)
        return self._allow_rewritten_tool(
            updated,
            "Veil redirected sensitive file read to a verified redacted mirror.",
        )

    def _pre_shell(self, payload, tool_input, cwd):
        key = "command" if "command" in tool_input else ("cmd" if "cmd" in tool_input else None)
        if key is None or type(tool_input.get(key)) is not str:
            return {}
        command = tool_input[key]
        workdir = tool_input.get("workdir") or cwd
        resolved_workdir = _resolve_candidate(workdir, cwd) if workdir else None

        # Fast-check raw string references to Veil's private state directories.
        for root in self.private_roots:
            if str(root) in command:
                return self._deny_tool("Veil denied shell access to private Veil vault/state directory.")
        if resolved_workdir is not None and self._is_private(resolved_workdir):
            return self._deny_tool("Veil denied shell execution inside private Veil vault/state directory.")

        # Check whether the command touches any registered sensitive root or sensitive document.
        try:
            tokens = shlex.split(command)
        except ValueError:
            tokens = []
        mentions_root = any(str(root) in command for root in self.workspace.roots)
        workdir_sensitive = resolved_workdir is not None and self._is_sensitive_root(resolved_workdir)
        is_safe_read = bool(tokens and Path(tokens[0]).name in SAFE_READ_COMMANDS and not SHELL_META.search(command))

        strict_indices = []
        auto_indices = []
        hidden_sensitive = False
        seen_paths = set()
        for idx, token in enumerate(tokens):
            if idx == 0:
                continue
            raw_candidates = []
            if token.startswith("-"):
                if "=" in token:
                    raw_candidates.append((False, token.split("=", 1)[1]))
            else:
                raw_candidates.append((True, token))
                if "=" in token:
                    raw_candidates.append((False, token.split("=", 1)[1]))
            for rewritable, raw_path in raw_candidates:
                resolved = _resolve_candidate(raw_path, workdir)
                if resolved is None:
                    continue
                if self._is_private(resolved):
                    return self._deny_tool("Veil denied shell access to private Veil vault/state directory.")
                seen_paths.add(resolved)
                if self._is_sensitive_root(resolved):
                    if rewritable:
                        strict_indices.append((idx, resolved))
                    else:
                        hidden_sensitive = True
                elif _file_contains_sensitive(resolved, self.engine):
                    if rewritable:
                        auto_indices.append((idx, resolved))
                    else:
                        hidden_sensitive = True

        # Also scan inline script/pipe document path references (e.g. python -c, pipes, redirects).
        for match in SHELL_DOC_PATH.finditer(command):
            resolved = _resolve_candidate(match.group(1), workdir)
            if resolved is None or resolved in seen_paths:
                continue
            if self._is_private(resolved):
                return self._deny_tool("Veil denied shell access to private Veil vault/state directory.")
            seen_paths.add(resolved)
            if self._is_sensitive_root(resolved) or _file_contains_sensitive(resolved, self.engine):
                hidden_sensitive = True

        if not strict_indices and not auto_indices and not hidden_sensitive and not mentions_root and not workdir_sensitive:
            return {}

        if is_safe_read and not hidden_sensitive and (strict_indices or auto_indices):
            rewritten = list(tokens)
            for idx, target in strict_indices:
                mirror_abs, error = self._materialize_for_hook(payload, target, require_registered=True)
                if error is not None:
                    return self._deny_tool(
                        f"Veil blocked shell read under registered sensitive root ({error}). "
                        "Use veil-mcp (read_redacted / inspect_table_redacted)."
                    )
                rewritten[idx] = str(mirror_abs)
            for idx, target in auto_indices:
                mirror_abs, error = self._materialize_for_hook(payload, target, require_registered=False)
                if error is not None:
                    return self._deny_tool(
                        f"Veil blocked shell read of sensitive file ({error}). "
                        "Use veil-mcp (read_redacted / inspect_table_redacted)."
                    )
                rewritten[idx] = str(mirror_abs)
            updated = dict(tool_input)
            updated[key] = shlex.join(rewritten)
            return self._allow_rewritten_tool(
                updated,
                "Veil redirected shell file read to verified redacted mirror(s).",
            )

        return self._deny_tool(
            "Veil blocked direct shell command touching a sensitive document or registered root. "
            "Use Read (auto-redacted) or veil-mcp (read_redacted / inspect_table_redacted)."
        )

    def _redact_structure(self, task_id, value):
        if isinstance(value, str):
            spans = _detect(value, self.engine)
            if not spans:
                return value, 0
            return self.workspace.protect_text(task_id, value), len(spans)
        if isinstance(value, list):
            out = []
            total = 0
            for item in value:
                redacted, count = self._redact_structure(task_id, item)
                out.append(redacted)
                total += count
            return out, total
        if isinstance(value, dict):
            out = {}
            total = 0
            for k, v in value.items():
                redacted, count = self._redact_structure(task_id, v)
                out[k] = redacted
                total += count
            return out, total
        return value, 0

    def _has_sensitive(self, value):
        if isinstance(value, str):
            return bool(_detect(value, self.engine))
        if isinstance(value, list):
            return any(self._has_sensitive(item) for item in value)
        if isinstance(value, dict):
            return any(self._has_sensitive(item) for item in value.values())
        return False

    def _restore_text(self, task_id, text):
        restored = text
        if V2_PLACEHOLDER.search(restored):
            restored = self.workspace.restore_display_text(task_id, restored)
        if V1_PLACEHOLDER.search(restored):
            task = self.workspace.task(task_id)
            staging_root = private_directory(self.workspace.state_dir / "hook-restore-staging")
            with tempfile.TemporaryDirectory(prefix="hook-", dir=staging_root) as staging:
                src = Path(staging) / "reply.txt"
                out_dir = Path(staging) / "out"
                out_dir.mkdir(mode=0o700)
                src.write_text(restored, encoding="utf-8")
                src.chmod(0o600)
                out_file = self.workspace.worker.restore(src, out_dir, case=task.case_id)
                restored = out_file.read_text(encoding="utf-8")
        return restored

    def _post_tool_use(self, payload):
        tool_name = payload.get("tool_name")
        if type(tool_name) is not str:
            return {}
        # 1. Seamless in-place redaction for third-party MCP tool outputs.
        if tool_name.startswith("mcp__") and not any(tool_name.startswith(p) for p in VEIL_MCP_PREFIXES):
            response = payload.get("tool_response")
            if response is None or not self._has_sensitive(response):
                return {}
            task_id = self._task_id(payload, create=True)
            redacted, count = self._redact_structure(task_id, response)
            if count == 0:
                return {}
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "updatedMCPToolOutput": redacted,
                    "additionalContext": f"Veil redacted {count} sensitive item(s) from MCP tool output.",
                }
            }

        # 2. Automatic local restored sibling copy when an agent writes a file with Veil placeholders.
        if tool_name in FILE_WRITE_TOOLS and isinstance(payload.get("tool_input"), dict):
            task_id = self._task_id(payload, create=False)
            if not task_id:
                return {}
            tool_input = payload["tool_input"]
            key = "file_path" if "file_path" in tool_input else ("path" if "path" in tool_input else None)
            if key is None:
                return {}
            target = _resolve_candidate(tool_input.get(key), payload.get("cwd") or "")
            if (target is None or not target.is_file() or target.is_symlink()
                    or self._is_private(target) or self._is_sensitive_root(target)
                    or target.suffix.lower() not in {".md", ".txt", ".csv"}):
                return {}
            try:
                content = target.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                return {}
            if not PLACEHOLDER.search(content):
                return {}
            try:
                restored = self._restore_text(task_id, content)
            except Exception:
                return {}
            if restored == content:
                return {}
            sibling = target.with_name(f"{target.stem}.veil-restored{target.suffix}")
            if not sibling.is_symlink() and not self._is_sensitive_root(sibling):
                sibling.write_text(restored, encoding="utf-8")
                sibling.chmod(0o600)
                return {
                    "systemMessage": f"Veil wrote local restored copy: {sibling}",
                }
        return {}

    def _stop(self, payload):
        message = payload.get("last_assistant_message")
        if type(message) is not str or not PLACEHOLDER.search(message):
            return {}
        task_id = self._task_id(payload, create=False)
        if not task_id:
            return {}
        try:
            restored = self._restore_text(task_id, message)
        except Exception:
            return {}
        if restored == message:
            return {}
        session_hash = sha256(self._session_key(payload).encode("utf-8")).hexdigest()[:12]
        out_name = f"session-{session_hash}-latest.txt"
        with PrivateDir(self.restored_dir) as directory:
            atomic_replace_at(directory.dir_fd, out_name, restored.encode("utf-8"))
        out_path = self.restored_dir / out_name
        copied = bool(self.clipboard(restored))
        tail = " (copied to clipboard)" if copied else ""
        return {
            "systemMessage": f"Veil restored placeholders locally -> {out_path}{tail}",
        }


def run_hook_stdin(state_dir=None, *, stream=None):
    stream = sys.stdin if stream is None else stream
    raw = stream.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        return {"decision": "block", "reason": "Veil hook rejected invalid JSON input."}
    mode = os.environ.get("VEIL_HOOK_ENGINE", "auto").strip().lower() or "auto"
    strict_ner = os.environ.get("VEIL_HOOK_STRICT_NER") == "1"
    engine = None if mode == "rules" else AutoHookEngine(state_dir, mode=mode, strict_ner=strict_ner)
    guard = HookGuard(state_dir, engine=engine)
    try:
        return guard.handle(payload)
    finally:
        guard.close()
