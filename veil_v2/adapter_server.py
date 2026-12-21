"""Loopback upload surface used by browser and future UI adapters."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
from pathlib import Path
import re
import socket
from urllib.parse import unquote, urlsplit

from .authority import Rejected
from .config import CREDENTIAL, LOOPBACK
from .workspace import WorkspaceError


MAX_UPLOAD = 64 * 1024 * 1024
MAX_TEXT = 1024 * 1024
UPLOAD = re.compile(r"^/v1/workspaces/([a-f0-9]{32})/upload$")
STATUS = re.compile(r"^/v1/workspaces/([a-f0-9]{32})/status$")
MIRROR = re.compile(r"^/v1/workspaces/([a-f0-9]{32})/mirror/(inbox/[a-f0-9]{16}\.[a-z0-9]{1,8})$")
TEXT = re.compile(r"^/v1/workspaces/([a-f0-9]{32})/text$")
RESTORE = re.compile(r"^/v1/workspaces/([a-f0-9]{32})/restore$")


def _wire(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


class AdapterServer(ThreadingHTTPServer):
    daemon_threads = False

    def __init__(self, address, workspace, *, token):
        if address[0] not in LOOPBACK:
            raise ValueError("adapter server must bind loopback")
        if type(token) is not str or CREDENTIAL.fullmatch(token) is None:
            raise ValueError("adapter token required")
        self.workspace = workspace
        self.token = token
        self.address_family = socket.AF_INET6 if address[0] == "::1" else socket.AF_INET
        super().__init__(("127.0.0.1" if address[0] == "localhost" else address[0], address[1]), AdapterHandler)


class AdapterHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        return

    def _origin(self):
        value = self.headers.get("Origin")
        if value is None:
            return None
        if re.fullmatch(r"(?:chrome|moz)-extension://[a-z]{16,64}", value) is None:
            self._reject(403, "origin_forbidden")
            return None
        return value

    def _auth(self):
        values = self.headers.get_all("X-Veil-Adapter-Token", [])
        if (len(values) != 1 or not values[0].isascii()
                or not hmac.compare_digest(values[0], self.server.token)):
            raise WorkspaceError("adapter_auth_required")

    def _reply(self, status, value, *, origin=None):
        body = _wire(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _binary_reply(self, status, body, *, origin=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _reject(self, status, code):
        self._reply(status, {"error": {"type": code, "message": code}})

    def do_OPTIONS(self):
        origin = self._origin()
        if origin is None:
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Veil-Adapter-Token, X-Veil-Adapter, X-Veil-Filename")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def do_GET(self):
        origin = self._origin()
        if origin is None and self.headers.get("Origin") is not None:
            return
        try:
            path = unquote(urlsplit(self.path).path)
            if path == "/healthz":
                engine = self.server.workspace.engine
                self._reply(200, {
                    "ok": True,
                    "ner_enabled": bool(engine is not None and getattr(engine, "ner", None) is not None),
                }, origin=origin)
                return
            self._auth()
            match = STATUS.fullmatch(path)
            if match is not None:
                self._reply(200, self.server.workspace.status(match[1]), origin=origin)
                return
            match = MIRROR.fullmatch(path)
            if match is not None:
                self._binary_reply(200, self.server.workspace.read_mirror(match[1], match[2]), origin=origin)
                return
            raise WorkspaceError("endpoint_forbidden")
        except WorkspaceError as exc:
            self._reject(403 if str(exc) in {"adapter_auth_required", "origin_forbidden"} else 400, str(exc))
        except (OSError, ValueError, Rejected):
            self._reject(400, "request_rejected")

    def do_POST(self):
        origin = self._origin()
        if origin is None and self.headers.get("Origin") is not None:
            return
        try:
            self._auth()
            path = urlsplit(self.path).path
            text_match = TEXT.fullmatch(path)
            if text_match is not None:
                return self._text(text_match[1], origin)
            restore_match = RESTORE.fullmatch(path)
            if restore_match is not None:
                return self._restore(restore_match[1], origin)
            match = UPLOAD.fullmatch(path)
            if match is None:
                raise WorkspaceError("endpoint_forbidden")
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal():
                raise WorkspaceError("invalid_request_framing")
            size = int(lengths[0])
            if not 0 < size <= MAX_UPLOAD or self.headers.get_content_type() != "application/octet-stream":
                raise WorkspaceError("upload_rejected")
            adapter = self.headers.get("X-Veil-Adapter")
            filename = self.headers.get("X-Veil-Filename")
            if adapter is None or filename is None:
                raise WorkspaceError("adapter_headers_required")
            self.server.workspace.authorize(match[1], adapter)
            content = self.rfile.read(size)
            if len(content) != size:
                raise WorkspaceError("incomplete_upload")
            mirror = self.server.workspace.materialize_bytes(match[1], filename, content)
            safe_stem = Path(filename).stem or "redacted"
            self._reply(200, {"task_id": mirror.task_id, "mirror": mirror.relative_path,
                              "filename": f"{safe_stem}{mirror.suffix}",
                              "source_sha256": mirror.source_sha256, "status": "PROTECTED"}, origin=origin)
        except WorkspaceError as exc:
            self._reject(403 if str(exc) in {"adapter_auth_required", "origin_forbidden"} else 400, str(exc))
        except (OSError, ValueError, Rejected):
            self._reject(400, "request_rejected")

    def _text(self, task_id, origin):
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal():
            raise WorkspaceError("invalid_request_framing")
        size = int(lengths[0])
        if not 0 < size <= MAX_TEXT or self.headers.get_content_type() != "application/json":
            raise WorkspaceError("text_rejected")
        adapter = self.headers.get("X-Veil-Adapter")
        if adapter is None:
            raise WorkspaceError("adapter_headers_required")
        self.server.workspace.authorize(task_id, adapter)
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise WorkspaceError("incomplete_text")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            raise WorkspaceError("invalid_text_json") from None
        if not isinstance(value, dict) or set(value) != {"text"} or not isinstance(value["text"], str):
            raise WorkspaceError("invalid_text_shape")
        self._reply(200, {"text": self.server.workspace.protect_text(task_id, value["text"]),
                          "status": "PROTECTED"}, origin=origin)

    def _restore(self, task_id, origin):
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal():
            raise WorkspaceError("invalid_request_framing")
        size = int(lengths[0])
        if not 0 < size <= MAX_TEXT or self.headers.get_content_type() != "application/json":
            raise WorkspaceError("restore_rejected")
        adapter = self.headers.get("X-Veil-Adapter")
        if adapter is None:
            raise WorkspaceError("adapter_headers_required")
        self.server.workspace.authorize(task_id, adapter)
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise WorkspaceError("incomplete_restore")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            raise WorkspaceError("invalid_restore_json") from None
        if not isinstance(value, dict) or set(value) != {"text"} or not isinstance(value["text"], str):
            raise WorkspaceError("invalid_restore_shape")
        self._reply(200, {"text": self.server.workspace.restore_display_text(task_id, value["text"]),
                          "status": "RESTORED_LOCAL_ONLY"}, origin=origin)


def serve(address, workspace, *, token):
    server = AdapterServer(address, workspace, token=token)
    try:
        server.serve_forever(poll_interval=.1)
    finally:
        server.server_close()
