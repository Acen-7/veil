"""Loopback HTTP gateway for standard Anthropic and OpenAI API requests."""

from collections import Counter
from contextlib import contextmanager
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import re
import secrets
import socket
import sqlite3
from threading import BoundedSemaphore, Lock
from time import monotonic
from urllib.parse import urlsplit

from .authority import COMMITTED_SENT, RELEASED, UNCERTAIN_COUNTED, Rejected, SinkRejected, TOKEN, require
from .config import CREDENTIAL, LOOPBACK, validate_client_tokens
from .credentials import read_oauth_token
from .engine import DetectionError, DetectorBusy
from .transport import MAX_BODY, MESSAGES, RESPONSES, Transport, endpoint, wire

OFFICIAL = {"api.anthropic.com": MESSAGES, "api.openai.com": RESPONSES}
ANTHROPIC_VERSION = "2023-06-01"
BETA_HEADERS = {
    "anthropic-beta": frozenset({
        "claude-code-20250219", "interleaved-thinking-2025-05-14", "context-management-2025-06-27",
        "thinking-token-count-2026-05-13", "effort-2025-11-24", "prompt-caching-2024-07-31",
        "extended-cache-ttl-2025-04-11", "fine-grained-tool-streaming-2025-05-14",
        "token-efficient-tools-2025-02-19", "max-tokens-3-5-sonnet-2024-07-15", "pdfs-2024-09-25",
        "output-128k-2025-02-19", "computer-use-2025-01-24", "mcp-client-2025-04-04", "files-api-2025-04-14",
        "structured-outputs-2025-11-13", "compact-2026-01-12",
    }),
    "openai-beta": frozenset({"responses=v1", "assistants=v2"}),
}
OPENAI_NATIVE_HEADERS = frozenset({
    "originator", "x-codex-exclude-stream-fields", "x-codex-exclude", "x-codex-beta-features",
    "x-openai-internal-codex-responses-lite", "x-client-request-id", "session-id", "thread-id",
    "x-codex-window-id", "x-codex-turn-metadata", "user-agent",
})
BEARER = re.compile(r"Bearer ([!-~]+)", re.IGNORECASE | re.ASCII)
CONTROL_FILE = "control.token"
CLIENT_FILE = "client.token"
CLIENT_TIMEOUT = 15
UPSTREAM_TIMEOUT = 20
MAX_DETECT_BODY = 256 * 1024


class Upstream:
    @staticmethod
    def validate_url(url):
        require(type(url) is str and url.isascii() and all(ord(c) > 32 for c in url)
                and "\\" not in url and "?" not in url and "#" not in url, "unapproved_upstream")
        parsed = urlsplit(url)
        host = parsed.hostname
        if host == "localhost":
            host = "127.0.0.1"
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = False
        require(parsed.scheme in ("http", "https") and
                (loopback or (host in OFFICIAL and parsed.scheme == "https" and parsed.port in (443, None)))
                and parsed.path in ("", "/", "/v1", "/v1/") and not parsed.query and not parsed.fragment
                and parsed.username is None and parsed.password is None, "unapproved_upstream")
        require(parsed.port != 0, "unapproved_upstream")
        return parsed, host, loopback

    @staticmethod
    def validate_proxy(url):
        require(type(url) is str and url.isascii() and all(ord(c) > 32 for c in url)
                and "\\" not in url and "?" not in url and "#" not in url, "unapproved_proxy")
        parsed = urlsplit(url)
        host = parsed.hostname
        if host == "localhost":
            host = "127.0.0.1"
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = False
        require(parsed.scheme in ("http", "https") and loopback and parsed.port not in (None, 0)
                and parsed.path in ("", "/") and not parsed.query and not parsed.fragment
                and parsed.username is None and parsed.password is None, "unapproved_proxy")
        return parsed, host

    def __init__(self, url, *, api_key=None, auth_mode="api_key", token_file=None,
                 proxy=None, timeout=UPSTREAM_TIMEOUT):
        parsed, host, loopback = self.validate_url(url)
        require(auth_mode in ("api_key", "oauth_bearer"), "unknown_upstream_auth_mode")
        if auth_mode == "oauth_bearer":
            require(loopback or (host == "api.openai.com" and parsed.scheme == "https"),
                    "oauth_bearer_requires_openai_https")
            require(token_file is not None, "oauth_token_file_required")
        elif not loopback:
            prefix = "sk-ant-api" if host == "api.anthropic.com" else "sk-"
            require(isinstance(api_key, str) and api_key.startswith(prefix)
                    and api_key.isascii() and not any(c.isspace() for c in api_key), "standard_api_key_required")
        self.host = host
        self.authority = f"[{host}]" if ":" in host else host
        self.port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.scheme = parsed.scheme
        self.key = api_key
        self.auth_mode = auth_mode
        self.token_file = token_file
        if proxy is None:
            self.proxy = None
        else:
            proxy_parsed, proxy_host = self.validate_proxy(proxy)
            self.proxy = (proxy_parsed.scheme, proxy_host, proxy_parsed.port)
        self.timeout = timeout

    def _oauth_token(self):
        require(self.token_file is not None, "oauth_token_file_required")
        return read_oauth_token(self.token_file)

    def oauth_token(self):
        return self._oauth_token()

    def recipient(self, protocol):
        require(self.host not in OFFICIAL or OFFICIAL[self.host] == protocol, "protocol_upstream_mismatch")
        return f"{self.scheme}://{self.authority}:{self.port}{protocol}"

    def headers(self, request_headers, protocol, *, oauth_token=None):
        headers = {"Content-Type": "application/json", "Accept-Encoding": "identity", "Connection": "close"}
        versions = request_headers.get_all("anthropic-version", [])
        require(versions in ([], [ANTHROPIC_VERSION]), "invalid_api_header")
        if versions or protocol == MESSAGES:
            headers["anthropic-version"] = ANTHROPIC_VERSION
        for name, allowed in BETA_HEADERS.items():
            values = request_headers.get_all(name, [])
            require(len(values) <= 1, "invalid_api_header")
            if values:
                require(len(values[0]) <= 512, "invalid_api_header")
                tokens = [token.strip(" \t") for token in values[0].split(",")]
                require(all(token in allowed for token in tokens), "invalid_api_header")
                headers[name] = ",".join(tokens)
        if protocol == RESPONSES and self.host == "api.openai.com":
            for name in OPENAI_NATIVE_HEADERS:
                values = request_headers.get_all(name, [])
                require(len(values) <= 1, "invalid_api_header")
                if values:
                    value = values[0]
                    require(value.isascii() and len(value) <= 16384
                            and all(ord(char) >= 0x20 for char in value), "invalid_api_header")
                    headers[name] = value
        if self.auth_mode == "oauth_bearer":
            require(protocol == RESPONSES, "oauth_bearer_requires_responses")
            headers["Authorization"] = "Bearer " + (oauth_token if oauth_token is not None else self._oauth_token())
        elif self.key:
            if protocol == MESSAGES:
                headers["x-api-key"] = self.key
            else:
                headers["Authorization"] = "Bearer " + self.key
        return headers

    def _connection(self):
        if self.proxy is not None:
            _proxy_scheme, proxy_host, proxy_port = self.proxy
            # An HTTP proxy only carries the CONNECT handshake in cleartext.
            # After CONNECT succeeds, the request still needs TLS to the HTTPS
            # upstream. HTTPConnection would send plaintext through the tunnel
            # and causes the upstream to reset the connection.
            cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
            connection = cls(proxy_host, proxy_port, timeout=self.timeout)
            connection.set_tunnel(self.host, self.port)
            return connection
        cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        return cls(self.host, self.port, timeout=self.timeout)

    def fetch_models(self, path, headers):
        require(path.startswith("/v1/models") and
                (path == "/v1/models" or re.fullmatch(r"/v1/models\?client_version=[0-9.]{1,32}", path)),
                "endpoint_forbidden")
        connection = self._connection()
        try:
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            require(response.getheader("Content-Encoding", "identity").lower() == "identity", "upstream_encoding")
            status = response.status
            content_type = response.getheader("Content-Type", "").split(";", 1)[0].lower()
            chunks = []
            total = 0
            while True:
                chunk = response.read1(8192)
                if not chunk:
                    break
                total += len(chunk)
                require(total <= MAX_BODY, "upstream_body_limit")
                chunks.append(chunk)
            require(response.length in (None, 0), "incomplete_upstream_body")
            return status, content_type, b"".join(chunks)
        finally:
            connection.close()

    def send(self, ledger, decision, recipient, path, payload, headers, *, on_allow=None, on_uncertain=None):
        # The target passed to the claim is derived from the actual configured
        # socket, never an inbound header or a caller-chosen recipient.
        require(self.recipient(endpoint(path)) == recipient, "recipient_destination_mismatch")
        connection = self._connection()
        try:
            try:
                connection.connect()
            except OSError:
                ledger.finish(decision, RELEASED, zero_byte_connect_failure=True)
                raise
            try:
                with ledger.send_claim(decision, recipient, payload):
                    if on_allow is not None:
                        on_allow()
                    connection.request("POST", path, body=payload, headers=headers)
                response = connection.getresponse()
                require(response.getheader("Content-Encoding", "identity").lower() == "identity", "upstream_encoding")
                status = response.status
                content_type = response.getheader("Content-Type", "").split(";", 1)[0].lower()
                chunks = []
                total = 0
                while True:
                    chunk = response.read1(8192)
                    if not chunk:
                        break
                    total += len(chunk)
                    require(total <= MAX_BODY, "upstream_body_limit")
                    chunks.append(chunk)
                require(response.length in (None, 0), "incomplete_upstream_body")
            except BaseException:
                ledger.finish(decision, UNCERTAIN_COUNTED)
                if on_uncertain is not None:
                    on_uncertain()
                raise
            ledger.finish(decision, COMMITTED_SENT)
            return status, content_type, chunks
        finally:
            connection.close()


class Gateway(ThreadingHTTPServer):
    # Wait for in-flight handlers before tearing down the ledger and vault.
    daemon_threads = False

    def __init__(self, address, upstream, engine, ledger, *, protocol="auto", workers=8,
                 vault=None, audit=None, control_token=None, config=None, client_tokens=None,
                 workspace=None):
        require(address[0] in LOOPBACK, "gateway_must_bind_loopback")
        require(protocol in ("auto", "openai", "anthropic"), "unknown_protocol")
        host = "127.0.0.1" if address[0] == "localhost" else address[0]
        if host == "::1":
            self.address_family = socket.AF_INET6
        if client_tokens is None and config is not None:
            client_tokens = config.client_tokens
        tokens = validate_client_tokens(client_tokens)
        self._client_key = secrets.token_bytes(32)
        self.authorized_clients = frozenset(self._fingerprint(token) for token in tokens)
        self.upstream = upstream
        self.transport = Transport(engine, ledger, vault=vault)
        self.mode = protocol
        self.config = config
        self.workspace = workspace
        self.audit = audit
        self.control_token = control_token
        self.started = monotonic()
        self.pending_signal = False
        self.workers = BoundedSemaphore(workers)
        self.active_turns = set()
        self.session_lock = Lock()
        super().__init__((host, address[1]), Handler)

    def record(self, event, **fields):
        if self.audit is not None:
            self.audit.log(event, **fields)

    def revoke(self, reason, **fields):
        with self.transport.lock:
            epoch = self.transport.revoke()
            self.record("POLICY_REVOKED", policy_epoch=epoch, reason_code=reason, **fields)
            return epoch

    def service_actions(self):
        if self.pending_signal:
            self.pending_signal = False
            self.revoke("sighup")

    def status(self):
        with self.transport.lock:
            self.transport._refresh()
            policy_epoch = self.transport.epoch
            sessions = len(self.transport.sessions)
            prefixes = sum(len(session.histories) for session in self.transport.sessions.values())
            vault_stats = self.transport.vault.stats()
        protocols = [name for name in (MESSAGES, RESPONSES)
                     if self.mode in ("auto", "anthropic" if name == MESSAGES else "openai")
                     and OFFICIAL.get(self.upstream.host, name) == name]
        return {"uptime_seconds": monotonic() - self.started, "protocol_allowlist": protocols,
                "upstream_auth_mode": self.upstream.auth_mode,
                "policy_epoch": policy_epoch, "vault": vault_stats,
                "engine": self.transport.engine.stats(), "prefix_cache": {"sessions": sessions, "entries": prefixes},
                "audit": self.audit.summarize() if self.audit is not None else {},
                "workspace_binding": self.workspace is not None,
        }

    def _fingerprint(self, credential):
        return hmac.digest(self._client_key, credential.encode("ascii"), "sha256").hex()

    def client_id(self, credential, *, oauth_token=None):
        if self.upstream.auth_mode == "oauth_bearer":
            expected = oauth_token if oauth_token is not None else self.upstream.oauth_token()
            require(hmac.compare_digest(credential, expected), "client_auth_required")
            return self._fingerprint(credential)
        fingerprint = self._fingerprint(credential)
        authorized = False
        for expected in self.authorized_clients:
            authorized |= hmac.compare_digest(fingerprint, expected)
        require(authorized, "client_auth_required")
        return fingerprint

    @contextmanager
    def session_turn(self, client_id, session, recipient):
        key = (client_id, session, recipient)
        with self.session_lock:
            require(key not in self.active_turns, "session_busy")
            self.active_turns.add(key)
        try:
            yield
        finally:
            with self.session_lock:
                self.active_turns.remove(key)

    def handle_error(self, request, client_address):
        # The standard handler writes unsanitized exception details to stderr.
        return


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(CLIENT_TIMEOUT)
        self.request_id = secrets.token_hex(16)
        self.started = monotonic()
        self.audit_fields = {}
        super().setup()

    def log_message(self, *_):
        return

    def record(self, event, **fields):
        self.server.record(event, request_id=self.request_id, latency_ms=(monotonic() - self.started) * 1000,
                           **(self.audit_fields | fields))

    def send_error(self, _code, _message=None, _explain=None):
        self.reject(403, "method_or_request_forbidden")

    def reply(self, status, content_type, payload):
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Veil-Request-Id", self.request_id)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def json_reply(self, status, data):
        self.reply(status, "application/json", wire(data))

    def reject(self, status, code, *, event="EGRESS_BLOCK"):
        try:
            self.record(event, reason_code=code, status_code=status)
        except (OSError, ValueError):
            status, code = 503, "gateway_io_failed"
        self.json_reply(status, {"error": {"type": code, "message": code}})

    def handle_expect_100(self):
        self.reject(403, "expect_unsupported")
        return False

    def exact_path(self):
        # BaseHTTPRequestHandler normalizes leading slashes.
        return self.requestline.split()[1]

    def do_GET(self):
        path = self.exact_path()
        try:
            if path == "/healthz":
                self.json_reply(200, {"ok": True, "policy_epoch": self.server.transport.ledger.epoch(),
                                      "engine": self.server.transport.engine.stats()})
            elif path == "/v2/status":
                self.json_reply(200, self.server.status())
            elif path == "/v1/models" or re.fullmatch(r"/v1/models\?client_version=[0-9.]{1,32}", path):
                client_id = self.server.client_id(self.client_credential())
                del client_id
                headers = self.server.upstream.headers(self.headers, RESPONSES)
                status, content_type, payload = self.server.upstream.fetch_models(path, headers)
                require(status == 200 and content_type == "application/json", "upstream_rejected")
                self.reply(status, content_type, payload)
            else:
                self.reject(403, "endpoint_forbidden")
        except Rejected as exc:
            self.reject(401 if str(exc) == "client_auth_required" else 403, "client_auth_required"
                        if str(exc) == "client_auth_required" else "endpoint_forbidden")
        except (OSError, sqlite3.Error, http.client.HTTPException):
            self.reject(503, "gateway_io_failed")

    def do_POST(self):
        path = self.exact_path()
        if path == "/v2/revoke":
            self.control()
            return
        if path == "/v2/detect":
            self.detect_local()
            return
        try:
            protocol = endpoint(path, self.server.mode)
        except Rejected:
            self.reject(403, "endpoint_forbidden")
            return
        try:
            oauth_token = (self.server.upstream.oauth_token()
                           if self.server.upstream.auth_mode == "oauth_bearer" else None)
            client_id = self.server.client_id(self.client_credential(), oauth_token=oauth_token)
        except Rejected:
            self.reject(401, "client_auth_required")
            return
        try:
            recipient = self.server.upstream.recipient(protocol)
        except Rejected:
            self.reject(403, "endpoint_forbidden")
            return
        self.audit_fields.update(protocol=protocol, recipient={
            "api.anthropic.com": "anthropic", "api.openai.com": "openai",
        }.get(self.server.upstream.host, "loopback"))
        if not self.server.workers.acquire(blocking=False):
            self.reject(429, "gateway_busy")
            return
        try:
            self.adjudicate(protocol, recipient, client_id, oauth_token=oauth_token)
        except DetectorBusy:
            self.reject(429, "detector_busy")
        except DetectionError:
            self.reject(503, "detector_failed")
        except (Rejected, ValueError, TypeError, KeyError, RecursionError, IndexError, AttributeError):
            self.reject(400, "request_rejected")
        except (http.client.HTTPException, OSError, sqlite3.Error):
            self.reject(502, "gateway_io_failed")
        finally:
            self.server.workers.release()

    def control(self):
        tokens = self.headers.get_all("X-Veil-Control-Token", [])
        expected = self.server.control_token
        if (expected is None or len(tokens) != 1 or not tokens[0].isascii()
                or not hmac.compare_digest(tokens[0], expected)
                or self.headers.get_all("Content-Length", []) not in ([], ["0"])
                or self.headers.get_all("Transfer-Encoding")):
            self.reject(403, "control_forbidden")
            return
        try:
            epoch = self.server.revoke("control_request", request_id=self.request_id, status_code=200)
        except (OSError, ValueError, sqlite3.Error):
            self.reject(503, "gateway_io_failed")
            return
        self.json_reply(200, {"ok": True, "policy_epoch": epoch})

    def _control_authorized(self):
        tokens = self.headers.get_all("X-Veil-Control-Token", [])
        expected = self.server.control_token
        return (expected is not None and len(tokens) == 1 and tokens[0].isascii()
                and hmac.compare_digest(tokens[0], expected))

    def detect_local(self):
        if not self._control_authorized():
            try:
                oauth_token = (self.server.upstream.oauth_token()
                               if self.server.upstream.auth_mode == "oauth_bearer" else None)
                self.server.client_id(self.client_credential(), oauth_token=oauth_token)
            except (Rejected, OSError):
                self.reject(401, "client_auth_required")
                return
        h = self.headers
        lengths = h.get_all("Content-Length", [])
        try:
            require(len(lengths) == 1 and lengths[0].isascii() and lengths[0].isdecimal() and len(lengths[0]) <= 8
                    and not h.get_all("Transfer-Encoding")
                    and h.get("Content-Encoding", "identity") == "identity"
                    and h.get_content_type() == "application/json", "invalid_request_framing")
            size = int(lengths[0])
            require(0 < size <= MAX_DETECT_BODY, "request_body_limit")
            raw = self.rfile.read(size)
            require(len(raw) == size, "incomplete_request")
            import json
            body = json.loads(raw.decode("utf-8"))
            require(isinstance(body, dict) and set(body) == {"text"} and isinstance(body["text"], str),
                    "invalid_detect_shape")
        except (Rejected, UnicodeError, ValueError):
            self.reject(400, "request_rejected")
            return
        if not self.server.workers.acquire(blocking=False):
            self.reject(429, "gateway_busy")
            return
        try:
            engine = self.server.transport.engine
            spans = engine.detect(body["text"])
            self.json_reply(200, {
                "spans": [{"start": s.start, "end": s.end, "label": s.label} for s in spans],
                "detector_version": engine.detector_version,
                "ner_enabled": engine.ner is not None,
            })
        except DetectorBusy:
            self.reject(429, "detector_busy")
        except DetectionError:
            self.reject(503, "detector_failed")
        finally:
            self.server.workers.release()

    def client_credential(self):
        credentials = []
        for name, pattern in (("x-api-key", CREDENTIAL), ("X-Veil-Client-Token", CREDENTIAL),
                              ("Authorization", BEARER)):
            values = self.headers.get_all(name, [])
            require(len(values) <= 1, "client_auth_required")
            if values:
                match = pattern.fullmatch(values[0])
                require(match is not None, "client_auth_required")
                credentials.append(match[1] if name == "Authorization" else match[0])
        # Conflicting identities cannot select a restoration session.
        require(credentials and all(hmac.compare_digest(credentials[0], item) for item in credentials[1:]),
                "client_auth_required")
        return credentials[0]

    def adjudicate(self, protocol, recipient, client_id, *, oauth_token=None):
        h = self.headers
        headers = self.server.upstream.headers(h, protocol, oauth_token=oauth_token)
        lengths = h.get_all("Content-Length", [])
        sessions = h.get_all("X-Veil-Case", []) + h.get_all("X-Veil-Session", [])
        task_ids = h.get_all("X-Veil-Task-Id", [])
        adapters = h.get_all("X-Veil-Adapter", [])
        require(len(task_ids) <= 1 and len(adapters) <= 1 and len(task_ids) == len(adapters),
                "invalid_protected_task_header")
        if task_ids:
            require(self.server.workspace is not None, "protected_workspace_unavailable")
            self.server.workspace.authorize(task_ids[0], adapters[0])
        require(len(lengths) == 1 and lengths[0].isascii() and lengths[0].isdecimal() and len(lengths[0]) <= 8
                and not h.get_all("Transfer-Encoding") and h.get("Content-Encoding", "identity") == "identity"
                and h.get_content_type() == "application/json" and len(sessions) <= 1, "invalid_request_framing")
        size = int(lengths[0])
        require(0 < size <= MAX_BODY, "request_body_limit")
        raw = self.rfile.read(size)
        require(len(raw) == size, "incomplete_request")
        session = sessions[0] if sessions else "default"
        transport = self.server.transport
        upstream = self.server.upstream
        with self.server.session_turn(client_id, session, recipient):
            prepared = transport.prepare(protocol, raw, session, recipient,
                                         client_id=client_id, request_id=self.request_id)
            aliases = (TOKEN.fullmatch(token)[1].rsplit("_", 1)[0] for token in prepared.plan.aliases)
            self.audit_fields.update(policy_epoch=prepared.decision.policy_epoch,
                                     payload_sha256=prepared.decision.payload_sha256,
                                     entity_counts=dict(Counter(aliases)))
            try:
                status, content_type, chunks = upstream.send(
                    transport.ledger, prepared.decision, recipient, self.path, prepared.payload, headers,
                    on_allow=lambda: self.record("EGRESS_ALLOW"),
                    on_uncertain=lambda: self.record("UNCERTAIN_COUNTED", reason_code="send_uncertain"),
                )
                if status != 200 or content_type not in {"text/event-stream", "application/json"}:
                    self.reject(502, "upstream_rejected")
                    return
                payload = transport.accept(prepared, chunks, streaming=content_type == "text/event-stream")
            except SinkRejected:
                self.reject(502, "sink_rejected", event="SINK_DENIED")
                return
            except (Rejected, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError,
                    http.client.HTTPException, OSError, sqlite3.Error):
                self.reject(502, "upstream_response_rejected")
                return
            self.reply(status, content_type, payload)


def main():
    # Retain the original Gate 2 module entry point.
    import sys

    from .cli import main as cli_main
    return cli_main(["serve", *sys.argv[1:]])


if __name__ == "__main__":
    raise SystemExit(main())
