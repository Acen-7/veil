"""Gate 3 operations end to end through the loopback listener and module CLI."""

from contextlib import contextmanager
from dataclasses import asdict
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from test_gate2_e2e import CLIENT_KEY, OTHER_CLIENT_KEY, EMAIL, NAME, PHONE, ROOT, MockCloud, request_for, running
from veil_v2 import AuditLog, EncryptedVault, GatewayConfig
from veil_v2.authority import Ledger, Scope
from veil_v2.engine import DetectionError, Engine, Span
from veil_v2.fence import SEATBELT, profile
from veil_v2.gateway import CLIENT_FILE, CONTROL_FILE, Gateway, Upstream
from veil_v2.transport import RESPONSES, wire


def http(url, method, path, *, body=None, headers=None):
    address = urlsplit(url)
    connection = HTTPConnection(address.hostname, address.port, timeout=3)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.getheader("X-Veil-Request-Id"), json.loads(response.read())
    finally:
        connection.close()


@contextmanager
def cloud_server():
    with running(ThreadingHTTPServer(("127.0.0.1", 0), MockCloud)) as server:
        server.captures = []
        server.captured = Event()
        yield server, f"http://127.0.0.1:{server.server_port}"


class OpsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(dir=ROOT)))
        self.vault = self.root / "state"
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("VEIL_")}

    def invoke(self, *args):
        result = subprocess.run([sys.executable, "-m", "veil_v2", *map(str, args)],
                                cwd=ROOT, env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    @contextmanager
    def serve(self, upstream):
        with subprocess.Popen([sys.executable, "-m", "veil_v2", "serve", "--listen", "127.0.0.1:0",
                               "--vault-dir", str(self.vault), "--upstream", upstream, "--no-ner", "--no-has"],
                              cwd=ROOT, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True) as process:
            try:
                ready, _, _ = select.select([process.stdout], [], [], 8)
                self.assertTrue(ready, "gateway startup timed out")
                line = process.stdout.readline()
                self.assertTrue(line.startswith("Listening on http://"), line)
                yield process, line.removeprefix("Listening on ").strip()
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=8)
            self.assertEqual(process.returncode, 0, process.stderr.read())

    def test_json_env_and_cli_override_validation(self):
        config = self.root / "config.json"
        config.write_text(json.dumps({"upstream_url": "http://localhost:8080", "policy_mode": "analysis",
                                      "max_concurrency": 2, "client_tokens": [CLIENT_KEY]}))
        settings = GatewayConfig.load(config, environ={"VEIL_VAULT_TTL_HOURS": "0.5", "VEIL_MAX_CONCURRENCY": "3"},
                                      listen="[::1]:0", max_concurrency=4)
        self.assertEqual((settings.listen_host, settings.listen_port, settings.policy_mode,
                          settings.max_concurrency, settings.vault_ttl_hours), ("::1", 0, "analysis", 4, .5))
        self.assertNotIn("api_key", asdict(settings))
        self.assertEqual(settings.client_tokens, {CLIENT_KEY})
        self.assertNotIn(CLIENT_KEY, repr(settings))
        from_env = GatewayConfig.load(config, environ={"VEIL_V2_CLIENT_TOKENS": OTHER_CLIENT_KEY})
        self.assertEqual(from_env.client_tokens, {OTHER_CLIENT_KEY})
        for override in ({"listen_host": "0.0.0.0"}, {"upstream_url": "http://example.invalid"},
                         {"upstream_url": "http://localhost:65536"}, {"policy_mode": "passthrough"},
                         {"vault_ttl_hours": float("inf")}, {"vault_ttl_hours": 0},
                         {"max_concurrency": 17}, {"fence_mode": "seatbelt_opt_in"},
                         {"client_tokens": []}, {"client_tokens": ["invalid token"]}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                GatewayConfig.load(config, environ={}, **override)

    def test_optional_installer_uses_launcher_python_selection(self):
        checkout = self.root / "checkout"
        scripts = checkout / "scripts"
        scripts.mkdir(parents=True)
        for filename in ("install.sh", "veil-v2"):
            shutil.copyfile(ROOT / "scripts" / filename, scripts / filename)
        for filename in ("local_redact.py", "safe_redact_mcp.py"):
            (checkout / filename).touch()
        launcher = scripts / "veil-v2"
        launcher.chmod(0o644)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        (bin_dir / "python3").write_text("""#!/bin/sh
case "$3" in
    *"3, 12"*) exit 1 ;;
    *) exit 0 ;;
esac
""")
        (bin_dir / "python3").chmod(0o755)
        next_python = bin_dir / "python3.14"
        next_python.write_text("#!/bin/sh\nexit 0\n")
        next_python.chmod(0o755)
        sandbox_home = self.root / "install-home"
        env = self.env | {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(sandbox_home)}
        link = sandbox_home / ".local" / "bin" / "veil-v2"
        installer = ["/bin/bash", str(scripts / "install.sh")]

        def run(args, overrides=None):
            return subprocess.run(args, cwd=checkout, env=env | (overrides or {}),
                                  text=True, capture_output=True, timeout=8)

        result = run(installer)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(launcher.stat().st_mode), 0o644)
        self.assertFalse(link.is_symlink())
        for bad_python in ("", str(bin_dir / "python3"), str(bin_dir / "missing")):
            result = run(installer + ["--with-v2"], {"VEIL_V2_PYTHON": bad_python})
            self.assertEqual(result.returncode, 1)
            self.assertIn("Veil V2 requires Python 3.12 or later", result.stderr)
            self.assertFalse(link.is_symlink())
        venv_bin = checkout / ".venv" / "bin"
        venv_bin.mkdir(parents=True)
        (venv_bin / "python").symlink_to(bin_dir / "python3")
        result = run(["/bin/sh", str(launcher), "--check-python"])
        self.assertEqual(result.returncode, 1)
        result = run(["/bin/sh", str(launcher), "--check-python"], {"VEIL_V2_PYTHON": str(next_python)})
        self.assertEqual(result.returncode, 0, result.stderr)
        (venv_bin / "python").unlink()
        result = run(installer + ["--with-v2"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(link.resolve(), launcher)

    def test_fence_runs_child_with_loopback_port_and_rejects_nesting(self):
        base = [sys.executable, "-B", "-m", "veil_v2"]
        for args, error in ((["serve", "--fence-mode", "seatbelt_opt_in"], "unrecognized arguments"),
                            (["fence", "--port", "0", "--", "/usr/bin/true"], "loopback port"),
                            (["fence", "--port", "8787"], "requires a command")):
            proc = subprocess.run(base + args, cwd=ROOT, env=self.env, text=True, capture_output=True, timeout=8)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(error, proc.stderr)

        with socket.socket() as allowed, socket.socket() as denied:
            for listener in (allowed, denied):
                listener.bind(("127.0.0.1", 0))
                listener.listen()
            port = allowed.getsockname()[1]
            script = """
import socket
import sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2):
    pass
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=2)
except PermissionError:
    pass
else:
    raise AssertionError("unexpected direct connection")
"""
            command = base + ["fence", "--port", str(port), "--"]
            proc = subprocess.run(command + [sys.executable, "-B", "-c", script, str(port),
                                             str(denied.getsockname()[1])],
                                  cwd=ROOT, env=self.env, text=True, capture_output=True, timeout=8)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            proc = subprocess.run([SEATBELT, "-p", profile(port), *command, "/usr/bin/true"],
                                  cwd=ROOT, env=self.env, text=True, capture_output=True, timeout=8)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn("existing Seatbelt sandbox", proc.stderr)

    def test_serve_default_requires_detector_weights(self):
        missing = self.root / "missing-model"
        result = subprocess.run([sys.executable, "-B", "-m", "veil_v2", "serve",
                                 "--upstream", "http://127.0.0.1:8080", "--vault-dir", str(self.vault),
                                 "--model-dir", str(missing)],
                                cwd=ROOT, env=self.env, text=True, capture_output=True, timeout=8)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.vault.exists())

    def test_serve_status_revoke_sighup_purge_and_audit(self):
        sample = {"model": "fixture-v2", "input": EMAIL}
        with cloud_server() as (cloud, upstream), self.serve(upstream) as (process, url):
            tokenfile = self.vault / CONTROL_FILE
            clientfile = self.vault / CLIENT_FILE
            self.assertEqual(stat.S_IMODE(tokenfile.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(clientfile.stat().st_mode), 0o600)
            client_token = clientfile.read_text().strip()
            self.assertRegex(client_token, r"^[a-f0-9]{48}$")
            headers = {"Content-Type": "application/json", "x-api-key": client_token}
            status, request_id, health = http(url, "GET", "/healthz")
            self.assertEqual(status, 200)
            self.assertTrue(health["ok"])
            self.assertRegex(request_id, r"^[a-f0-9]{32}$")
            epoch = health["policy_epoch"]
            for method, path in (("GET", "/v1/models"), ("POST", "/v1/systemone"), ("PUT", "/healthz"),
                                 ("GET", "//healthz"), ("POST", "/v2/revoke")):
                self.assertEqual(http(url, method, path)[0], 403)
            self.assertEqual(cloud.captures, [])
            self.assertEqual(http(url, "POST", "/v2/revoke", headers={"X-Veil-Control-Token": "wrong"})[0], 403)
            code, request_id, _ = http(url, "POST", RESPONSES, body=wire(sample), headers=headers)
            self.assertEqual(code, 200)
            self.assertNotIn(EMAIL.encode(), cloud.captures[0][1])
            status = self.invoke("status", "--url", url)
            self.assertEqual(status["policy_epoch"], epoch)
            self.assertEqual(status["vault"]["active"], 1)
            self.assertEqual(status["prefix_cache"]["entries"], 1)
            self.assertEqual(status["protocol_allowlist"], ["/v1/messages", RESPONSES])
            self.assertNotIn(EMAIL, json.dumps(status))
            self.assertNotIn(tokenfile.read_text().strip(), json.dumps(status))
            self.assertNotIn(client_token, json.dumps(status))
            self.assertTrue(any(event["request_id"] == request_id for event in status["audit"]["recent"]
                                if event["event"] == "EGRESS_ALLOW"))
            revoked = self.invoke("revoke", "--url", url, "--vault-dir", self.vault)
            self.assertEqual(revoked["policy_epoch"], epoch + 1)
            status = self.invoke("status", "--url", url)
            self.assertEqual(status["prefix_cache"], {"entries": 0, "sessions": 0})
            self.assertEqual(status["vault"]["active"], 0)
            self.assertEqual(http(url, "POST", RESPONSES, body=wire(sample), headers=headers)[0], 200)
            process.send_signal(signal.SIGHUP)
            deadline = monotonic() + 5
            while monotonic() < deadline:
                _, _, health = http(url, "GET", "/healthz")
                if health["policy_epoch"] == epoch + 2:
                    break
                sleep(.02)
            self.assertEqual(health["policy_epoch"], epoch + 2)
            self.assertEqual(self.invoke("status", "--url", url)["prefix_cache"]["entries"], 0)
            expired = EncryptedVault(self.vault, ttl_seconds=1, clock=lambda: 1)
            try:
                expired.issue(Scope("fixture", "loopback", "record"), "EMAIL", EMAIL)
            finally:
                expired.close()
            self.assertEqual(self.invoke("purge", "--vault-dir", self.vault)["deleted"], 1)
        self.assertFalse(tokenfile.exists())
        self.assertFalse(clientfile.exists())
        recent = self.invoke("audit", "--vault-dir", self.vault)
        self.assertEqual(recent["events"]["POLICY_REVOKED"], 2)
        self.assertEqual(recent["events"]["GATEWAY_START"], 1)
        self.assertEqual(recent["events"]["GATEWAY_STOP"], 1)
        self.assertEqual(recent["events"]["VAULT_PURGE"], 1)
        self.assertNotIn(EMAIL, json.dumps(recent))

    def test_serve_authenticates_explicit_client_tokens_from_environment(self):
        self.env["VEIL_V2_CLIENT_TOKENS"] = f"{CLIENT_KEY},{OTHER_CLIENT_KEY}"
        sample = wire({"model": "fixture-v2", "input": "fixture"})
        with cloud_server() as (cloud, upstream), self.serve(upstream) as (_, url):
            self.assertFalse((self.vault / CLIENT_FILE).exists())
            headers = {"Content-Type": "application/json"}
            self.assertEqual(http(url, "POST", RESPONSES, body=sample,
                                  headers=headers | {"x-api-key": "unknown-client"})[0], 401)
            self.assertEqual(cloud.captures, [])
            for token in (CLIENT_KEY, OTHER_CLIENT_KEY):
                self.assertEqual(http(url, "POST", RESPONSES, body=sample,
                                      headers=headers | {"Authorization": f"Bearer {token}"})[0], 200)
            self.assertEqual(len(cloud.captures), 2)

    def test_detector_fail_closed_and_egress_audit(self):
        ledger = Ledger(self.root / "ledger.sqlite3")
        self.addCleanup(ledger.close)
        engine = Engine(use_ner=False, enable_has_fallback=False, workers=1)
        audit = AuditLog(self.root / "audit.jsonl")
        self.addCleanup(audit.close)
        headers = {"Content-Type": "application/json", "x-api-key": CLIENT_KEY}
        with cloud_server() as (cloud, upstream):
            with running(Gateway(("127.0.0.1", 0), Upstream(upstream), engine, ledger, audit=audit,
                                 client_tokens={CLIENT_KEY})) as gateway:
                url = f"http://127.0.0.1:{gateway.server_port}"
                sample = {"model": "fixture-v2", "input": EMAIL}
                self.assertTrue(engine.slots.acquire(blocking=False))
                try:
                    self.assertEqual(http(url, "POST", RESPONSES, body=wire(sample), headers=headers)[0], 429)
                finally:
                    engine.slots.release()
                with patch.object(engine, "detect", side_effect=DetectionError("synthetic failure")):
                    self.assertEqual(http(url, "POST", RESPONSES, body=wire(sample), headers=headers)[0], 503)
                self.assertEqual(cloud.captures, [])
                self.assertEqual(http(url, "GET", "/v2/status")[2]["engine"]["backpressure"], 1)
                drop = request_for(RESPONSES, model="drop")
                self.assertEqual(http(url, "POST", RESPONSES, body=wire(drop), headers=headers)[0], 502)
        recent = audit.summarize()["recent"]
        self.assertEqual([event["event"] for event in recent],
                         ["EGRESS_BLOCK", "EGRESS_BLOCK", "EGRESS_ALLOW", "UNCERTAIN_COUNTED", "EGRESS_BLOCK"])
        self.assertEqual([item["reason_code"] for item in recent[:2]], ["detector_busy", "detector_failed"])

    def test_untrusted_sink_denial_is_audited(self):
        ledger = Ledger(self.root / "ledger.sqlite3")
        self.addCleanup(ledger.close)
        engine = Engine(use_ner=False, enable_has_fallback=False)
        audit = AuditLog(self.root / "audit.jsonl")
        self.addCleanup(audit.close)
        with cloud_server() as (_, upstream), running(
            Gateway(("127.0.0.1", 0), Upstream(upstream), engine, ledger, audit=audit,
                    config=GatewayConfig(upstream, client_tokens={CLIENT_KEY}))
        ) as gateway:
            url = f"http://127.0.0.1:{gateway.server_port}"
            body = request_for(RESPONSES, text=NAME, model="tool:plaintext")
            with patch.object(engine, "detect", side_effect=lambda value, **_: (
                (Span(0, len(NAME), "PERSON"),) if value == NAME else ()
            )):
                status, request_id, response = http(url, "POST", RESPONSES,
                                                   body=wire(body), headers={"Content-Type": "application/json", "x-api-key": CLIENT_KEY})
            self.assertEqual(status, 502)
            self.assertNotIn(NAME, json.dumps(response))
        recent = audit.summarize()["recent"]
        self.assertEqual([record["event"] for record in recent], ["EGRESS_ALLOW", "SINK_DENIED"])
        self.assertEqual({record["request_id"] for record in recent}, {request_id})
        self.assertNotIn(NAME, audit.path.read_text())

    def test_worker_cli_redact_table_restore(self):
        source = self.root / "fixture.csv"
        source.write_text(f"Contact\n电话：{PHONE}\n")
        out = self.root / "out"
        common = ["--output-dir", out, "--vault-dir", self.vault, "--case", "fixture"]
        table = self.invoke("worker", "table", source, *common)
        self.assertNotIn(PHONE, Path(table["output"]).read_text())
        redact = self.invoke("worker", "redact", source, *common)
        self.assertNotIn(PHONE, Path(redact["output"]).read_text())
        restore = self.invoke("worker", "restore", redact["output"], "--output-dir", self.root / "restored",
                              "--vault-dir", self.vault, "--case", "fixture")
        self.assertEqual(Path(restore["output"]).read_bytes(), source.read_bytes())
