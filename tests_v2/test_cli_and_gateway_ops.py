"""Gate 3 operations end to end through the loopback listener and module CLI."""

from contextlib import contextmanager
from dataclasses import asdict
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from test_gate2_e2e import EMAIL, NAME, PHONE, ROOT, MockCloud, request_for, running
from veil_v2 import AuditLog, EncryptedVault, GatewayConfig
from veil_v2.authority import Ledger, Scope
from veil_v2.engine import DetectionError, Engine, Span
from veil_v2.gateway import CONTROL_FILE, Gateway, Upstream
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
                                      "max_concurrency": 2}))
        settings = GatewayConfig.load(config, environ={"VEIL_VAULT_TTL_HOURS": "0.5", "VEIL_MAX_CONCURRENCY": "3"},
                                      listen="[::1]:0", max_concurrency=4)
        self.assertEqual((settings.listen_host, settings.listen_port, settings.policy_mode,
                          settings.max_concurrency, settings.vault_ttl_hours), ("::1", 0, "analysis", 4, .5))
        self.assertNotIn("api_key", asdict(settings))
        for override in ({"listen_host": "0.0.0.0"}, {"upstream_url": "http://example.invalid"},
                         {"upstream_url": "http://localhost:65536"}, {"policy_mode": "passthrough"},
                         {"vault_ttl_hours": float("inf")}, {"vault_ttl_hours": 0},
                         {"max_concurrency": 17}, {"fence_mode": "unsafe"}):
            with self.subTest(override=override), self.assertRaises(ValueError):
                GatewayConfig.load(config, environ={}, **override)

    def test_serve_status_revoke_sighup_purge_and_audit(self):
        headers = {"Content-Type": "application/json"}
        sample = {"model": "fixture-v2", "input": EMAIL}
        with cloud_server() as (cloud, upstream), self.serve(upstream) as (process, url):
            tokenfile = self.vault / CONTROL_FILE
            self.assertEqual(stat.S_IMODE(tokenfile.stat().st_mode), 0o600)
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
        recent = self.invoke("audit", "--vault-dir", self.vault)
        self.assertEqual(recent["events"]["POLICY_REVOKED"], 2)
        self.assertEqual(recent["events"]["GATEWAY_START"], 1)
        self.assertEqual(recent["events"]["GATEWAY_STOP"], 1)
        self.assertEqual(recent["events"]["VAULT_PURGE"], 1)
        self.assertNotIn(EMAIL, json.dumps(recent))

    def test_detector_fail_closed_and_egress_audit(self):
        ledger = Ledger(self.root / "ledger.sqlite3")
        self.addCleanup(ledger.close)
        engine = Engine(use_ner=False, enable_has_fallback=False, workers=1)
        audit = AuditLog(self.root / "audit.jsonl")
        headers = {"Content-Type": "application/json"}
        with cloud_server() as (cloud, upstream):
            with running(Gateway(("127.0.0.1", 0), Upstream(upstream), engine, ledger, audit=audit)) as gateway:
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
        with cloud_server() as (_, upstream), running(
            Gateway(("127.0.0.1", 0), Upstream(upstream), engine, ledger, audit=audit)
        ) as gateway:
            url = f"http://127.0.0.1:{gateway.server_port}"
            body = request_for(RESPONSES, text=NAME, model="tool:plaintext")
            with patch.object(engine, "detect", return_value=(Span(0, len(NAME), "PERSON"),)):
                status, request_id, response = http(url, "POST", RESPONSES,
                                                   body=wire(body), headers={"Content-Type": "application/json"})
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
        restore = self.invoke("worker", "restore", redact["output"], *common)
        self.assertEqual(Path(restore["output"]).read_bytes(), source.read_bytes())
