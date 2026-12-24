"""Gateway binding tests for protected adapter headers."""

from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest

from veil_v2.authority import Ledger
from veil_v2.engine import Engine
from veil_v2.gateway import Gateway, Upstream
from veil_v2.workspace import ProtectedWorkspace, WorkspaceBlocked

from tests_v2.test_gate2_e2e import CLIENT_KEY, MockCloud, RESPONSES, post, running, wire
from http.server import ThreadingHTTPServer


class FixtureWorkspace:
    def authorize(self, task_id, adapter_id):
        if task_id != "0123456789abcdef0123456789abcdef" or adapter_id != "codex-cli":
            raise WorkspaceBlocked("adapter_task_mismatch")


class WorkspaceGatewayBindingTests(unittest.TestCase):
    def test_protected_headers_are_bound_before_cloud_egress(self):
        with TemporaryDirectory() as folder, running(ThreadingHTTPServer(("127.0.0.1", 0), MockCloud)) as cloud:
            cloud.captures = []
            cloud.captured = Event()
            cloud.forced_text = "ok"
            ledger = Ledger(Path(folder) / "ledger.sqlite3")
            try:
                upstream = Upstream(f"http://127.0.0.1:{cloud.server_port}", api_key="fixture")
                engine = Engine(use_ner=False, enable_has_fallback=False)
                with running(Gateway(("127.0.0.1", 0), upstream, engine, ledger,
                                     protocol="openai", client_tokens=[CLIENT_KEY], workspace=FixtureWorkspace())) as gateway:
                    headers = {"X-Veil-Task-Id": "0123456789abcdef0123456789abcdef",
                               "X-Veil-Adapter": "codex-cli"}
                    status, _ = post(gateway.server_port, RESPONSES, wire({"model": "fixture-v2", "input": "hello"}),
                                     auth={"x-api-key": CLIENT_KEY}, extra_headers=headers)
                    self.assertEqual(status, 200)
                    self.assertEqual(len(cloud.captures), 1)
                    bad = {"X-Veil-Task-Id": "0123456789abcdef0123456789abcdef",
                           "X-Veil-Adapter": "wrong"}
                    status, _ = post(gateway.server_port, RESPONSES, wire({"model": "fixture-v2", "input": "hello"}),
                                     auth={"x-api-key": CLIENT_KEY}, extra_headers=bad)
                    self.assertEqual(status, 400)
                    self.assertEqual(len(cloud.captures), 1)
            finally:
                ledger.close()

    def test_real_workspace_authorizes_only_its_adapter_task(self):
        with TemporaryDirectory() as folder, running(ThreadingHTTPServer(("127.0.0.1", 0), MockCloud)) as cloud:
            cloud.captures = []
            cloud.captured = Event()
            cloud.forced_text = "ok"
            workspace = ProtectedWorkspace(Path(folder) / "workspace")
            task = workspace.create("codex-cli")
            ledger = Ledger(Path(folder) / "ledger.sqlite3")
            try:
                upstream = Upstream(f"http://127.0.0.1:{cloud.server_port}", api_key="fixture")
                with running(Gateway(("127.0.0.1", 0), upstream, Engine(use_ner=False, enable_has_fallback=False),
                                     ledger, protocol="openai", client_tokens=[CLIENT_KEY], workspace=workspace)) as gateway:
                    status, _ = post(gateway.server_port, RESPONSES, wire({"model": "fixture-v2", "input": "hello"}),
                                     auth={"x-api-key": CLIENT_KEY}, extra_headers={
                                         "X-Veil-Task-Id": task.task_id, "X-Veil-Adapter": "codex-cli",
                                     })
                    self.assertEqual(status, 200)
                    status, _ = post(gateway.server_port, RESPONSES, wire({"model": "fixture-v2", "input": "hello"}),
                                     auth={"x-api-key": CLIENT_KEY}, extra_headers={
                                         "X-Veil-Task-Id": task.task_id, "X-Veil-Adapter": "t3-codex",
                                     })
                    self.assertEqual(status, 400)
            finally:
                ledger.close()
                workspace.close()


if __name__ == "__main__":
    unittest.main()
