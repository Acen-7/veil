"""Loopback browser-upload surface tests with synthetic data."""

from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from veil_v2.adapter_server import AdapterServer
from veil_v2.workspace import ProtectedWorkspace
from tests_v2.test_protected_workspace import FakeWorker


class AdapterServerTests(unittest.TestCase):
    def test_upload_returns_only_redacted_mirror_and_auth_is_required(self):
        with TemporaryDirectory() as folder:
            root = Path(folder) / "raw"
            root.mkdir(mode=0o700)
            state = Path(folder) / "state"
            workspace = ProtectedWorkspace(state, worker=FakeWorker(), roots=(root,))
            task = workspace.create("chrome-upload")
            server = AdapterServer(("127.0.0.1", 0), workspace, token="fixture-token")
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
            thread.start()
            try:
                connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                connection.request("GET", "/healthz", headers={
                    "Origin": "chrome-extension://aaaaaaaaaaaaaaaa",
                })
                response = connection.getresponse()
                health = __import__("json").loads(response.read())
                self.assertEqual(response.status, 200)
                self.assertTrue(health["ok"])
                self.assertEqual(response.getheader("Access-Control-Allow-Origin"),
                                 "chrome-extension://aaaaaaaaaaaaaaaa")
                connection.close()

                connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                connection.request("POST", f"/v1/workspaces/{task.task_id}/upload", b"13000000000", {
                    "Content-Type": "application/octet-stream", "Content-Length": "11",
                    "X-Veil-Adapter-Token": "fixture-token", "X-Veil-Adapter": "chrome-upload",
                    "X-Veil-Filename": "drop.txt",
                })
                response = connection.getresponse()
                body = response.read()
                self.assertEqual(response.status, 200)
                self.assertNotIn(b"13000000000", body)
                parsed_upload = __import__("json").loads(body)
                mirror = parsed_upload["mirror"]
                self.assertEqual(parsed_upload["filename"], "drop.txt")
                connection.close()

                connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                connection.request("GET", f"/v1/workspaces/{task.task_id}/mirror/{mirror}", headers={
                    "X-Veil-Adapter-Token": "fixture-token",
                })
                response = connection.getresponse()
                redacted = response.read()
                self.assertEqual(response.status, 200)
                self.assertNotIn(b"13000000000", redacted)
                connection.close()

                connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                connection.request("POST", f"/v1/workspaces/{task.task_id}/text",
                                  __import__("json").dumps({"text": "电话 13000000000"}).encode(), {
                                      "Content-Type": "application/json",
                                      "X-Veil-Adapter-Token": "fixture-token",
                                      "X-Veil-Adapter": "chrome-upload",
                                  })
                response = connection.getresponse()
                protected_text = __import__("json").loads(response.read())["text"]
                self.assertEqual(response.status, 200)
                self.assertNotIn("13000000000", protected_text)
                connection.close()

                connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                connection.request("POST", f"/v1/workspaces/{task.task_id}/restore",
                                  __import__("json").dumps({"text": protected_text}).encode(), {
                                      "Content-Type": "application/json",
                                      "X-Veil-Adapter-Token": "fixture-token",
                                      "X-Veil-Adapter": "chrome-upload",
                                  })
                response = connection.getresponse()
                restored = __import__("json").loads(response.read())
                self.assertEqual(response.status, 200)
                self.assertEqual(restored["text"], "电话 13000000000")
                connection.close()

                connection = HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                connection.request("GET", f"/v1/workspaces/{task.task_id}/status", headers={
                    "X-Veil-Adapter-Token": "wrong",
                })
                response = connection.getresponse()
                response.read()
                self.assertEqual(response.status, 403)
                connection.close()
            finally:
                server.shutdown()
                thread.join(3)
                server.server_close()
                workspace.close()


if __name__ == "__main__":
    unittest.main()
