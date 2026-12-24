"""Local Codex app-server protocol proxy tests."""

import json
import base64
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
import socket
import secrets
import unittest

from veil_v2.app_server_proxy import proxy_unix
from veil_v2.workspace import ProtectedWorkspace
from tests_v2.test_protected_workspace import FakeWorker


ROOT = Path(__file__).resolve().parents[1]
PYTHON = os.environ.get("VEIL_V2_PYTHON", sys.executable)


class AppServerProxyTests(unittest.TestCase):
    def test_unix_socket_proxy_accepts_codex_remote_style_jsonl(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            raw = root / "raw"
            raw.mkdir(mode=0o700)
            state = root / "state"
            workspace = ProtectedWorkspace(state, worker=FakeWorker(), roots=(raw,))
            task = workspace.create("codex-app-server")
            child = root / "fake_app_server.py"
            child.write_text(
                "import json,sys\n"
                "for line in sys.stdin:\n"
                " m=json.loads(line); print(json.dumps({'jsonrpc':'2.0','id':m.get('id'),'result':{'ok':True}}, separators=(',',':')), flush=True)\n",
                encoding="utf-8",
            )
            sock = root / "proxy.sock"
            thread = Thread(target=proxy_unix, args=(workspace, task.task_id, sock, [PYTHON, str(child)]), daemon=True)
            thread.start()
            for _ in range(100):
                if sock.exists():
                    break
                time.sleep(.01)
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.settimeout(3)
            client.connect(str(sock))
            key = base64.b64encode(secrets.token_bytes(16)).decode()
            client.sendall(("GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                            "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                            f"Sec-WebSocket-Key: {key}\r\n\r\n").encode())
            handshake = client.recv(4096)
            self.assertIn(b"101 Switching Protocols", handshake)
            payload = b'{"jsonrpc":"2.0","id":7,"method":"initialize","params":{}}'
            mask = secrets.token_bytes(4)
            masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
            client.sendall(bytes((0x81, 0x80 | len(payload))) + mask + masked)
            header = client.recv(2)
            self.assertEqual(header[0] & 0x0F, 1)
            length = header[1] & 0x7F
            response = json.loads(client.recv(length).decode())
            client.close()
            thread.join(3)
            workspace.close()
            self.assertEqual(response["result"]["ok"], True)
    def test_turn_text_is_protected_before_child_and_restored_for_client(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            raw = root / "raw"
            raw.mkdir(mode=0o700)
            state = root / "state"
            workspace = ProtectedWorkspace(state, worker=FakeWorker(), roots=(raw,))
            task = workspace.create("codex-app-server")
            workspace.close()
            capture = root / "captured.json"
            child = root / "fake_app_server.py"
            child.write_text(
                "import json, os, sys\n"
                "for line in sys.stdin:\n"
                "    message=json.loads(line)\n"
                "    open(os.environ['CAPTURE'], 'w', encoding='utf-8').write(json.dumps(message, ensure_ascii=False))\n"
                "    print(json.dumps({'jsonrpc':'2.0','id':message.get('id'),'result':{'text':'回显 [[PHONE_001]]'}}, ensure_ascii=False), flush=True)\n",
                encoding="utf-8",
            )
            request = {
                "jsonrpc": "2.0", "id": 1, "method": "turn/start",
                "params": {"threadId": "thread-fixture", "input": [
                    {"type": "text", "text": "请联系 13000000000"},
                ]},
            }
            env = os.environ | {"VEIL_V2_PYTHON": PYTHON, "CAPTURE": str(capture)}
            result = subprocess.run(
                [str(ROOT / "scripts/veil-v2"), "app-server-proxy", "--task-id", task.task_id,
                 "--state-dir", str(state), "--", PYTHON, str(child)],
                input=json.dumps(request, ensure_ascii=False) + "\n", text=True,
                capture_output=True, env=env, cwd=ROOT, timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            sent = json.loads(capture.read_text(encoding="utf-8"))
            sent_text = sent["params"]["input"][0]["text"]
            self.assertNotIn("13000000000", sent_text)
            self.assertIn("[[PHONE_", sent_text)
            received = json.loads(result.stdout.strip())
            self.assertIn("13000000000", received["result"]["text"])

    def test_local_path_input_is_blocked_before_child(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            raw = root / "raw"
            raw.mkdir(mode=0o700)
            state = root / "state"
            workspace = ProtectedWorkspace(state, worker=FakeWorker(), roots=(raw,))
            task = workspace.create("codex-app-server")
            workspace.close()
            child = root / "fake_app_server.py"
            child.write_text("import sys\nfor line in sys.stdin: print(line, flush=True)\n", encoding="utf-8")
            request = {"jsonrpc": "2.0", "id": 2, "method": "turn/start",
                       "params": {"threadId": "t", "input": [{"type": "localImage", "path": str(raw / "x.png")}]}}
            result = subprocess.run(
                [str(ROOT / "scripts/veil-v2"), "app-server-proxy", "--task-id", task.task_id,
                 "--state-dir", str(state), "--", PYTHON, str(child)],
                input=json.dumps(request) + "\n", text=True, capture_output=True,
                env=os.environ | {"VEIL_V2_PYTHON": PYTHON}, cwd=ROOT, timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            response = json.loads(result.stdout.strip())
            self.assertEqual(response["error"]["code"], -32001)
            self.assertNotIn(str(raw), result.stdout)

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS Seatbelt")
    def test_wrapper_auto_creates_task_and_child_profile_blocks_registered_root(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            raw = root / "raw"
            raw.mkdir(mode=0o700)
            secret = raw / "secret.txt"
            secret.write_text("synthetic raw", encoding="utf-8")
            state = root / "state"
            subprocess.run([str(ROOT / "scripts/veil-v2"), "workspace", "register-root", str(raw),
                            "--state-dir", str(state)], cwd=ROOT, check=True, capture_output=True,
                           text=True, env=os.environ | {"VEIL_V2_PYTHON": PYTHON})
            child = root / "fake_app_server.py"
            output = root / "result.txt"
            child.write_text(f"""from pathlib import Path
try:
    Path(r"{output}").write_text(Path(r"{secret}").read_text())
except Exception as error:
    Path(r"{output}").write_text(type(error).__name__)
import sys
for line in sys.stdin:
    pass
""", encoding="utf-8")
            env = os.environ | {"VEIL_V2_PYTHON": PYTHON, "VEIL_V2_WORKSPACE_DIR": str(state)}
            result = subprocess.run([str(ROOT / "scripts/veil-codex-app-server-v2"), "exec", PYTHON, str(child)],
                                    cwd=ROOT, env=env, input="", text=True, capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotEqual(output.read_text(encoding="utf-8"), "synthetic raw")


if __name__ == "__main__":
    unittest.main()
