"""Codex CLI launcher contract tests."""

import json
from pathlib import Path
import os
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[1]
PYTHON = os.environ.get("VEIL_V2_PYTHON", sys.executable)


class CodexLauncherTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "requires macOS Seatbelt")
    def test_api_launcher_binds_task_and_blocks_raw_root(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            raw = root / "raw"
            raw.mkdir(mode=0o700)
            (raw / "secret.txt").write_text("synthetic", encoding="utf-8")
            state = root / "state"
            env = os.environ | {"VEIL_V2_PYTHON": PYTHON}
            for command in (("workspace", "register-root", str(raw), "--state-dir", str(state)),
                            ("workspace", "create", "--recipient", "codex-cli", "--state-dir", str(state))):
                result = subprocess.run([str(ROOT / "scripts/veil-v2"), *command], cwd=ROOT, env=env,
                                        capture_output=True, text=True, check=True)
            task = json.loads(result.stdout)["task_id"]
            fake = root / "codex"
            output = root / "args"
            fake.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$VEIL_TEST_ARGS\"\n", encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            launch_env = env | {
                "VEIL_V2_WORKSPACE_DIR": str(state),
                "VEIL_CODEX_GATEWAY_URL": "http://127.0.0.1:8787",
                "VEIL_CODEX_CLIENT_TOKEN": "fixture-token",
                "VEIL_CODEX_REAL": str(fake),
                "VEIL_TEST_ARGS": str(output),
            }
            result = subprocess.run([str(ROOT / "scripts/veil-codex-v2"), "exec", "hello"], cwd=ROOT,
                                    env=launch_env, capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("X-Veil-Task-Id", output.read_text(encoding="utf-8"))

    def test_subscription_mode_is_blocked(self):
        env = os.environ | {
            "VEIL_PROTECTED_TASK_ID": "0123456789abcdef0123456789abcdef",
            "VEIL_CODEX_MODE": "subscription",
        }
        result = subprocess.run([str(ROOT / "scripts/veil-codex-v2"), "exec", "hello"], cwd=ROOT,
                                env=env, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("private subscription transport", result.stderr)


if __name__ == "__main__":
    unittest.main()
