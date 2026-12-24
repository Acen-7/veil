"""T3-compatible command adapter contract tests."""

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


class T3LauncherTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "requires macOS Seatbelt")
    def test_wrapper_creates_task_and_exports_protected_environment(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            raw = root / "raw"
            raw.mkdir(mode=0o700)
            (raw / "secret.txt").write_text("synthetic", encoding="utf-8")
            state = root / "state"
            env = os.environ | {"VEIL_V2_PYTHON": PYTHON}
            for command in (("workspace", "register-root", str(raw), "--state-dir", str(state)),):
                subprocess.run([str(ROOT / "scripts/veil-v2"), *command], cwd=ROOT, env=env,
                               capture_output=True, text=True, check=True)
            fake = root / "t3-compatible"
            output = root / "env.json"
            fake.write_text(
                "#!/bin/sh\nprintf '{\"task\":\"%s\",\"adapter\":\"%s\",\"policy\":\"%s\"}\\n' \\\n\"$VEIL_PROTECTED_TASK_ID\" \"$VEIL_ADAPTER_ID\" \"$VEIL_FAILURE_POLICY\" > \"$VEIL_TEST_OUTPUT\"\n",
                encoding="utf-8")
            fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
            launch_env = env | {
                "VEIL_V2_WORKSPACE_DIR": str(state),
                "VEIL_T3_GATEWAY_URL": "http://127.0.0.1:8787",
                "VEIL_T3_CLIENT_TOKEN": "fixture-token",
                "VEIL_TEST_OUTPUT": str(output),
            }
            result = subprocess.run(
                [str(ROOT / "scripts/veil-t3-v2"), "exec", str(fake)], cwd=ROOT,
                env=launch_env, capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            values = json.loads(output.read_text(encoding="utf-8"))
            self.assertRegex(values["task"], r"^[0-9a-f]{32}$")
            self.assertEqual(values["adapter"], "t3-codex")
            self.assertEqual(values["policy"], "block")

    def test_subscription_mode_is_blocked(self):
        result = subprocess.run(
            [str(ROOT / "scripts/veil-t3-v2"), "exec", "true"],
            env=os.environ | {"VEIL_T3_MODE": "subscription"},
            cwd=ROOT, capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("private subscription transport", result.stderr)
