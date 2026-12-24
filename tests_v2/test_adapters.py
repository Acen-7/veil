"""Adapter discovery and fail-closed launch contract tests."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from veil_v2.adapters import AdapterSession, adapter_status, scan_local
from veil_v2.workspace import WorkspaceBlocked


class AdapterTests(unittest.TestCase):
    def test_session_requires_task_and_sets_blocking_environment(self):
        with self.assertRaisesRegex(WorkspaceBlocked, "protected_task_required"):
            AdapterSession("codex-cli", "bad")
        session = AdapterSession("codex-cli", "0123456789abcdef0123456789abcdef",
                                gateway_url="http://127.0.0.1:8787", client_token="fixture")
        env = session.merged_environment({"KEEP": "yes"})
        self.assertEqual(env["KEEP"], "yes")
        self.assertEqual(env["VEIL_FAILURE_POLICY"], "block")
        self.assertEqual(env["VEIL_PROTECTED_TASK_ID"], "0123456789abcdef0123456789abcdef")

    def test_scan_reports_capabilities_without_claiming_subscription_interception(self):
        with patch("veil_v2.adapters.shutil.which", return_value=None), \
             patch.object(Path, "exists", return_value=False):
            report = adapter_status()
        self.assertEqual(len(report["adapters"]), 4)
        codex = next(item for item in report["adapters"] if item["adapter_id"] == "codex-cli")
        self.assertEqual(codex["enforcement"], "unavailable")
        self.assertEqual(codex["native_attach"], "unsupported")
        app_server = next(item for item in report["adapters"] if item["adapter_id"] == "codex-app-server")
        self.assertEqual(app_server["native_attach"], "explicit_endpoint_only")
        self.assertIn("unsupported paths", report["policy"])

    def test_scan_reports_sidecar_profile_attach_after_configuration(self):
        with TemporaryDirectory() as folder:
            home = Path(folder)
            (home / "veil.config.toml").write_text(
                '# veil-v2:sidecar-codex\nmodel_provider = "veil_customs"\n'
                '[model_providers.veil_customs]\nname = "Veil"\n', encoding="utf-8")
            with patch.dict(os.environ, {"CODEX_HOME": str(home)}), \
                 patch("veil_v2.adapters.shutil.which", return_value="/usr/local/bin/codex"):
                report = adapter_status()
            codex = next(item for item in report["adapters"] if item["adapter_id"] == "codex-cli")
            self.assertEqual(codex["native_attach"], "codex_sidecar_profile")
            self.assertEqual(codex["enforcement"], "sidecar_profile")

            (home / "hooks.json").write_text('{"hooks":{"PreToolUse":[{"hooks":[{"command":"veil-v2 hook"}]}]}}', encoding="utf-8")
            with patch.dict(os.environ, {"CODEX_HOME": str(home)}), \
                 patch("veil_v2.adapters.shutil.which", return_value="/usr/local/bin/codex"):
                combined = adapter_status()
            codex_both = next(item for item in combined["adapters"] if item["adapter_id"] == "codex-cli")
            self.assertEqual(codex_both["native_attach"], "codex_sidecar_and_hooks")
            self.assertEqual(codex_both["enforcement"], "sidecar_and_hooks")

    def test_chrome_surface_has_fail_closed_direct_input_hooks(self):
        source = (Path(__file__).resolve().parents[1] / "adapters/chrome/content.js").read_text(encoding="utf-8")
        for marker in (
            'v1/workspaces/${config.taskId}/text',
            'X-Veil-Adapter-Token',
            'X-Veil-Adapter": ADAPTER',
            'document.addEventListener("submit"',
            'document.addEventListener("keydown"',
            'event.preventDefault()',
            'Veil 已阻断文本发送',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, source)


if __name__ == "__main__":
    unittest.main()
