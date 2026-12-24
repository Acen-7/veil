"""Unit, installer, and real Codex v0.179.0 integration tests for Veil native hooks."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from test_gate2_e2e import EMAIL, PHONE, ROOT
from veil_v2.hooks import HookGuard


class HookTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(dir=ROOT)))
        self.state = self.root / "veil-state"
        self.sensitive_root = self.root / "sensitive-docs"
        self.sensitive_root.mkdir(mode=0o700)
        self.normal_root = self.root / "normal-code"
        self.normal_root.mkdir(mode=0o700)
        self.clipboard_values = []
        self.guard = HookGuard(
            self.state,
            clipboard=lambda text: (self.clipboard_values.append(text), True)[1],
            roots=(self.sensitive_root,),
        )
        self.addCleanup(self.guard.close)

    def test_user_prompt_submit_passes_clean_and_blocks_sensitive_with_clipboard(self):
        clean = self.guard.handle({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "sess-1",
            "prompt": "Refactor the HTTP router tests.",
            "cwd": str(self.normal_root),
        })
        self.assertEqual(clean, {})
        self.assertEqual(self.clipboard_values, [])

        blocked = self.guard.handle({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "sess-1",
            "prompt": f"Please contact {PHONE} or {EMAIL} urgently.",
            "cwd": str(self.normal_root),
        })
        self.assertEqual(blocked["decision"], "block")
        self.assertNotIn(PHONE, blocked["reason"])
        self.assertNotIn(EMAIL, blocked["reason"])
        self.assertEqual(len(self.clipboard_values), 1)
        self.assertNotIn(PHONE, self.clipboard_values[0])
        self.assertNotIn(EMAIL, self.clipboard_values[0])
        self.assertIn("[[PHONE_001]]", self.clipboard_values[0])
        self.assertIn("[[EMAIL_001]]", self.clipboard_values[0])

    def test_pre_tool_use_seamlessly_redirects_sensitive_read_and_shell_and_blocks_unsafe(self):
        normal = self.normal_root / "readme.md"
        normal.write_text("public notes\n", encoding="utf-8")
        self.assertEqual(self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-2",
            "tool_name": "Read",
            "tool_input": {"file_path": str(normal)},
            "cwd": str(self.normal_root),
        }), {})

        secret_doc = self.sensitive_root / "case.md"
        secret_doc.write_text(f"联系电话：{PHONE}\n", encoding="utf-8")

        # 1. File Read tool seamlessly rewritten to redacted mirror via updatedInput.
        rewritten = self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-2",
            "tool_name": "Read",
            "tool_input": {"file_path": str(secret_doc)},
            "cwd": str(self.normal_root),
        })
        out = rewritten["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "allow")
        mirror_path = Path(out["updatedInput"]["file_path"])
        self.assertTrue(mirror_path.is_file())
        self.assertNotEqual(mirror_path.resolve(), secret_doc.resolve())
        mirror_text = mirror_path.read_text(encoding="utf-8")
        self.assertNotIn(PHONE, mirror_text)

        # 2. Simple shell `cat` seamlessly rewritten to the redacted mirror.
        shell_rewritten = self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-2",
            "tool_name": "Bash",
            "tool_input": {"command": f"cat {secret_doc}"},
            "cwd": str(self.normal_root),
        })
        shell_out = shell_rewritten["hookSpecificOutput"]
        self.assertEqual(shell_out["permissionDecision"], "allow")
        self.assertNotIn(str(secret_doc), shell_out["updatedInput"]["command"])
        self.assertIn(str(mirror_path), shell_out["updatedInput"]["command"])

        # 3. Compound shell command touching sensitive root must fail closed.
        compound = self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-2",
            "tool_name": "Bash",
            "tool_input": {"command": f"cat {secret_doc} | grep 138"},
            "cwd": str(self.normal_root),
        })
        self.assertEqual(compound["hookSpecificOutput"]["permissionDecision"], "deny")

        # 4. Unsupported format (.pdf) under sensitive root must fail closed.
        pdf = self.sensitive_root / "scan.pdf"
        pdf.write_bytes(b"%PDF-1.4\n")
        denied_pdf = self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-2",
            "tool_name": "Read",
            "tool_input": {"file_path": str(pdf)},
            "cwd": str(self.normal_root),
        })
        self.assertEqual(denied_pdf["hookSpecificOutput"]["permissionDecision"], "deny")

        # 5. Direct read of Veil's own private state/vault must always be denied.
        vault_read = self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-2",
            "tool_name": "Read",
            "tool_input": {"file_path": str(self.state / "hook-sessions.json")},
            "cwd": str(self.normal_root),
        })
        self.assertEqual(vault_read["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_pre_tool_use_auto_protects_sensitive_documents_outside_strict_roots(self):
        # 1. Clean document outside strict roots passes untouched.
        clean_doc = self.normal_root / "clean.txt"
        clean_doc.write_text("Regular project notes without PII.\n", encoding="utf-8")
        self.assertEqual(self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-auto",
            "tool_name": "Read",
            "tool_input": {"file_path": str(clean_doc)},
            "cwd": str(self.normal_root),
        }), {})

        # 2. Source code files outside strict roots pass untouched (do not corrupt dev fixtures).
        code_file = self.normal_root / "fixture.py"
        code_file.write_text(f'TEST_PHONE = "{PHONE}"\n', encoding="utf-8")
        self.assertEqual(self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-auto",
            "tool_name": "Read",
            "tool_input": {"file_path": str(code_file)},
            "cwd": str(self.normal_root),
        }), {})

        # 3. Sensitive document outside strict roots is auto-redirected on Read.
        desktop_doc = self.normal_root / "desktop_note.txt"
        desktop_doc.write_text(f"Contact phone: {PHONE}\n", encoding="utf-8")
        read_res = self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-auto",
            "tool_name": "Read",
            "tool_input": {"file_path": str(desktop_doc)},
            "cwd": str(self.normal_root),
        })
        self.assertEqual(read_res["hookSpecificOutput"]["permissionDecision"], "allow")
        mirror_path = Path(read_res["hookSpecificOutput"]["updatedInput"]["file_path"])
        self.assertNotEqual(mirror_path, desktop_doc)
        self.assertNotIn(PHONE, mirror_path.read_text(encoding="utf-8"))

        # 4. Sensitive document outside strict roots is auto-redirected on safe shell cat.
        shell_res = self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-auto",
            "tool_name": "Bash",
            "tool_input": {"command": f"cat {desktop_doc}"},
            "cwd": str(self.normal_root),
        })
        self.assertEqual(shell_res["hookSpecificOutput"]["permissionDecision"], "allow")
        self.assertNotIn(str(desktop_doc), shell_res["hookSpecificOutput"]["updatedInput"]["command"])

        # 5. Sensitive OOXML document (.docx) outside strict roots is detected via fast XML scan.
        import zipfile
        docx_path = self.normal_root / "desktop_brief.docx"
        with zipfile.ZipFile(docx_path, "w") as zf:
            zf.writestr("[Content_Types].xml",
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                        '<Default Extension="xml" ContentType="application/xml"/>'
                        '<Override PartName="/word/document.xml" '
                        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                        '</Types>')
            zf.writestr("_rels/.rels",
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
                        '</Relationships>')
            zf.writestr("word/document.xml",
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                        f'<w:body><w:p><w:r><w:t>Phone {PHONE}</w:t></w:r></w:p></w:body></w:document>')
        docx_res = self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-auto",
            "tool_name": "Read",
            "tool_input": {"file_path": str(docx_path)},
            "cwd": str(self.normal_root),
        })
        self.assertEqual(docx_res["hookSpecificOutput"]["permissionDecision"], "allow")
        docx_mirror = Path(docx_res["hookSpecificOutput"]["updatedInput"]["file_path"])
        self.assertNotEqual(docx_mirror, docx_path)
        with zipfile.ZipFile(docx_mirror, "r") as zf:
            self.assertNotIn(PHONE, zf.read("word/document.xml").decode("utf-8"))

    def test_post_tool_use_redacts_mcp_output_and_restores_written_files_and_stop(self):
        # 1. Third-party MCP output redacted in place via updatedMCPToolOutput.
        mcp_out = self.guard.handle({
            "hook_event_name": "PostToolUse",
            "session_id": "sess-3",
            "tool_name": "mcp__crm__lookup",
            "tool_input": {},
            "tool_response": {"summary": f"Contact {PHONE} ({EMAIL})"},
            "cwd": str(self.normal_root),
        })
        updated = mcp_out["hookSpecificOutput"]["updatedMCPToolOutput"]
        self.assertNotIn(PHONE, updated["summary"])
        self.assertNotIn(EMAIL, updated["summary"])
        self.assertIn("[[PHONE_001]]", updated["summary"])

        # 2. Veil's own MCP tool is never double-processed.
        self.assertEqual(self.guard.handle({
            "hook_event_name": "PostToolUse",
            "session_id": "sess-3",
            "tool_name": "mcp__safe-redact__read_redacted",
            "tool_input": {},
            "tool_response": {"text": "already safe"},
            "cwd": str(self.normal_root),
        }), {})

        # 3. Writing a file with placeholders creates a local restored sibling copy.
        draft = self.normal_root / "summary.md"
        draft.write_text("Reply for [[PHONE_001]] / [[EMAIL_001]]\n", encoding="utf-8")
        post_write = self.guard.handle({
            "hook_event_name": "PostToolUse",
            "session_id": "sess-3",
            "tool_name": "Write",
            "tool_input": {"file_path": str(draft)},
            "tool_response": "ok",
            "cwd": str(self.normal_root),
        })
        sibling = self.normal_root / "summary.veil-restored.md"
        self.assertTrue(sibling.is_file())
        self.assertIn(PHONE, sibling.read_text(encoding="utf-8"))
        self.assertIn(EMAIL, sibling.read_text(encoding="utf-8"))
        self.assertNotIn(PHONE, post_write["systemMessage"])

        # 4. Stop hook restores placeholders locally into owner-only file + clipboard.
        stop_out = self.guard.handle({
            "hook_event_name": "Stop",
            "session_id": "sess-3",
            "last_assistant_message": "Done: [[PHONE_001]] verified.",
            "cwd": str(self.normal_root),
        })
        self.assertIn("Veil restored placeholders locally", stop_out["systemMessage"])
        self.assertNotIn(PHONE, stop_out["systemMessage"])
        self.assertIn(PHONE, self.clipboard_values[-1])

    def test_stop_hook_restores_v1_mirror_placeholders_from_pre_tool_use(self):
        secret_doc = self.sensitive_root / "notes.md"
        secret_doc.write_text(f"手机号：{PHONE}\n", encoding="utf-8")
        rewritten = self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-v1-mirror",
            "tool_name": "Read",
            "tool_input": {"file_path": str(secret_doc)},
            "cwd": str(self.normal_root),
        })
        mirror_text = Path(rewritten["hookSpecificOutput"]["updatedInput"]["file_path"]).read_text(encoding="utf-8")
        self.assertNotIn(PHONE, mirror_text)
        stop_out = self.guard.handle({
            "hook_event_name": "Stop",
            "session_id": "sess-v1-mirror",
            "last_assistant_message": f"Summary: {mirror_text.strip()}",
            "cwd": str(self.normal_root),
        })
        self.assertIn("Veil restored placeholders locally", stop_out["systemMessage"])
        self.assertNotIn(PHONE, stop_out["systemMessage"])
        self.assertIn(PHONE, self.clipboard_values[-1])

    def test_installer_preserves_existing_hooks_and_uninstalls_cleanly(self):
        codex_home = self.root / "codex-home"
        claude_home = self.root / "claude-home"
        codex_home.mkdir(mode=0o700)
        claude_home.mkdir(mode=0o700)
        existing_codex = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo keep-me"}]}]}}
        existing_claude = {"theme": "dark", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo keep-claude"}]}]}}
        (codex_home / "hooks.json").write_text(json.dumps(existing_codex), encoding="utf-8")
        (claude_home / "settings.json").write_text(json.dumps(existing_claude), encoding="utf-8")

        script = ROOT / "scripts/veil-hooks-install"
        env = {k: v for k, v in os.environ.items() if not k.startswith("VEIL_")} | {
            "CODEX_HOME": str(codex_home),
            "CLAUDE_HOME": str(claude_home),
        }
        ins = subprocess.run([sys.executable, str(script), "install", "--target", "all", "--state-dir", str(self.state)],
                             cwd=ROOT, env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(ins.returncode, 0, ins.stderr)
        codex_data = json.loads((codex_home / "hooks.json").read_text(encoding="utf-8"))
        self.assertEqual(len(codex_data["hooks"]["Stop"]), 2)
        self.assertEqual(codex_data["hooks"]["Stop"][0]["hooks"][0]["command"], "echo keep-me")
        claude_data = json.loads((claude_home / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(claude_data["theme"], "dark")
        self.assertEqual(len(claude_data["hooks"]["PreToolUse"]), 2)

        st = subprocess.run([sys.executable, str(script), "status", "--target", "all"],
                            cwd=ROOT, env=env, capture_output=True, text=True, timeout=10)
        self.assertIn("codex: installed", st.stdout)
        self.assertIn("claude: installed", st.stdout)

        un = subprocess.run([sys.executable, str(script), "uninstall", "--target", "all"],
                            cwd=ROOT, env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(un.returncode, 0, un.stderr)
        self.assertEqual(json.loads((codex_home / "hooks.json").read_text(encoding="utf-8")), existing_codex)
        self.assertEqual(json.loads((claude_home / "settings.json").read_text(encoding="utf-8")), existing_claude)

    def test_real_codex_cli_executes_veil_user_prompt_submit_hook_before_cloud(self):
        codex_bin = shutil.which("codex")
        if not codex_bin:
            self.skipTest("codex CLI not installed")

        captures = []

        class CountingCloud(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                captures.append(raw)
                sse = (
                    'event: response.created\ndata: {"type":"response.created","response":{"id":"resp_hook"}}\n\n'
                    'event: response.output_item.added\ndata: {"type":"response.output_item.added","output_index":0,'
                    '"item":{"id":"msg_1","type":"message","status":"in_progress","role":"assistant","content":[]}}\n\n'
                    'event: response.content_part.added\ndata: {"type":"response.content_part.added","item_id":"msg_1",'
                    '"output_index":0,"content_index":0,"part":{"type":"output_text","text":""}}\n\n'
                    'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","item_id":"msg_1",'
                    '"output_index":0,"content_index":0,"delta":"OK"}\n\n'
                    'event: response.output_text.done\ndata: {"type":"response.output_text.done","item_id":"msg_1",'
                    '"output_index":0,"content_index":0,"text":"OK"}\n\n'
                    'event: response.output_item.done\ndata: {"type":"response.output_item.done","output_index":0,'
                    '"item":{"id":"msg_1","type":"message","status":"completed","role":"assistant",'
                    '"content":[{"type":"output_text","text":"OK"}]}}\n\n'
                    'event: response.completed\ndata: {"type":"response.completed","response":{"id":"resp_hook",'
                    '"output":[{"id":"msg_1","type":"message","status":"completed","role":"assistant",'
                    '"content":[{"type":"output_text","text":"OK"}]}]}}\n\n'
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)

        cloud = ThreadingHTTPServer(("127.0.0.1", 0), CountingCloud)
        Thread(target=cloud.serve_forever, daemon=True).start()
        self.addCleanup(cloud.server_close)
        self.addCleanup(cloud.shutdown)

        codex_home = self.root / "live-codex-home"
        codex_home.mkdir(mode=0o700)
        (codex_home / "config.toml").write_text(
            'model_provider = "local_mock"\n'
            '[model_providers.local_mock]\n'
            'name = "Local mock"\n'
            f'base_url = "http://127.0.0.1:{cloud.server_port}/v1"\n'
            'wire_api = "responses"\n'
            'requires_openai_auth = false\n'
            'supports_websockets = false\n'
            'env_key = "MOCK_KEY"\n'
            'request_max_retries = 0\n',
            encoding="utf-8",
        )
        script = ROOT / "scripts/veil-hooks-install"
        clip_file = self.root / "clipboard.txt"
        env = {k: v for k, v in os.environ.items() if not k.startswith("VEIL_")} | {
            "CODEX_HOME": str(codex_home),
            "MOCK_KEY": "sk-mock-local",
            "NO_PROXY": "127.0.0.1,localhost",
            "VEIL_HOOK_CLIPBOARD_FILE": str(clip_file),
        }
        ins = subprocess.run([sys.executable, str(script), "install", "--target", "codex", "--state-dir", str(self.state)],
                             cwd=ROOT, env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(ins.returncode, 0, ins.stderr)

        # 1. Sensitive prompt MUST be blocked by real Codex hook BEFORE any HTTP request reaches cloud.
        blocked = subprocess.run(
            [codex_bin, "exec", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only",
             "--dangerously-bypass-hook-trust", "-m", "fixture-v2", "-c", 'model_reasoning_effort="low"',
             f"Call customer at {PHONE}"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=45,
        )
        self.assertEqual(captures, [], f"Sensitive prompt leaked to cloud! stderr={blocked.stderr}")
        self.assertTrue(clip_file.is_file(), f"Redacted clipboard draft not written! stderr={blocked.stderr}")
        clip_text = clip_file.read_text(encoding="utf-8")
        self.assertNotIn(PHONE, clip_text)
        self.assertIn("[[PHONE_001]]", clip_text)

        # 2. Clean prompt MUST pass hook untouched and reach the cloud normally.
        clean = subprocess.run(
            [codex_bin, "exec", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only",
             "--dangerously-bypass-hook-trust", "-m", "fixture-v2", "-c", 'model_reasoning_effort="low"',
             "Reply with OK"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=45,
        )
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertEqual(len(captures), 1)
        self.assertIn("OK", clean.stdout)

    def test_real_codex_cli_pre_tool_use_rewrites_sensitive_cat_before_cloud(self):
        codex_bin = shutil.which("codex")
        if not codex_bin:
            self.skipTest("codex CLI not installed")

        from veil_v2.workspace import ProtectedWorkspace

        live_state = self.root / "live-hook-state"
        ws = ProtectedWorkspace(live_state)
        ws.register_root(self.sensitive_root)
        ws.close()
        secret_doc = self.sensitive_root / "client.md"
        secret_doc.write_text(f"客户手机号：{PHONE}\n", encoding="utf-8")

        captures = []

        class ToolCallCloud(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                captures.append(raw)
                body = json.loads(raw)
                if len(captures) == 1:
                    # Find the shell tool declared by this Codex CLI build.
                    shell_name, arg_key = "exec_command", "cmd"
                    for item in body.get("tools", []):
                        if item.get("type") == "function" and item.get("name") in ("exec_command", "shell_command", "shell"):
                            shell_name = item["name"]
                            props = item.get("parameters", {}).get("properties", {})
                            arg_key = "cmd" if "cmd" in props else ("command" if "command" in props else "cmd")
                            break
                        if item.get("type") == "namespace":
                            for sub in item.get("tools", []):
                                if sub.get("name") in ("exec_command", "shell_command", "shell"):
                                    shell_name = sub["name"]
                                    props = sub.get("parameters", {}).get("properties", {})
                                    arg_key = "cmd" if "cmd" in props else "command"
                                    break
                    args = json.dumps({arg_key: f"cat {secret_doc}"})
                    call_item = {
                        "id": "fc_1", "type": "function_call", "status": "completed",
                        "call_id": "call_veil_1", "name": shell_name, "arguments": args,
                    }
                    sse = (
                        'event: response.created\ndata: {"type":"response.created","response":{"id":"resp_1"}}\n\n'
                        f'event: response.output_item.added\ndata: {json.dumps({"type":"response.output_item.added","output_index":0,"item":call_item})}\n\n'
                        f'event: response.output_item.done\ndata: {json.dumps({"type":"response.output_item.done","output_index":0,"item":call_item})}\n\n'
                        f'event: response.completed\ndata: {json.dumps({"type":"response.completed","response":{"id":"resp_1","output":[call_item]}})}\n\n'
                    ).encode()
                else:
                    msg_item = {
                        "id": "msg_2", "type": "message", "status": "completed",
                        "role": "assistant", "content": [{"type": "output_text", "text": "Confirmed <<PHONE_01>>"}],
                    }
                    sse = (
                        'event: response.created\ndata: {"type":"response.created","response":{"id":"resp_2"}}\n\n'
                        f'event: response.output_item.added\ndata: {json.dumps({"type":"response.output_item.added","output_index":0,"item":msg_item})}\n\n'
                        'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","item_id":"msg_2","output_index":0,"content_index":0,"delta":"Confirmed <<PHONE_01>>"}\n\n'
                        f'event: response.output_item.done\ndata: {json.dumps({"type":"response.output_item.done","output_index":0,"item":msg_item})}\n\n'
                        f'event: response.completed\ndata: {json.dumps({"type":"response.completed","response":{"id":"resp_2","output":[msg_item]}})}\n\n'
                    ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)

        cloud = ThreadingHTTPServer(("127.0.0.1", 0), ToolCallCloud)
        Thread(target=cloud.serve_forever, daemon=True).start()
        self.addCleanup(cloud.server_close)
        self.addCleanup(cloud.shutdown)

        codex_home = self.root / "live-codex-pretool"
        codex_home.mkdir(mode=0o700)
        (codex_home / "config.toml").write_text(
            'approval_policy = "never"\n'
            'model_provider = "local_mock"\n'
            '[model_providers.local_mock]\n'
            'name = "Local mock"\n'
            f'base_url = "http://127.0.0.1:{cloud.server_port}/v1"\n'
            'wire_api = "responses"\n'
            'requires_openai_auth = false\n'
            'supports_websockets = false\n'
            'env_key = "MOCK_KEY"\n'
            'request_max_retries = 0\n',
            encoding="utf-8",
        )
        script = ROOT / "scripts/veil-hooks-install"
        clip_file = self.root / "stop-restored-clip.txt"
        env = {k: v for k, v in os.environ.items() if not k.startswith("VEIL_")} | {
            "CODEX_HOME": str(codex_home),
            "MOCK_KEY": "sk-mock-local",
            "NO_PROXY": "127.0.0.1,localhost",
            "VEIL_HOOK_CLIPBOARD_FILE": str(clip_file),
        }
        ins = subprocess.run([sys.executable, str(script), "install", "--target", "codex", "--state-dir", str(live_state)],
                             cwd=ROOT, env=env, capture_output=True, text=True, timeout=10)
        self.assertEqual(ins.returncode, 0, ins.stderr)

        res = subprocess.run(
            [codex_bin, "exec", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only",
             "--dangerously-bypass-hook-trust", "-m", "fixture-v2", "-c", 'model_reasoning_effort="low"',
             "Check the file"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=45,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(captures), 2, f"Expected tool call roundtrip, stderr={res.stderr}")
        self.assertFalse(any(PHONE.encode() in c for c in captures), "Raw phone leaked via tool output!")
        self.assertIn(b"<<PHONE_01>>", captures[1], "Expected redacted placeholder in turn 2 tool output")
        # Stop hook must restore <<PHONE_01>> locally into the clipboard/file sink!
        self.assertTrue(clip_file.is_file(), f"Stop hook did not restore reply locally! stderr={res.stderr}")
        self.assertIn(PHONE, clip_file.read_text(encoding="utf-8"))

    def test_shell_non_cat_commands_and_ofd_are_protected_outside_strict_roots(self):
        import zipfile

        doc = self.normal_root / "outside_secret.md"
        doc.write_text(f"Contact phone: {PHONE}\n", encoding="utf-8")
        clean = self.normal_root / "outside_clean.md"
        clean.write_text("Nothing sensitive here.\n", encoding="utf-8")

        # Non-cat shell reads touching a sensitive doc outside strict roots MUST be denied.
        for cmd in (
            f"grep Contact {doc}",
            f"rg Contact {doc}",
            f"sed -n '1,5p' {doc}",
            f"cat {doc} | head -n 5",
            f"python3 -c \"print(open('{doc}').read())\"",
        ):
            with self.subTest(cmd=cmd):
                res = self.guard.handle({
                    "hook_event_name": "PreToolUse",
                    "session_id": "sess-shell-gap",
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "cwd": str(self.normal_root),
                })
                self.assertEqual(res["hookSpecificOutput"]["permissionDecision"], "deny")

        # Clean doc with rg/grep passes untouched.
        self.assertEqual(self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-shell-gap",
            "tool_name": "Bash",
            "tool_input": {"command": f"rg Nothing {clean}"},
            "cwd": str(self.normal_root),
        }), {})

        # Read-only OFD archive outside strict roots is detected and materialized as redacted .md mirror.
        ofd_path = self.normal_root / "notice.ofd"
        with zipfile.ZipFile(ofd_path, "w") as zf:
            zf.writestr("OFD.xml", '<?xml version="1.0" encoding="UTF-8"?><ofd:OFD xmlns:ofd="http://www.ofdspec.org/2016"/>')
            zf.writestr(
                "Doc_0/Pages/Page_0/Content.xml",
                f'<?xml version="1.0" encoding="UTF-8"?><ofd:Page xmlns:ofd="http://www.ofdspec.org/2016">'
                f'<ofd:TextObject><ofd:TextCode>联系电话 {PHONE}</ofd:TextCode></ofd:TextObject></ofd:Page>',
            )
        ofd_res = self.guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-shell-gap",
            "tool_name": "Read",
            "tool_input": {"file_path": str(ofd_path)},
            "cwd": str(self.normal_root),
        })
        self.assertEqual(ofd_res["hookSpecificOutput"]["permissionDecision"], "allow")
        ofd_mirror = Path(ofd_res["hookSpecificOutput"]["updatedInput"]["file_path"])
        self.assertEqual(ofd_mirror.suffix, ".md")
        self.assertNotIn(PHONE, ofd_mirror.read_text(encoding="utf-8"))

    def test_warm_gateway_detect_endpoint_and_hook_ner_end_to_end(self):
        import http.client
        from veil_v2.authority import DisclosurePolicy, Ledger
        from veil_v2.engine import DetectionError, Engine, Span
        from veil_v2.gateway import Gateway, Upstream
        from veil_v2.hooks import AutoHookEngine, GatewayDetectEngine

        # Stub NER that catches an unlabeled Chinese person name ("王小明") that rules() alone misses.
        def fake_ner(text):
            idx = text.find("王小明")
            return [Span(idx, idx + 3, "PERSON")] if idx >= 0 else []

        engine = Engine(use_ner=True, ner=fake_ner, enable_has_fallback=False)
        ledger = Ledger(self.root / "ledger.sqlite3", DisclosurePolicy())
        self.addCleanup(ledger.close)
        upstream = Upstream("http://127.0.0.1:9")
        control_token = "a" * 48
        client_token = "b" * 48
        gw = Gateway(
            ("127.0.0.1", 0), upstream, engine, ledger,
            control_token=control_token, client_tokens=(client_token,),
        )
        Thread(target=gw.serve_forever, daemon=True).start()
        self.addCleanup(gw.server_close)
        self.addCleanup(gw.shutdown)

        # 1. Unauthenticated POST /v2/detect is rejected with 401.
        conn = http.client.HTTPConnection("127.0.0.1", gw.server_port, timeout=3)
        payload = json.dumps({"text": "请把合同发给王小明审阅"}).encode("utf-8")
        conn.request("POST", "/v2/detect", body=payload, headers={
            "Content-Type": "application/json", "Content-Length": str(len(payload)),
        })
        self.assertEqual(conn.getresponse().status, 401)
        conn.close()

        # 2. Authorized GatewayDetectEngine catches unlabeled Chinese name via warm gateway.
        gw_engine = GatewayDetectEngine(f"http://127.0.0.1:{gw.server_port}", control_token)
        auto = AutoHookEngine(self.state, mode="gateway", gateway_engine=gw_engine)
        clips = []
        guard = HookGuard(
            self.state,
            engine=auto,
            clipboard=lambda text: (clips.append(text), True)[1],
            roots=(self.sensitive_root,),
        )
        self.addCleanup(guard.close)

        blocked = guard.handle({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "sess-ner",
            "prompt": "请把合同发给王小明审阅。",
            "cwd": str(self.normal_root),
        })
        self.assertEqual(blocked["decision"], "block")
        self.assertIn("PERSON=1", blocked["reason"])
        self.assertNotIn("王小明", clips[-1])
        self.assertIn("[[PERSON_001]]", clips[-1])

        # 3. Document containing ONLY an unlabeled name is detected, redacted in mirror, and restored on Stop.
        name_doc = self.normal_root / "memo.md"
        name_doc.write_text("请王小明明天上午十点参会。\n", encoding="utf-8")
        rewritten = guard.handle({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-ner",
            "tool_name": "Read",
            "tool_input": {"file_path": str(name_doc)},
            "cwd": str(self.normal_root),
        })
        self.assertEqual(rewritten["hookSpecificOutput"]["permissionDecision"], "allow")
        mirror_text = Path(rewritten["hookSpecificOutput"]["updatedInput"]["file_path"]).read_text(encoding="utf-8")
        self.assertNotIn("王小明", mirror_text)
        self.assertIn("[[PERSON_001]]", mirror_text)

        stop_out = guard.handle({
            "hook_event_name": "Stop",
            "session_id": "sess-ner",
            "last_assistant_message": "已通知 [[PERSON_001]] 参会。",
            "cwd": str(self.normal_root),
        })
        self.assertIn("Veil restored placeholders locally", stop_out["systemMessage"])
        self.assertNotIn("王小明", stop_out["systemMessage"])
        self.assertIn("王小明", clips[-1])

        # 4. Strict gateway mode fails closed if gateway is unreachable.
        dead = AutoHookEngine(
            self.state,
            mode="gateway",
            gateway_engine=GatewayDetectEngine("http://127.0.0.1:1", control_token, timeout=0.5),
        )
        with self.assertRaises(DetectionError):
            dead.detect("请把合同发给王小明审阅。")


if __name__ == "__main__":
    unittest.main()
