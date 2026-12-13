"""All fixtures are invented and every CLI invocation gets a temporary vault."""

from contextlib import contextmanager
from datetime import datetime
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import pty
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET
import zipfile


SCRIPT = Path(__file__).resolve().parents[1] / "local_redact.py"
SPEC = importlib.util.spec_from_file_location("local_redact", SCRIPT)
CLI = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = CLI
SPEC.loader.exec_module(CLI)

# The invented address block 999998 prevents the generated IDs from being real.
WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)


def make_id(base):
    return base + "10X98765432"[sum(int(a) * b for a, b in zip(base, WEIGHTS)) % 11]


ID18 = make_id("99999820000229017")
ID15 = "999998960229017"
PHONE = "199-0000-2468"
NAME = "岑砚舟"
OTHER = "祁序川"
MODEL = CLI.DEFAULT_MODEL
LEGACY_MODEL = "qwen3.5:9b"
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
MC = "http://schemas.openxmlformats.org/markup-compatibility/2006"
R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
REL = "http://schemas.openxmlformats.org/package/2006/relationships"
CONTENT = "http://schemas.openxmlformats.org/package/2006/content-types"
META = "application/vnd.openxmlformats-officedocument.wordprocessingml"
MARKUP = f'xmlns:w="{W}" xmlns:mc="{MC}" xmlns:w14="urn:synthetic-test" mc:Ignorable="w14"'


@contextmanager
def mock_ollama(callback, status_callback=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, result):
            code, headers, result = result if isinstance(result, tuple) else (200, {}, result)
            body = result if isinstance(result, bytes) else json.dumps(result).encode()
            self.send_response(code)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.respond(callback(self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))

        def do_GET(self):
            result = status_callback(self.path) if status_callback else {"models": [{"name": MODEL}]}
            self.respond(result)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        with threading_condition(server):
            yield f"http://127.0.0.1:{server.server_port}"


@contextmanager
def threading_condition(server):
    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        thread.join()


def names_response(*names):
    return {"message": {"content": json.dumps({"人名": names}, ensure_ascii=False)}}


def build_docx(path):
    parts = {
        "[Content_Types].xml": f'<Types xmlns="{CONTENT}">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            f'<Override PartName="/word/document.xml" ContentType="{META}.document.main+xml"/>'
            f'<Override PartName="/word/header1.xml" ContentType="{META}.header+xml"/>'
            f'<Override PartName="/word/footer1.xml" ContentType="{META}.footer+xml"/>'
            '</Types>',
        "_rels/.rels": f'<Relationships xmlns="{REL}">'
            f'<Relationship Id="rId1" Type="{R}/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/_rels/document.xml.rels": f'<Relationships xmlns="{REL}">'
            f'<Relationship Id="rId1" Type="{R}/header" Target="header1.xml"/>'
            f'<Relationship Id="rId2" Type="{R}/footer" Target="footer1.xml"/></Relationships>',
        "word/document.xml": f'<w:document {MARKUP} xmlns:r="{R}"><w:body>'
            '<w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr>'
            '<w:r><w:rPr><w:b/></w:rPr><w:t>记录：岑</w:t></w:r>'
            '<w:r><w:rPr><w:i/></w:rPr><w:t>砚舟到场。</w:t></w:r></w:p>'
            '<w:p><w:r><w:t>核验</w:t><w:br/><w:t>路径 A\\n</w:t></w:r></w:p>'
            '<w:p/>'
            '<w:tbl><w:tblPr/><w:tr><w:tc><w:p>'
            f'<w:r><w:t>证件{ID18[:10]}</w:t></w:r><w:r><w:t>{ID18[10:]}</w:t></w:r>'
            '</w:p><w:p><w:r><w:t>备注</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
            '<w:sectPr><w:headerReference w:type="default" r:id="rId1"/>'
            '<w:footerReference w:type="default" r:id="rId2"/></w:sectPr>'
            '</w:body></w:document>',
        "word/header1.xml": f'<w:hdr {MARKUP}><w:p><w:r><w:t>页眉：祁</w:t></w:r>'
            '<w:r><w:t>序川</w:t></w:r></w:p></w:hdr>',
        "word/footer1.xml": f'<w:ftr {MARKUP}><w:p><w:r><w:t>电话199</w:t></w:r>'
            '<w:r><w:noBreakHyphen/><w:t>0000</w:t><w:noBreakHyphen/></w:r>'
            '<w:r><w:t>2468</w:t></w:r></w:p></w:ftr>',
    }
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as package:
        for member, text in parts.items():
            package.writestr(member, text)


def paragraphs(path):
    return {p.anchor: p.text() for p in CLI.WordDocument(path).paragraphs}


def audit_entries(test, vault, *private_values):
    path = vault / "audit.jsonl"
    test.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
    raw = path.read_text(encoding="utf-8")
    test.assertTrue(raw.endswith("\n"))
    entries = []
    for line in raw.splitlines():
        entry = json.loads(line)
        decoded = json.dumps(entry, ensure_ascii=False)
        for value in (NAME, OTHER, ID18, ID15, PHONE, str(vault), *private_values):
            test.assertNotIn(value, decoded)
        test.assertEqual(line, json.dumps(entry, separators=(",", ":")))
        test.assertEqual(set(entry), {"ts", "channel", "action", "case", "format", "counts",
                                      "unmatched", "duration_ms", "status", "error_code"})
        timestamp = datetime.fromisoformat(entry["ts"])
        test.assertIsNotNone(timestamp.utcoffset())
        test.assertEqual(timestamp.microsecond, 0)
        test.assertIs(type(entry["duration_ms"]), int)
        test.assertGreaterEqual(entry.pop("duration_ms"), 0)
        entry.pop("ts")
        entries.append(entry)
    return entries


class CLITests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="local-redact-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.vault = self.root / "vault"
        self.env = {**os.environ, "VEIL_HOME": str(self.vault)}
        self.env.pop("OLLAMA_HOST", None)
        self.addCleanup(self.check_isolation)

    def check_isolation(self):
        self.assertFalse(list(self.root.rglob(".local-redact-*")))

    def fixture(self, path, value):
        file = self.root / path
        file.write_bytes(value if isinstance(value, bytes) else value.encode())
        return file

    def execute(self, *args, expected=0, secrets=(NAME, OTHER, ID18, ID15, PHONE), **env):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), *map(str, args)],
                                env={**self.env, **env}, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                encoding="utf-8", timeout=15)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        for secret in secrets:
            self.assertNotIn(secret, result.stdout + result.stderr)
        return result.stdout, result.stderr

    def launch(self, *args):
        process = subprocess.Popen([sys.executable, "-B", str(SCRIPT), *map(str, args)],
                                   env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   encoding="utf-8")
        self.addCleanup(process.wait, timeout=15)
        return process

    def assert_no_session(self):
        self.assertEqual(list((self.vault / "sessions").glob("*.json")), [])

    def test_cli_audit_records_each_operation_and_residual_count(self):
        source = self.fixture("private-document.TXT", f"联系人：{NAME}，{PHONE}，{ID18}")
        safe = self.root / "private-redacted.txt"
        self.execute("redact", source, "--regex-only", "-o", safe)
        session, = (self.vault / "sessions").glob("*.json")
        safe.write_text(safe.read_text() + "\n<<NAME_99>>", encoding="utf-8")
        self.execute("restore", safe, "--session", session.stem, expected=1)
        self.execute("restore", safe, "--session", session.stem, "--allow-unmatched")
        source_table = self.fixture("private-table.csv", f"姓名,电话,身份证号\n{NAME},{PHONE},{ID18}\n{OTHER},,\n")
        self.execute("table", source_table, "--case", "case-01", "--regex-only", "--sample-rows", "1")
        self.execute("table", source_table, "--case", PHONE, "--regex-only", "--sample-rows", "0")

        entries = audit_entries(self, self.vault, source.name, safe.name, source_table.name, session.stem)
        alias = entries[-1]["case"]
        self.assertRegex(alias, r"^case-[0-9a-f]{24}$")
        base = {"channel": "cli", "case": "session", "format": ".txt", "unmatched": 0,
                "counts": {"ADDR": 0, "NAME": 1, "ID": 1, "PHONE": 1}, "status": "ok", "error_code": ""}
        self.assertEqual(entries, [
            {**base, "action": "redact"},
            {**base, "action": "restore", "unmatched": 1, "status": "blocked", "error_code": "UNMATCHED",
             "counts": {"ADDR": 0, "NAME": 0, "ID": 0, "PHONE": 0}},
            {**base, "action": "restore", "unmatched": 1},
            {**base, "action": "table", "case": "case-01", "format": ".csv",
             "counts": {"ADDR": 0, "NAME": 2, "ID": 1, "PHONE": 1}},
            {**base, "action": "table", "case": alias, "format": ".csv",
             "counts": {"ADDR": 0, "NAME": 2, "ID": 0, "PHONE": 0}},
        ])

    def test_audit_rotates_to_the_latest_2000_lines(self):
        self.vault.mkdir()
        log = self.vault / "audit.jsonl"
        with log.open("w", encoding="utf-8") as stream:
            for index in range(2200):
                stream.write(json.dumps({"index": index, "padding": "x" * 980}) + "\n")
        self.assertGreater(log.stat().st_size, 2 * 1024 * 1024)
        self.execute("redact", self.fixture("private.txt", "虚构记录。"), "--regex-only")
        records = [json.loads(line) for line in log.read_text().splitlines()]
        self.assertEqual(len(records), 2000)
        self.assertEqual([record["index"] for record in records[:-1]], list(range(201, 2200)))
        self.assertEqual(records[-1]["action"], "redact")
        self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)

    def test_audit_io_failure_never_interrupts_redaction(self):
        self.vault.mkdir()
        log = self.vault / "audit.jsonl"
        source = self.fixture("sample.txt", f"姓名：{NAME}")
        original = (source.read_bytes(), source.stat().st_mode)
        for link in (lambda: log.symlink_to(source), lambda: os.link(source, log)):
            with self.subTest(link=link):
                link()
                self.execute("redact", source, "--regex-only")
                self.assertEqual((source.read_bytes(), source.stat().st_mode), original)
                log.unlink()

    def test_valid_and_invalid_identity_numbers_and_phone_boundaries(self):
        wrong_checksum = ID18[:-1] + ("0" if ID18[-1] != "0" else "1")
        wrong_birthday = make_id("99999820010229017")
        invalid_15 = "999998970229017"
        id_lower_x = next(make_id(f"99999820000229{i:03d}").lower()
                          for i in range(1, 100) if make_id(f"99999820000229{i:03d}").endswith("X"))
        preserved = [wrong_checksum, wrong_birthday, invalid_15, f"A{ID18}", f"{ID18}Z", f"Ａ{ID18}",
                     f"0{ID15}", "99019900002468077", "199000024689", "12800002468", "202611291234567890"]
        value = f"证件{ID18}、{ID15}、{id_lower_x}。电话{PHONE}、199 0000 2468、19900002468。\r\n"
        source = self.fixture("source.txt", b"\xef\xbb\xbf" + (value + " ".join(preserved)).encode())
        original = source.read_bytes()
        self.execute("redact", source, "--case", "numbers", "--regex-only")
        safe = self.root / "source.safe.txt"
        result = safe.read_text(encoding="utf-8-sig")
        self.assertIn("证件<<ID_01>>、<<ID_02>>、<<ID_03>>。电话<<PHONE_01>>、<<PHONE_02>>、<<PHONE_03>>。", result)
        for literal in preserved:
            self.assertIn(literal, result)
        self.assertTrue(safe.read_bytes().startswith(b"\xef\xbb\xbf"))
        self.execute("restore", safe, "--case", "numbers")
        self.assertEqual((self.root / "source.restored.txt").read_bytes(), original)
        self.assertEqual(source.read_bytes(), original)

    def test_fullwidth_ids_and_phone_restore_exact_characters(self):
        fullwidth = str.maketrans("0123456789Xx", "０１２３４５６７８９Ｘｘ")
        id_with_x = next(make_id(f"99999820000229{i:03d}") for i in range(1, 100)
                         if make_id(f"99999820000229{i:03d}").endswith("X"))
        ids = [item.translate(fullwidth) for item in (ID18, ID15, id_with_x, id_with_x.lower())]
        phones = ["１９９　００００-２４６８", "1９９0000２４６８"]
        unchanged = f"Ａ{ids[0]} {ids[0]}ｚ ０{ids[1]} ０１９９００００２４６８ １９９００００２４６８0"
        value = "证件" + "、".join(ids) + "，电话" + "、".join(phones) + "。" + unchanged
        source = self.fixture("width.txt", value)
        self.execute("redact", source, "--case", "width", "--regex-only", secrets=tuple(ids + phones))
        safe = self.root / "width.safe.txt"
        self.assertEqual(safe.read_text(), "证件<<ID_01>>、<<ID_02>>、<<ID_03>>、<<ID_04>>，"
                         f"电话<<PHONE_01>>、<<PHONE_02>>。{unchanged}")
        self.execute("restore", safe, "--case", "width", secrets=tuple(ids + phones))
        self.assertEqual((self.root / "width.restored.txt").read_bytes(), value.encode())

    def test_longest_first_allow_deny_thinking_and_chunks(self):
        calls = []

        def callback(path, data):
            calls.append((path, data))
            return {"message": {"content": '<think>内部临时文字</think>\n```json\n'
                    '{"names":["李明","李明亮","证人","赵某","张某某","乌鲁·砚舟","未在段中","祁序川"]}\n```'}}

        source = self.fixture("source.md", "证人李明亮与李明，赵某与张某某，乌鲁·砚舟与祁序川。\n"
                              + ("合成段落。" * 1850) + "\n  岑砚舟。\n")
        deny = self.fixture("deny.txt", f"# 手工词表\n{NAME}\n{OTHER}\n")
        allow = self.fixture("allow.txt", f"{OTHER}\n")
        with mock_ollama(callback) as url:
            report, _ = self.execute("redact", source, "--deny", deny, "--allow", allow, "--model", LEGACY_MODEL,
                                     OLLAMA_HOST=url)
        self.assertIn("NAME=4", report)
        self.assertIn("NAME_range=<<NAME_01>>..<<NAME_04>>", report)
        safe = (self.root / "source.safe.md").read_text()
        self.assertTrue(safe.startswith("证人<<NAME_01>>与<<NAME_02>>，赵某与张某某，<<NAME_03>>与祁序川。"))
        self.assertNotIn(NAME, safe)
        self.assertGreaterEqual(len(calls), 4)
        for target, data in calls:
            self.assertEqual(target, "/api/chat")
            self.assertEqual(data["model"], LEGACY_MODEL)
            self.assertFalse(data["stream"])
            self.assertFalse(data["think"])
            self.assertEqual(data["format"], "json")
            self.assertEqual(data["options"], {"temperature": 0, "num_ctx": 32768})
            self.assertLessEqual(len(data["messages"][1]["content"]), 4000)

    def test_oversized_paragraph_keeps_names_at_hard_boundary(self):
        value = "。" * 3999 + NAME + "。" * 100
        chunks = list(CLI.text_chunks(value))
        self.assertTrue(all(len(chunk) <= 4000 for chunk in chunks))
        self.assertTrue(any(NAME in chunk for chunk in chunks))
        value = "甲" * 2400 + "\n\n" + "乙" * 2100
        self.assertEqual(list(CLI.text_chunks(value)), ["甲" * 2400 + "\n\n", "乙" * 2100])

    def test_cold_and_warm_timeouts_with_one_retry(self):
        args = CLI.parser().parse_args(["redact", "in.txt", "--ollama-url", CLI.DEFAULT_HOST,
                                        "--model", LEGACY_MODEL])
        with patch.object(CLI.Ollama, "names", side_effect=[CLI.OllamaResponseError, {NAME}, set()]) as request:
            with patch.dict(os.environ, {"VEIL_HOME": str(self.vault)}):
                names = CLI.model_names(CLI.Vault(), args, "x" * 4100)
        self.assertEqual(names, {NAME})
        self.assertEqual([call.args[1] for call in request.call_args_list], [120, 60, 60])

    def test_no_model_or_malformed_json_means_no_safe_file(self):
        source = self.fixture("source.md", f"{NAME} {PHONE}")
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            url = f"http://127.0.0.1:{reserved.getsockname()[1]}"
            _, error = self.execute("redact", source, "--ollama-url", url, expected=1)
            self.assertIn("OLLAMA_UNAVAILABLE", error)
            self.assertIn("ollama serve", error)
            self.assertIn("确认所选模型已安装", error)
            self.assertFalse((self.root / "source.safe.md").exists())
            self.assert_no_session()
            self.execute("redact", source, "--regex-only", "--ollama-url", url)
        self.assertIn(NAME, (self.root / "source.safe.md").read_text())

        bad = self.fixture("bad.md", f"{NAME} {PHONE}")
        calls = []

        def invalid(path, data):
            calls.append(path)
            return {"message": {"content": f"Malformed {NAME} {PHONE}"}}

        with mock_ollama(invalid) as url:
            _, err = self.execute("redact", bad, "--ollama-url", url, expected=1)
        self.assertEqual(len(calls), 2)
        self.assertIn("OLLAMA_JSON", err)
        self.assertFalse((self.root / "bad.safe.md").exists())

        with mock_ollama(lambda *_: (404, {}, {"error": NAME})) as url:
            _, err = self.execute("redact", bad, "--ollama-url", url, expected=1)
        self.assertIn("OLLAMA_UNAVAILABLE", err)
        self.assertFalse((self.root / "bad.safe.md").exists())

    def test_ollama_loopback_only_and_no_redirect_or_proxy(self):
        source = self.fixture("source.txt", NAME)
        calls = []
        with mock_ollama(lambda path, data: calls.append(path) or names_response(NAME)) as target:
            with mock_ollama(lambda *_: (307, {"Location": target + "/unexpected"}, {})) as url:
                self.execute("redact", source, "--ollama-url", url, expected=1)
            self.assertEqual(calls, [])
            self.execute("redact", source, "--ollama-url", "http://outside.invalid:11434", expected=1)
            self.execute("redact", source, "--ollama-url", target, http_proxy="http://outside.invalid:1",
                         HTTP_PROXY="http://outside.invalid:1", no_proxy="", NO_PROXY="")
            self.assertEqual(calls, ["/api/chat"])

    def test_case_map_permissions_reuse_and_managers(self):
        first = self.fixture("first.txt", f"{NAME} {PHONE} {ID18}")
        second = self.fixture("second.txt", f"{ID18} {OTHER} {PHONE} {NAME}")
        deny = self.fixture("initial-deny.txt", NAME)
        self.execute("redact", first, "--case", "synthetic", "--regex-only", "--deny", deny)
        location = self.vault / "cases" / "synthetic"
        (location / "deny.txt").write_text(f"{NAME}\n{OTHER}\n", encoding="utf-8")
        (location / "allow.txt").write_text(OTHER, encoding="utf-8")
        self.execute("redact", second, "--case", "synthetic", "--regex-only")
        self.assertEqual((self.root / "first.safe.txt").read_text(), "<<NAME_01>> <<PHONE_01>> <<ID_01>>")
        self.assertEqual((self.root / "second.safe.txt").read_text(), f"<<ID_01>> {OTHER} <<PHONE_01>> <<NAME_01>>")
        for directory in (self.vault, self.vault / "sessions", self.vault / "cases", location):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        map_path = location / "map.json"
        self.assertEqual(stat.S_IMODE(map_path.stat().st_mode), 0o600)
        self.execute("restore", self.root / "second.safe.txt", "--case", "synthetic")
        self.assertEqual((self.root / "second.restored.txt").read_bytes(), second.read_bytes())
        seen = []
        with mock_ollama(lambda *_: names_response(),
                         lambda path: seen.append(path) or {"models": [{"name": MODEL + ":latest"}]}) as url:
            out, _ = self.execute("status", "--ollama-url", url)
        self.assertEqual(seen, ["/api/tags", "/api/ps"])
        self.assertIn("ollama=online installed=yes loaded=yes lock=free cases=1 sessions=0", out)
        self.execute("inspect", "--case", "synthetic", expected=1)
        master, slave = pty.openpty()
        try:
            with subprocess.Popen([sys.executable, "-B", str(SCRIPT), "inspect", "--case", "synthetic"],
                                  env=self.env, stdin=slave, stdout=slave, stderr=slave) as human:
                self.assertEqual(human.wait(timeout=10), 0)
            output = os.read(master, 4096).decode()
            self.assertTrue(output.startswith("仅限人工终端核对，禁止云端 Agent 调用"))
            self.assertIn(NAME, output)
        finally:
            os.close(master)
            os.close(slave)
        out, _ = self.execute("purge", "--case", "synthetic")
        self.assertIn("removed=1", out)
        self.assertFalse(map_path.exists())
        self.assertTrue((location / "deny.txt").exists())

    def test_case_ids_cannot_escape_and_do_not_collide(self):
        source = self.fixture("source.txt", PHONE)
        for label in ("../synthetic", "_synthetic", NAME):
            self.execute("redact", source, "--case", label, "--regex-only")
        self.assertEqual(len(list((self.vault / "cases").glob("case-*/map.json"))), 3)
        self.assertFalse((self.vault / "synthetic").exists())

    def test_session_lifetime_and_purge(self):
        source = self.fixture("case.md", f"联系{PHONE}")
        summary, _ = self.execute("redact", source, "--regex-only")
        session = re.search(r"session=([0-9a-f]{32})", summary)[1]
        path = self.vault / "sessions" / f"{session}.json"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        safe = self.root / "case.safe.md"
        self.execute("restore", safe, "--session", session, "--keep-session")
        self.assertTrue(path.exists())
        self.execute("restore", safe, "--session", session)
        self.assert_no_session()
        self.assertEqual((self.root / "case.restored.2.md").read_bytes(), source.read_bytes())
        summary, _ = self.execute("redact", source, "--regex-only")
        session = re.search(r"session=([0-9a-f]{32})", summary)[1]
        self.execute("purge", "--session", session)
        self.assert_no_session()
        self.execute("redact", source, "--regex-only")
        self.execute("redact", source, "--regex-only")
        out, _ = self.execute("purge", "--all-sessions")
        self.assertIn("removed=2", out)

    def test_plaintext_never_in_operational_paths_or_errors(self):
        source = self.fixture(f"{NAME}-{ID18}.txt", f"{NAME} {PHONE} {ID18}")
        deny = self.fixture("deny.txt", NAME)
        safe_path = self.root / f"{NAME}-{PHONE}.safe.txt"
        report, _ = self.execute("redact", source, "--regex-only", "--deny", deny, "-o", safe_path)
        self.assertIn("[hidden]", report)
        case = re.search(r"session=([0-9a-f]{32})", report)[1]
        self.execute("restore", safe_path, "--session", case, "-o", self.root / f"{NAME}-return.txt")
        self.execute("redact", source, "--regex-only", f"--unknown-{NAME}-{PHONE}", expected=1)
        self.execute("redact", self.root / f"{NAME}-{PHONE}.md", "--regex-only", expected=1)
        self.execute("redact", self.fixture("bad.txt", NAME.encode() + b"\xff"), "--regex-only", expected=1)
        with mock_ollama(lambda *_: names_response(), lambda _: (500, {}, {"error": f"{NAME} {PHONE} {ID18}"})) as url:
            out, _ = self.execute("status", "--ollama-url", url)
            self.assertIn("ollama=offline", out)

    def test_never_overwrites_input_or_existing_output(self):
        source = self.fixture("source.txt", PHONE)
        other = self.fixture("other.txt", "existing content")
        self.execute("redact", source, "--regex-only", "-o", source, expected=1)
        self.execute("redact", source, "--regex-only", "-o", other, expected=1)
        self.assertEqual(other.read_text(), "existing content")
        self.assertEqual(source.read_text(), PHONE)
        self.assert_no_session()

    def test_residual_or_tampered_placeholders_stop_restore(self):
        source = self.fixture("source.txt", PHONE)
        report, _ = self.execute("redact", source, "--regex-only")
        session = re.search(r"session=([0-9a-f]{32})", report)[1]
        safe = self.root / "source.safe.txt"
        for invalid in ("<<NAME_99>>", "<<PHONE_01>", "<PHONE_98>>", "NAME_97", "&LT;&LT;ALIEN_01&gt;&gt;",
                        "<<XXXX_01>>", "ADDR_99", "<<ADDR_99>>", "<<PHONE_\n01>>"):
            with self.subTest(invalid=invalid):
                safe.write_text("<<PHONE_01>> " + invalid, encoding="utf-8")
                _, err = self.execute("restore", safe, "--session", session, expected=1)
                self.assertIn("UNMATCHED", err)
                self.assertFalse((self.root / "source.restored.txt").exists())
                self.assertTrue((self.vault / "sessions" / (session + ".json")).exists())
        self.execute("restore", safe, "--session", session, "--allow-unmatched")
        self.assertEqual((self.root / "source.restored.txt").read_text(), f"{PHONE} <<PHONE_\n01>>")
        self.assert_no_session()

    def test_layered_addresses_round_trip_without_matching_unanchored_numbers(self):
        addresses = (
            ("四川省成都市武侯区玉林街道玉林小区", "3栋2单元501室"),
            ("广东省深圳市南山区科技园南区", "B座1204室"),
            ("四川省成都市高新区天府大道北段", "18号附2号"),
            ("四川省成都市高新区天府大道", "１８－２号"),
            ("杭州市西湖区文三路", "259号"),
            ("昌地火炬大厦", "2号楼601"),
        )
        safe_text = ("四川成都武侯区，《烟草专卖法》第38条第2款。"
                     "共3栋建筑、每层501平方米。转账金额 1204 元。")
        raw = "；".join(coarse + tail for coarse, tail in addresses) + "\r\n" + safe_text
        expected = "；".join(f"{coarse}<<ADDR_{i:02d}>>" for i, (coarse, _) in enumerate(addresses, 1))
        source = self.fixture("address.txt", raw)
        report, _ = self.execute("redact", source, "--regex-only", "--case", "addresses", "--mode", "analysis")
        self.assertIn("ADDR=6", report)
        safe = self.root / "address.safe.txt"
        self.assertEqual(safe.read_bytes(), (expected + "\r\n" + safe_text).encode())
        self.execute("restore", safe, "--case", "addresses")
        self.assertEqual((self.root / "address.restored.txt").read_bytes(), source.read_bytes())

    def test_parallel_model_requests_and_status_lock(self):
        first, second = self.fixture("first.txt", NAME), self.fixture("second.txt", OTHER)
        first_entered, second_entered, release = threading.Event(), threading.Event(), threading.Event()

        def callback(path, data):
            if data["messages"][0]["content"] == CLI.HAS_PROMPT.format(NAME):
                first_entered.set()
                if not release.wait(8):
                    return (500, {}, {})
                return names_response(NAME)
            second_entered.set()
            return names_response(OTHER)

        with mock_ollama(callback) as url:
            first_process = self.launch("redact", first, "--case", "parallel", "--ollama-url", url)
            self.assertTrue(first_entered.wait(5))
            second_process = self.launch("redact", second, "--case", "parallel", "--ollama-url", url)
            try:
                self.assertIn("lock=busy", self.execute("status", "--ollama-url", url)[0])
                self.assertFalse(second_entered.wait(0.35))
                with (self.vault / "ollama.lock").open("rb") as lock:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                release.set()
            for child in (first_process, second_process):
                out, err = child.communicate(timeout=10)
                self.assertEqual(child.returncode, 0, out + err)
                self.assertNotIn(NAME, out + err)
                self.assertNotIn(OTHER, out + err)
            self.assertTrue(second_entered.is_set())
        safe = [(self.root / name).read_text() for name in ("first.safe.txt", "second.safe.txt")]
        self.assertEqual(set(safe), {"<<NAME_01>>", "<<NAME_02>>"})

    def test_map_updates_are_atomic_under_parallel_regex_runs(self):
        results = []
        for i in range(6):
            number = f"19900002{i:03d}"
            source = self.fixture(f"parallel-{i}.txt", f"{PHONE} {number}")
            results.append(self.launch("redact", source, "--case", "regex", "--regex-only"))
        for process in results:
            out, err = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, out + err)
        safe = [file.read_text() for file in self.root.glob("*.safe.txt")]
        self.assertEqual(len(safe), 6)
        self.assertEqual({line.split()[0] for line in safe}, {"<<PHONE_01>>"})
        self.assertEqual(len({line.split()[1] for line in safe}), 6)
        self.assertEqual(audit_entries(self, self.vault), [
            {"channel": "cli", "action": "redact", "case": "regex", "format": ".txt",
             "counts": {"ADDR": 0, "NAME": 0, "ID": 0, "PHONE": 2}, "unmatched": 0, "status": "ok", "error_code": ""}
        ] * 6)

    def test_docx_markdown_template_fill_preserves_structure(self):
        source = self.root / "word.docx"
        build_docx(source)
        original = source.read_bytes()
        before = paragraphs(source)
        with mock_ollama(lambda *_: names_response(NAME, OTHER)) as url:
            self.execute("redact", source, "--case", "word", "--ollama-url", url)
        safe = self.root / "word.safe.md"
        text = safe.read_text()
        self.assertIn("<!-- P0001 -->\n记录：<<NAME_01>>到场。", text)
        self.assertIn("<!-- T001.R01.C01 -->\n证件<<ID_01>>", text)
        self.assertIn("<!-- T001.R01.C01.P02 -->\n备注", text)
        self.assertIn("<!-- H001.P0001 -->\n页眉：<<NAME_02>>", text)
        self.assertIn("<!-- F001.P0001 -->\n电话<<PHONE_01>>", text)
        self.assertIn(r"核验\n路径 A\\n", text)
        self.assertNotIn(NAME, text)
        self.assertNotIn(OTHER, text)
        self.assertNotIn(ID18, text)
        self.assertNotIn(PHONE.replace("-", "‑"), text)
        edited = self.fixture("edited.safe.md", text.replace("到场。", "先到场。")
                              .replace("证件<<ID_01>>", "核对证件<<ID_01>>")
                              .replace("<!-- P0003 -->\n\n", "<!-- P0003 -->\n补录。\n")
                              .replace("页眉：", "登记人："))
        output = self.root / "restored.docx"
        self.execute("restore", edited, "--case", "word", "--template", source, "-o", output)
        self.assertEqual(source.read_bytes(), original)
        expected = {**before, "P0001": f"记录：{NAME}先到场。", "P0003": "补录。",
                    "T001.R01.C01": f"核对证件{ID18}", "H001.P0001": f"登记人：{OTHER}"}
        self.assertEqual(paragraphs(output), expected)
        with zipfile.ZipFile(source) as inp, zipfile.ZipFile(output) as got:
            self.assertIsNone(got.testzip())
            self.assertEqual(inp.namelist(), got.namelist())
            self.assertEqual(inp.read("word/_rels/document.xml.rels"), got.read("word/_rels/document.xml.rels"))
            body = got.read("word/document.xml")
            self.assertIn(b'xmlns:w14="urn:synthetic-test"', body)
            self.assertIn(b'mc:Ignorable="w14"', body)
            xml = ET.fromstring(body)
            namespaces = {"w": W}
            self.assertIsNotNone(xml.find(".//w:pStyle", namespaces))
            self.assertIsNotNone(xml.find(".//w:rPr/w:b", namespaces))
            self.assertIsNotNone(xml.find(".//w:rPr/w:i", namespaces))
            self.assertIsNotNone(xml.find(".//w:tbl/w:tr/w:tc", namespaces))
            self.assertIsNotNone(xml.find(".//w:sectPr/w:headerReference", namespaces))

    def test_docx_missing_duplicate_or_added_paragraph_falls_back_to_clean_markdown(self):
        source = self.root / "word.docx"
        build_docx(source)
        deny = self.fixture("deny.txt", f"{NAME}\n{OTHER}")
        self.execute("redact", source, "--case", "word", "--regex-only", "--deny", deny)
        safe = (self.root / "word.safe.md").read_text()
        changes = (
            safe.replace("<!-- P0001 -->", "<!-- P0001 broken -->"),
            safe.replace("<!-- P0002 -->", "<!-- P0001 -->"),
            safe.replace("<!-- P0002 -->", "<!-- P0099 -->"),
            safe.replace("到场。", "到场。\n\n新增段落。"),
        )
        for index, contents in enumerate(changes):
            with self.subTest(index=index):
                edited = self.fixture(f"edited-{index}.safe.md", contents)
                requested = self.root / f"wanted-{index}.docx"
                stdout, _ = self.execute("restore", edited, "--case", "word", "--template", source, "-o", requested)
                fallback = requested.with_suffix(".md")
                self.assertIn("FALLBACK_MD reason=ANCHOR_LAYOUT", stdout)
                self.assertIn(str(fallback), stdout)
                self.assertFalse(requested.exists())
                plain = fallback.read_text()
                self.assertIn(NAME, plain)
                self.assertIn(OTHER, plain)
                self.assertIn(ID18, plain)
                self.assertNotIn("<!--", plain)
                self.assertNotIn("<<", plain)
        self.assertIn("新增段落。", (self.root / "wanted-3.md").read_text())

    def test_docx_direct_redact_restore_preserves_run_properties(self):
        source = self.root / "word.docx"
        build_docx(source)
        deny = self.fixture("deny.txt", f"{NAME}\n{OTHER}")
        original = source.read_bytes()
        self.execute("redact", source, "--case", "word", "--regex-only", "--deny", deny, "--keep-docx")
        safe = self.root / "word.safe.docx"
        contents = paragraphs(safe)
        self.assertEqual(contents["P0001"], "记录：<<NAME_01>>到场。")
        self.assertEqual(contents["T001.R01.C01"], "证件<<ID_01>>")
        self.assertEqual(contents["H001.P0001"], "页眉：<<NAME_02>>")
        self.assertEqual(contents["F001.P0001"], "电话<<PHONE_01>>")
        with zipfile.ZipFile(safe) as package:
            xml = ET.fromstring(package.read("word/document.xml"))
            first_run = xml.find(f".//{{{W}}}r")
            self.assertEqual(first_run.findtext(f"{{{W}}}t"), "记录：<<NAME_01>>")
            self.assertIsNotNone(first_run.find(f"{{{W}}}rPr/{{{W}}}b"))
        self.execute("restore", safe, "--case", "word")
        restored = self.root / "word.restored.docx"
        self.assertEqual(paragraphs(restored), paragraphs(source))
        self.assertEqual(source.read_bytes(), original)
        with zipfile.ZipFile(restored) as package:
            self.assertIsNone(package.testzip())

    def test_docx_template_restores_literal_backslash_in_manual_mapping(self):
        source = self.root / "word.docx"
        build_docx(source)
        deny = self.fixture("deny.txt", r"A\n")
        self.execute("redact", source, "--case", "word", "--regex-only", "--deny", deny)
        safe = self.root / "word.safe.md"
        self.assertIn(r"核验\n路径 <<NAME_01>>", safe.read_text())
        self.execute("restore", safe, "--case", "word", "--template", source)
        self.assertEqual(paragraphs(self.root / "word.restored.docx"), paragraphs(source))

    def execute_stdin(self, stdin_text, *args, expected=0, secrets=(NAME, OTHER, ID18, ID15, PHONE), **env):
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), *map(str, args)],
                                input=stdin_text, env={**self.env, **env},
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                encoding="utf-8", timeout=15)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        for secret in secrets:
            self.assertNotIn(secret, result.stdout + result.stderr)
        return result.stdout, result.stderr

    def test_clip_redact_and_restore_stdin_reuses_temp_case_and_audits(self):
        with mock_ollama(lambda path, body: names_response(NAME, OTHER)) as url:
            out1, _ = self.execute_stdin(
                f"联系人：{NAME}，手机 {PHONE}，证件 {ID18}",
                "clip-redact", "--json", "--ollama-url", url,
            )
            payload1 = json.loads(out1)
            self.assertTrue(payload1["case"].startswith("clip-"))
            self.assertEqual(payload1["text"], "联系人：<<NAME_01>>，手机 <<PHONE_01>>，证件 <<ID_01>>")
            self.assertEqual(payload1["total"], 3)

            # Second quick redaction reuses the active clip-* case and keeps <<NAME_01>> consistent.
            out2, _ = self.execute_stdin(
                f"{NAME}与{OTHER}核对完毕。",
                "clip-redact", "--json", "--ollama-url", url,
            )
            payload2 = json.loads(out2)
            self.assertEqual(payload2["case"], payload1["case"])
            self.assertEqual(payload2["text"], "<<NAME_01>>与<<NAME_02>>核对完毕。")

        # Restore via stdin using the active clip-* case without specifying --case.
        restored_out, _ = self.execute_stdin(
            "回复：<<NAME_01>>与<<NAME_02>>，电话<<PHONE_01>>，证件<<ID_01>>。",
            "clip-restore", "--json", secrets=(),
        )
        restored = json.loads(restored_out)
        self.assertEqual(restored["case"], payload1["case"])
        self.assertEqual(restored["text"], f"回复：{NAME}与{OTHER}，电话{PHONE}，证件{ID18}。")
        self.assertEqual(restored["total"], 4)
        self.assertEqual(restored["unmatched"], 0)

        # Unmatched placeholder fails closed.
        _, err = self.execute_stdin("残留 <<NAME_99>>", "clip-restore", expected=1, secrets=())
        self.assertIn("UNMATCHED", err)

        entries = audit_entries(self, self.vault)
        self.assertEqual([e["channel"] for e in entries], ["quick", "quick", "quick", "quick"])
        self.assertEqual([e["action"] for e in entries], ["clip_redact", "clip_redact", "clip_restore", "clip_restore"])
        self.assertEqual([e["status"] for e in entries], ["ok", "ok", "ok", "blocked"])

    def test_clip_redact_files_docx_csv_and_guards(self):
        docx_path = self.root / f"{NAME}_材料.docx"
        build_docx(docx_path)
        csv_path = self.fixture("名单.csv", f"姓名,手机\n{OTHER},{PHONE}\n")

        with mock_ollama(lambda path, body: names_response(NAME, OTHER)) as url:
            out, _ = self.execute("clip-redact", docx_path, csv_path, "--json", "--ollama-url", url)
            payload = json.loads(out)
            text = payload["text"]
            # DOCX output must be anchor-free and original filename must never leak.
            self.assertNotIn("<!--", text)
            self.assertNotIn(f"{NAME}_材料", text)
            self.assertIn("记录：<<NAME_01>>到场。", text)
            self.assertIn("| 姓名 | 手机 |", text)
            self.assertIn("| <<NAME_02>> | <<PHONE_02>> |", text)
            self.assertIn("\n\n---\n\n", text)

        # Vault file is rejected.
        map_path = next((self.vault / "cases").glob("clip-*/map.json"))
        _, err = self.execute("clip-redact", map_path, "--regex-only", expected=1, secrets=())
        self.assertIn("INPUT_VAULT", err)

        # Already-redacted text is rejected.
        _, err = self.execute_stdin("<<NAME_01>>", "clip-redact", "--regex-only", expected=1, secrets=())
        self.assertIn("INPUT_TOKEN", err)

        # Offline Ollama fails closed.
        _, err = self.execute_stdin(f"{NAME}测试", "clip-redact", "--ollama-url", "http://127.0.0.1:1", expected=1)
        self.assertIn("OLLAMA_UNAVAILABLE", err)

    def test_purge_expired_and_all_clip_preserves_formal_cases(self):
        formal = self.fixture("formal.md", f"姓名：{NAME}")
        self.execute("redact", formal, "--case", "formal-case", "--regex-only")
        self.execute_stdin(f"姓名：{OTHER}", "clip-redact", "--regex-only")
        clip_map = next((self.vault / "cases").glob("clip-*/map.json"))

        # Fresh clip-* survives --expired-clip.
        stdout, _ = self.execute("purge", "--expired-clip", "--ttl-hours", "24")
        self.assertIn("removed=0", stdout)
        self.assertTrue(clip_map.exists())

        # Backdate mtime by 48 hours -> expired clip-* is removed, formal case remains intact.
        old_time = clip_map.stat().st_mtime - 48 * 3600
        os.utime(clip_map, (old_time, old_time))
        stdout, _ = self.execute("purge", "--expired-clip", "--ttl-hours", "24")
        self.assertIn("removed=1", stdout)
        self.assertFalse(clip_map.exists())
        self.assertTrue((self.vault / "cases" / "formal-case" / "map.json").exists())

        # Missing clip map gives CLIP_MAP_MISSING.
        _, err = self.execute_stdin("<<NAME_01>>", "clip-restore", expected=1, secrets=())
        self.assertIn("CLIP_MAP_MISSING", err)

        # --all-clip removes fresh clip-* while preserving formal-case.
        self.execute_stdin(f"姓名：{OTHER}", "clip-redact", "--regex-only")
        stdout, _ = self.execute("purge", "--all-clip")
        self.assertIn("removed=1", stdout)
        self.assertEqual(list((self.vault / "cases").glob("clip-*/map.json")), [])
        self.assertTrue((self.vault / "cases" / "formal-case" / "map.json").exists())

    def test_clip_to_dir_redacts_and_restores_documents_and_generates_docx(self):
        staged = self.root / "staged"
        docx_path = self.root / f"{NAME}_原件.docx"
        build_docx(docx_path)

        with mock_ollama(lambda path, body: names_response(NAME, OTHER)) as url:
            out, _ = self.execute("clip-redact", docx_path, "--to-dir", staged, "--json", "--ollama-url", url)
            payload = json.loads(out)
            self.assertEqual(len(payload["files"]), 1)
            safe_docx = Path(payload["files"][0])
            self.assertTrue(safe_docx.exists())
            self.assertEqual(safe_docx.suffix, ".docx")
            self.assertNotIn(NAME, safe_docx.name)
            safe_paras = paragraphs(safe_docx)
            self.assertEqual(safe_paras["P0001"], "记录：<<NAME_01>>到场。")
            self.assertEqual(safe_paras["H001.P0001"], "页眉：<<NAME_02>>")

        # Restore the redacted .docx back to a restored .docx file preserving structure.
        restored_out, _ = self.execute("clip-restore", safe_docx, "--to-dir", staged, "--json", secrets=())
        restored_payload = json.loads(restored_out)
        restored_docx = Path(restored_payload["files"][0])
        self.assertTrue(restored_docx.exists())
        self.assertEqual(restored_docx.suffix, ".docx")
        self.assertEqual(paragraphs(restored_docx), paragraphs(docx_path))

        # Restore redacted text from stdin into a standalone valid .docx document.
        text_docx_out, _ = self.execute_stdin(
            "审定意见：\n<<NAME_01>>与<<NAME_02>>已确认。\n",
            "clip-restore", "--to-dir", staged, "--json", secrets=(),
        )
        text_docx = Path(json.loads(text_docx_out)["files"][0])
        self.assertTrue(text_docx.exists())
        self.assertEqual(text_docx.suffix, ".docx")
        text_paras = list(paragraphs(text_docx).values())
        self.assertIn("审定意见：", text_paras)
        self.assertIn(f"{NAME}与{OTHER}已确认。", text_paras)

        # Output directory inside vault is rejected.
        _, err = self.execute("clip-redact", docx_path, "--to-dir", self.vault / "out", "--regex-only", expected=1, secrets=())
        self.assertIn("OUTPUT_VAULT", err)

    def test_clip_smart_auto_detects_redact_and_restore_for_text_and_docx(self):
        staged = self.root / "smart-staged"
        docx_path = self.root / f"{NAME}_原件.docx"
        build_docx(docx_path)

        # 1. Unredacted stdin text -> auto-redacts.
        with mock_ollama(lambda path, body: names_response(NAME, OTHER)) as url:
            out1, _ = self.execute_stdin(
                f"联系人：{NAME}，电话 {PHONE}",
                "clip-smart", "--json", "--ollama-url", url,
            )
            p1 = json.loads(out1)
            self.assertEqual(p1["mode"], "redact")
            self.assertEqual(p1["text"], "联系人：<<NAME_01>>，电话 <<PHONE_01>>")

            # 2. Redacted stdin text -> auto-restores (no Ollama needed!).
            out2, _ = self.execute_stdin(
                "回复：<<NAME_01>>（<<PHONE_01>>）",
                "clip-smart", "--json", "--ollama-url", "http://127.0.0.1:1", secrets=(),
            )
            p2 = json.loads(out2)
            self.assertEqual(p2["mode"], "restore")
            self.assertEqual(p2["text"], f"回复：{NAME}（{PHONE}）")

            # 3. Unredacted .docx file -> auto-redacts to redacted .docx when --redact-to-dir is given.
            out3, _ = self.execute(
                "clip-smart", docx_path, "--redact-to-dir", staged, "--restore-to-dir", staged,
                "--json", "--ollama-url", url,
            )
            p3 = json.loads(out3)
            self.assertEqual(p3["mode"], "redact")
            safe_docx = Path(p3["files"][0])
            self.assertEqual(paragraphs(safe_docx)["P0001"], "记录：<<NAME_01>>到场。")

            # 4. Redacted .docx file -> auto-restores to restored .docx preserving layout.
            out4, _ = self.execute(
                "clip-smart", safe_docx, "--restore-to-dir", staged, "--json",
                "--ollama-url", "http://127.0.0.1:1", secrets=(),
            )
            p4 = json.loads(out4)
            self.assertEqual(p4["mode"], "restore")
            restored_docx = Path(p4["files"][0])
            self.assertEqual(paragraphs(restored_docx), paragraphs(docx_path))

            # 5. Mixed unredacted + redacted files are rejected cleanly.
            _, err = self.execute(
                "clip-smart", docx_path, safe_docx, "--restore-to-dir", staged,
                "--regex-only", expected=1, secrets=(),
            )
            self.assertIn("MIXED_INPUT", err)

        entries = audit_entries(self, self.vault)
        self.assertEqual([e["action"] for e in entries[:4]], ["clip_redact", "clip_restore", "clip_redact", "clip_restore"])
        self.assertEqual([e["channel"] for e in entries[:4]], ["quick", "quick", "quick", "quick"])

    def test_clip_smart_full_xlsx_and_csv_redaction_and_restoration_roundtrip(self):
        staged = self.root / "table-staged"
        xlsx_path = self.root / f"{NAME}_清单.xlsx"
        ss_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        parts = {
            "[Content_Types].xml": (
                f'<Types xmlns="{CONTENT}">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
                '</Types>'
            ),
            "_rels/.rels": f'<Relationships xmlns="{REL}"><Relationship Id="rId1" Type="{R}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
            "xl/_rels/workbook.xml.rels": (
                f'<Relationships xmlns="{REL}">'
                f'<Relationship Id="rId1" Type="{R}/worksheet" Target="worksheets/sheet1.xml"/>'
                f'<Relationship Id="rId2" Type="{R}/sharedStrings" Target="sharedStrings.xml"/>'
                '</Relationships>'
            ),
            "xl/workbook.xml": (
                f'<workbook xmlns="{ss_ns}" xmlns:r="{R}">'
                '<sheets><sheet name="清单" sheetId="1" r:id="rId1"/></sheets></workbook>'
            ),
            "xl/sharedStrings.xml": (
                f'<sst xmlns="{ss_ns}" count="8" uniqueCount="8">'
                '<si><t>清单</t></si>'
                '<si><t>编号</t></si>'
                '<si><t>名称</t></si>'
                '<si><t>特征</t></si>'
                '<si><t>手机</t></si>'
                f'<si><t>{NAME}</t></si>'
                f'<si><t>{ID18}</t></si>'
                f'<si><t>{OTHER}</t></si>'
                '</sst>'
            ),
            "xl/worksheets/sheet1.xml": (
                f'<worksheet xmlns="{ss_ns}"><sheetData>'
                '<row r="1"><c r="A1" t="s"><v>0</v></c></row>'
                '<row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2" t="s"><v>2</v></c><c r="C2" t="s"><v>3</v></c><c r="D2" t="s"><v>4</v></c></row>'
                '<row r="3"><c r="A3"><v>1</v></c><c r="B3" t="s"><v>5</v></c><c r="C3" t="s"><v>6</v></c><c r="D3"><v>19900002468</v></c></row>'
                f'<row r="4"><c r="A4"><v>2</v></c><c r="B4" t="s"><v>7</v></c><c r="C4" t="inlineStr"><is><t>{ID15}</t></is></c><c r="D4" t="s"><v>0</v></c></row>'
                '</sheetData></worksheet>'
            ),
        }
        with zipfile.ZipFile(xlsx_path, "w", compression=zipfile.ZIP_DEFLATED) as package:
            for member, xml in parts.items():
                package.writestr(member, xml)

        csv_path = self.root / "人员表.csv"
        csv_text = f"标题,备注,,,\n编号,名称,手机,,,\n1,{NAME},{PHONE},,,\n2,{OTHER},19900002468,,,\n"
        csv_path.write_bytes(csv_text.encode("gb18030"))

        with mock_ollama(lambda path, body: names_response(NAME, OTHER)) as url:
            # 1. Full in-place .xlsx redaction via clip-smart --to-dir (including numeric phone cell!).
            out_x, _ = self.execute(
                "clip-smart", xlsx_path, "--to-dir", staged, "--json", "--ollama-url", url,
                secrets=(NAME, OTHER, ID18, ID15, "19900002468"),
            )
            px = json.loads(out_x)
            self.assertEqual(px["mode"], "redact")
            safe_xlsx = Path(px["files"][0])
            self.assertEqual(safe_xlsx.suffix, ".xlsx")
            self.assertNotIn(NAME, safe_xlsx.name)
            safe_rows = [list(rows) for _, rows in CLI.xlsx_sheets(safe_xlsx)][0]
            self.assertEqual(safe_rows[2], ["1", "<<NAME_01>>", "<<ID_01>>", "<<PHONE_01>>"])
            self.assertEqual(safe_rows[3], ["2", "<<NAME_02>>", "<<ID_02>>", "清单"])

            # 2. Auto-restore redacted .xlsx back to original values via clip-smart --to-dir.
            out_xr, _ = self.execute(
                "clip-smart", safe_xlsx, "--to-dir", staged, "--json",
                "--ollama-url", "http://127.0.0.1:1", secrets=(),
            )
            pxr = json.loads(out_xr)
            self.assertEqual(pxr["mode"], "restore")
            restored_xlsx = Path(pxr["files"][0])
            restored_rows = [list(rows) for _, rows in CLI.xlsx_sheets(restored_xlsx)][0]
            self.assertEqual(restored_rows[2], ["1", NAME, ID18, "19900002468"])
            self.assertEqual(restored_rows[3], ["2", OTHER, ID15, "清单"])

            # 3. Full in-place GB18030 .csv redaction & auto-restore roundtrip.
            out_c, _ = self.execute(
                "clip-smart", csv_path, "--to-dir", staged, "--json", "--ollama-url", url,
                secrets=(NAME, OTHER, PHONE, "19900002468"),
            )
            pc = json.loads(out_c)
            self.assertEqual(pc["mode"], "redact")
            safe_csv = Path(pc["files"][0])
            self.assertEqual(safe_csv.suffix, ".csv")
            safe_csv_text = safe_csv.read_bytes().decode("gb18030")
            self.assertIn("<<NAME_01>>", safe_csv_text)
            self.assertIn("<<NAME_02>>", safe_csv_text)
            self.assertNotIn(NAME, safe_csv_text)
            self.assertNotIn("19900002468", safe_csv_text)

            out_cr, _ = self.execute(
                "clip-smart", safe_csv, "--to-dir", staged, "--json",
                "--ollama-url", "http://127.0.0.1:1", secrets=(),
            )
            pcr = json.loads(out_cr)
            self.assertEqual(pcr["mode"], "restore")
            restored_csv = Path(pcr["files"][0])
            self.assertEqual(restored_csv.read_bytes().decode("gb18030"), csv_text)

            # 4. Markdown preview trims trailing empty columns cleanly.
            preview_out, _ = self.execute("clip-redact", csv_path, "--json", "--ollama-url", url, secrets=(NAME, OTHER, PHONE, "19900002468"))
            preview_md = json.loads(preview_out)["text"]
            self.assertIn("| 标题 | 备注 |  |", preview_md)
            self.assertNotIn("|  |  |  |", preview_md)

    def test_csv_dict_dedup_preserves_column_context_usage_and_roundtrip(self):
        # Identical cell text appearing in public, private, and standard columns
        # must stay isolated by column context while deduplicating repeated rows.
        row = f"星河示例有限公司,{NAME},{PHONE},ORD-2026-0001,联系人{NAME}，星河示例有限公司\n"
        raw = "企业名称,姓名,手机号,订单号,备注\n" + row * 12
        names = {NAME}
        lengths = {len(NAME)}
        mapping = CLI.Mapping()
        usage = CLI.new_usage()
        redacted = CLI.redact_csv_fields(raw, mapping, names, lengths, set(), usage)

        lines = redacted.splitlines()
        self.assertEqual(len(lines), 13)
        for line in lines[1:]:
            cols = line.split(",")
            self.assertEqual(cols[0], "星河示例有限公司")  # public_field preserved
            self.assertEqual(cols[1], "<<NAME_01>>")
            self.assertEqual(cols[2], "<<PHONE_01>>")
            self.assertTrue(cols[3].startswith("<<IDENT_"))  # PRIVATE_FIELDS masked
            self.assertIn("<<NAME_01>>", cols[4])
            self.assertNotIn(NAME, cols[4])
            self.assertNotIn(PHONE, line)

        counts = CLI.usage_counts(usage)
        self.assertEqual(counts["NAME"], 24)
        self.assertEqual(counts["PHONE"], 12)
        self.assertEqual(counts["IDENT"], 12)
        restored = CLI.restore_text(redacted, mapping, CLI.new_usage())
        self.assertEqual(restored, raw)

    def test_xlsx_dict_dedup_preserves_repeated_cells_and_usage(self):
        ss_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        rows_xml = [
            '<row r="1">'
            '<c r="A1" t="inlineStr"><is><t>姓名</t></is></c>'
            '<c r="B1" t="inlineStr"><is><t>手机号</t></is></c>'
            '<c r="C1" t="inlineStr"><is><t>备注</t></is></c>'
            '</row>'
        ]
        for idx in range(2, 27):
            rows_xml.append(
                f'<row r="{idx}">'
                f'<c r="A{idx}" t="inlineStr"><is><t>{NAME}</t></is></c>'
                f'<c r="B{idx}"><v>{PHONE}</v></c>'
                f'<c r="C{idx}" t="inlineStr"><is><t>联系人：{NAME}</t></is></c>'
                f'</row>'
            )
        parts = {
            "[Content_Types].xml": (
                f'<Types xmlns="{CONTENT}">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                '</Types>'
            ),
            "_rels/.rels": f'<Relationships xmlns="{REL}"><Relationship Id="rId1" Type="{R}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
            "xl/_rels/workbook.xml.rels": (
                f'<Relationships xmlns="{REL}">'
                f'<Relationship Id="rId1" Type="{R}/worksheet" Target="worksheets/sheet1.xml"/>'
                '</Relationships>'
            ),
            "xl/workbook.xml": f'<workbook xmlns="{ss_ns}" xmlns:r="{R}"><sheets><sheet name="明细" sheetId="1" r:id="rId1"/></sheets></workbook>',
            "xl/worksheets/sheet1.xml": f'<worksheet xmlns="{ss_ns}"><sheetData>{"".join(rows_xml)}</sheetData></worksheet>',
        }
        with tempfile.TemporaryDirectory(prefix="veil-xlsx-dedup-") as td:
            xlsx_path = Path(td) / "dup.xlsx"
            with zipfile.ZipFile(xlsx_path, "w") as archive:
                for member, content in parts.items():
                    archive.writestr(member, content)
            pkg = CLI.XlsxDocument(xlsx_path)
            mapping = CLI.Mapping()
            usage = CLI.new_usage()
            pkg.redact(mapping, {NAME}, {len(NAME)}, set(), usage)
            counts = CLI.usage_counts(usage)
            self.assertEqual(counts["NAME"], 50)
            self.assertEqual(counts["PHONE"], 25)
            safe_out = Path(td) / "dup.safe.xlsx"
            pkg.write(safe_out)
            safe_rows = [list(r) for _, r in CLI.xlsx_sheets(safe_out)][0]
            self.assertEqual(len(safe_rows), 26)
            for r in safe_rows[1:]:
                self.assertEqual(r[0], "<<NAME_01>>")
                self.assertEqual(r[1], "<<PHONE_01>>")
                self.assertEqual(r[2], "联系人：<<NAME_01>>")
            restored_pkg = CLI.XlsxDocument(safe_out)
            unmatched = restored_pkg.restore(mapping, CLI.new_usage())
            self.assertEqual(unmatched, 0)
            restored_out = Path(td) / "dup.restored.xlsx"
            restored_pkg.write(restored_out)
            restored_rows = [list(r) for _, r in CLI.xlsx_sheets(restored_out)][0]
            expected_rows = [["姓名", "手机号", "备注"]] + [[NAME, PHONE, f"联系人：{NAME}"] for _ in range(25)]
            self.assertEqual(restored_rows, expected_rows)


if __name__ == "__main__":
    unittest.main()
