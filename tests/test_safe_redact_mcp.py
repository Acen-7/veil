"""Exercise shared parsing and MCP using invented documents and a temporary vault."""

from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape
import zipfile

from test_local_redact import (
    CLI, CONTENT, ID18, NAME, OTHER, PHONE, R, REL, SCRIPT, W, audit_entries, mock_ollama, paragraphs,
)


MCP = SCRIPT.with_name("safe_redact_mcp.py")
with patch.object(sys, "path", [str(MCP.parent), *sys.path]):
    import safe_redact_mcp as server

X = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
LABEL_NAME = "俞澄野"
LAST_NAME = "闻雪庭"
PREVIEW_NAMES = ("沈知遥", "顾清禾", "林闻溪")
SECRETS = (NAME, OTHER, LABEL_NAME, LAST_NAME, ID18, PHONE, *PREVIEW_NAMES)


def inline(ref, value):
    return f'<c r="{ref}" t="inlineStr"><is><t>{escape(value)}</t></is></c>'


def sheet(*rows):
    return f'<worksheet xmlns="{X}"><sheetData>' + "".join(
        f'<row r="{index}">{row}</row>' for index, row in enumerate(rows, start=1)) + '</sheetData></worksheet>'


def build_xlsx(path, ner_preview=False):
    title, header, note = ("登记", "备注", f"交给{LAST_NAME}，电话{PHONE}。")
    if ner_preview:
        title = f"{PREVIEW_NAMES[0]}负责的登记表"
        header = f"{PREVIEW_NAMES[1]}的交接记录"
        note = f"由{PREVIEW_NAMES[2]}到场签收，电话１９９００００２４６８。"
    with zipfile.ZipFile(path, "w") as package:
        package.writestr("xl/workbook.xml", f'<workbook xmlns="{X}" xmlns:r="{R}"><sheets>'
                         f'<sheet name="{title}" sheetId="1" r:id="rId2"/>'
                         f'<sheet name="{LAST_NAME}" sheetId="2" r:id="rId1"/>'
                         '</sheets></workbook>')
        package.writestr("xl/_rels/workbook.xml.rels", f'<Relationships xmlns="{REL}">'
                         f'<Relationship Id="rId1" Type="{R}/worksheet" Target="/xl/worksheets/sheet1.xml"/>'
                         f'<Relationship Id="rId2" Type="{R}/worksheet" Target="worksheets/sheet2.xml"/>'
                         '</Relationships>')
        package.writestr("xl/sharedStrings.xml", f'<sst xmlns="{X}">'
                         '<si><r><t>姓</t></r><r><t>名</t></r><rPh sb="0" eb="1"><t>拼音</t></rPh></si>'
                         f'<si><t>{NAME}</t></si></sst>')
        package.writestr("xl/worksheets/sheet2.xml", sheet(
            '<c r="A1" t="s"><v>0</v></c>' + inline("C1", header) + inline("D1", "数量"),
            '<c r="A2" t="s"><v>1</v></c>' + inline("C2", note)
            + '<c r="D2"><f>1+1</f><v>2</v></c>',
            inline("A3", OTHER)))
        package.writestr("xl/worksheets/sheet1.xml", sheet(
            inline("A1", "客户姓名") + inline("B1", "证件"),
            inline("A2", LAST_NAME) + inline("B2", ID18)))


def build_restorable_xlsx(path, *, extra_token="", sheet2_name="<<NAME_02>>", include_comment=True):
    styles = (f'<styleSheet xmlns="{X}">'
              '<fonts count="1"><font><b/><name val="Calibri"/></font></fonts>'
              '</styleSheet>')
    comment_rel = (f'<Relationship Id="rId1" Type="{R}/comments" Target="../comments1.xml"/>'
                   if include_comment else "")
    sheet1_xml = (
        f'<worksheet xmlns="{X}" xmlns:r="{R}"><sheetData>'
        '<row r="1">'
        '<c r="A1" t="s"><v>0</v></c>'
        + inline("B1", "终榜编号")
        + inline("C1", "备注")
        + inline("D1", "公式结果")
        + '</row>'
        '<row r="2">'
        '<c r="A2" t="s"><v>1</v></c>'
        + inline("B2", "ZB-2026-001")
        + inline("C2", f"联系<<NAME_01>>，电话<<PHONE_01>>{extra_token}")
        + f'<c r="D2" t="str"><f>\'{escape(sheet2_name)}\'!A2&amp;"(&lt;&lt;ID_01&gt;&gt;)"</f>'
        + '<v>&lt;&lt;NAME_02&gt;&gt;(&lt;&lt;ID_01&gt;&gt;)</v></c>'
        + '</row>'
        '</sheetData>'
        '<headerFooter><oddHeader>汇总：&lt;&lt;NAME_01&gt;&gt;</oddHeader></headerFooter>'
        '</worksheet>'
    )
    sheet2_xml = sheet(
        inline("A1", "客户姓名") + inline("B1", "证件号"),
        '<c r="A2" t="s"><v>2</v></c>' + inline("B2", "<<ID_01>>"),
    )
    with zipfile.ZipFile(path, "w") as package:
        package.writestr("[Content_Types].xml", f'<Types xmlns="{CONTENT}">'
                         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                         '<Default Extension="xml" ContentType="application/xml"/>'
                         '</Types>')
        package.writestr("xl/workbook.xml", f'<workbook xmlns="{X}" xmlns:r="{R}"><sheets>'
                         f'<sheet name="终榜汇总" sheetId="1" r:id="rId1"/>'
                         f'<sheet name="{escape(sheet2_name)}" sheetId="2" r:id="rId2"/>'
                         '</sheets>'
                         f'<definedNames><definedName name="TargetCell">\'{escape(sheet2_name)}\'!$A$2</definedName></definedNames>'
                         '</workbook>')
        package.writestr("xl/_rels/workbook.xml.rels", f'<Relationships xmlns="{REL}">'
                         f'<Relationship Id="rId1" Type="{R}/worksheet" Target="worksheets/sheet1.xml"/>'
                         f'<Relationship Id="rId2" Type="{R}/worksheet" Target="/xl/worksheets/sheet2.xml"/>'
                         f'<Relationship Id="rId3" Type="{R}/sharedStrings" Target="sharedStrings.xml"/>'
                         '</Relationships>')
        package.writestr("xl/styles.xml", styles)
        package.writestr("xl/sharedStrings.xml", f'<sst xmlns="{X}" count="3" uniqueCount="3">'
                         '<si><r><rPr><b/></rPr><t>姓</t></r><r><t>名</t></r><rPh sb="0" eb="1"><t>拼音</t></rPh></si>'
                         '<si><r><rPr><b/></rPr><t>负责人：&lt;&lt;NAME_</t></r><r><rPr><i/></rPr><t>01&gt;&gt;。</t></r></si>'
                         '<si><t>&lt;&lt;NAME_02&gt;&gt;</t></si>'
                         '</sst>')
        package.writestr("xl/worksheets/sheet1.xml", sheet1_xml)
        package.writestr("xl/worksheets/sheet2.xml", sheet2_xml)
        if include_comment:
            package.writestr("xl/worksheets/_rels/sheet1.xml.rels",
                             f'<Relationships xmlns="{REL}">{comment_rel}</Relationships>')
            package.writestr("xl/comments1.xml", f'<comments xmlns="{X}"><commentList>'
                             '<comment ref="A2"><text>'
                             '<r><rPr><b/></rPr><t>复核：&lt;&lt;NAME_02&gt;&gt;（&lt;&lt;PHONE_01&gt;&gt;）</t></r>'
                             '</text></comment></commentList></comments>')


def build_structured_docx(path, phone=PHONE):
    def paragraph(value):
        return f"<w:p><w:r><w:t>{escape(value)}</w:t></w:r></w:p>"

    def row(*cells):
        return "<w:tr>" + "".join(f"<w:tc>{paragraph(cell)}</w:tc>" for cell in cells) + "</w:tr>"

    content = paragraph(f"{OTHER}前往虚构展厅登记。") + paragraph(f"联系人：{LABEL_NAME}，电话{phone}。")
    content += f"<w:tbl>{row('客户姓名', '证件号码')}{row(NAME, ID18)}</w:tbl>"
    with zipfile.ZipFile(path, "w") as package:
        package.writestr("[Content_Types].xml", f'<Types xmlns="{CONTENT}">'
                         '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-'
                         'officedocument.wordprocessingml.document.main+xml"/></Types>')
        package.writestr("_rels/.rels", f'<Relationships xmlns="{REL}">'
                         f'<Relationship Id="rId1" Type="{R}/officeDocument" Target="word/document.xml"/>'
                         '</Relationships>')
        package.writestr("word/document.xml", f'<w:document xmlns:w="{W}"><w:body>{content}</w:body></w:document>')


class MCPProcess:
    def __init__(self, test, env):
        self.test = test
        self.identifier = 0
        self.child = subprocess.Popen([sys.executable, "-B", "-W", "error", str(MCP)], env=env,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        test.addCleanup(self.finish)

    def send(self, message):
        self.child.stdin.write(json.dumps({"jsonrpc": "2.0", **message}, ensure_ascii=False).encode() + b"\n")
        self.child.stdin.flush()

    def request(self, method, **params):
        self.identifier += 1
        self.send({"id": self.identifier, "method": method, "params": params})
        self.test.assertTrue(select.select([self.child.stdout], [], [], 15)[0], "MCP response timeout")
        line = self.child.stdout.readline()
        self.wire_bytes = len(line)
        response = json.loads(line)
        self.test.assertEqual(response["id"], self.identifier)
        return response["result"]

    def call(self, name, *, expect_error=None, **arguments):
        result = self.request("tools/call", name=name, arguments=arguments)
        message = result["content"][0]["text"]
        for secret in SECRETS + (str(self.test.vault), "map.json"):
            self.test.assertNotIn(secret, message)
        if expect_error:
            self.test.assertTrue(result["isError"], message)
            self.test.assertIn(expect_error, message)
            return None
        self.test.assertFalse(result["isError"], message)
        return json.loads(message)

    def finish(self):
        self.child.stdin.close()
        try:
            self.child.wait(timeout=5)
        finally:
            if self.child.poll() is None:
                self.child.kill()
                self.child.wait()
            with self.child.stdout, self.child.stderr:
                self.test.assertEqual(self.child.stdout.read(), b"")
                self.test.assertEqual(self.child.stderr.read(), b"")
            self.test.assertEqual(self.child.returncode, 0)


class RedactionUpgradeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="safe-redact-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.vault = self.root / "vault"
        self.protected = self.root / "reference files"
        self.protected.mkdir()
        self.archive = self.root / "archive"
        self.archive.mkdir()
        settings = {
            "HOME": str(self.root),
            "VEIL_HOME": str(self.vault),
            "VEIL_PROTECTED_DIRS": os.pathsep.join(("~/reference files", str(self.archive), "")),
        }
        self.env = {**os.environ, **settings}
        self.env.pop("OLLAMA_HOST", None)
        patcher = patch.dict(os.environ, settings)
        patcher.start()
        self.addCleanup(patcher.stop)

    def cli(self, *args):
        result = subprocess.run([sys.executable, "-B", "-W", "error", str(SCRIPT), *map(str, args)],
                                env=self.env, capture_output=True, text=True, timeout=15, check=True)
        for secret in SECRETS:
            self.assertNotIn(secret, result.stdout + result.stderr)
        return result.stdout

    def test_mcp_audit_counts_and_protected_log(self):
        document = self.root / "private-original.docx"
        build_structured_docx(document)
        table = self.root / "private-register.xlsx"
        build_xlsx(table)
        output = self.root / "private-restored.docx"
        log = self.vault / "audit.jsonl"
        case = f"{LABEL_NAME}-{PHONE}-{ID18}"
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            client = MCPProcess(self, {**self.env, "OLLAMA_HOST": f"http://127.0.0.1:{reserved.getsockname()[1]}"})
            client.call("inspect_table_redacted", path=str(table), case=case, sample_rows=1, regex_only=True)
            safe = client.call("read_redacted", path=str(document), case=case, regex_only=True)
            client.call("write_restored", output_path=str(output), content=safe["content"],
                        template_path=str(document), case=case)
            client.call("read_redacted", path=str(document), case=case, expect_error="OLLAMA_UNAVAILABLE")
            client.call("write_restored", output_path=str(log), content=safe["content"],
                        case=case, expect_error="OUTPUT_PROTECTED")
            client.call("read_redacted", path=str(log), case=case, regex_only=True, expect_error="INPUT_VAULT")
        self.assertEqual(paragraphs(output), paragraphs(document))

        entries = audit_entries(self, self.vault, *SECRETS, document.name, table.name, output.name)
        alias = entries[0]["case"]
        self.assertRegex(alias, r"^case-[0-9a-f]{24}$")
        base = {"channel": "mcp", "case": alias, "format": ".docx", "unmatched": 0,
                "counts": {"ADDR": 0, "NAME": 3, "ID": 1, "PHONE": 1}, "status": "ok", "error_code": ""}
        failure = {**base, "counts": {"ADDR": 0, "NAME": 0, "ID": 0, "PHONE": 0}}
        self.assertEqual(entries, [
            {**base, "action": "inspect_table_redacted", "format": ".xlsx",
             "counts": {"ADDR": 0, "NAME": 3, "ID": 0, "PHONE": 1}},
            {**base, "action": "read_redacted"},
            {**base, "action": "write_restored"},
            {**failure, "action": "read_redacted", "status": "offline", "error_code": "OLLAMA_UNAVAILABLE"},
            {**failure, "action": "write_restored", "format": "", "status": "blocked",
             "error_code": "OUTPUT_PROTECTED"},
            {**failure, "action": "read_redacted", "format": "", "status": "blocked", "error_code": "INPUT_VAULT"},
        ])

    def test_has_prompt_model_case_and_tolerant_json(self):
        calls = []

        def callback(path, payload):
            calls.append((path, payload))
            return {"message": {"content": '<think>内部内容</think>\n说明\n```json\n'
                    f'{{"人名":["{NAME}","无此人", "证人", "许某"]}}\n```\n结束'}}

        chunk = f"证人{NAME}和许某到场。"
        with mock_ollama(callback) as url:
            args = CLI.parser().parse_args(["redact", "input.md", "--model", "HaS-4.0-0.6b", "--ollama-url", url])
            self.assertEqual(CLI.Ollama(args).names(chunk, 5), {NAME})
        self.assertEqual(calls, [("/api/chat", {"model": "HaS-4.0-0.6b", "stream": False, "think": False,
                          "options": {"temperature": 0, "num_ctx": 4096}, "messages": [{"role": "user",
                          "content": 'Recognize the following entity types in the text.\n'
                                     f'Specified types:["人名"]\n<text>{chunk}</text>'}]})])

    def test_structured_markdown_and_allow_without_model(self):
        source = self.root / "source.md"
        source.write_text(f"户名：{LABEL_NAME}。\n\n| **对方姓名** | 备注 |\n| :--- | ---: |\n"
                          f"| {NAME} | 已登记 |\n| {OTHER} | 自留 |\n\n{NAME}已到场。", encoding="utf-8")
        terms = self.vault / "cases" / "test"
        terms.mkdir(parents=True)
        (terms / "allow.txt").write_text(OTHER, encoding="utf-8")
        self.cli("redact", source, "--case", "test", "--regex-only")
        safe = (self.root / "source.safe.md").read_text(encoding="utf-8")
        self.assertIn("户名：<<NAME_01>>。", safe)
        self.assertIn("| <<NAME_02>> | 已登记 |", safe)
        self.assertIn(f"| {OTHER} | 自留 |", safe)
        self.assertIn("<<NAME_02>>已到场。", safe)

    def test_cli_reports_a_generated_session_id_with_a_numeric_run(self):
        report = StringIO()
        identifier = "1234567890123abcdef0123456789abc"
        with redirect_stdout(report):
            CLI.report("redact", "session", identifier, "example.safe.txt", CLI.new_usage(), ())
        self.assertIn(f"session={identifier} ", report.getvalue())

    def test_csv_encodings_and_full_registration(self):
        for index, encoding in enumerate(("utf-8-sig", "gb18030")):
            with self.subTest(encoding=encoding):
                case = f"encoding-{index}"
                source = self.root / f"{case}.csv"
                source.write_bytes(f'联系人,备注,身份证号\r\n{NAME},"{LAST_NAME},\r\n{PHONE}",{ID18}\r\n'
                                   f'{LAST_NAME},待核,\r\n'.encode(encoding))
                report = json.loads(self.cli("table", source, "--case", case, "--sample-rows", 1, "--regex-only"))
                result, = report["sheets"]
                self.assertEqual(result["headers"], ["联系人", "备注", "身份证号"])
                self.assertEqual(result["total_rows"], 2)
                self.assertEqual(report["entity_counts"], {"ADDR": 0, "NAME": 2, "PHONE": 1, "ID": 1})
                self.assertRegex(result["sample_rows"][0][1], r"<<NAME_\d+>>,\r\n<<PHONE_01>>")
                self.assertEqual(CLI.inspect_table(source, case, 0, regex_only=True)["entity_counts"],
                                 {"ADDR": 0, "NAME": 2, "PHONE": 0, "ID": 0})

    def test_xlsx_sheet_relationships_and_values(self):
        source = self.root / "source.xlsx"
        build_xlsx(source)
        report = CLI.inspect_table(source, "excel", 1, regex_only=True)
        first, second = report["sheets"]
        self.assertEqual(first["headers"], ["姓名", "", "备注", "数量"])
        self.assertEqual(first["total_rows"], 2)
        self.assertEqual(first["sample_rows"][0][1], "")
        self.assertEqual(first["sample_rows"][0][3], "2")
        self.assertIn(f"交给{second['sheet']}，电话<<PHONE_01>>。", first["sample_rows"][0][2])
        self.assertEqual(second["total_rows"], 1)
        self.assertEqual(second["sample_rows"], [])
        self.assertEqual(report["entity_counts"], {"ADDR": 0, "NAME": 3, "PHONE": 1, "ID": 0})
        for secret in SECRETS:
            self.assertNotIn(secret, json.dumps(report, ensure_ascii=False))

    def test_mcp_table_ner_covers_title_header_note_and_only_samples(self):
        source = self.root / "preview.xlsx"
        build_xlsx(source, ner_preview=True)
        requests = []

        def reply(_, payload):
            requests.append(payload)
            return {"message": {"content": json.dumps({"人名": PREVIEW_NAMES})}}

        with mock_ollama(reply) as url:
            client = MCPProcess(self, {**self.env, "OLLAMA_HOST": url})
            report = client.call("inspect_table_redacted", path=str(source), case="preview", sample_rows=1)
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["model"], "has-4.0-0.6b")
        self.assertEqual(requests[0]["options"]["num_ctx"], 4096)
        prompt = requests[0]["messages"][0]["content"]
        for name in PREVIEW_NAMES:
            self.assertIn(name, prompt)
        self.assertNotIn(OTHER, prompt)
        first = report["sheets"][0]
        self.assertRegex(first["sheet"], r"^<<NAME_\d+>>负责的登记表$")
        self.assertRegex(first["headers"][2], r"^<<NAME_\d+>>的交接记录$")
        self.assertRegex(first["sample_rows"][0][2], r"^由<<NAME_\d+>>到场签收，电话<<PHONE_01>>。$")
        self.assertEqual(report["entity_counts"], {"ADDR": 0, "NAME": 6, "PHONE": 1, "ID": 0})

    def test_mcp_table_ner_failure_returns_no_preview_or_mapping(self):
        source = self.root / "preview.xlsx"
        build_xlsx(source, ner_preview=True)
        with socket.socket() as offline:
            offline.bind(("127.0.0.1", 0))
            url = f"http://127.0.0.1:{offline.getsockname()[1]}"
            client = MCPProcess(self, {**self.env, "OLLAMA_HOST": url})
            client.call("inspect_table_redacted", path=str(source), case="offline",
                        expect_error="OLLAMA_UNAVAILABLE")
        with mock_ollama(lambda *_: {"message": {"content": "invalid"}}) as url:
            client = MCPProcess(self, {**self.env, "OLLAMA_HOST": url})
            client.call("inspect_table_redacted", path=str(source), case="invalid",
                        expect_error="OLLAMA_UNAVAILABLE")
        self.assertEqual(list(self.vault.glob("cases/*/map.json")), [])

    def test_open_output_directory_checks_kernel_path_for_protected_root(self):
        allowed = self.root / "allowed"
        protected = self.protected
        allowed.mkdir()
        # Simulate a mismatch at open and verify the opened descriptor governs authorization.
        real_open = os.open
        with patch.object(
                server.os, "open", side_effect=lambda _path, flags: real_open(protected, flags)):
            with self.assertRaisesRegex(CLI.RedactError, "OUTPUT_PROTECTED"):
                with server.open_output_directory(allowed):
                    self.fail("A descriptor for a protected directory must never be yielded.")
        self.assertEqual(list(protected.iterdir()), [])

    def test_mcp_stdio_document_and_table_roundtrip(self):
        docx = self.root / "source.docx"
        xlsx = self.root / "source.xlsx"
        build_structured_docx(docx)
        build_xlsx(xlsx)
        original = docx.read_bytes()
        with mock_ollama(lambda *_: {"message": {"content": json.dumps({"人名": [OTHER]})}}) as url:
            client = MCPProcess(self, {**self.env, "OLLAMA_HOST": url})
            self.assertEqual(client.request("initialize", protocolVersion="2024-11-05")["protocolVersion"],
                             "2024-11-05")
            client.send({"method": "notifications/initialized"})
            self.assertEqual(client.request("ping"), {})
            listed = client.request("tools/list")
            self.assertLess(client.wire_bytes, 3000)
            self.assertEqual({tool["name"] for tool in listed["tools"]},
                             {"read_redacted", "inspect_table_redacted", "write_restored"})
            safe = client.call("read_redacted", path=str(docx), case="roundtrip")
            self.assertIn("<!-- T001.R02.C01 -->\n<<NAME_03>>", safe["content"])
            self.assertEqual(safe["counts"], {"ADDR": 0, "NAME": 3, "PHONE": 1, "ID": 1})
            table = client.call("inspect_table_redacted", path=str(xlsx), case="roundtrip", sample_rows=1)
            self.assertEqual(table["sheets"][0]["sample_rows"][0][0], "<<NAME_03>>")
            output = self.root / "restored.docx"
            reply = client.call("write_restored", output_path=str(output), content=safe["content"],
                                template_path=str(docx), case="roundtrip")
            self.assertEqual(reply, {"output_path": str(output), "format": "docx", "counts": safe["counts"],
                                     "verified": True, "unmatched": 0})
            self.assertEqual(paragraphs(output), paragraphs(docx))
            self.assertEqual(docx.read_bytes(), original)
            invalid = self.root / "invalid.docx"
            client.call("write_restored", output_path=str(invalid), template_path=str(docx), case="roundtrip",
                        content=safe["content"].replace("P0001", "P0099"), expect_error="ANCHOR_LAYOUT")
            self.assertFalse(invalid.exists())

    def test_mcp_address_round_trip(self):
        source = self.root / "address.txt"
        source.write_text("四川省成都市武侯区玉林街道玉林小区3栋2单元501室", encoding="utf-8")
        output = self.root / "restored.txt"
        client = MCPProcess(self, self.env)
        safe = client.call("read_redacted", path=str(source), case="addresses", regex_only=True, mode="analysis")
        self.assertEqual(safe["content"], "四川省成都市武侯区玉林街道玉林小区<<ADDR_01>>")
        strict = client.call("read_redacted", path=str(source), case="strict", regex_only=True)
        self.assertEqual(strict["content"], "四川省成都市武侯区<<ADDR_01>>")
        client.call("read_redacted", path=str(source), case="strict", mode="query", expect_error="MODE")
        self.assertEqual(safe["counts"]["ADDR"], 1)
        restored = client.call("write_restored", case="addresses", content=safe["content"], output_path=str(output))
        self.assertEqual(restored["counts"]["ADDR"], 1)
        self.assertTrue(restored["verified"])
        self.assertEqual(restored["unmatched"], 0)
        self.assertEqual(output.read_bytes(), source.read_bytes())

    def test_mcp_offline_and_write_guards(self):
        source = self.root / "input.txt"
        source.write_text(f"姓名：{NAME}，电话{PHONE}。", encoding="utf-8")
        template = self.root / "template.docx"
        build_structured_docx(template)
        template_before = template.read_bytes()
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            client = MCPProcess(self, {**self.env, "OLLAMA_HOST": f"http://127.0.0.1:{reserved.getsockname()[1]}"})
            client.call("read_redacted", path=str(source), case="fail", expect_error="OLLAMA_UNAVAILABLE")
            self.assertFalse((self.vault / "cases" / "fail" / "map.json").exists())
            safe = client.call("read_redacted", path=str(source), case="ok", regex_only=True)
        for prefix in (str(self.protected), str(self.archive), "~/.local/state/veil", str(self.vault)):
            with self.subTest(prefix=prefix):
                client.call("write_restored", output_path=prefix + "/synthetic.txt", content=safe["content"],
                            case="ok", expect_error="OUTPUT_PROTECTED")
        alias = self.root / "hidden"
        alias.symlink_to(self.vault, target_is_directory=True)
        client.call("write_restored", output_path=str(alias / "forbidden.txt"), content=safe["content"],
                    case="ok", expect_error="OUTPUT_PROTECTED")
        client.call("read_redacted", path=str(alias / "cases" / "ok" / "deny.txt"), case="ok",
                    regex_only=True, expect_error="INPUT_VAULT")
        client.call("write_restored", output_path=str(template), template_path=str(template), content=safe["content"],
                    case="ok", expect_error="OUTPUT_SOURCE")
        self.assertEqual(template.read_bytes(), template_before)
        unknown = self.root / "unknown.txt"
        text = safe["content"] + " <<NAME_99>>"
        client.call("write_restored", output_path=str(unknown), content=text, case="ok", expect_error="UNMATCHED")
        client.call("write_restored", output_path=str(unknown), content="＜＜ＮＡＭＥ＿９９＞＞", case="ok",
                    expect_error="UNMATCHED")
        self.assertFalse(unknown.exists())
        report = client.call("write_restored", output_path=str(unknown), content=text, case="ok", allow_unmatched=True)
        self.assertFalse(report["verified"])
        self.assertEqual(report["unmatched"], 1)
        self.assertTrue(unknown.read_text(encoding="utf-8").endswith("<<NAME_99>>"))
        named_output = self.root / f"{NAME}-{PHONE}.txt"
        client.call("write_restored", output_path=str(named_output), content=safe["content"], case="ok")
        self.assertEqual(named_output.read_bytes(), source.read_bytes())

    def test_cli_restores_csv_encodings_and_xlsx_preserving_structure(self):
        seed = self.root / "seed.txt"
        seed.write_text(f"姓名：{NAME}，联系人：{OTHER}，电话{PHONE}，证件{ID18}。", encoding="utf-8")
        self.cli("redact", seed, "--case", "tables", "--regex-only")

        for index, (encoding, bom) in enumerate((("utf-8", False), ("utf-8-sig", True), ("gb18030", False))):
            with self.subTest(encoding=encoding):
                safe_csv = self.root / f"result-{index}.safe.csv"
                safe_csv.write_bytes("终榜编号,姓名,手机号,证件号\r\nZB-01,<<NAME_01>>,<<PHONE_01>>,<<ID_01>>\r\n"
                                     .encode(encoding))
                self.cli("restore", safe_csv, "--case", "tables")
                restored_csv = self.root / f"result-{index}.restored.csv"
                raw = restored_csv.read_bytes()
                self.assertEqual(raw.startswith(b"\xef\xbb\xbf"), bom)
                self.assertEqual(raw.decode(encoding),
                                 f"终榜编号,姓名,手机号,证件号\r\nZB-01,{NAME},{PHONE},{ID18}\r\n")

        bad_csv = self.root / "residual.safe.csv"
        bad_csv.write_text("姓名\n<<NAME_99>>\n", encoding="utf-8")
        bad_run = subprocess.run([sys.executable, "-B", "-W", "error", str(SCRIPT),
                                  "restore", str(bad_csv), "--case", "tables"],
                                 env=self.env, capture_output=True, text=True, timeout=15)
        self.assertEqual(bad_run.returncode, 1)
        self.assertIn("UNMATCHED", bad_run.stderr)
        self.assertFalse((self.root / "residual.restored.csv").exists())

        safe_xlsx = self.root / "report.safe.xlsx"
        build_restorable_xlsx(safe_xlsx)
        before_bytes = safe_xlsx.read_bytes()
        with zipfile.ZipFile(safe_xlsx) as original_zip:
            styles_bytes = original_zip.read("xl/styles.xml")
        self.cli("restore", safe_xlsx, "--case", "tables")
        restored_xlsx = self.root / "report.restored.xlsx"
        self.assertEqual(safe_xlsx.read_bytes(), before_bytes)
        with zipfile.ZipFile(restored_xlsx) as package:
            self.assertIsNone(package.testzip())
            self.assertEqual(package.read("xl/styles.xml"), styles_bytes)
            workbook_xml = package.read("xl/workbook.xml").decode("utf-8")
            self.assertIn(f'name="{OTHER}"', workbook_xml)
            self.assertIn(f"'{OTHER}'!$A$2", workbook_xml)
            shared_xml = package.read("xl/sharedStrings.xml").decode("utf-8")
            self.assertIn("<b/>", shared_xml)
            self.assertIn("<i/>", shared_xml)
            self.assertIn("拼音", shared_xml)
            self.assertIn(f"负责人：{NAME}", shared_xml)
            sheet1_xml = package.read("xl/worksheets/sheet1.xml").decode("utf-8")
            self.assertIn("ZB-2026-001", sheet1_xml)
            self.assertIn(f"联系{NAME}，电话{PHONE}", sheet1_xml)
            self.assertEqual(ET.fromstring(sheet1_xml).findtext(f".//{{{X}}}f"), f"'{OTHER}'!A2&\"({ID18})\"")
            self.assertIn(f"{OTHER}({ID18})", sheet1_xml)
            self.assertIn(f"汇总：{NAME}", sheet1_xml)
            comment_xml = package.read("xl/comments1.xml").decode("utf-8")
            self.assertIn(f"复核：{OTHER}（{PHONE}）", comment_xml)
            for member in package.namelist():
                if member.endswith(".xml"):
                    self.assertNotIn("<<", package.read(member).decode("utf-8"))

        sheets, _ = CLI.scan_table(restored_xlsx, 10)
        self.assertEqual(sheets[0]["sheet"], "终榜汇总")
        self.assertEqual(sheets[0]["sample_rows"][0], [f"负责人：{NAME}。", "ZB-2026-001",
                                                       f"联系{NAME}，电话{PHONE}", f"{OTHER}({ID18})"])
        self.assertEqual(sheets[1]["sheet"], OTHER)
        self.assertEqual(sheets[1]["sample_rows"][0], [OTHER, ID18])

    def test_mcp_write_restored_csv_and_xlsx_roundtrip_and_guards(self):
        seed = self.root / "seed.txt"
        seed.write_text(f"姓名：{NAME}，联系人：{OTHER}，电话{PHONE}，证件{ID18}。", encoding="utf-8")
        safe_xlsx = self.root / "draft.safe.xlsx"
        build_restorable_xlsx(safe_xlsx)
        before_xlsx = safe_xlsx.read_bytes()
        bad_xlsx = self.root / "bad.safe.xlsx"
        build_restorable_xlsx(bad_xlsx, extra_token=" <<NAME_99>>")
        dup_sheet_xlsx = self.root / "dup.safe.xlsx"
        build_restorable_xlsx(dup_sheet_xlsx, sheet2_name="终榜汇总")
        invalid_sheet_xlsx = self.root / "invalid-sheet.safe.xlsx"
        build_restorable_xlsx(invalid_sheet_xlsx, sheet2_name="<<NAME_01>>" * 11)
        docx_template = self.root / "template.docx"
        build_structured_docx(docx_template)

        client = MCPProcess(self, self.env)
        client.call("read_redacted", path=str(seed), case="xlsx-case", regex_only=True)

        csv_out = self.root / "summary.csv"
        csv_reply = client.call("write_restored", output_path=str(csv_out),
                                content="编号,姓名,手机号\nZB-01,<<NAME_01>>,<<PHONE_01>>\n", case="xlsx-case")
        self.assertEqual(csv_reply, {"output_path": str(csv_out), "format": "csv",
                                     "counts": {"ADDR": 0, "ID": 0, "PHONE": 1, "NAME": 1}, "verified": True, "unmatched": 0})
        self.assertEqual(csv_out.read_text(encoding="utf-8"), f"编号,姓名,手机号\nZB-01,{NAME},{PHONE}\n")

        xlsx_out = self.root / "final.xlsx"
        xlsx_reply = client.call("write_restored", output_path=str(xlsx_out),
                                 template_path=str(safe_xlsx), case="xlsx-case")
        self.assertEqual(xlsx_reply["format"], "xlsx")
        self.assertTrue(xlsx_reply["verified"])
        self.assertEqual(xlsx_reply["unmatched"], 0)
        self.assertGreater(xlsx_reply["counts"]["NAME"], 0)
        self.assertEqual(xlsx_reply["counts"]["ID"], 3)
        self.assertEqual(xlsx_reply["counts"]["PHONE"], 2)
        self.assertEqual(safe_xlsx.read_bytes(), before_xlsx)
        sheets, _ = CLI.scan_table(xlsx_out, 10)
        self.assertEqual(sheets[1]["sheet"], OTHER)
        self.assertEqual(sheets[1]["sample_rows"][0], [OTHER, ID18])

        xlsx_out_empty_content = self.root / "final-empty-content.xlsx"
        empty_reply = client.call("write_restored", output_path=str(xlsx_out_empty_content),
                                  content="", template_path=str(safe_xlsx), case="xlsx-case")
        self.assertTrue(empty_reply["verified"])

        # Guardrails for XLSX/CSV restoration
        client.call("write_restored", output_path=str(self.root / "no-template.xlsx"),
                    content="a,b", case="xlsx-case", expect_error="OUTPUT_FORMAT")
        client.call("write_restored", output_path=str(self.root / "no-content.csv"),
                    case="xlsx-case", expect_error="ARGUMENT")
        client.call("write_restored", output_path=str(self.root / "extra-content.xlsx"),
                    content="unexpected", template_path=str(safe_xlsx), case="xlsx-case",
                    expect_error="TEMPLATE_FORMAT")
        client.call("write_restored", output_path=str(self.root / "mismatch.xlsx"),
                    template_path=str(docx_template), case="xlsx-case", expect_error="TEMPLATE_FORMAT")
        client.call("write_restored", output_path=str(safe_xlsx),
                    template_path=str(safe_xlsx), case="xlsx-case", expect_error="OUTPUT_SOURCE")
        client.call("write_restored", output_path=str(self.protected / "blocked.xlsx"),
                    template_path=str(safe_xlsx), case="xlsx-case", expect_error="OUTPUT_PROTECTED")
        client.call("write_restored", output_path=str(self.root / "from-vault.xlsx"),
                    template_path=str(self.vault / "cases" / "xlsx-case" / "map.json"),
                    case="xlsx-case", expect_error="INPUT_VAULT")
        blocked_residual = self.root / "residual.xlsx"
        client.call("write_restored", output_path=str(blocked_residual),
                    template_path=str(bad_xlsx), case="xlsx-case", expect_error="UNMATCHED")
        self.assertFalse(blocked_residual.exists())
        allowed_residual = self.root / "allowed-residual.xlsx"
        res_reply = client.call("write_restored", output_path=str(allowed_residual),
                                template_path=str(bad_xlsx), case="xlsx-case", allow_unmatched=True)
        self.assertFalse(res_reply["verified"])
        self.assertEqual(res_reply["unmatched"], 1)
        self.assertTrue(allowed_residual.exists())

        too_long = self.root / "too-long.xlsx"
        client.call("write_restored", output_path=str(too_long),
                    template_path=str(invalid_sheet_xlsx), case="xlsx-case", expect_error="XLSX_SHEET_NAME")
        self.assertFalse(too_long.exists())

        # Duplicate sheet name after restoration must be rejected.
        dup_restored = self.root / "dup-restored.xlsx"
        dup_seed = self.root / "dup-seed.xlsx"
        build_restorable_xlsx(dup_seed, sheet2_name="<<NAME_01>>")
        with zipfile.ZipFile(dup_seed, "r") as zin:
            wb_bytes = zin.read("xl/workbook.xml").decode("utf-8").replace('name="终榜汇总"', f'name="{NAME}"')
            items = [(info, zin.read(info)) for info in zin.infolist()]
        with zipfile.ZipFile(dup_seed, "w") as zout:
            for info, data in items:
                zout.writestr(info, wb_bytes.encode("utf-8") if info.filename == "xl/workbook.xml" else data)
        client.call("write_restored", output_path=str(dup_restored),
                    template_path=str(dup_seed), case="xlsx-case", expect_error="XLSX_SHEET_NAME")
        self.assertFalse(dup_restored.exists())

        # Corrupted ZIP and XML DOCTYPE declarations must be rejected.
        corrupt = self.root / "corrupt.xlsx"
        corrupt.write_bytes(b"not-a-zip")
        client.call("write_restored", output_path=str(self.root / "corrupt-out.xlsx"),
                    template_path=str(corrupt), case="xlsx-case", expect_error="XLSX_INVALID")

        xxe_xlsx = self.root / "xxe.xlsx"
        build_restorable_xlsx(xxe_xlsx)
        with zipfile.ZipFile(xxe_xlsx, "r") as zin:
            items = [(info, zin.read(info)) for info in zin.infolist()]
        with zipfile.ZipFile(xxe_xlsx, "w") as zout:
            for info, data in items:
                if info.filename == "xl/sharedStrings.xml":
                    data = b'<!DOCTYPE sst [<!ENTITY xxe "secret">]>' + data
                zout.writestr(info, data)
        client.call("write_restored", output_path=str(self.root / "xxe-out.xlsx"),
                    template_path=str(xxe_xlsx), case="xlsx-case", expect_error="XLSX_XML")

        # Audit log records .csv and .xlsx restores without leaking secrets.
        entries = audit_entries(self, self.vault, *SECRETS, csv_out.name, xlsx_out.name)
        formats = {(entry["action"], entry["format"], entry["status"]) for entry in entries}
        self.assertIn(("write_restored", ".csv", "ok"), formats)
        self.assertIn(("write_restored", ".xlsx", "ok"), formats)
        self.assertIn(("write_restored", ".xlsx", "blocked"), formats)

    def test_ofd_cli_and_mcp_redaction_and_guards(self):
        def page_xml(blocks):
            objs = []
            for idx, codes in enumerate(blocks, start=1):
                parts = "".join(f"<ofd:TextCode>{code}</ofd:TextCode>" for code in codes)
                objs.append(f'<ofd:TextObject ID="{idx}">{parts}</ofd:TextObject>')
            return (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<ofd:Page xmlns:ofd="http://www.ofdspec.org/2016">'
                f"<ofd:Content><ofd:Layer>{''.join(objs)}</ofd:Layer></ofd:Content>"
                "</ofd:Page>"
            )

        # Standard OFD with OFD.xml + Document.xml defining custom page order (Page_2 before Page_1).
        standard_ofd = self.root / "notice.ofd"
        with zipfile.ZipFile(standard_ofd, "w") as zout:
            zout.writestr(
                "OFD.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<ofd:OFD xmlns:ofd="http://www.ofdspec.org/2016">'
                "<ofd:DocBody><ofd:DocRoot>Doc_0/Document.xml</ofd:DocRoot></ofd:DocBody>"
                "</ofd:OFD>",
            )
            zout.writestr(
                "Doc_0/Document.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<ofd:Document xmlns:ofd="http://www.ofdspec.org/2016">'
                "<ofd:Pages>"
                '<ofd:Page ID="1" BaseLoc="Pages/Page_2/Content.xml"/>'
                '<ofd:Page ID="2" BaseLoc="Pages/Page_1/Content.xml"/>'
                '<ofd:Page ID="3" BaseLoc="../escape.xml"/>'
                "</ofd:Pages>"
                "</ofd:Document>",
            )
            zout.writestr("Doc_0/Pages/Page_2/Content.xml",
                          page_xml([["姓名：", NAME], [f"手机 {PHONE}"]]))
            zout.writestr("Doc_0/Pages/Page_1/Content.xml",
                          page_xml([[f"身份证号 {ID18}"]]))
            zout.writestr("escape.xml", page_xml([["SHOULD_NOT_BE_READ"]]))

        # Simplified fallback OFD without OFD.xml (natural numeric page ordering: Page_2 before Page_10).
        fallback_ofd = self.root / "simple.ofd"
        with zipfile.ZipFile(fallback_ofd, "w") as zout:
            zout.writestr("Doc_0/Pages/Page_10/Content.xml", page_xml([[f"联系人：{OTHER}"]]))
            zout.writestr("Doc_0/Pages/Page_2/Content.xml", page_xml([["首页摘要"]]))

        # CLI redact exports .safe.md by default and keeps the source .ofd untouched; restore recovers plaintext .md.
        safe_md = self.root / "notice.safe.md"
        restored_md = self.root / "notice.restored.md"
        self.cli("redact", standard_ofd, "--case", "ofd-cli", "--regex-only")
        self.assertTrue(safe_md.exists())
        safe_text = safe_md.read_text(encoding="utf-8")
        self.assertIn("## Page 1", safe_text)
        self.assertIn("## Page 2", safe_text)
        self.assertLess(safe_text.index("<<PHONE_01>>"), safe_text.index("<<ID_01>>"))
        self.assertNotIn("SHOULD_NOT_BE_READ", safe_text)
        for secret in (NAME, PHONE, ID18):
            self.assertNotIn(secret, safe_text)

        self.cli("restore", safe_md, "--case", "ofd-cli", "-o", restored_md)
        restored_text = restored_md.read_text(encoding="utf-8")
        self.assertIn(NAME, restored_text)
        self.assertIn(PHONE, restored_text)
        self.assertIn(ID18, restored_text)

        # MCP read_redacted handles both standard and fallback OFD files.
        client = MCPProcess(self, self.env)
        reply = client.call("read_redacted", path=str(standard_ofd), case="ofd-mcp", regex_only=True)
        self.assertIn("## Page 1", reply["content"])
        self.assertIn("<<NAME_01>>", reply["content"])
        self.assertIn("<<PHONE_01>>", reply["content"])
        self.assertIn("<<ID_01>>", reply["content"])
        self.assertNotIn("SHOULD_NOT_BE_READ", reply["content"])
        for secret in (NAME, PHONE, ID18):
            self.assertNotIn(secret, reply["content"])

        fallback_reply = client.call("read_redacted", path=str(fallback_ofd), case="ofd-mcp", regex_only=True)
        self.assertLess(fallback_reply["content"].index("首页摘要"),
                        fallback_reply["content"].index("<<NAME_02>>"))
        self.assertNotIn(OTHER, fallback_reply["content"])

        # Guardrails: corrupt zip, empty zip without pages, and DOCTYPE XXE rejection.
        corrupt_ofd = self.root / "corrupt.ofd"
        corrupt_ofd.write_bytes(b"not-a-zip")
        client.call("read_redacted", path=str(corrupt_ofd), case="ofd-mcp", regex_only=True,
                    expect_error="OFD_INVALID")

        empty_ofd = self.root / "empty.ofd"
        with zipfile.ZipFile(empty_ofd, "w") as zout:
            zout.writestr("README.txt", "no pages here")
        client.call("read_redacted", path=str(empty_ofd), case="ofd-mcp", regex_only=True,
                    expect_error="OFD_INVALID")

        xxe_ofd = self.root / "xxe.ofd"
        with zipfile.ZipFile(xxe_ofd, "w") as zout:
            zout.writestr(
                "Doc_0/Pages/Page_0/Content.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<!DOCTYPE Page [<!ENTITY xxe "secret">]>'
                '<ofd:Page xmlns:ofd="http://www.ofdspec.org/2016">'
                "<ofd:Content><ofd:Layer><ofd:TextObject><ofd:TextCode>hi</ofd:TextCode></ofd:TextObject></ofd:Layer></ofd:Content>"
                "</ofd:Page>",
            )
        client.call("read_redacted", path=str(xxe_ofd), case="ofd-mcp", regex_only=True,
                    expect_error="OFD_XML")

        entries = audit_entries(self, self.vault, *SECRETS)
        formats = {(entry["channel"], entry["action"], entry["format"], entry["status"]) for entry in entries}
        self.assertIn(("cli", "redact", ".ofd", "ok"), formats)
        self.assertIn(("mcp", "read_redacted", ".ofd", "ok"), formats)
        self.assertIn(("mcp", "read_redacted", ".ofd", "error"), formats)


if __name__ == "__main__":
    unittest.main()
