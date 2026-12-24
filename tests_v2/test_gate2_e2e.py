"""Gate 2 measurements and independent loopback acceptance tests."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from threading import Event, Thread
from time import perf_counter
import unittest
from unittest.mock import patch

from local_redact import valid_id
from veil_v2.authority import (
    COMMITTED_SENT, PENDING_RESERVED, RELEASED, UNCERTAIN_COUNTED, Attribute, Choice,
    DisclosurePolicy, Ledger, Rejected, Scope, Sink, SinkGate, Vault, attribute,
)
from veil_v2.engine import DIRECT_IDS, SURNAME, DetectionError, DetectorBusy, Engine, Span, default_model_dir, rules
from veil_v2.fence import profile
from veil_v2.gateway import Gateway, Upstream
from veil_v2.transport import MESSAGES, RESPONSES, ResponseView, SSE, wire

ROOT = Path(__file__).resolve().parents[1]
NAME = "诸葛嘉"
ORG = "星河科技有限公司"
ID = "99010120030203129"
ID += "10X98765432"[sum(int(x) * w for x, w in zip(ID, (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2))) % 11]
PHONE = "13000000000"
EMAIL = "gate2@veil.invalid"
SECRET = "sk-synth-fixture-only-000"
CLIENT_KEY = "fixture-client-a"
OTHER_CLIENT_KEY = "fixture-client-b"
SECRETS = (NAME, ORG, ID, PHONE, EMAIL, SECRET)
PROMPT = f"合成资料。请联系{NAME}，身份证号：{ID}，电话：{PHONE}，邮箱：{EMAIL}，单位：{ORG}，密钥：{SECRET}。"
PLACEHOLDER = re.compile(r"\[\[[A-Z_]+_[0-9]{3,}\]\]")
THOUGHT = {"type": "thinking", "thinking": "Synthetic reasoning", "signature": "fixture-signature"}
CONTROLS = {
    "model": "fixture-v2",
    "tool_choice": "auto",
    "prompt_cache_key": "cache-fixture",
    "reasoning_summary_delivery": "sequential_cutoff",
    "tools": [{"type": "function", "name": "bash", "parameters": {
        "type": "object", "properties": {"namespace": {"type": "string"}},
    }}],
}


def emit(kind, **data):
    return kind, {"type": kind, **data}


def stream(events):
    # CRLF, multiple data lines and raw UTF-8 are accepted SSE encodings.
    chunks = []
    for kind, data in events:
        chunks.extend((f"event: {kind}\r\ndata: ".encode(), wire(data), b"\r\n\r\n"))
    return b"".join(chunks)


def anthropic_events(text, *, tool=None, argument=None, thinking=False):
    message = {
        "id": "msg_fixture", "type": "message", "role": "assistant", "model": "fixture-v2",
        "content": [], "stop_reason": None, "stop_sequence": None,
        "usage": {"input_tokens": 12, "output_tokens": 0},
    }
    events = [emit("message_start", message=message)]
    index = 0
    if thinking:
        events.extend([
            emit("content_block_start", index=index, content_block={"type": "thinking", "thinking": ""}),
            emit("content_block_delta", index=index, delta={"type": "thinking_delta", "thinking": THOUGHT["thinking"]}),
            emit("content_block_delta", index=index, delta={"type": "signature_delta", "signature": THOUGHT["signature"]}),
            emit("content_block_stop", index=index),
        ])
        index += 1
    events.append(emit("content_block_start", index=index, content_block={"type": "text", "text": ""}))
    events.extend(emit("content_block_delta", index=index, delta={"type": "text_delta", "text": part})
                  for part in (text[:4], text[4:9], text[9:]))
    events.append(emit("content_block_stop", index=index))
    if tool:
        index += 1
        events.append(emit("content_block_start", index=index,
                           content_block={"type": "tool_use", "name": tool, "id": "toolu_fixture", "input": {}}))
        args = wire({"command": argument}).decode()
        events.extend(emit("content_block_delta", index=index, delta={"type": "input_json_delta", "partial_json": part})
                      for part in (args[:14], args[14:18], args[18:]))
        events.append(emit("content_block_stop", index=index))
    events.extend([
        emit("message_delta", delta={"stop_reason": "tool_use" if tool else "end_turn", "stop_sequence": None},
             usage={"output_tokens": 4}),
        emit("message_stop"),
    ])
    return events


def openai_events(text, *, tool=None, argument=None, response_id="resp_fixture"):
    response = {"id": response_id, "object": "response", "status": "in_progress", "model": "fixture-v2", "output": []}
    msg = {"id": "msg_fixture", "type": "message", "status": "in_progress", "role": "assistant", "content": []}
    part = {"type": "output_text", "text": text, "annotations": []}
    location = {"item_id": "msg_fixture", "output_index": 0, "content_index": 0}
    events = [
        emit("response.created", response=response),
        emit("response.output_item.added", output_index=0, item=msg),
        emit("response.content_part.added", **location, part=dict(part, text="")),
    ]
    events.extend(emit("response.output_text.delta", **location, delta=piece)
                  for piece in (text[:4], text[4:9], text[9:]))
    msg = dict(msg, status="completed", content=[part])
    events.extend([
        emit("response.output_text.done", **location, text=text),
        emit("response.content_part.done", **location, part=part),
        emit("response.output_item.done", output_index=0, item=msg),
    ])
    items = [msg]
    if tool:
        call = {"type": "function_call", "id": "fc_fixture", "call_id": "call_fixture",
                "name": tool, "namespace": "fixture.namespace", "arguments": "", "status": "in_progress"}
        events.append(emit("response.output_item.added", output_index=1, item=call))
        args = wire({"command": argument}).decode()
        events.extend(emit("response.function_call_arguments.delta", item_id=call["id"], output_index=1, delta=piece)
                      for piece in (args[:14], args[14:18], args[18:]))
        events.append(emit("response.function_call_arguments.done", item_id=call["id"], output_index=1, arguments=args))
        call = dict(call, status="completed", arguments=args)
        items.append(call)
        events.append(emit("response.output_item.done", output_index=1, item=call))
    events.append(emit("response.completed", response=dict(response, status="completed", output=items, usage={
        "input_tokens": 12, "output_tokens": 4, "total_tokens": 16,
    })))
    return [(name, dict(data, sequence_number=i)) for i, (name, data) in enumerate(events)]


class MockCloud(BaseHTTPRequestHandler):
    """Capture actual request lines, headers and bytes independently of the gateway."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        raw = self.raw_requestline + self.headers.as_bytes() + data
        self.server.captures.append((self.path, raw, data))
        self.server.captured.set()
        if len(data) != int(self.headers["Content-Length"]):
            return
        body = json.loads(data)
        model = body["model"]
        serialized = data.decode()
        token = next((p for p in PLACEHOLDER.findall(serialized) if p.startswith("[[PERSON_")), "fixture")
        text = "回显 " + token
        if "SYNTHETIC_HARNESS" in serialized:
            text = "回显 " + " ".join(dict.fromkeys(PLACEHOLDER.findall(serialized)))
        if getattr(self.server, "forced_text", None) is not None:
            text = self.server.forced_text
        if model == "unknown-token":
            text = "回显 [[PERSON_99999]]"
        if model == "broken-token":
            text = "回显 [[PERSON_x99]]"
        tool = model.split(":", 1)[1] if model.startswith("tool:") else None
        arg = token if model != "tool:plaintext" else NAME
        if model == "drop":
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        if model == "ledger-watch":
            self.server.observed_states.append(self.server.ledger.entries()[-1][1])
        if body.get("stream"):
            if self.path.startswith(MESSAGES):
                events = anthropic_events(text, tool=tool, argument=arg, thinking=model == "thinking")
            else:
                events = openai_events(text, tool=tool, argument=arg)
            result = stream(events[:-1] if model == "truncated" else events)
            mimetype = "text/event-stream"
        elif self.path.startswith(MESSAGES):
            blocks = [{"type": "text", "text": text}]
            if model == "thinking":
                blocks.insert(0, THOUGHT)
            result = wire({"type": "message", "role": "assistant", "content": blocks})
            mimetype = "application/json"
        else:
            result = wire({"id": "resp_fixture", "status": "completed", "output": [{
                "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": text}],
            }]})
            mimetype = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", mimetype)
        self.send_header("Content-Length", str(len(result)))
        self.send_header("Connection", "close")
        self.end_headers()
        # TCP may coalesce writes. The deterministic one-byte parser test covers
        # every possible framing and Unicode boundary independently.
        self.wfile.write(result)


@contextmanager
def running(server):
    with server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(3)


@contextmanager
def loopback(engine, *, policy=None):
    with tempfile.TemporaryDirectory(prefix=".gate2-", dir=ROOT) as scratch:
        ledger = Ledger(Path(scratch) / "ledger.sqlite3", policy)
        try:
            with running(ThreadingHTTPServer(("127.0.0.1", 0), MockCloud)) as cloud:
                cloud.captures = []
                cloud.captured = Event()
                cloud.observed_states = []
                cloud.ledger = ledger
                upstream = Upstream(f"http://127.0.0.1:{cloud.server_port}", api_key="fixture-upstream-only")
                with running(Gateway(("127.0.0.1", 0), upstream, engine, ledger,
                                     client_tokens={CLIENT_KEY, OTHER_CLIENT_KEY})) as gateway:
                    yield gateway, cloud, ledger, Path(scratch)
        finally:
            ledger.close()


def post(port, path, data, session="case-fixture", *, auth=None, extra_headers=None):
    headers = {"Content-Type": "application/json"}
    headers.update({"x-api-key": CLIENT_KEY} if auth is None else auth)
    if session is not None:
        headers["X-Veil-Case"] = session
    headers.update(extra_headers or {})
    connection = HTTPConnection("127.0.0.1", port, timeout=25)
    try:
        connection.request("POST", path, data if isinstance(data, bytes) else wire(data), headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def request_for(path, text=PROMPT, **extra):
    key = "messages" if path.startswith(MESSAGES) else "input"
    return {"model": "fixture-v2", "stream": True, **extra, key: [{"role": "user", "content": text}]}


def sse_payloads(body):
    return [json.loads(line[6:]) for line in body.splitlines() if line.startswith(b"data: {")]


def stream_text(path, body):
    if path.startswith(MESSAGES):
        return "".join(e["delta"]["text"] for e in sse_payloads(body)
                       if e["type"] == "content_block_delta" and e["delta"]["type"] == "text_delta")
    return "".join(e["delta"] for e in sse_payloads(body) if e["type"] == "response.output_text.delta")


class Gate2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.engine = Engine(model_dir=default_model_dir())
            cls.has_real_ner = True
        except DetectionError:
            # Bare-Python fallback for environments without optional ONNX Runtime / INT8 weights:
            # exercises full Gateway, Transport, SSE, MND, Sink Gate, and Ledger with a fixture NER stub.
            def fixture_ner(text):
                return [Span(*m.span(), "PERSON") for m in re.finditer(re.escape(NAME), text)]
            cls.engine = Engine(ner=fixture_ner, enable_has_fallback=False)
            cls.has_real_ner = False

    def assert_wire_clean(self, captures):
        for _, raw, _ in captures:
            for sensitive in SECRETS:
                self.assertNotIn(sensitive.encode(), raw)
                self.assertNotIn(json.dumps(sensitive)[1:-1].encode(), raw)

    def test_eval_1000_with_live_ollama(self):
        self.assertTrue(valid_id(ID))
        if not self.has_real_ner:
            self.skipTest("Optional AstrLink INT8 ONNX model / onnxruntime not installed")
        dataset_env = os.environ.get("VEIL_V2_EVAL_DATASET")
        dataset = Path(dataset_env).expanduser() if dataset_env else (ROOT / "research/v2/datasets/eval_1000.jsonl")
        if not dataset.exists():
            self.skipTest("Optional research dataset eval_1000.jsonl not present in checkout")
        rows = [json.loads(line) for line in dataset.read_text().splitlines()]
        self.assertEqual(len(rows), 1000)
        labels = {e["label"] for row in rows for e in row["entities"]}
        hit, total = Counter(), Counter()
        negative_fps = leaks = false_predictions = unannotated_predictions = 0
        compound_hits = compound_total = 0
        latency = []
        passes = self.engine.deep_passes
        failures = []
        for row in rows:
            start = perf_counter()
            spans = self.engine.detect(row["text"], policy_version="eval")
            latency.append((perf_counter() - start) * 1000)
            ground = row["entities"]
            negative_fps += bool(spans) if row["stratum"] == "hard_negatives" else 0
            for target in ground:
                label, left, right = target["label"], target["start"], target["end"]
                total[label] += 1
                coverage = sum(max(0, min(right, s.end) - max(left, s.start)) for s in spans if s.label == label)
                good = coverage >= (max(4, (right - left) * .35) if label == "ADDRESS" else right - left)
                hit[label] += good
                if label == "PERSON" and SURNAME.match(target["text"]):
                    compound_hits += good
                    compound_total += 1
                leaks += label in DIRECT_IDS and not good
                if not good and label in DIRECT_IDS | {"ORG"}:
                    failures.append((row["id"], label))
            for s in spans:
                if not any(e["label"] == s.label and s.start < e["end"] and e["start"] < s.end for e in ground):
                    unannotated_predictions += s.label not in labels
                    false_predictions += s.label in labels
        negative_count = sum(r["stratum"] == "hard_negatives" for r in rows)
        tp = sum(hit.values())
        print("EVAL", json.dumps({
            "recall": tp / sum(total.values()),
            "precision_annotated_labels": tp / (tp + false_predictions),
            "precision_counting_unannotated_as_fp": tp / (tp + false_predictions + unannotated_predictions),
            "hits": dict(hit), "targets": dict(total), "unannotated_predictions": unannotated_predictions,
            "direct_leaks": leaks, "negative_fp": negative_fps, "negative_rows": negative_count,
            "compound_person_hits": compound_hits, "compound_person_targets": compound_total,
            "live_has_passes": self.engine.deep_passes - passes,
            "latency_ms": {f"p{p}": round(sorted(latency)[10*p - 1], 3) for p in (50, 95, 99)},
        }), flush=True)
        self.assertGreater(self.engine.deep_passes - passes, 0)
        self.assertEqual(leaks, 0, failures)
        self.assertEqual(negative_fps, 0)
        self.assertGreaterEqual(hit["ORG"] / total["ORG"], .95)
        self.assertGreaterEqual(hit["PERSON"] / total["PERSON"], .998)
        self.assertGreaterEqual(compound_hits / compound_total, .998)

    def test_gateway_prefix_and_tools_both_protocols(self):
        """Verify the Agent-to-cloud gate across two turns and both protocols.

        The second turn re-enters assistant tool calls and tool output through
        the gateway. The independent Mock Cloud therefore observes the actual
        model-bound wire after local-agent activity has been included.
        """
        with loopback(self.engine) as (gateway, cloud, ledger, _):
            for path in (MESSAGES + "?beta=true", RESPONSES):
                for name in ("bash", "curl", "unknown"):
                    case = "tool-" + name
                    controls = {"model": "tool:" + name} if path.startswith(MESSAGES) else dict(
                        CONTROLS, model="tool:" + name,
                    )
                    first = request_for(path, **controls)
                    status, payload = post(gateway.server_port, path, first, case)
                    self.assertEqual((status, stream_text(path, payload)), (200, "回显 " + NAME), payload[:250])
                    events = sse_payloads(payload)
                    tool_events = [
                        event for event in events
                        if event["type"] == "response.function_call_arguments.done" or
                        (event["type"] == "content_block_delta" and event["delta"]["type"] == "input_json_delta")
                    ]
                    self.assertEqual(len(tool_events), 1)
                    self.assertNotIn(NAME, json.dumps(tool_events, ensure_ascii=False))
                    self.assertIn("[[PERSON_", json.dumps(tool_events))
                    previous = cloud.captures[-1][2]
                    key = "messages" if path.startswith(MESSAGES) else "input"
                    if key == "messages":
                        appended = [
                            {"role": "assistant", "content": [
                                {"type": "text", "text": "回显 " + NAME},
                                {"type": "tool_use", "name": name, "id": "toolu_fixture",
                                 "input": json.loads(tool_events[0]["delta"]["partial_json"])},
                            ]},
                            {"role": "user", "content": [
                                {"type": "tool_result", "tool_use_id": "toolu_fixture", "content": EMAIL},
                            ]},
                        ]
                    else:
                        appended = [
                            {"type": "message", "role": "assistant", "content": [
                                {"type": "output_text", "text": "回显 " + NAME},
                            ]},
                            {"type": "function_call", "call_id": "call_fixture", "name": name,
                             "namespace": "fixture.namespace", "arguments": tool_events[0]["arguments"]},
                            {"type": "function_call_output", "call_id": "call_fixture", "output": EMAIL},
                        ]
                    second = dict(first, **{key: first[key] + appended})
                    status, payload = post(gateway.server_port, path, second, case)
                    self.assertEqual(status, 200, payload[:250])
                    latest = cloud.captures[-1][2]
                    self.assertTrue(latest.startswith(previous[:-2] + b","))
                    parsed = json.loads(latest)
                    if key == "input":
                        for field in CONTROLS.keys() - {"model"}:
                            self.assertEqual(parsed[field], CONTROLS[field])
                        self.assertEqual(parsed[key][-2]["namespace"], "fixture.namespace")
            self.assert_wire_clean(cloud.captures)
            self.assertEqual(len(cloud.captures), 12)
            self.assertTrue(all(r[1] == COMMITTED_SENT for r in ledger.entries()))
            print(f"MOCK two-protocol turns={len(cloud.captures)} wire_bytes={sum(len(r[1]) for r in cloud.captures)} leaks=0", flush=True)

    def test_provenance_and_emergency_revocation(self):
        with loopback(self.engine) as (gateway, cloud, _, _):
            port = gateway.server_port
            first = request_for(MESSAGES, model="thinking")
            self.assertEqual(post(port, MESSAGES, first)[0], 200)
            replay = dict(first, messages=first["messages"] + [
                {"role": "assistant", "content": [{**THOUGHT}]},
                {"role": "user", "content": "继续。"},
            ])
            self.assertEqual(post(port, MESSAGES, replay)[0], 200)
            self.assertEqual(json.loads(cloud.captures[-1][2])["messages"][-2]["content"][0], THOUGHT)
            for value in ({**THOUGHT, "thinking": "modified"}, {**THOUGHT, "signature": "wrong"}):
                edited = dict(replay, messages=[replay["messages"][0], {"role": "assistant", "content": [value]},
                                                replay["messages"][-1]])
                before = len(cloud.captures)
                self.assertEqual(post(port, MESSAGES, edited)[0], 400)
                self.assertEqual(len(cloud.captures), before)
            before = len(cloud.captures)
            self.assertEqual(post(port, MESSAGES, replay, "foreign")[0], 400)
            for file_id in ("file-unregistered", "file-trusted"):
                body = dict(request_for(RESPONSES), input=[{"role": "user", "content": [
                    {"type": "input_file", "file_id": file_id},
                ]}])
                if file_id == "file-trusted":
                    gateway.transport.register_file("file-case", gateway.upstream.recipient(RESPONSES), file_id,
                                                    client_id=gateway.client_id(CLIENT_KEY))
                    self.assertEqual(post(port, RESPONSES, body, "file-case")[0], 200)
                    self.assertEqual(post(port, RESPONSES, body, "file-case",
                                          auth={"X-Veil-Client-Token": "fixture-client-b"})[0], 400)
                self.assertEqual(post(port, RESPONSES, body, "foreign")[0], 400)
            self.assertEqual(len(cloud.captures), before + 1)
            self.assertEqual(post(port, RESPONSES, request_for(RESPONSES))[0], 200)
            follow = request_for(RESPONSES, "继续。", previous_response_id="resp_fixture")
            self.assertEqual(post(port, RESPONSES, follow)[0], 200)
            before = len(cloud.captures)
            self.assertEqual(post(port, RESPONSES, follow, "foreign")[0], 400)
            self.assertEqual(post(port, RESPONSES, dict(follow, previous_response_id="resp_forged"))[0], 400)
            gateway.transport.revoke()
            self.assertEqual(gateway.transport.sessions, {})
            self.assertEqual(gateway.transport.vault.mappings, {})
            self.assertEqual(post(port, RESPONSES, follow)[0], 400)
            self.assertEqual(post(port, MESSAGES, replay)[0], 400)
            self.assertEqual(len(cloud.captures), before)

    def test_fail_closed_ingress_and_upstream_errors(self):
        with loopback(self.engine) as (gateway, cloud, ledger, _):
            port = gateway.server_port
            for path, body, error in (
                ("/v1/systemone", request_for(RESPONSES), 403),
                ("/v1/messages?beta=false", request_for(MESSAGES), 403),
                ("/v1/%72esponses", request_for(RESPONSES), 403),
                (RESPONSES, b'{"model":"x",', 400),
                (RESPONSES, b'{"model":"x","model":"x","input":[]}', 400),
                (RESPONSES, dict(request_for(RESPONSES), input=[{"type": "unknown", "text": ID}]), 400),
                (MESSAGES, dict(request_for(MESSAGES), messages=[{"role": "user", "content": [
                    {"type": "image", "source": {"data": ID}},
                ]}]), 400),
            ):
                self.assertEqual(post(port, path, body)[0], error)
                self.assertEqual(cloud.captures, [])
                self.assertEqual(ledger.entries(), [])
            for path in (MESSAGES, RESPONSES):
                for model in ("unknown-token", "broken-token", "truncated", "tool:plaintext"):
                    status, body = post(port, path, request_for(path, model=model), "bad-" + model.replace(":", "-"))
                    self.assertEqual(status, 502)
                    self.assertNotIn(NAME.encode(), body)
            self.assert_wire_clean(cloud.captures)

        class FailedEngine:
            def detect(self, *_args, **_kwargs):
                raise DetectionError("synthetic detector fault")

        with loopback(FailedEngine()) as (gateway, cloud, ledger, _):
            self.assertEqual(post(gateway.server_port, RESPONSES, request_for(RESPONSES))[0], 503)
            self.assertEqual((cloud.captures, ledger.entries()), ([], []))

    def test_request_free_text_fields_are_adjudicated(self):
        schema = {
            "type": "object", "properties": {
                "contact": {"type": "string", "description": f"Contact: {EMAIL}", "enum": ["direct", "remote"]},
            }, "required": ["contact"], "additionalProperties": False,
        }
        with loopback(self.engine) as (gateway, cloud, ledger, _):
            for path, schema_key in ((RESPONSES, "parameters"), (MESSAGES, "input_schema")):
                tool = {"name": "notify", "description": f"Phone: {PHONE}", schema_key: schema}
                fields = {"metadata": {"contact": EMAIL, "numeric": 42, "enabled": True}, "tools": [tool]}
                if path == RESPONSES:
                    tool["type"] = "function"
                    fields.update(client_metadata={"owner": f"姓名：{NAME}。"}, user=EMAIL)
                status, _ = post(gateway.server_port, path, request_for(path, "fixture", **fields))
                self.assertEqual(status, 200)
                self.assert_wire_clean(cloud.captures)
                sent = json.loads(cloud.captures[-1][2])
                self.assertRegex(sent["metadata"]["contact"], r"^\[\[EMAIL_\d+\]\]$")
                self.assertEqual(sent["metadata"]["numeric"], 42)
                self.assertIs(sent["metadata"]["enabled"], True)
                tool_sent = sent["tools"][0]
                self.assertEqual(tool_sent["name"], "notify")
                self.assertIn("[[PHONE_", tool_sent["description"])
                nested = tool_sent[schema_key]
                self.assertEqual(nested["required"], schema["required"])
                self.assertEqual(nested["properties"]["contact"]["enum"], ["direct", "remote"])
                self.assertIn("[[EMAIL_", nested["properties"]["contact"]["description"])
                if path == RESPONSES:
                    self.assertIn("[[EMAIL_", sent["user"])
                    self.assertIn("[[PERSON_", sent["client_metadata"]["owner"])
            self.assertTrue(all(row[1] == COMMITTED_SENT for row in ledger.entries()))
            self.assertTrue(all(CLIENT_KEY.encode() not in raw for _, raw, _ in cloud.captures))

    def test_request_metadata_participates_in_cumulative_disclosure(self):
        with loopback(self.engine) as (gateway, cloud, ledger, _):
            first = request_for(RESPONSES, "fixture", metadata={"birth": "生日：2003-02-03。",
                                                               "job": "职业：软件工程师。"})
            self.assertEqual(post(gateway.server_port, RESPONSES, first)[0], 200)
            self.assertTrue(json.loads(ledger.entries()[0][2]))
            address = "住址：东篱省望舒市长青区梧桐街道书香名邸20栋3单元1688室。"
            second = request_for(RESPONSES, "fixture", client_metadata={"address": address})
            self.assertEqual(post(gateway.server_port, RESPONSES, second)[0], 200)
            field = json.loads(cloud.captures[-1][2])["client_metadata"]["address"]
            self.assertIn("东篱省望舒市", field)
            self.assertNotIn("长青区", field)
            self.assertNotIn("1688室", field)

    def test_invalid_controls_and_headers_never_reach_upstream(self):
        response_controls = (
            {"model": EMAIL}, {"prompt_cache_key": PHONE}, {"prompt_cache_key": NAME},
            {"model": "x" * 129}, {"stream": 1}, {"store": "false"}, {"parallel_tool_calls": 0},
            {"max_output_tokens": True}, {"max_output_tokens": 0}, {"user": {"id": EMAIL}},
            {"metadata": {"contact": {"id": EMAIL}}}, {"client_metadata": {PHONE: 42}},
            {"client_metadata": {"contact": [EMAIL]}}, {"reasoning": {"summary": "auto", "extra": EMAIL}},
            {"include": ["reasoning.encrypted_content", EMAIL]}, {"reasoning_summary_delivery": {"body": EMAIL}},
            {"tool_choice": {"type": "function", "name": PHONE}},
            {"stream_options": {"include_obfuscation": EMAIL}}, {"text": {"format": {"type": "text", "extra": EMAIL}}},
            {"tools": [{"type": "function", "name": "notify", "parameters": {"unknown": {"value": EMAIL}}}]},
        )
        message_controls = (
            {"max_tokens": False}, {"thinking": {"type": "enabled", "budget_tokens": 1024, "meta": EMAIL}},
            {"output_config": {"effort": EMAIL}}, {"output_config": {"format": {"type": "json_schema", "extra": EMAIL}}},
            {"context_management": {"edits": [{"type": "clear_thinking_20251015", "keep": {"value": EMAIL}}]}},
            {"cache_control": {"type": EMAIL}},
            {"messages": [{"role": "user", "content": [{"type": "text", "text": "ok", "cache_control": {"x": EMAIL}}]}]},
        )
        with loopback(self.engine) as (gateway, cloud, ledger, _):
            for path, controls in ((RESPONSES, response_controls), (MESSAGES, message_controls)):
                for fields in controls:
                    with self.subTest(path=path, fields=fields):
                        sample = request_for(path, "fixture") | fields
                        self.assertEqual(post(gateway.server_port, path, sample)[0], 400)
            for header, value in (("anthropic-version", "2023-06-01," + EMAIL), ("anthropic-version", "2023-06-1"),
                                  ("anthropic-version", "2023-06-02"),
                                  ("anthropic-beta", EMAIL), ("openai-beta", "feature, beta"), ("openai-beta", f"feature,{PHONE}"),
                                  ("anthropic-beta", "claude-code-20250219,unknown-feature-2025-01-01"),
                                  ("openai-beta", "x" * 513), ("openai-beta", "responses=v1,feature=on")):
                with self.subTest(header=header, value=value):
                    self.assertEqual(post(gateway.server_port, MESSAGES, request_for(MESSAGES, "fixture"),
                                          extra_headers={header: value})[0], 400)
            self.assertEqual((cloud.captures, ledger.entries()), ([], []))
            valid = {"anthropic-version": "2023-06-01",
                     "anthropic-beta": "claude-code-20250219,interleaved-thinking-2025-05-14",
                     "openai-beta": "responses=v1,assistants=v2"}
            self.assertEqual(post(gateway.server_port, MESSAGES, request_for(MESSAGES, "fixture"),
                                  extra_headers=valid)[0], 200)
            for name, value in valid.items():
                self.assertIn(f"{name}: {value}".encode(), cloud.captures[0][1])

    def test_detector_flags_caller_defined_identifiers_even_with_valid_syntax(self):
        marker = "SyntheticPerson"
        literal = f"fixture-{marker}"
        flagged_num = 424242

        def fixture_ner(text):
            spans = [Span(*match.span(), "PERSON") for match in re.finditer(marker, text)]
            spans.extend(Span(*match.span(), "IDENT") for match in re.finditer(str(flagged_num), text))
            return spans

        engine = Engine(ner=fixture_ner, enable_has_fallback=False)
        self.assertFalse(rules(literal))
        self.assertFalse(rules(str(flagged_num)))
        self.assertTrue(engine.detect(literal))
        self.assertTrue(engine.detect(str(flagged_num)))
        controls = {
            "metadata key": {"metadata": {literal: "safe"}},
            "client metadata key": {"client_metadata": {literal: "safe"}},
            "cache key": {"prompt_cache_key": literal},
            "tool name": {"tools": [{"type": "function", "name": literal, "parameters": {}}]},
            "schema property": {"tools": [{"type": "function", "name": "lookup", "parameters": {
                "properties": {literal: {"type": "string"}},
            }}]},
            "schema required field": {"tools": [{"type": "function", "name": "lookup", "parameters": {
                "required": [literal],
            }}]},
            "schema enum": {"tools": [{"type": "function", "name": "lookup", "parameters": {
                "enum": [literal],
            }}]},
            "schema minimum bound": {"tools": [{"type": "function", "name": "lookup", "parameters": {
                "minimum": flagged_num,
            }}]},
            "schema maximum bound": {"tools": [{"type": "function", "name": "lookup", "parameters": {
                "maximum": flagged_num,
            }}]},
            "schema maxLength count": {"tools": [{"type": "function", "name": "lookup", "parameters": {
                "maxLength": flagged_num,
            }}]},
            "schema reference": {"tools": [{"type": "function", "name": "lookup", "parameters": {
                "$ref": f"#/$defs/{literal}",
            }}]},
            "function namespace": {"input": [{"type": "function_call", "call_id": "call_fixture",
                                              "name": "lookup", "namespace": literal, "arguments": "{}"}]},
        }
        with loopback(engine) as (gateway, cloud, ledger, _):
            for field, overrides in controls.items():
                with self.subTest(field=field):
                    request = request_for(RESPONSES, "fixture") | overrides
                    with self.assertRaisesRegex(Rejected, "^sensitive_identifier_rejected$"):
                        gateway.transport.prepare(RESPONSES, wire(request), "direct-test", "fixture",
                                                  client_id=gateway.client_id(CLIENT_KEY))
                    self.assertEqual(post(gateway.server_port, RESPONSES, request)[0], 400)
            self.assertEqual((cloud.captures, ledger.entries()), ([], []))

    def test_spawn_agent_compatibility_is_limited_to_responses_function_names(self):
        name = "spawn_agent"
        similar_name = "spawn_agent_backup"

        def fixture_ner(text):
            return [Span(0, len(text), "IDENT")] if text in (name, similar_name) else []

        engine = Engine(ner=fixture_ner, enable_has_fallback=False)
        tool = {"type": "function", "name": name, "parameters": {"type": "object"}, "description": EMAIL}
        choice = {"type": "function", "name": name}
        request = request_for(RESPONSES, "fixture", tools=[tool], tool_choice=choice)
        request["input"].extend([
            {"type": "function_call", "call_id": "call_fixture", "name": name,
             "arguments": wire({"value": EMAIL}).decode()},
            {"type": "function_call_output", "call_id": "call_fixture", "output": "fixture"},
        ])
        namespace = {"type": "namespace", "name": "collaboration", "tools": [tool]}
        with loopback(engine) as (gateway, cloud, ledger, _):
            self.assertEqual(post(gateway.server_port, RESPONSES, request)[0], 200)
            nested = request_for(RESPONSES, "fixture", tools=[namespace])
            self.assertEqual(post(gateway.server_port, RESPONSES, nested, session="nested-fixture")[0], 200)
            self.assert_wire_clean(cloud.captures)
            sent = json.loads(cloud.captures[0][2])
            self.assertEqual(sent["tools"][0]["name"], name)
            self.assertEqual(sent["tool_choice"], choice)
            self.assertEqual(sent["input"][1]["name"], name)
            self.assertEqual(json.loads(cloud.captures[1][2])["tools"][0]["tools"][0]["name"], name)

            count = len(ledger.entries())
            blocked = [
                {"metadata": {name: "fixture"}},
                {"tools": [dict(tool, parameters={"properties": {name: {"type": "string"}}})]},
                {"tools": [dict(namespace, name=name)]},
                {"tools": [dict(tool, name=similar_name)]},
                {"tool_choice": dict(choice, name=similar_name)},
            ]
            for controls in blocked:
                with self.subTest(controls=controls):
                    rejected = request_for(RESPONSES, "fixture", **controls)
                    self.assertEqual(post(gateway.server_port, RESPONSES, rejected, session="blocked-tools")[0], 400)
            anthropic = request_for(MESSAGES, "fixture", tools=[{"name": name, "input_schema": {}}])
            self.assertEqual(post(gateway.server_port, MESSAGES, anthropic)[0], 400)
            self.assertEqual(len(cloud.captures), 2)
            self.assertEqual(len(ledger.entries()), count)

    def test_proxy_requires_client_credentials(self):
        with loopback(self.engine) as (gateway, cloud, ledger, _):
            for path in (MESSAGES, RESPONSES):
                for auth in ({}, {"x-api-key": ""}, {"Authorization": "Basic Zml4dHVyZQ=="},
                             {"x-api-key": "sk-unauthorized-random"}, {"Authorization": "Bearer unknown"},
                             {"X-Veil-Client-Token": "unknown"},
                             {"X-Veil-Client-Token": "invalid token"}, {"x-api-key": CLIENT_KEY,
                                                                      "Authorization": "Bearer different"}):
                    with patch.object(gateway.upstream, "recipient") as recipient, patch.object(self.engine, "detect") as detect:
                        status, error = post(gateway.server_port, path, request_for(path), auth=auth)
                    recipient.assert_not_called()
                    detect.assert_not_called()
                    self.assertEqual(status, 401)
                    self.assertNotIn(CLIENT_KEY.encode(), error)
            self.assertEqual((cloud.captures, ledger.entries(), gateway.transport.sessions), ([], [], {}))

    def test_client_credentials_isolate_default_and_named_sessions(self):
        with loopback(self.engine) as (gateway, cloud, _, _):
            port = gateway.server_port
            other = {"Authorization": f"Bearer {OTHER_CLIENT_KEY}"}
            as_owner = {"X-Veil-Client-Token": CLIENT_KEY}
            for session in (None, "shared-case"):
                cloud.forced_text = None
                first = request_for(RESPONSES)
                self.assertEqual(post(port, RESPONSES, first, session)[0], 200)
                payload = json.loads(cloud.captures[-1][2])
                alias = next(token for token in PLACEHOLDER.findall(payload["input"][0]["content"])
                             if token.startswith("[[PERSON_"))
                before = len(cloud.captures)
                for body in (dict(first, input=payload["input"]),
                             request_for(RESPONSES, "continue", previous_response_id="resp_fixture")):
                    self.assertEqual(post(port, RESPONSES, body, session, auth=other)[0], 400)
                self.assertEqual(len(cloud.captures), before)
                status, _ = post(port, RESPONSES, first, session, auth=other)
                self.assertEqual(status, 200)
                latest = json.loads(cloud.captures[-1][2])
                other_alias = next(token for token in PLACEHOLDER.findall(latest["input"][0]["content"])
                                   if token.startswith("[[PERSON_"))
                self.assertNotEqual(alias, other_alias)
                cloud.forced_text = alias
                status, body = post(port, RESPONSES, first, session, auth=other)
                self.assertEqual(status, 502)
                self.assertNotIn(NAME.encode(), body)
                status, body = post(port, RESPONSES, first, session, auth=as_owner)
                self.assertEqual((status, stream_text(RESPONSES, body)), (200, NAME))
                case = session or "default"
                recipient = gateway.upstream.recipient(RESPONSES)
                owner_state = gateway.transport.sessions[(gateway.client_id(CLIENT_KEY), case, recipient)]
                other_state = gateway.transport.sessions[(gateway.client_id(OTHER_CLIENT_KEY), case, recipient)]
                self.assertIn(alias, owner_state.aliases)
                self.assertNotIn(alias, other_state.aliases)
                self.assertNotEqual(owner_state.vault_case, other_state.vault_case)

    def test_sse_byte_boundaries(self):
        for path, make in ((MESSAGES, anthropic_events), (RESPONSES, openai_events)):
            def lookup(token):
                if token != "[[PERSON_001]]":
                    raise Rejected("fixture_unknown_placeholder")
                return NAME

            raw = stream(make("回显 [[PERSON_001]]"))
            parsed = SSE(ResponseView(path, SinkGate(), lookup, {NAME}))
            for byte in BytesIO(raw).read():
                parsed.feed(bytes((byte,)))
            self.assertEqual(stream_text(path, parsed.finish()), "回显 " + NAME)

    def test_scope_sink_and_exact_cumulative_mnd(self):
        vault = Vault()
        scope = Scope("case", "recipient", "person-a")
        item = vault.issue(scope, "PERSON", NAME)
        self.assertEqual(item, vault.issue(scope, "PERSON", NAME))
        for other in (Scope("case2", "recipient", "person-a"), Scope("case", "other", "person-a"),
                      Scope("case", "recipient", "person-b")):
            with self.assertRaises(Rejected):
                vault.resolve(other, item)
            self.assertNotEqual(vault.issue(other, "PERSON", NAME), item)
        gate = SinkGate(registry={
            "report": Sink(frozenset({"local_fs_write_workspace"}), "reports/synthetic", "body"),
            "mixed": Sink(frozenset({"local_fs_write_workspace", "network_egress"}), "reports/synthetic", "body"),
        }, verified_workspace_paths={"reports/synthetic"})
        for name, destination, expected in (
            ("report", "reports/synthetic", NAME), ("report", "elsewhere", item),
            ("mixed", "reports/synthetic", item), ("bash", "reports/synthetic", item),
        ):
            self.assertEqual(gate.tool(name, {"body": item}, lambda t: vault.resolve(scope, t),
                                       verified_destination=destination), {"body": expected})
        homonym = vault.issue(Scope("case", "recipient", "person-b"), "PERSON", NAME)
        view = ResponseView(RESPONSES, gate, lambda _token: NAME, {NAME})
        self.assertEqual(view.display(item), NAME)
        self.assertEqual(view.display(homonym), NAME)
        self.assertIsNone(view.display_replays[NAME])
        policy = DisclosurePolicy(mask_org=False)
        org = attribute("case", "ORG", ORG, weight=5, mask_org=False)
        title = Attribute("case", "TITLE", (Choice("主任", "title", 0), Choice(None, None, 4)))
        date = attribute("case", "DATE", "2003-02-03")
        chosen, _ = policy.minimize([org, title, date], frozenset())
        self.assertEqual([c.value for c in chosen], [ORG, "主任", "2003-02"])
        with loopback(self.engine, policy=policy) as (gateway, cloud, ledger, _):
            port = gateway.server_port
            turn1 = request_for(RESPONSES, f"单位：{ORG}。职务：主任。", stream=False)
            self.assertEqual(post(port, RESPONSES, turn1)[0], 200)
            turn2 = dict(turn1, input=turn1["input"] + [{"role": "user", "content": "入职日期：2003-02-03。"}])
            self.assertEqual(post(port, RESPONSES, turn2)[0], 200)
            latest = cloud.captures[-1][2]
            self.assertIn(ORG.encode(), latest)
            self.assertIn("主任".encode(), latest)
            self.assertIn(b"2003-02", latest)
            self.assertNotIn(b"2003-02-03", latest)
            self.assertEqual([r[1] for r in ledger.entries()], [COMMITTED_SENT, COMMITTED_SENT])

    def test_cumulative_address_generalizes_the_whole_district(self):
        with loopback(self.engine) as (gateway, cloud, _, _):
            port = gateway.server_port
            first = request_for(RESPONSES, "生日：2003-02-03。职业：软件工程师。")
            self.assertEqual(post(port, RESPONSES, first)[0], 200)
            second = dict(first, input=first["input"] + [{
                "role": "user", "content": "住址：东篱省望舒市长青区梧桐街道书香名邸20栋3单元1688室。",
            }])
            self.assertEqual(post(port, RESPONSES, second)[0], 200)
            payload = cloud.captures[-1][2]
            self.assertIn("东篱省望舒市".encode(), payload)
            self.assertNotIn("长青区".encode(), payload)
            self.assertNotIn("1688室".encode(), payload)

    def test_half_send_is_counted(self):
        with loopback(self.engine) as (gateway, cloud, ledger, _):
            upstream = gateway.upstream
            recipient = upstream.recipient(RESPONSES)
            raw, decision = ledger.reserve("case", recipient, 1, [], lambda _: b'{"fixture":17}')
            sent = Event()

            def interrupt(conn, method, path, *, body, headers):
                conn.putrequest(method, path)
                conn.putheader("Content-Length", str(len(body)))
                conn.endheaders(body[:6])
                conn.sock.shutdown(socket.SHUT_WR)
                sent.set()
                raise TimeoutError("fixture half-send")

            with patch.object(HTTPConnection, "request", interrupt), self.assertRaises(TimeoutError):
                upstream.send(ledger, decision, recipient, RESPONSES, raw, {})
            self.assertTrue(sent.is_set())
            self.assertEqual(ledger.entries()[0][1], UNCERTAIN_COUNTED)
            self.assertTrue(cloud.captured.wait(2))
            self.assertEqual([record[2] for record in cloud.captures], [raw[:6]])

    def test_ledger_pre_send_binding_release_and_recovery(self):
        with loopback(self.engine) as (gateway, cloud, ledger, scratch):
            port = gateway.server_port
            self.assertEqual(post(port, RESPONSES, request_for(RESPONSES, model="ledger-watch"))[0], 200)
            self.assertEqual(cloud.observed_states, [PENDING_RESERVED])
            self.assertEqual(ledger.entries()[-1][1], COMMITTED_SENT)
            self.assertEqual(post(port, RESPONSES, request_for(RESPONSES, model="drop"), "timeout")[0], 502)
            self.assertEqual(ledger.entries()[-1][1], UNCERTAIN_COUNTED)
            audience = gateway.upstream.recipient(RESPONSES)
            prepared = gateway.transport.prepare(RESPONSES, wire(request_for(RESPONSES)), "tamper", audience,
                                                 client_id=gateway.client_id(CLIENT_KEY))
            before = len(cloud.captures)
            with self.assertRaises(Rejected):
                gateway.upstream.send(ledger, prepared.decision, audience, RESPONSES,
                                      prepared.payload + b" ", {})
            self.assertEqual(len(cloud.captures), before)
            self.assertEqual(ledger.entries()[-1][1], UNCERTAIN_COUNTED)
            with socket.socket() as unlistening:
                unlistening.bind(("127.0.0.1", 0))
                bad = Upstream(f"http://127.0.0.1:{unlistening.getsockname()[1]}")
                recipient = bad.recipient(RESPONSES)
                raw, reserved = ledger.reserve("case", recipient, ledger.epoch(), [], lambda _: b"{}")
                with self.assertRaises(OSError):
                    bad.send(ledger, reserved, recipient, RESPONSES, raw, {})
            self.assertEqual(ledger.entries()[-1][1], RELEASED)
            raw, reserved = ledger.reserve("case", audience, ledger.epoch(), [], lambda _: b"{}")
            with self.assertRaises(Rejected), ledger.send_claim(reserved, "foreign", raw):
                self.fail("foreign decision claimed")
            with ledger.send_claim(reserved, audience, raw):
                pass
            with self.assertRaises(Rejected), ledger.send_claim(reserved, audience, raw):
                self.fail("decision replay claimed")
            ledger.finish(reserved, COMMITTED_SENT)
            raw, reserved = ledger.reserve("case", audience, ledger.epoch(), [], lambda _: b"{}")
            gateway.transport.revoke()
            with self.assertRaises(Rejected), ledger.send_claim(reserved, audience, raw):
                self.fail("old decision survived revocation")
            path = scratch / "crash.sqlite3"
            code = ("import os,sys; from veil_v2.authority import Ledger; "
                    "x=Ledger(sys.argv[1]); x.reserve('case','recipient',1,[],lambda _:b'{}'); os._exit(73)")
            worker = subprocess.run([sys.executable, "-c", code, str(path)], cwd=ROOT, timeout=5)
            self.assertEqual(worker.returncode, 73)
            recovered = Ledger(path)
            try:
                self.assertEqual(recovered.entries()[0][1], UNCERTAIN_COUNTED)
            finally:
                recovered.close()

    def test_concurrent_reservations_never_combine_risk(self):
        policy = DisclosurePolicy(mask_org=False)
        with loopback(self.engine, policy=policy) as (_, _, ledger, _):
            fields = tuple(attribute("subject", k, v, mask_org=False) for k, v in (
                ("ORG", ORG), ("DATE", "2003-02-03"), ("TITLE", "主任"),
            ))

            def reserve(field):
                return ledger.reserve("case", "recipient", 1, [field], lambda choices: wire(choices[0].value))

            with ThreadPoolExecutor(max_workers=12) as pool:
                results = list(pool.map(reserve, fields * 10))
            self.assertEqual(len(results), 30)
            atoms = frozenset(tuple(atom) for _, _, values in ledger.entries() for atom in json.loads(values))
            self.assertIsNone(policy._violated(atoms))
            self.assertTrue(all(row[1] == PENDING_RESERVED for row in ledger.entries()))

    def test_engine_cache_backpressure_and_required_ollama(self):
        called = []
        active, release = Event(), Event()

        def ner(text):
            called.append(text)
            if text == "hold":
                active.set()
                release.wait(3)
            return []

        engine = Engine(ner=ner, workers=1, enable_has_fallback=False)
        text = "工程说明" * 150
        engine.detect(text, policy_version=1)
        count = len(called)
        engine.detect(text, policy_version=1)
        self.assertEqual(len(called), count)
        engine.detect(text + "增量", policy_version=1)
        self.assertEqual(len(called), count + 1)
        engine.detect(text, policy_version=2, prev_ctx_tail="甲")
        self.assertGreater(len(called), count + 1)
        engine.detect(text, policy_version=2, prev_ctx_tail="乙")
        self.assertEqual(called[-1], text[:engine.segment_size])
        with ThreadPoolExecutor(max_workers=1) as pool:
            waiting = pool.submit(engine.detect, "hold")
            try:
                self.assertTrue(active.wait(2))
                with self.assertRaises(DetectorBusy):
                    engine.detect("queued")
            finally:
                release.set()
            waiting.result()
        with socket.socket() as unlistening:
            unlistening.bind(("127.0.0.1", 0))
            engine = Engine(use_ner=False, ollama_url=f"http://127.0.0.1:{unlistening.getsockname()[1]}")
            self.assertEqual(engine.detect("普通说明。"), ())
            with self.assertRaises(DetectionError):
                engine.detect(f"请联系{NAME}。")

    def test_real_claude_and_codex_loopback(self):
        claude, codex = shutil.which("claude"), shutil.which("codex")
        if not (claude and codex and Path("/usr/bin/sandbox-exec").exists()):
            self.skipTest("Requires locally installed claude, codex, and macOS sandbox-exec")
        with loopback(self.engine) as (gateway, cloud, _, scratch):
            address = f"http://127.0.0.1:{gateway.server_port}"
            env = {"PATH": os.environ["PATH"], "NO_PROXY": "127.0.0.1,localhost", "LANG": "en_US.UTF-8",
                   "TMPDIR": str(scratch / "tmp"), "CLAUDE_CONFIG_DIR": str(scratch / "claude"),
                   "CODEX_HOME": str(scratch / "codex"),
                   "VEIL_FIXTURE_KEY": OTHER_CLIENT_KEY, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
            (scratch / "tmp").mkdir()
            (scratch / "claude").mkdir()
            (scratch / "codex").mkdir()
            settings = json.dumps({"env": {"ANTHROPIC_BASE_URL": address,
                                           "ANTHROPIC_API_KEY": CLIENT_KEY}})
            cases = [
                ("Claude Code", [claude, "--bare", "--setting-sources", "", "--settings", settings, "-p",
                                 "--model", "claude-sonnet-4-6", "--output-format", "text"]),
                ("Codex CLI", [codex, "exec", "--ephemeral", "--skip-git-repo-check", "-s", "read-only",
                               "-m", "gpt-mock-v2", "-c", 'model_provider="veil_fixture"',
                               "-c", 'model_providers.veil_fixture.name="VeilFixture"',
                               "-c", f'model_providers.veil_fixture.base_url="{address}/v1"',
                               "-c", 'model_providers.veil_fixture.wire_api="responses"',
                               "-c", 'model_providers.veil_fixture.env_key="VEIL_FIXTURE_KEY"',
                               "-c", "approval_policy='never'", "-c", "features.hooks=false",
                               "-c", "features.multi_agent=true",
                               "-c", "mcp_servers={}"]),
            ]
            for label, command in cases:
                with self.subTest(harness=label):
                    before = len(cloud.captures)
                    start = perf_counter()
                    proc = subprocess.run(
                        ["/usr/bin/sandbox-exec", "-p", profile(gateway.server_port),
                         *command, "SYNTHETIC_HARNESS " + PROMPT],
                        cwd=scratch, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=40,
                    )
                    captures = cloud.captures[before:]
                    self.assertEqual(proc.returncode, 0, (proc.stdout + proc.stderr)[-3500:].replace(str(ROOT), "<workspace>"))
                    self.assertTrue(captures)
                    self.assert_wire_clean(captures)
                    if label == "Codex CLI":
                        self.assertIn(b'"name":"spawn_agent"', captures[0][2])
                    self.assertIn("回显 ", proc.stdout)
                    for secret in SECRETS:
                        self.assertIn(secret, proc.stdout)
                    print(f"HARNESS {label} requests={len(captures)} wire_bytes={sum(len(r[1]) for r in captures)} "
                          f"leaks=0 restored={len(SECRETS)} elapsed_s={perf_counter() - start:.3f}", flush=True)


if __name__ == "__main__":
    unittest.main()
