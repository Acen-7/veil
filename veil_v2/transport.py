"""Protocol-specific request planning and staged SSE response validation."""

import codecs
from dataclasses import dataclass, field
import json
import re
from threading import RLock

from .authority import LATTICE, PlaceholderStream, Rejected, Scope, SinkGate, SinkRejected, Vault, attribute, require
from .engine import DIRECT_IDS, rules

RESPONSES = "/v1/responses"
MESSAGES = "/v1/messages"
ENDPOINTS = {RESPONSES: "input", MESSAGES: "messages"}
MAX_BODY = 8 * 1024 * 1024
COMMON = {
    "model", "stream", "temperature", "top_p", "tools", "tool_choice",
    "parallel_tool_calls", "metadata", "service_tier",
}
CONTROL = {
    RESPONSES: COMMON | {
        "background", "client_metadata", "conversation", "include", "max_output_tokens", "max_tool_calls",
        "prompt", "prompt_cache_key", "prompt_cache_retention", "reasoning",
        "reasoning_summary_delivery", "safety_identifier", "store", "stream_options",
        "text", "truncation", "user", "top_logprobs",
    },
    MESSAGES: COMMON | {
        "cache_control", "context_management", "container", "max_tokens", "output_config",
        "stop_sequences", "thinking", "top_k",
    },
}
# State supplied outside approved typed fields has no origin proof in this POC.
OPAQUE_CONTROLS = {"conversation", "prompt", "container"}
SESSION_ID = re.compile(r"[A-Za-z0-9_.-]{1,100}")
RESPONSE_ID = re.compile(r"resp_[A-Za-z0-9_-]{1,160}")
FILE_ID = re.compile(r"file[-_][A-Za-z0-9_-]{1,160}")


def wire(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def decode(value):
    def pairs(items):
        output = dict(items)
        require(len(output) == len(items), "duplicate_json_key")
        return output

    def invalid_number(_):
        require(False, "invalid_number")

    raw = value.decode("utf-8") if isinstance(value, bytes) else value
    parsed = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_number)
    # Reject unpaired UTF-16 surrogate escapes and numbers overflowing to inf.
    wire(parsed)
    return parsed


def origin(kind, value):
    return kind, json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def exact(left, right):
    return origin("", left) == origin("", right)


def remember_display(replays, local, remote):
    if local in replays and replays[local] != remote:
        # Restored homonyms can render identically. Neither remote alias is a
        # safe unambiguous replay once both have appeared in the session.
        replays[local] = None
    else:
        replays[local] = remote


def shape(value, keys, needed=()):
    require(isinstance(value, dict) and value.keys() <= keys and set(needed) <= value.keys(), "invalid_protocol_shape")


def endpoint(path, mode="auto"):
    require(mode in {"auto", "anthropic", "openai"}, "unknown_protocol")
    if path in (MESSAGES, MESSAGES + "?beta=true") and mode != "openai":
        return MESSAGES
    if path == RESPONSES and mode != "anthropic":
        return RESPONSES
    require(False, "endpoint_forbidden")


@dataclass
class History:
    local: list = field(default_factory=list)
    remote: list = field(default_factory=list)


@dataclass
class Session:
    case: str
    recipient: str
    epoch: int
    aliases: dict = field(default_factory=dict)
    histories: dict = field(default_factory=dict)
    origins: set = field(default_factory=set)
    display_replays: dict = field(default_factory=dict)
    sensitive: set = field(default_factory=set)

    def lookup(self, vault, token):
        scope = self.aliases.get(token)
        require(scope is not None, "unknown_session_placeholder")
        return vault.resolve(scope, token)

    def check_state(self, kind, value):
        require(origin(kind, value) in self.origins, "unverified_origin_state")


@dataclass(frozen=True)
class Substitution:
    scope: Scope
    label: str
    value: str
    attribute_index: int | None


@dataclass(frozen=True)
class TextPlan:
    parts: tuple


class RequestPlan:
    def __init__(self, transport, session, protocol):
        self.transport = transport
        self.session = session
        self.protocol = protocol
        self.fields = []
        self.aliases = {}
        self.sensitive = set()

    def text(self, value, location, *, assistant=False):
        require(isinstance(value, str), "invalid_content")
        if assistant and value in self.session.display_replays:
            replay = self.session.display_replays[value]
            require(replay is not None, "ambiguous_assistant_replay")
            return replay
        parts = []
        for paragraph_index, paragraph in enumerate(value.split("\n\n")):
            if paragraph_index:
                parts.append("\n\n")
            # Per-record aliases avoid merging homonyms. For conservative MND,
            # unstructured text is evaluated at case scope across all turns.
            scope = Scope(self.session.case, self.session.recipient, f"{self.session.epoch}:{location}:{paragraph_index}")
            for index, segment in enumerate(re.split(r"(\[\[[^\[\]]*\]\])", paragraph)):
                if index % 2:
                    self.session.lookup(self.transport.vault, segment)
                    parts.append(segment)
                    continue
                require("[[" not in segment and "]]" not in segment, "malformed_input_placeholder")
                parts.extend(self.detect(segment, scope))
        return TextPlan(tuple(parts))

    def detect(self, text, scope):
        parts = []
        cursor = 0
        for span in self.transport.engine.detect(text, policy_version=self.session.epoch):
            require(cursor <= span.start < span.end <= len(text), "invalid_detector_span")
            value = text[span.start:span.end]
            parts.append(text[cursor:span.start])
            cursor = span.end
            index = None
            if span.label in LATTICE:
                index = len(self.fields)
                self.fields.append(attribute("case", span.label, value, mask_org=self.transport.ledger.policy.mask_org))
            else:
                require(span.label in DIRECT_IDS, "unknown_detector_label")
            parts.append(Substitution(scope, span.label, value, index))
        parts.append(text[cursor:])
        return parts

    def data(self, value, location):
        if isinstance(value, dict):
            result = {}
            for i, (key, element) in enumerate(value.items()):
                require("[[" not in key and "]]" not in key, "unsafe_data_key")
                # Schema keys stay byte-identical. User-controlled argument
                # keys that themselves carry an identifier are rejected.
                key_spans = (rules(key) if key.isascii() else
                             self.transport.engine.detect(key, policy_version=self.session.epoch))
                require(not any(s.label in DIRECT_IDS for s in key_spans), "unsafe_data_key")
                result[key] = self.data(element, f"{location}.{i}")
            return result
        if isinstance(value, list):
            return [self.data(x, f"{location}.{i}") for i, x in enumerate(value)]
        if isinstance(value, str):
            return self.text(value, location)
        if type(value) in {int, float}:
            plan = self.text(str(value), location)
            return plan if any(isinstance(p, Substitution) for p in plan.parts) else value
        require(value is None or isinstance(value, bool), "invalid_data_value")
        return value

    def content(self, value, location, *, assistant=False):
        if isinstance(value, list):
            return [self.block(block, f"{location}.{i}", assistant=assistant) for i, block in enumerate(value)]
        return self.text(value, location, assistant=assistant)

    def block(self, value, location, *, assistant=False):
        require(isinstance(value, dict), "invalid_content_block")
        kind = value.get("type")
        if self.protocol == MESSAGES:
            if kind == "text":
                shape(value, {"type", "text", "cache_control"}, {"text"})
                return dict(value, text=self.text(value["text"], location, assistant=assistant))
            if kind in ("thinking", "redacted_thinking"):
                require(assistant, "thinking_role")
                self.session.check_state("thinking", value)
                return value
            if kind == "tool_use":
                shape(value, {"type", "id", "name", "input", "cache_control"}, {"id", "name", "input"})
                require(assistant and isinstance(value["input"], dict), "invalid_tool_use")
                return dict(value, input=self.data(value["input"], location))
            if kind == "tool_result":
                shape(value, {"type", "tool_use_id", "content", "is_error", "cache_control"}, {"tool_use_id"})
                require(not assistant, "tool_result_role")
                return (dict(value, content=self.content(value["content"], location))
                        if "content" in value else value)
        else:
            if kind in ("input_text", "output_text"):
                shape(value, {"type", "text", "annotations", "logprobs"}, {"text"})
                require(kind == "input_text" or assistant, "output_text_role")
                require(not value.get("annotations") and not value.get("logprobs"), "unverified_annotation")
                return dict(value, text=self.text(value["text"], location, assistant=assistant))
            if kind == "input_file":
                shape(value, {"type", "file_id"}, {"file_id"})
                self.session.check_state("file", value["file_id"])
                return value
            if kind == "function_call":
                shape(value, {"type", "id", "call_id", "name", "namespace", "arguments", "status"},
                      {"call_id", "name", "arguments"})
                arguments = decode(value["arguments"])
                require(isinstance(value["arguments"], str) and isinstance(arguments, dict), "invalid_tool_arguments")
                return dict(value, arguments=JsonPlan(self.data(arguments, location)))
            if kind == "function_call_output":
                shape(value, {"type", "id", "call_id", "output", "status"}, {"call_id", "output"})
                return dict(value, output=self.content(value["output"], location))
            if kind in ("reasoning", "compaction"):
                self.session.check_state("response_item", value)
                return value
        require(False, "unknown_content_block")

    def item(self, value, location):
        require(isinstance(value, dict), "invalid_history_item")
        if self.protocol == RESPONSES and value.get("type") not in (None, "message"):
            return self.block(value, location)
        keys = {"role", "content"} if self.protocol == MESSAGES else {"type", "role", "content", "id", "status", "phase"}
        shape(value, keys, {"role", "content"})
        roles = {"assistant", "user"} if self.protocol == MESSAGES else {"assistant", "user", "system", "developer"}
        role = value["role"]
        require(role in roles, "unknown_role")
        return dict(value, content=self.content(value["content"], location, assistant=role == "assistant"))

    def render(self, value, choices):
        if isinstance(value, TextPlan):
            return "".join(self.render(part, choices) for part in value.parts)
        if isinstance(value, JsonPlan):
            return wire(self.render(value.value, choices)).decode()
        if isinstance(value, Substitution):
            if value.attribute_index is not None:
                disclosed = choices[value.attribute_index]
                if disclosed.value is not None:
                    return disclosed.value
            token = self.transport.vault.issue(value.scope, value.label, value.value)
            self.aliases[token] = value.scope
            self.sensitive.add(value.value)
            return token
        if isinstance(value, dict):
            return {key: self.render(item, choices) for key, item in value.items()}
        if isinstance(value, list):
            return [self.render(item, choices) for item in value]
        return value


@dataclass(frozen=True)
class JsonPlan:
    value: dict


@dataclass
class Prepared:
    payload: bytes
    decision: object
    session: Session
    protocol: str
    plan: RequestPlan
    history_key: tuple
    history: History


class Transport:
    def __init__(self, engine, ledger, *, sink_gate=None, vault=None):
        self.engine = engine
        self.ledger = ledger
        self.sink_gate = sink_gate if sink_gate is not None else SinkGate()
        self.vault = vault if vault is not None else Vault()
        self.sessions = {}
        self.lock = RLock()
        self.epoch = ledger.epoch()
        self.activate_epoch = getattr(self.vault, "activate_epoch", None)
        if self.activate_epoch is not None:
            self.activate_epoch(self.epoch)

    def _refresh(self):
        epoch = self.ledger.epoch()
        if epoch != self.epoch:
            self.sessions.clear()
            if self.activate_epoch is None:
                self.vault.retire()
            else:
                self.activate_epoch(epoch)
            self.epoch = epoch

    def revoke(self):
        with self.lock:
            self.ledger.revoke()
            self._refresh()
            return self.epoch

    def _session(self, session_id, recipient):
        require(SESSION_ID.fullmatch(session_id) is not None, "invalid_session")
        self._refresh()
        key = (session_id, recipient)
        if key not in self.sessions:
            require(len(self.sessions) < 1024, "session_limit")
            self.sessions[key] = Session(session_id, recipient, self.epoch)
        return self.sessions[key]

    def register_file(self, session_id, recipient, file_id):
        """Trusted local registration of a file verified at the same upstream."""
        require(FILE_ID.fullmatch(file_id) is not None, "invalid_file_id")
        with self.lock:
            self._session(session_id, recipient).origins.add(origin("file", file_id))

    def prepare(self, protocol, raw, session_id, recipient, *, request_id=None):
        value = decode(raw)
        key = ENDPOINTS[protocol]
        extra = {"system"} if protocol == MESSAGES else {"instructions", "previous_response_id"}
        shape(value, CONTROL[protocol] | extra | {key}, {key, "model"})
        require(type(value["model"]) is str and bool(value["model"]), "invalid_model")
        require(type(value.get("stream", False)) is bool, "invalid_stream")
        require(not any(value.get(c) is not None for c in OPAQUE_CONTROLS), "unverified_control_state")
        require(not value.get("background"), "background_unsupported")
        if (context := value.get("context_management")) is not None:
            shape(context, {"edits"}, {"edits"})
            require(isinstance(context["edits"], list) and all(
                edit == {"type": "clear_thinking_20251015", "keep": "all"} for edit in context["edits"]
            ), "unverified_context_edit")
        with self.lock:
            s = self._session(session_id, recipient)
        previous_id = value.get("previous_response_id")
        if previous_id is not None:
            s.check_state("response", previous_id)
        history_key = (protocol, previous_id)
        # The plan uses only confirmed prefix views. Session serialization is
        # owned by the gateway so one history cannot overtake another send.
        old = s.histories.get(history_key, History())
        plan = RequestPlan(self, s, protocol)
        items = value[key]
        if protocol == RESPONSES and isinstance(items, str):
            items = [{"role": "user", "content": items}]
        require(isinstance(items, list) and len(items) <= 8192, "invalid_history")
        require(len(items) >= len(old.local), "history_truncated")
        for i, (local, remote) in enumerate(zip(old.local, old.remote, strict=True)):
            require(exact(items[i], local) or exact(items[i], remote), "history_mismatch")
        projected = old.remote + [
            plan.item(item, f"{protocol}:{previous_id or ''}:{i}")
            for i, item in enumerate(items[len(old.local):], len(old.local))
        ]
        envelope = {}
        for name in sorted(value):
            content = value[name]
            if name == key:
                continue
            if name == "system":
                envelope[name] = plan.content(content, "system")
            elif name == "instructions" and content is not None:
                envelope[name] = plan.text(content, "instructions")
            else:
                envelope[name] = content

        def render(choices):
            remote = plan.render(projected, choices)
            new_history.remote = remote
            data = plan.render(envelope, choices)
            data[key] = remote
            payload = wire(data)
            require(len(payload) <= MAX_BODY, "redacted_body_limit")
            return payload

        new_history = History(items)
        payload, decision = self.ledger.reserve(
            s.case, recipient, s.epoch, plan.fields, render, request_id=request_id,
        )
        return Prepared(payload, decision, s, protocol, plan, history_key, new_history)

    def accept(self, prepared, chunks, *, streaming):
        with self.lock:
            self._refresh()
            s = prepared.session
            require(s.epoch == self.epoch, "response_epoch_revoked")
            aliases = s.aliases | prepared.plan.aliases
            sensitive = s.sensitive | prepared.plan.sensitive

            def lookup(token):
                require(token in aliases, "unknown_session_placeholder")
                return self.vault.resolve(aliases[token], token)

            response = ResponseView(prepared.protocol, self.sink_gate, lookup, sensitive)
            if streaming:
                parser = SSE(response)
                for chunk in chunks:
                    parser.feed(chunk)
                payload = parser.finish()
            else:
                payload = wire(response.snapshot(decode(b"".join(chunks))))
            s.aliases = aliases
            s.sensitive = sensitive
            s.origins.update(response.origins)
            for local, remote in response.display_replays.items():
                remember_display(s.display_replays, local, remote)
            s.histories[prepared.history_key] = prepared.history
            return payload


class ResponseView:
    def __init__(self, protocol, gate, lookup, sensitive):
        self.protocol = protocol
        self.gate = gate
        self.lookup = lookup
        self.sensitive = sensitive
        self.origins = set()
        self.display_replays = {}
        self.done = False
        self.blocks = {}
        self.response_id = None
        self.message_started = False

    def display(self, value):
        restored = self.gate.display(self.lookup).feed(value, final=True)
        if value != restored:
            remember_display(self.display_replays, restored, value)
        return restored

    def tool(self, name, value):
        try:
            approved = self.gate.tool(name, value, self.lookup)
            self.verify_untrusted(approved)
        except Rejected:
            raise SinkRejected("sink_rejected") from None
        return approved

    def verify_untrusted(self, value):
        def verify(item):
            if isinstance(item, str):
                if any(secret in item for secret in self.sensitive):
                    raise SinkRejected("plaintext_in_untrusted_tool")
            elif isinstance(item, dict):
                for k, v in item.items():
                    verify(k)
                    verify(v)
            elif isinstance(item, list):
                for v in item:
                    verify(v)
            elif type(item) in (int, float):
                verify(str(item))

        verify(value)

    def thinking(self, item):
        if item["type"] == "thinking":
            shape(item, {"type", "signature", "thinking"}, {"signature", "thinking"})
            require(isinstance(item["signature"], str) and bool(item["signature"])
                    and isinstance(item["thinking"], str), "invalid_thinking")
        else:
            shape(item, {"type", "data"}, {"data"})
            require(isinstance(item["data"], str) and bool(item["data"]), "invalid_thinking")
        if item["type"] == "thinking":
            self.verify_untrusted(item["thinking"])
        self.origins.add(origin("thinking", item))
        return item

    def anthropic_block(self, block):
        kind = block["type"]
        if kind == "text":
            shape(block, {"type", "text", "citations"}, {"text"})
            require(not block.get("citations"), "unsupported_citation")
            return dict(block, text=self.display(block["text"]))
        if kind == "tool_use":
            shape(block, {"type", "id", "name", "input"}, {"id", "name", "input"})
            return dict(block, input=self.tool(block["name"], block["input"]))
        if kind in ("thinking", "redacted_thinking"):
            return self.thinking(block)
        require(False, "unknown_upstream_block")

    def openai_item(self, item, *, final):
        kind = item["type"]
        if kind == "message":
            shape(item, {"id", "type", "status", "role", "content", "phase"}, {"role", "content"})
            require(item["role"] == "assistant" and isinstance(item["content"], list), "invalid_output_message")
            return dict(item, content=[self.openai_part(part) for part in item["content"]])
        if kind == "function_call":
            shape(item, {"id", "type", "status", "call_id", "name", "namespace", "arguments"},
                  {"name", "arguments", "call_id"})
            arguments = item["arguments"]
            if final or arguments:
                verified = self.tool(item["name"], decode(arguments))
                require(isinstance(verified, dict) and isinstance(arguments, str), "invalid_tool_arguments")
            return item
        if kind in ("reasoning", "compaction"):
            if final:
                self.verify_untrusted(item.get("summary", []))
                self.verify_untrusted(item.get("content", []))
                self.origins.add(origin("response_item", item))
            return item
        require(False, "unknown_upstream_item")

    def openai_part(self, part):
        shape(part, {"type", "text", "annotations", "logprobs"}, {"type", "text"})
        require(part["type"] == "output_text" and not part.get("annotations"), "unknown_upstream_part")
        # Logprob entries duplicate raw output and may retain placeholder fragments.
        return dict(part, text=self.display(part["text"]))

    def snapshot(self, value, *, final=True):
        require(isinstance(value, dict), "invalid_response")
        if self.protocol == MESSAGES:
            require(value.get("type") == "message" and value.get("role") == "assistant"
                    and isinstance(value.get("content"), list), "invalid_message_response")
            return dict(value, content=[self.anthropic_block(block) for block in value["content"]])
        response_id = value.get("id")
        require(isinstance(response_id, str) and RESPONSE_ID.fullmatch(response_id), "invalid_response_id")
        require(self.response_id in (None, response_id), "response_id_mismatch")
        self.response_id = response_id
        require(isinstance(value.get("output"), list), "invalid_response_output")
        if final:
            require(value.get("status") == "completed", "response_not_completed")
            self.origins.add(origin("response", response_id))
        return dict(value, output=[self.openai_item(item, final=final) for item in value["output"]])

    def event(self, kind, value):
        require(not self.done and isinstance(value, dict) and value.get("type") == kind, "invalid_sse_event")
        if self.protocol == MESSAGES:
            return self.anthropic_event(kind, value)
        return self.openai_event(kind, value)

    def anthropic_event(self, kind, value):
        if kind == "ping":
            return [(kind, value)]
        if kind == "message_start":
            require(not self.message_started and value["message"].get("content") == [], "duplicate_message_start")
            self.snapshot(value["message"], final=False)
            self.message_started = True
            return [(kind, value)]
        require(self.message_started, "missing_message_start")
        if kind in ("message_delta", "message_stop"):
            require(all(b["closed"] for b in self.blocks.values()), "unclosed_content_blocks")
            self.done = kind == "message_stop"
            return [(kind, value)]
        index = value["index"]
        require(type(index) is int and index >= 0, "invalid_block_index")
        if kind == "content_block_start":
            block = value["content_block"]
            label = block["type"]
            require(index not in self.blocks and label in ("text", "tool_use", "thinking", "redacted_thinking"),
                    "invalid_block_start")
            tracker = {"block": block, "closed": False, "raw": [], "local": [], "signature": []}
            if label == "text":
                tracker["stream"] = self.gate.display(self.lookup)
                value = dict(value, content_block=dict(block, text=tracker["stream"].feed(block["text"])))
                tracker["raw"].append(block["text"])
                tracker["local"].append(value["content_block"]["text"])
            elif label == "tool_use":
                require(block["input"] == {}, "nonempty_tool_start")
                self.anthropic_block(block)
            elif label == "thinking":
                require(not block.get("signature"), "nonempty_signature_start")
            self.blocks[index] = tracker
            return [(kind, value)]
        require(index in self.blocks and not self.blocks[index]["closed"], "inactive_content_block")
        tracker = self.blocks[index]
        label = tracker["block"]["type"]
        if kind == "content_block_delta":
            delta = value["delta"]
            dtype = delta.get("type")
            if label == "text" and dtype == "text_delta":
                shape(delta, {"type", "text"}, {"text"})
                tracker["raw"].append(delta["text"])
                local = tracker["stream"].feed(delta["text"])
                tracker["local"].append(local)
                return [(kind, dict(value, delta=dict(delta, text=local)))]
            if label == "tool_use" and dtype == "input_json_delta":
                shape(delta, {"type", "partial_json"}, {"partial_json"})
                tracker["raw"].append(delta["partial_json"])
                return []
            if label == "thinking" and dtype in ("thinking_delta", "signature_delta"):
                key = "thinking" if dtype == "thinking_delta" else "signature"
                shape(delta, {"type", key}, {key})
                tracker["raw" if key == "thinking" else key].append(delta[key])
                return [(kind, value)]
            require(False, "wrong_content_delta")
        require(kind == "content_block_stop", "unknown_messages_event")
        tracker["closed"] = True
        emitted = []
        if label == "text":
            tail = tracker["stream"].feed("", final=True)
            if tail:
                emitted.append(("content_block_delta", {
                    "type": "content_block_delta", "index": index,
                    "delta": {"type": "text_delta", "text": tail},
                }))
            raw, local = "".join(tracker["raw"]), "".join(tracker["local"]) + tail
            if raw != local:
                remember_display(self.display_replays, local, raw)
        elif label == "tool_use" and tracker["raw"]:
            arguments = "".join(tracker["raw"])
            self.tool(tracker["block"]["name"], decode(arguments))
            emitted.append(("content_block_delta", {
                "type": "content_block_delta", "index": index,
                "delta": {"type": "input_json_delta", "partial_json": arguments},
            }))
        elif label == "thinking":
            self.thinking({
                "type": "thinking", "thinking": tracker["block"]["thinking"] + "".join(tracker["raw"]),
                "signature": "".join(tracker["signature"]),
            })
        elif label == "redacted_thinking":
            self.thinking(tracker["block"])
        return emitted + [(kind, value)]

    def openai_event(self, kind, value):
        if kind in ("response.created", "response.in_progress"):
            require(value["response"].get("output") == [], "nonempty_response_start")
            return [(kind, dict(value, response=self.snapshot(value["response"], final=False)))]
        if kind == "response.completed":
            require(all(b["closed"] for b in self.blocks.values()), "unclosed_output_items")
            final = value["response"]
            require(len(final["output"]) == len(self.blocks), "inconsistent_output_count")
            for i, item in enumerate(final["output"]):
                require(i in self.blocks and exact(item, self.blocks[i]["finished"]), "inconsistent_output_item")
            self.done = True
            return [(kind, dict(value, response=self.snapshot(final)))]
        index = value["output_index"]
        require(type(index) is int and index >= 0, "invalid_output_index")
        if kind == "response.output_item.added":
            require(index not in self.blocks, "duplicate_output_item")
            item = value["item"]
            require(not item.get("content") and not item.get("arguments"), "nonempty_output_start")
            self.blocks[index] = {
                "item": item, "texts": {}, "args": [], "args_done": False, "closed": False,
            }
            return [(kind, dict(value, item=self.openai_item(item, final=False)))]
        require(index in self.blocks and not self.blocks[index]["closed"], "inactive_output_item")
        block = self.blocks[index]
        item = block["item"]
        require(value.get("item_id", item.get("id")) == item.get("id"), "output_item_id_mismatch")
        if kind == "response.output_item.done":
            final = value["item"]
            require(all(final.get(k) == item.get(k) for k in ("type", "id", "call_id", "name", "namespace")),
                    "inconsistent_output_item")
            if final["type"] == "function_call":
                require((not block["args"] or block["args_done"]) and
                        (not block["args_done"] or final["arguments"] == "".join(block["args"])),
                        "inconsistent_tool_arguments")
            elif final["type"] == "message":
                require(len(final["content"]) == len(block["texts"]), "inconsistent_content_count")
                for i, part in enumerate(final["content"]):
                    require(i in block["texts"] and exact(part, block["texts"][i]["part"]), "inconsistent_part")
            block["closed"], block["finished"] = True, final
            return [(kind, dict(value, item=self.openai_item(final, final=True)))]
        if kind in ("response.function_call_arguments.delta", "response.function_call_arguments.done"):
            require(item["type"] == "function_call" and not block["args_done"], "wrong_tool_delta")
            if kind.endswith(".delta"):
                require(isinstance(value["delta"], str), "invalid_tool_delta")
                block["args"].append(value["delta"])
                # Staged internally with the original sequence number. The
                # stream is released only after the assembled JSON is verified.
                return [(kind, value)]
            arguments = value["arguments"]
            require(not block["args"] or "".join(block["args"]) == arguments, "inconsistent_tool_arguments")
            self.tool(item["name"], decode(arguments))
            block["args"] = [arguments]
            block["args_done"] = True
            return [(kind, value)]
        if kind in {
            "response.reasoning_summary_part.added", "response.reasoning_summary_part.done",
            "response.reasoning_summary_text.delta", "response.reasoning_summary_text.done",
            "response.reasoning_text.delta", "response.reasoning_text.done",
        }:
            require(item["type"] == "reasoning", "wrong_reasoning_event")
            return [(kind, value)]
        require(item["type"] == "message", "wrong_text_delta")
        content = value["content_index"]
        require(type(content) is int and content >= 0, "invalid_content_index")
        texts = block["texts"]
        if kind == "response.content_part.added":
            require(content not in texts and value["part"].get("text") == "", "invalid_content_start")
            texts[content] = {"stream": self.gate.display(self.lookup), "raw": [], "local": [], "done": False}
            return [(kind, dict(value, part=self.openai_part(value["part"])))]
        require(content in texts and "part" not in texts[content], "inactive_output_part")
        tracker = texts[content]
        if kind == "response.output_text.delta":
            require(not tracker["done"], "inactive_output_text")
            tracker["raw"].append(value["delta"])
            local = tracker["stream"].feed(value["delta"])
            tracker["local"].append(local)
            return [(kind, dict(value, delta=local))]
        if kind == "response.output_text.done":
            require(not tracker["done"] and "".join(tracker["raw"]) == value["text"], "inconsistent_final_text")
            tail = tracker["stream"].feed("", final=True)
            local = "".join(tracker["local"]) + tail
            if local != value["text"]:
                remember_display(self.display_replays, local, value["text"])
            tracker["done"], tracker["text"] = True, value["text"]
            # A closing single bracket is legal. Preserve it as a delta.
            if tail:
                return [("response.output_text.delta", dict(value, type="response.output_text.delta",
                        delta=tail, text="")), (kind, dict(value, text=local))]
            return [(kind, dict(value, text=local))]
        require(kind == "response.content_part.done" and tracker["done"]
                and tracker["text"] == value["part"].get("text"), "unknown_responses_event")
        tracker["part"] = value["part"]
        return [(kind, dict(value, part=self.openai_part(value["part"])))]


class SSE:
    """Incrementally decode UTF-8 and validate the whole stream before release."""

    def __init__(self, view):
        self.view = view
        self.decoder = codecs.getincrementaldecoder("utf-8")()
        self.pending = ""
        self.event = None
        self.data = []
        self.output = []
        self.size = 0
        self.sentinel = False

    def feed(self, chunk):
        self.size += len(chunk)
        require(self.size <= MAX_BODY, "stream_limit")
        lines = (self.pending + self.decoder.decode(chunk)).split("\n")
        self.pending = lines.pop()
        for line in lines:
            self.line(line.removesuffix("\r"))

    def line(self, line):
        if not line:
            if self.data:
                data = "\n".join(self.data)
                if data == "[DONE]":
                    require(self.view.done and self.view.protocol == RESPONSES and not self.sentinel,
                            "invalid_done_sentinel")
                    self.sentinel = True
                    self.output.append(b"data: [DONE]\n\n")
                else:
                    value = decode(data)
                    kind = self.event or value["type"]
                    for name, payload in self.view.event(kind, value):
                        self.output.extend((f"event: {name}\ndata: ".encode(), wire(payload), b"\n\n"))
            else:
                require(self.event is None, "missing_event_data")
            self.data.clear()
            self.event = None
        elif line.startswith("data:"):
            self.data.append(line[5:].removeprefix(" "))
        elif line.startswith("event:"):
            require(self.event is None, "duplicate_event_field")
            self.event = line[6:].removeprefix(" ")
        else:
            require(line.startswith(":"), "unknown_sse_field")

    def finish(self):
        self.decoder.decode(b"", final=True)
        require(self.view.done and not self.pending and self.event is None and not self.data, "truncated_stream")
        result = b"".join(self.output)
        require(len(result) <= MAX_BODY, "restored_stream_limit")
        return result
