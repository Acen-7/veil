"""Scoped restoration, minimum disclosure, and durable pre-send reservations."""

from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256
import hmac
from itertools import chain
import json
from pathlib import Path, PurePosixPath
import re
import secrets
import sqlite3
from threading import RLock

from .engine import CITY, DIRECT_IDS, DISTRICT

PENDING_RESERVED = "PENDING_RESERVED"
COMMITTED_SENT = "COMMITTED_SENT"
UNCERTAIN_COUNTED = "UNCERTAIN_COUNTED"
RELEASED = "RELEASED"

TOKEN = re.compile(r"\[\[([A-Z][A-Z_]*_[0-9]{3,})\]\]")
LATTICE = {
    "ADDRESS": ("street", "district", "city"),
    "BIRTH": ("day", "month", "year"),
    "DATE": ("day", "month", "year"),
    "AMOUNT": ("exact", "bucket"),
    "OCCUPATION": ("rare", "sector"),
    "ORG": ("unit", "sector"),
    "TITLE": ("title", "family"),
}
COMBINATIONS = (
    frozenset({("ADDRESS", "district"), ("BIRTH", "day"), ("OCCUPATION", "rare")}),
    frozenset({("ORG", "unit"), ("DATE", "day"), ("TITLE", "title")}),
    frozenset({("ADDRESS", "district"), ("AMOUNT", "exact"), ("OCCUPATION", "rare")}),
    frozenset({("ADDRESS", "street"), ("BIRTH", "day"), ("AMOUNT", "exact")}),
)


class Rejected(ValueError):
    """A request, upstream frame or unsafe restoration was rejected."""


class SinkRejected(Rejected):
    """An untrusted response sink failed validation."""


def require(condition, code):
    if not condition:
        raise Rejected(code)


@dataclass(frozen=True)
class Scope:
    case_id: str
    recipient_id: str
    entity_context: str


class Vault:
    """Mint a stable alias per typed value and scope. Tokens are unique per vault."""

    def __init__(self):
        self.lock = RLock()
        self.mappings = {}
        self.reverse = {}
        self.counts = Counter()

    def issue(self, scope, label, value):
        require(label in DIRECT_IDS or label in LATTICE, "unknown_entity")
        identity = (scope, label, value)
        with self.lock:
            if identity not in self.reverse:
                self.counts[label] += 1
                token = f"[[{label}_{self.counts[label]:03d}]]"
                self.reverse[identity] = token
                self.mappings[token] = (scope, value)
            return self.reverse[identity]

    def resolve(self, scope, token):
        with self.lock:
            entry = self.mappings.get(token)
            require(entry is not None and entry[0] == scope, "unknown_placeholder")
            return entry[1]

    def retire(self):
        with self.lock:
            self.reverse.clear()
            self.mappings.clear()
            # Keep counters so stale aliases cannot be reassigned after revocation.

    def stats(self):
        with self.lock:
            return {"active": len(self.mappings), "expired": 0,
                    "cases": len({scope.case_id for scope, _ in self.mappings.values()})}


class PlaceholderStream:
    """Retain at most one incomplete marker between deltas."""

    def __init__(self, lookup):
        self.lookup = lookup
        self.pending = ""

    def feed(self, text, *, final=False):
        require(isinstance(text, str), "invalid_text")
        text = self.pending + text
        self.pending = ""
        out = []
        while True:
            start = text.find("[[")
            if start < 0:
                if not final and text.endswith("["):
                    text, self.pending = text[:-1], "["
                require("]]" not in text, "malformed_placeholder")
                return "".join(out) + text
            prefix = text[:start]
            require("]]" not in prefix, "malformed_placeholder")
            out.append(prefix)
            end = text.find("]]", start + 2)
            if end < 0:
                require(not final and len(text) - start <= 64, "incomplete_placeholder")
                self.pending = text[start:]
                return "".join(out)
            token = text[start:end + 2]
            require(TOKEN.fullmatch(token) is not None, "malformed_placeholder")
            out.append(self.lookup(token))
            text = text[end + 2:]


@dataclass(frozen=True)
class Sink:
    capabilities: frozenset[str]
    destination: str
    argument: str = "text"


class SinkGate:
    capabilities = frozenset({
        "display_only", "local_fs_write_workspace", "shell_exec",
        "network_egress", "remote_mcp", "unknown",
    })
    DISPLAY = Sink(frozenset({"display_only"}), "local_ui")
    DEFAULT_TOOLS = {
        "bash": Sink(frozenset({"shell_exec"}), "local_process"),
        "exec_command": Sink(frozenset({"shell_exec"}), "local_process"),
        "curl": Sink(frozenset({"shell_exec", "network_egress"}), "external"),
    }

    def __init__(self, *, registry=None, verified_workspace_paths=()):
        self.registry = self.DEFAULT_TOOLS | (registry or {})
        self.paths = frozenset(verified_workspace_paths)
        for sink in self.registry.values():
            require(sink.capabilities <= self.capabilities, "unknown_capability")

    def display(self, lookup, *, verified_destination="local_ui"):
        # Only Transport's protocol display routes receive this restorer.
        require(verified_destination == self.DISPLAY.destination, "unverified_display_sink")
        return PlaceholderStream(lookup)

    def tool(self, name, arguments, lookup, *, verified_destination=None):
        require(isinstance(arguments, dict), "invalid_tool_arguments")
        sink = self.registry.get(name)
        if (sink and verified_destination == sink.destination
                and sink.capabilities == {"local_fs_write_workspace"}
                and verified_destination in self.paths):
            path = PurePosixPath(verified_destination)
            require(not path.is_absolute() and ".." not in path.parts, "invalid_workspace_sink")
            require(arguments.keys() == {sink.argument}, "invalid_workspace_arguments")
            return {sink.argument: PlaceholderStream(lookup).feed(arguments[sink.argument], final=True)}

        def verify(value):
            if isinstance(value, str):
                PlaceholderStream(lambda token: (lookup(token), token)[1]).feed(value, final=True)
            elif isinstance(value, dict):
                for key, item in value.items():
                    verify(key)
                    verify(item)
            elif isinstance(value, list):
                for item in value:
                    verify(item)

        verify(arguments)
        return arguments


@dataclass(frozen=True)
class Choice:
    value: str | None
    precision: str | None
    loss: int


@dataclass(frozen=True)
class Attribute:
    entity: str
    label: str
    choices: tuple[Choice, ...]

    def __post_init__(self):
        require(self.label in LATTICE and bool(self.choices), "invalid_attribute")
        for c in self.choices:
            require(c.loss >= 0 and (c.value is None) == (c.precision is None)
                    and (c.precision is None or c.precision in LATTICE[self.label]), "invalid_precision")

    def atoms(self, choice):
        if choice.precision is None:
            return frozenset()
        levels = LATTICE[self.label]
        return frozenset((self.entity, self.label, level) for level in levels[levels.index(choice.precision):])


def attribute(entity, label, value, *, weight=1, mask_org=True):
    levels = LATTICE[label]
    options = [] if label == "ORG" and mask_org else [Choice(value, levels[0], 0)]
    if label in {"DATE", "BIRTH"}:
        parts = re.findall(r"[0-9]+", value)
        if len(parts) == 3:
            options.extend([Choice("-".join(parts[:2]), "month", weight), Choice(parts[0], "year", 2 * weight)])
    elif label == "ADDRESS":
        for precision, pattern, loss in (("district", DISTRICT, 1), ("city", CITY, 2)):
            region = re.match(pattern, value)
            if region and region[0] != value:
                options.append(Choice(region[0], precision, loss * weight))
    elif label == "AMOUNT":
        number = re.search(r"-?\d+(?:\.\d+)?", value)
        if number:
            amount = Decimal(number[0])
            buckets = [(Decimal(n), name) for n, name in ((1000, "不足千元"), (10000, "千元级"), (100000, "万元级"))]
            bucket = next((name for ceiling, name in buckets if abs(amount) < ceiling), "十万元及以上")
            options.append(Choice(("负数，" if amount < 0 else "") + bucket, "bucket", weight))
    elif label == "OCCUPATION":
        sector = next((name for pattern, name in (
            ("财务|会计|审计", "财会行业"), ("医学|医生|护士", "医疗行业"),
            ("教师|教员", "教育行业"), ("软件|运维|程序员", "信息技术行业"),
        ) if re.search(pattern, value)), None)
        if sector:
            options.append(Choice(sector, "sector", weight))
    elif label == "TITLE":
        family = next((name for pattern, name in (
            ("经理|主管|主任|总监", "管理岗位"), ("专员|助理", "业务岗位"),
        ) if re.search(pattern, value)), None)
        if family:
            options.append(Choice(family, "family", weight))
    elif label == "ORG" and not mask_org:
        sector = re.search(r"(物流|科技|供应链|咨询|新能源|数据)(?=[\u3400-\u9fff]{0,12}$)", value)
        if sector:
            options.append(Choice(sector[0] + "类机构", "sector", weight))
    return Attribute(entity, label, tuple(options) + (Choice(None, None, 3 * weight),))


class DisclosurePolicy:
    def __init__(self, combinations=COMBINATIONS, *, mask_org=True, mask_attributes=False):
        self.combinations = tuple(frozenset(c) for c in combinations)
        self.mask_org = mask_org
        self.mask_attributes = mask_attributes

    def _violated(self, atoms):
        grouped = {}
        for entity, label, precision in atoms:
            grouped.setdefault(entity, set()).add((label, precision))
        return next(((entity, rule) for entity, values in grouped.items()
                     for rule in self.combinations if rule <= values), None)

    def minimize(self, fields, history):
        """Branch only on choices that hit an active forbidden combination.

        At each node the cheapest remaining choice of every field is a lower
        bound. A violation can only be removed by eliminating at least one
        nonhistorical atom from every field currently disclosing that atom.
        """
        require(not self._violated(history), "historical_risk")
        alternatives = tuple(tuple(sorted(
            (c for c in f.choices if not self.mask_attributes or c.precision is None),
            key=lambda c: c.loss,
        )) for f in fields)
        footprints = tuple(tuple(f.atoms(c) for c in choices) for f, choices in zip(fields, alternatives))
        best_loss = float("inf")
        best = None
        agenda = [tuple(tuple(range(len(choices))) for choices in alternatives)]
        seen = set()
        while agenda:
            remaining = agenda.pop()
            if remaining in seen:
                continue
            seen.add(remaining)
            require(len(seen) <= 10000, "disclosure_search_limit")
            indices = tuple(options[0] for options in remaining)
            cost = sum(choices[i].loss for choices, i in zip(alternatives, indices))
            if cost >= best_loss:
                continue
            exposed = [footprint[index] for footprint, index in zip(footprints, indices)]
            atoms = frozenset(chain.from_iterable(exposed))
            violation = self._violated(history | atoms)
            if violation is None:
                best_loss = cost
                best = tuple(choices[i] for choices, i in zip(alternatives, indices)), atoms
                continue
            entity, combination = violation
            for label, precision in sorted(combination):
                atom = (entity, label, precision)
                if atom in history:
                    continue
                # Include every field with an alternative that entails the atom.
                cut = tuple(tuple(i for i in opts if atom not in footprint[i])
                            for opts, footprint in zip(remaining, footprints))
                if all(cut):
                    agenda.append(cut)
        require(best is not None, "disclosure_infeasible")
        return best


@dataclass(frozen=True)
class Decision:
    request_id: str
    recipient_id: str
    payload_sha256: str
    policy_epoch: int
    mac: str


class Ledger:
    """Use one ledger owner per DB. Restart recovery conservatively counts orphans."""

    def __init__(self, path, policy=None):
        import fcntl

        self.path = Path(path)
        self.key = secrets.token_bytes(32)
        self.policy = policy if policy is not None else DisclosurePolicy()
        self.epoch_lock = RLock()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock_path = self.path.with_name(self.path.name + ".owner")
        lock_path.touch(mode=0o600, exist_ok=True)
        self.owner = lock_path.open("rb")
        try:
            fcntl.flock(self.owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.path.touch(mode=0o600, exist_ok=True)
            db = self.connect()
            try:
                require(db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal", "wal_required")
                db.executescript("""
                    CREATE TABLE IF NOT EXISTS policy (singleton INTEGER PRIMARY KEY, epoch INTEGER NOT NULL);
                    INSERT OR IGNORE INTO policy VALUES (1, 1);
                    CREATE TABLE IF NOT EXISTS reservations (
                        request TEXT PRIMARY KEY, case_id TEXT, recipient TEXT, digest TEXT,
                        epoch INTEGER, atoms TEXT, state TEXT, started INTEGER DEFAULT 0
                    );
                    CREATE INDEX IF NOT EXISTS recipient_history ON reservations(case_id, recipient, state);
                """)
                db.execute("UPDATE reservations SET state=? WHERE state=?", (UNCERTAIN_COUNTED, PENDING_RESERVED))
            finally:
                db.close()
        except BaseException:
            self.owner.close()
            raise

    def close(self):
        self.owner.close()

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute("PRAGMA synchronous=FULL")
        return db

    @contextmanager
    def transaction(self):
        db = self.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.execute("COMMIT")
        finally:
            db.close()

    def epoch(self):
        db = self.connect()
        try:
            return db.execute("SELECT epoch FROM policy WHERE singleton=1").fetchone()[0]
        finally:
            db.close()

    def revoke(self):
        with self.epoch_lock, self.transaction() as db:
            return db.execute("UPDATE policy SET epoch=epoch+1 RETURNING epoch").fetchone()[0]

    def _sign(self, fields):
        return hmac.new(self.key, json.dumps(fields).encode(), "sha256").hexdigest()

    def reserve(self, case_id, recipient_id, epoch, fields, render, *, request_id=None):
        request_id = request_id if request_id is not None else secrets.token_hex(16)
        with self.transaction() as db:
            require(db.execute("SELECT epoch FROM policy").fetchone()[0] == epoch, "stale_policy")
            history = frozenset(
                tuple(atom)
                for (row,) in db.execute(
                    "SELECT DISTINCT atoms FROM reservations WHERE case_id=? AND recipient=? AND state<>?",
                    (case_id, recipient_id, RELEASED),
                ) for atom in json.loads(row)
            )
            choices, atoms = self.policy.minimize(fields, history)
            payload = render(choices)
            digest = sha256(payload).hexdigest()
            db.execute("INSERT INTO reservations VALUES (?, ?, ?, ?, ?, ?, ?, 0)", (
                request_id, case_id, recipient_id, digest, epoch, json.dumps(sorted(atoms)), PENDING_RESERVED,
            ))
        binding = (request_id, recipient_id, digest, epoch)
        return payload, Decision(*binding, self._sign(binding))

    def _authenticate(self, decision):
        binding = (decision.request_id, decision.recipient_id, decision.payload_sha256, decision.policy_epoch)
        require(hmac.compare_digest(decision.mac, self._sign(binding)), "invalid_decision")

    @contextmanager
    def send_claim(self, decision, recipient_id, payload):
        self._authenticate(decision)
        require(recipient_id == decision.recipient_id and sha256(payload).hexdigest() == decision.payload_sha256,
                "egress_binding_rejected")
        with self.epoch_lock:
            with self.transaction() as db:
                epoch = db.execute("SELECT epoch FROM policy").fetchone()[0]
                require(decision.policy_epoch == epoch, "stale_policy")
                row = db.execute("""
                    UPDATE reservations SET started=1
                    WHERE request=? AND recipient=? AND digest=? AND epoch=? AND state=? AND started=0
                """, (decision.request_id, recipient_id, decision.payload_sha256, epoch, PENDING_RESERVED))
                require(row.rowcount == 1, "decision_already_used")
            yield

    def finish(self, decision, state, *, zero_byte_connect_failure=False):
        self._authenticate(decision)
        require(state in {COMMITTED_SENT, UNCERTAIN_COUNTED, RELEASED}, "invalid_send_state")
        require(state != RELEASED or zero_byte_connect_failure, "release_needs_preconnect_failure")
        with self.transaction() as db:
            constraints = {COMMITTED_SENT: "AND started=1", RELEASED: "AND started=0", UNCERTAIN_COUNTED: ""}
            row = db.execute(
                f"UPDATE reservations SET state=? WHERE request=? AND state=? {constraints[state]}",
                (state, decision.request_id, PENDING_RESERVED),
            )
            require(row.rowcount == 1, "send_state_mismatch")

    def entries(self):
        db = self.connect()
        try:
            return db.execute("SELECT request, state, atoms FROM reservations ORDER BY rowid").fetchall()
        finally:
            db.close()
