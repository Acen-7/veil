"""Local deterministic rules, INT8 inference, and a targeted HaS deep pass."""

from collections import OrderedDict
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from threading import BoundedSemaphore, Lock
from types import SimpleNamespace

from local_redact import (
    DEFAULT_HOST, DEFAULT_MODEL, ENTITY_RULES, Ollama, chosen_spans, labeled_names, valid_id,
)

def default_model_dir():
    override = os.environ.get("VEIL_V2_MODEL_DIR")
    if override:
        return Path(override).expanduser()
    repo_root = Path(__file__).resolve().parents[1]
    candidates = (
        Path.home() / ".local/share/veil/models/astrlink-guard/int8",
        repo_root / "models/astrlink-guard/int8",
        repo_root / "research/v2/models_cache/astrlink-guard/int8",
    )
    for candidate in candidates:
        if (candidate / "model_int8.onnx").exists():
            return candidate
    return candidates[0]


MODEL_DIR = default_model_dir()
DIRECT_IDS = frozenset({"ID_CARD", "PHONE", "EMAIL", "PAYMENT_CARD", "SECRET", "PERSON", "IDENT"})
SECRET = re.compile(r"(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{16,})")
ID = re.compile(r"(?<![a-zA-Z0-9])(?:[0-9]{17}[0-9Xx]|[0-9]{15})(?![a-zA-Z0-9])")
PHONE = next(rule.pattern for rule in ENTITY_RULES if rule.key == "PHONE")
CARD = re.compile(r"[3456](?:[ -]?[0-9]){12,18}")
EMAIL = re.compile(r"[a-z0-9_.%+-]+@[a-z0-9.-]+\.[a-z]{2,}", re.I)
WIDTH = str.maketrans({i: i - 0xFEE0 for i in range(0xFF01, 0xFF5F)})
LABELED_NAME = re.compile(
    r"(?:姓名|联系人|收件人|复核人|负责人|法定代表人)\s*[:：=]\s*([\u3400-\u9fff]{2,4})"
    r"(?=$|[^\u3400-\u9fff])"
)
SUBJECT = re.compile(r"(?:^|[，,。；;]|随后|会上|由)([\u3400-\u9fff]{2,4})(?=牵头|协助|补充|提出|签署)")
SURNAME = re.compile(
    "欧阳|司马|上官|诸葛|慕容|夏侯|端木|令狐|皇甫|尉迟|公孙|长孙|宇文|轩辕|申屠|赫连|"
    "澹台|公冶|宗政|濮阳|淳于|单于|太叔|仲孙|钟离|闾丘|东方|西门|南宫|北宫|百里|独孤|南门|呼延"
)
ORG_RUN = re.compile(r"[\u3400-\u9fffA-Za-z0-9·（）()]+")
ORG_SUFFIX = re.compile(
    r"股份有限公司|有限责任公司|有限公司|研究院|物流中心|事务所|合作社|支公司|"
    r"分公司|集团公司|集团|研究所"
)
ORG_PREFIX_CONTEXT = re.compile(
    r"^(?:(?:请|已|将|拟)?(?:联系|访问|拜访|查询|核查|走访|委托|签约|发送至|发给)|"
    r"用人单位(?:为|是)?|(?:公司名称|企业名称|所在单位|单位名称)(?:为|是)?|"
    r"来自|就职于|供职于|任职于|隶属于|登记为|这是|该公司是|与|由|向)+"
)
ORG_GENERIC = re.compile(
    r"^(?:某|上述|前述|相关|一家|各家|本公司|本集团|多家|支持|是否|如何|"
    r"按规定|根据|设立|成立|注册|示例|占位|任意|多个|大型企业|具备|适用于)"
)
# Exact yuan amounts carry disclosure risk. Ranges and approximate budgets do not.
QUASI_FIELDS = {
    "BIRTH": re.compile(r"(?:出生日期|生日)\s*[:：=为]?\s*(\d{4}(?:[-/]\d{1,2}){2}|\d{4}年\d{1,2}月\d{1,2}日)"),
    "DATE": re.compile(r"(?:入职日期|签署日期|日期|入职)\s*[:：=为]?\s*(\d{4}(?:[-/]\d{1,2}){2}|\d{4}年\d{1,2}月\d{1,2}日)"),
    "AMOUNT": re.compile(r"(?<!(?:至|到) )(?<![\d.至到])(?:人民币\s*)?-?\d+(?:\.\d+)?元"),
    "OCCUPATION": re.compile(r"(?:职业|工种)\s*[:：=]\s*([\u3400-\u9fff]{2,12})"),
    "TITLE": re.compile(r"(?:职务|职称)\s*[:：=]\s*([\u3400-\u9fff]{2,12})"),
}
REGION = (
    r"(?:[\u3400-\u9fff]{2,10}?(?:省|自治区|特别行政区))?"
    r"(?:[\u3400-\u9fff]{2,10}?(?:市|自治州|地区|盟))?"
)
DISTRICT = REGION + r"[\u3400-\u9fff]{2,10}?(?:区|县|旗)"
CITY = r"(?:[\u3400-\u9fff]{2,10}?(?:省|自治区))?[\u3400-\u9fff]{2,10}?(?:市|自治州|地区|盟)"
ADDRESS_PREFIX = re.compile(
    rf"(?:^|[，,。；;:：=|\n]|(?:地址|住址|住所|核查地点)(?:为|是))\s*({DISTRICT})$"
)
NER_LABELS = {
    "private_person": "PERSON", "phone": "PHONE", "email": "EMAIL",
    "payment_card": "PAYMENT_CARD", "private_address": "ADDRESS",
    "common_secret": "SECRET", "account": "IDENT", "ip_address": "IDENT",
    "url": "IDENT", "private_date": "DATE",
}


class DetectionError(RuntimeError):
    """A required detector did not complete successfully."""


class DetectorBusy(DetectionError):
    """All inference slots are in use."""


class WindowTooLong(DetectionError):
    """A tokenized window must be split before inference."""


@dataclass(frozen=True, order=True)
class Span:
    start: int
    end: int
    label: str

    def overlaps(self, other):
        return self.start < other.end and other.start < self.end


def matches(pattern, text, label, group=0):
    return [Span(*m.span(group), label) for m in pattern.finditer(text)]


def organizations(text):
    for run in ORG_RUN.finditer(text):
        base = run[0]
        cursor = 0
        for suffix in ORG_SUFFIX.finditer(base):
            # In a legal name, 集团 may immediately precede the longer legal form.
            if suffix[0] == "集团" and base[suffix.end():].startswith(("股份有限公司", "有限公司", "有限责任公司")):
                continue
            prefix = ORG_PREFIX_CONTEXT.sub("", base[cursor:suffix.start()])
            if (2 <= len(prefix) <= 36 and re.search(r"[\u3400-\u9fff]", prefix)
                    and not ORG_GENERIC.match(prefix) and not prefix.startswith(("(", "（"))
                    and not prefix.endswith(("的", "或", "与", "和"))
                    and not base[suffix.end():].startswith(("制度", "类型", "名单", "是什么意思"))):
                yield Span(run.start() + suffix.start() - len(prefix), run.start() + suffix.end(), "ORG")
            cursor = suffix.end() + int(base[suffix.end():].startswith("的"))


def merge(primary, secondary):
    result = list(primary)
    for span in secondary:
        if not any(span.overlaps(p) for p in result):
            result.append(span)
    return sorted(result)


def rules(text):
    folded = text.translate(WIDTH)
    by_priority = matches(SECRET, folded, "SECRET")
    by_priority = merge(by_priority, [
        Span(*m.span(), "ID_CARD") for m in ID.finditer(folded) if valid_id(m[0])
    ])
    by_priority = merge(by_priority, matches(EMAIL, folded, "EMAIL"))
    by_priority = merge(by_priority, matches(PHONE, text, "PHONE"))
    names = labeled_names(text) | {m[1] for m in LABELED_NAME.finditer(text)}
    labels = {"ID": "ID_CARD", "NAME": "PERSON", "ADDR": "ADDRESS"}
    v1 = []
    for start, end, kind in chosen_spans(text, names, [], mode="strict"):
        value = folded[start:end]
        label = "PAYMENT_CARD" if kind == "IDENT" and CARD.fullmatch(value) else labels.get(kind, kind)
        if label == "ADDRESS":
            # V1 retains a district prefix in strict mode. MND must adjudicate
            # that prefix too, since a forbidden rule may depend on it.
            prefix = ADDRESS_PREFIX.search(text, max(0, start - 45), start)
            if prefix:
                start = prefix.start(1)
        v1.append(Span(start, end, label))
    spans = merge(by_priority, v1)
    spans = merge(spans, list(organizations(text)))
    for label, pattern in QUASI_FIELDS.items():
        spans = merge(spans, matches(pattern, text, label, int(label != "AMOUNT")))
    return spans


class AstrLink:
    def __init__(self, model_dir=MODEL_DIR):
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.np = np
        model_dir = Path(model_dir)
        self.tokenizer = Tokenizer.from_file(str(model_dir / "tokenizer.json"))
        self.labels = json.loads((model_dir / "labels.json").read_text())["id2label"]
        options = ort.SessionOptions()
        options.log_severity_level = 3
        options.intra_op_num_threads = 4
        self.session = ort.InferenceSession(
            str(model_dir / "model_int8.onnx"), sess_options=options,
            providers=["CPUExecutionProvider"],
        )

    def __call__(self, text):
        enc = self.tokenizer.encode(text)
        if len(enc.ids) > 512:
            raise WindowTooLong("detector window exceeded")
        ids = self.np.array([enc.ids], dtype=self.np.int64)
        mask = self.np.array([enc.attention_mask], dtype=self.np.int64)
        logits = self.session.run(None, {
            "input_ids": ids, "attention_mask": mask, "token_type_ids": self.np.zeros_like(ids),
        })[0][0]
        current = None
        spans = []
        for index, (start, end) in zip(logits.argmax(axis=-1), enc.offsets, strict=True):
            if start == end:
                continue
            tag = self.labels[str(index)]
            if tag == "O":
                if current:
                    spans.append(current)
                    current = None
                continue
            prefix, kind = tag.split("-", 1)
            label = NER_LABELS[kind]
            if prefix == "I" and current and current.label == label and start <= current.end + 1:
                current = Span(current.start, end, label)
            else:
                if current:
                    spans.append(current)
                current = Span(start, end, label)
        if current:
            spans.append(current)
        return spans


class Engine:
    detector_version = "veil-v2-int8-1"
    segment_size = 320
    context_size = 112

    def __init__(self, *, use_ner=True, ner=None, model_dir=None, workers=4,
                 enable_has_fallback=True, ollama_url=DEFAULT_HOST, cache_size=8192):
        self.slots = BoundedSemaphore(workers)
        self.has_slot = BoundedSemaphore(1)
        self.ner = None
        if use_ner:
            try:
                resolved = default_model_dir() if model_dir is None else model_dir
                self.ner = ner if ner is not None else AstrLink(resolved)
                if not callable(self.ner):
                    raise TypeError("detector must be callable")
            except Exception as exc:
                raise DetectionError("required INT8 model could not load") from exc
        self.has = Ollama(SimpleNamespace(model=DEFAULT_MODEL, ollama_url=ollama_url)) if enable_has_fallback else None
        self.cache_size = cache_size
        self.cache = OrderedDict()
        self.lock = Lock()
        self.deep_passes = 0
        self.busy_count = 0
        self.cache_hits = 0
        self.cache_misses = 0

    def _detect_window(self, text):
        spans = rules(text)
        if self.ner is not None:
            # Some rare Han characters take up to four tokens. Retry a shorter
            # overlapping window rather than silently dropping the tail.
            try:
                neural = self.ner(text)
            except WindowTooLong:
                overlap = 24
                neural = []
                for start in range(0, len(text), 104 - overlap):
                    part = text[start:start + 104]
                    neural.extend(Span(s.start + start, s.end + start, s.label) for s in self.ner(part))
            spans = merge(spans, [s for s in neural if s.label != "DATE"])
            for m in SUBJECT.finditer(text):
                start, end = m.span(1)
                partial = [s for s in spans if s.start == start and s.end == end - 1 and s.label == "PERSON"]
                if partial and not any(s.start < end and s.end > end - 1 for s in spans if s not in partial):
                    spans = [s for s in spans if s not in partial] + [Span(start, end, "PERSON")]
        suspects = [
            m for m in SURNAME.finditer(text)
            if not any(s.start <= m.start() and m.end() < s.end and s.label == "PERSON" for s in spans)
        ]
        if suspects and self.has:
            if not self.has_slot.acquire(blocking=False):
                raise DetectorBusy("HaS detector busy")
            try:
                self.deep_passes += 1
                names = self.has.names(text, timeout=12)
                extra = []
                for name in names:
                    for m in re.finditer(re.escape(name), text):
                        if any(m.start() == s.start() and s.end() < m.end() for s in suspects):
                            extra.append(Span(*m.span(), "PERSON"))
                # HaS can extend a partial NER span, but cannot replace a direct
                # identifier or a separately identified organization.
                for s in extra:
                    if not any(p.overlaps(s) and p.label != "PERSON" for p in spans):
                        spans = [p for p in spans if not p.overlaps(s)] + [s]
            finally:
                self.has_slot.release()
        return sorted(spans)

    def detect(self, text, *, policy_version=1, prev_ctx_tail=""):
        if not text or not text.strip():
            return ()
        if not self.slots.acquire(blocking=False):
            with self.lock:
                self.busy_count += 1
            raise DetectorBusy("detection capacity exhausted")
        try:
            return self._detect(text, policy_version, prev_ctx_tail)
        except DetectorBusy:
            with self.lock:
                self.busy_count += 1
            raise
        except DetectionError:
            raise
        except Exception as exc:
            raise DetectionError("required local detector failed") from exc
        finally:
            self.slots.release()

    def stats(self):
        with self.lock:
            return {"version": self.detector_version, "ner": self.ner is not None,
                    "has_fallback": self.has is not None, "cache_entries": len(self.cache),
                    "cache_limit": self.cache_size, "cache_hits": self.cache_hits,
                    "cache_misses": self.cache_misses, "backpressure": self.busy_count,
                    "deep_passes": self.deep_passes}

    def _detect(self, text, policy_version, prev_ctx_tail):
        proposals = []
        step = self.segment_size - self.context_size
        for start in range(0, len(text), step):
            segment = text[start:start + self.segment_size]
            context = (prev_ctx_tail + text[:start])[-self.context_size:] if start < self.context_size else text[start-self.context_size:start]
            # The context tail participates in identity even when the complete
            # inference window already supplies its own surrounding text.
            key = (self.detector_version, policy_version, self._hash(context), self._hash(segment))
            with self.lock:
                result = self.cache.get(key)
                if result is not None:
                    self.cache_hits += 1
                    self.cache.move_to_end(key)
                else:
                    self.cache_misses += 1
            if result is None:
                result = tuple(self._detect_window(segment))
                with self.lock:
                    self.cache[key] = result
                    self.cache.move_to_end(key)
                    if len(self.cache) > self.cache_size:
                        self.cache.popitem(last=False)
            proposals.extend(Span(s.start + start, s.end + start, s.label) for s in result)
            if start + self.segment_size >= len(text):
                break
        if len(text) <= self.segment_size:
            return tuple(proposals)
        # Run cheap rules across the entire string so an overlap seam can never
        # truncate a validated identifier or a long secret.
        all_rules = rules(text)
        occupied = bytearray(len(text))
        selected = []
        for s in all_rules + sorted(set(proposals), key=lambda s: (s.label not in DIRECT_IDS, s.start - s.end, s.start)):
            if not any(occupied[s.start:s.end]):
                occupied[s.start:s.end] = b"\x01" * (s.end - s.start)
                selected.append(s)
        return tuple(sorted(selected))

    @staticmethod
    def _hash(value):
        return sha256(value.encode()).digest()
