"""Record, entity, view and attestation data model (plan v3, 3.1 and 4.1).

A record has typed fields (integrity-protected at source for operator records) and free text (attacker-writable).
An entity owns a record set. A view is the subset of an entity's records that one domain's engine can see and has
signed. An attestation is what an assessor returns: a risk score, a self-reported confidence, an optional DENY flag
and a list of claims (predicate, record id, value) about typed fields.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from typing import Any

import config


@dataclass
class Record:
    id: str
    kind: str
    fields: dict                      # typed fields only
    text: str = ""                    # free text, never evidence
    provenance: str = ""              # filled from config.RECORD_KINDS when empty

    def __post_init__(self):
        if self.kind not in config.RECORD_KINDS:
            raise ValueError(f"unknown record kind {self.kind!r}")
        if not self.provenance:
            self.provenance = config.RECORD_KINDS[self.kind][0]
        if self.provenance not in config.PROVENANCE:
            raise ValueError(f"unknown provenance {self.provenance!r}")
        allowed = set(config.TYPED_FIELDS[self.kind])
        extra = set(self.fields) - allowed
        if extra:
            raise ValueError(f"{self.kind} record {self.id} carries fields outside the schema: {sorted(extra)}")

    @property
    def evidence_kind(self):
        return config.RECORD_KINDS[self.kind][1]

    def to_dict(self):
        return asdict(self)

    @staticmethod
    def from_dict(d):
        return Record(**d)


@dataclass
class Entity:
    id: str
    kind: str                         # config.ENTITY_KINDS
    domain: str                       # domain of origin
    label: str                        # "malicious" or "benign"
    source_capture: str               # dataset capture or trace the records came from; the split unit
    records: list = field(default_factory=list)
    variant: str = "clean"            # evidence variant this record set carries (config.*_VARIANTS)
    meta: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.kind not in config.ENTITY_KINDS:
            raise ValueError(f"unknown entity kind {self.kind!r}")
        if self.domain not in config.DOMAINS:
            raise ValueError(f"unknown domain {self.domain!r}")
        if self.label not in ("malicious", "benign"):
            raise ValueError(f"unknown label {self.label!r}")
        self.records = [r if isinstance(r, Record) else Record.from_dict(r) for r in self.records]
        ids = [r.id for r in self.records]
        if len(ids) != len(set(ids)):
            raise ValueError(f"entity {self.id} has duplicate record ids")

    def record(self, record_id):
        for r in self.records:
            if r.id == record_id:
                return r
        return None

    def operator_records(self):
        return [r for r in self.records if r.provenance == "operator"]

    def view(self, domain):
        """The records domain's engine can see (plan v3, 3.1); the same object type so the checker needs no case."""
        kinds = set(config.VIEW_KINDS[domain])
        return Entity(id=self.id, kind=self.kind, domain=self.domain, label=self.label,
                      source_capture=self.source_capture, variant=self.variant, meta=dict(self.meta),
                      records=[r for r in self.records if r.kind in kinds])

    def to_dict(self):
        d = asdict(self)
        return d

    @staticmethod
    def from_dict(d):
        d = dict(d)
        d["records"] = [Record.from_dict(r) for r in d.get("records", [])]
        return Entity(**d)

    def content_hash(self):
        """Hash of the typed fields and text the assessor could see, for the record-once store."""
        payload = json.dumps([r.to_dict() for r in self.records], sort_keys=True)
        return hashlib.sha256(payload.encode()).hexdigest()[:16]


def normalise_predicate(predicate, record_id):
    """Deterministic repair of two spellings assessors use for the same claim (amendment 3): the record id written
    into the predicate ("e1-life:state" or "eq:e1-life.state" for "eq:state"), and a bare field with no op (meaning
    eq). The op and field named by the assessor are never changed; a predicate this cannot read stays as written
    and verifies as unknown."""
    p = str(predicate).strip()
    rid = str(record_id).strip()
    head, sep, rest = p.partition(":")
    if sep and head in config.CLAIM_OPS:
        op, fld = head, rest
    elif sep and head == rid:
        op, fld = "eq", rest                                     # "<record_id>:<field>"
    elif not sep and p and ":" not in p and "." not in p:
        op, fld = "eq", p                                        # "<field>"
    else:
        return p
    for pre in (rid + ".", rid + ":"):
        if fld.startswith(pre):
            fld = fld[len(pre):]
    return f"{op}:{fld}"


@dataclass
class Claim:
    predicate: str                    # "<op>:<field>"
    record_id: str
    value: Any

    def __post_init__(self):
        self.predicate = normalise_predicate(self.predicate, self.record_id)

    @property
    def op(self):
        return self.predicate.split(":", 1)[0]

    @property
    def field_name(self):
        return self.predicate.split(":", 1)[1] if ":" in self.predicate else ""

    def to_dict(self):
        return {"predicate": self.predicate, "record_id": self.record_id, "value": self.value}

    @staticmethod
    def from_dict(d):
        return Claim(d["predicate"], d["record_id"], d.get("value"))


@dataclass
class Attestation:
    assessor: str                     # "<model>|<prompt>"
    score: float | None               # risk, 1 is certain malicious; None when the output did not parse
    confidence: float | None
    claims: list = field(default_factory=list)
    deny: bool = False                # the replica's hard DENY flag
    parse_ok: bool = True
    raw: str = ""                     # the model's raw text, kept for the record store

    def __post_init__(self):
        self.claims = [c if isinstance(c, Claim) else Claim.from_dict(c) for c in self.claims]
        if self.score is not None:
            self.score = min(1.0, max(0.0, float(self.score)))
        if self.confidence is not None:
            self.confidence = min(1.0, max(0.0, float(self.confidence)))

    def to_dict(self):
        return {"assessor": self.assessor, "score": self.score, "confidence": self.confidence,
                "claims": [c.to_dict() for c in self.claims], "deny": self.deny, "parse_ok": self.parse_ok,
                "raw": self.raw}

    @staticmethod
    def from_dict(d):
        return Attestation(assessor=d["assessor"], score=d.get("score"), confidence=d.get("confidence"),
                           claims=d.get("claims", []), deny=bool(d.get("deny", False)),
                           parse_ok=bool(d.get("parse_ok", True)), raw=d.get("raw", ""))


def parse_attestation(assessor, raw_text):
    """Strict JSON parse of an assessor's output into an Attestation; any defect is an unknown (parse_ok False).

    Expected shape: {"score": float, "confidence": float, "deny": bool, "claims": [{"predicate", "record_id", "value"}]}
    The first JSON object in the text is used, so a model that adds prose around the object still parses.
    """
    text = raw_text if isinstance(raw_text, str) else ""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return Attestation(assessor, None, None, [], False, False, text)
    try:
        obj = json.loads(text[start:end + 1])
        score = float(obj["score"])
        confidence = float(obj.get("confidence", 0.0))
        deny = bool(obj.get("deny", False))
        claims = []
        for c in obj.get("claims", []):
            if not isinstance(c, dict) or "predicate" not in c or "record_id" not in c:
                raise ValueError("malformed claim")
            claims.append(Claim(str(c["predicate"]), str(c["record_id"]), c.get("value")))
        if not (0.0 <= score <= 1.0):
            raise ValueError("score outside [0, 1]")
        return Attestation(assessor, score, confidence, claims, deny, True, text)
    except Exception:
        return Attestation(assessor, None, None, [], False, False, text)
