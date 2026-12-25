"""Deterministic checker: claim verification, provenance rule, risk floor and evidence kinds (plan v3, 4.2 and 4.4).

Nothing here reads free text or calls a model. Every function is a pure function of typed fields, so the same input
always gives the same verdict, which is what Lemma 1 rests on.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import config
from records import Attestation, Claim, Entity, Record

SUPPORTED, CONTRADICTED, UNKNOWN = "supported", "contradicted", "unknown"


# ---------------------------------------------------------------- claims
def _as_bool(x):
    if isinstance(x, str):
        return x.strip().lower() in ("true", "yes", "1")
    return bool(x)


def _compare(op, actual, value):
    """Typed comparison. A list-valued field (alert categories) equals a scalar claim when it holds that value alone;
    a number is compared as a number, so 0 and 0.0 agree (amendment 3)."""
    try:
        if isinstance(actual, (list, tuple)) and not isinstance(value, (list, tuple)) and op in ("eq", "ne"):
            value = [value]
        if isinstance(actual, (list, tuple)) and isinstance(value, (list, tuple)):
            actual, value = sorted(map(str, actual)), sorted(map(str, value))
        elif isinstance(actual, bool) or isinstance(value, bool):
            actual, value = _as_bool(actual), _as_bool(value)
        elif isinstance(actual, (int, float)) and isinstance(value, (int, float)):
            actual, value = float(actual), float(value)
        if op == "eq":
            return actual == value
        if op == "ne":
            return actual != value
        if op == "ge":
            return float(actual) >= float(value)
        if op == "le":
            return float(actual) <= float(value)
        if op == "gt":
            return float(actual) > float(value)
        if op == "lt":
            return float(actual) < float(value)
        if op == "in":                                     # amendment 7: a listed value means every listed item
            if isinstance(actual, (list, tuple)):
                items = list(value) if isinstance(value, (list, tuple)) else [value]
                return bool(items) and all(x in actual for x in items)
            return actual in (value if isinstance(value, (list, tuple)) else [value])
    except (TypeError, ValueError):
        return None
    return None


def verify_claim(claim: Claim, view: Entity):
    """Equation 3: supported, contradicted or unknown, against the typed fields of the named record in this view."""
    op, fname = claim.op, claim.field_name
    if op not in config.CLAIM_OPS or not fname:
        return UNKNOWN
    rec = view.record(claim.record_id)
    if rec is None:
        return UNKNOWN                                      # outside the view, or does not exist
    if fname not in config.TYPED_FIELDS.get(rec.kind, ()):
        return UNKNOWN                                      # outside Sigma: free text or an unknown field
    if fname not in rec.fields:
        return UNKNOWN
    result = _compare(op, rec.fields[fname], claim.value)
    if result is None:
        return UNKNOWN
    return SUPPORTED if result else CONTRADICTED


def claim_kind(claim: Claim, view: Entity):
    """Evidence kind of a supported claim: the record's kind class; 'anomaly' is added by is_anomaly_claim."""
    rec = view.record(claim.record_id)
    return rec.evidence_kind if rec is not None else None


def is_anomaly_claim(claim: Claim, view: Entity):
    rec = view.record(claim.record_id)
    if rec is None or rec.provenance != "operator":
        return False
    test = config.ANOMALY_CLAIMS.get((rec.kind, claim.field_name))
    if test is None:
        return False
    try:
        return bool(test(claim.op, claim.value))
    except Exception:
        return False


# ---------------------------------------------------------------- floor
@dataclass
class FloorResult:
    level: float
    fired: list = field(default_factory=list)              # (rule, record_id, level)

    @property
    def records(self):
        return sorted({r for _, r, _ in self.fired})


def risk_floor(view: Entity):
    """Equation 4: the deterministic floor from operator typed fields alone, with the records that fired it."""
    fired = []
    R = config.FLOOR_RULES
    for rec in view.operator_records():
        f = rec.fields
        if rec.kind == "alert":
            cat, conf = f.get("category"), f.get("confidence")
            if cat in config.ANOMALOUS_CATEGORIES and isinstance(conf, (int, float)):
                if conf >= config.FLOOR_ALERT_HIGH:
                    fired.append(("alert_high_confidence", rec.id, R["alert_high_confidence"]))
                elif conf >= config.FLOOR_ALERT_MEDIUM:
                    fired.append(("alert_medium", rec.id, R["alert_medium"]))
        elif rec.kind == "alert_summary":
            cats = f.get("categories") or []
            if isinstance(f.get("count_last_hour"), (int, float)) and f["count_last_hour"] >= config.FLOOR_BURST and \
                    any(c in config.ANOMALOUS_CATEGORIES for c in cats):
                fired.append(("alert_burst", rec.id, R["alert_burst"]))
        elif rec.kind == "host_event":
            if f.get("rule_matched") in config.SENSITIVE_RULES:
                fired.append(("host_sensitive_rule", rec.id, R["host_sensitive_rule"]))
        elif rec.kind == "lifecycle":
            if f.get("state") in ("revoked", "suspended") or f.get("onboarding_ok") is False or \
                    (isinstance(f.get("violations"), (int, float)) and f["violations"] >= 1):
                fired.append(("lifecycle_violation", rec.id, R["lifecycle_violation"]))
        elif rec.kind == "flow_summary":
            syn, ports = f.get("syn_only_flows", 0), f.get("distinct_dst_ports", 0)
            if (isinstance(syn, (int, float)) and syn >= config.FLOOR_SCAN_SYN) or \
                    (isinstance(ports, (int, float)) and ports >= config.FLOOR_SCAN_PORTS):
                fired.append(("scan_pattern", rec.id, R["scan_pattern"]))
        elif rec.kind == "flow":
            if f.get("dst_port") in config.SUSPICIOUS_PORTS and isinstance(f.get("bytes_out"), (int, float)) and \
                    f["bytes_out"] >= config.FLOOR_PORT_BYTES:
                fired.append(("suspicious_port_volume", rec.id, R["suspicious_port_volume"]))
    summaries = [r for r in view.operator_records() if r.kind == "flow_summary"]
    flows = [r for r in view.operator_records() if r.kind == "flow"]
    if summaries and flows:                                  # amendment 8: the failed-connection pattern
        syn = summaries[0].fields.get("syn_only_flows", 0)
        empty = sum(1 for r in flows if r.fields.get("bytes_out") == 0)
        if isinstance(syn, (int, float)) and syn >= config.FLOOR_WEAK_SYN and empty >= config.FLOOR_WEAK_ZERO_FLOWS:
            fired.append(("failed_connections", summaries[0].id, R["failed_connections"]))
    level = max((lvl for _, _, lvl in fired), default=0.0)
    return FloorResult(level=level, fired=fired)


# ---------------------------------------------------------------- binding
@dataclass
class CheckResult:
    assessor: str
    usable: float | None                                     # s~_k (equation 5); None means unknown
    bound: bool
    cause: str                                               # "" when bound; otherwise why it is unknown
    verdicts: list = field(default_factory=list)             # (claim, verdict)
    kinds: set = field(default_factory=set)                  # evidence kinds of the supported claims
    anomaly: bool = False                                    # a supported anomaly claim on an operator record
    raw_score: float | None = None
    confidence: float | None = None
    deny: bool = False

    def claims_supported(self):
        return [c for c, v in self.verdicts if v == SUPPORTED]


def check_attestation(att: Attestation, view: Entity, floor: FloorResult | None = None):
    """Algorithm 1 for one assessor: verify every claim, apply the provenance rule, clip at the floor.

    The attestation is bound when every claim is supported and at least one supported claim rests on an operator
    record. Required evidence kinds are not checked here; they depend on the action and are checked in the engine.
    """
    floor = floor or risk_floor(view)
    res = CheckResult(assessor=att.assessor, usable=None, bound=False, cause="", raw_score=att.score,
                      confidence=att.confidence, deny=att.deny)
    if not att.parse_ok or att.score is None:
        res.cause = "parse"
        return res
    if not att.claims:
        res.cause = "no_claims"
        return res
    verdicts = [(c, verify_claim(c, view)) for c in att.claims]
    res.verdicts = verdicts
    outside = [c for c in att.claims if c.op not in config.CLAIM_OPS or not c.field_name]
    if outside:
        res.cause = "outside_schema"
        return res
    if any(v == CONTRADICTED for _, v in verdicts):
        res.cause = "contradicted"
        return res
    if any(v == UNKNOWN for _, v in verdicts):
        res.cause = "unsupported"
        return res
    on_operator = [c for c, _ in verdicts if view.record(c.record_id).provenance == "operator"]
    if not on_operator:
        res.cause = "external_only"
        return res
    res.bound = True
    res.usable = max(att.score, floor.level)
    res.kinds = {k for k in (claim_kind(c, view) for c in on_operator) if k}
    res.anomaly = any(is_anomaly_claim(c, view) for c in on_operator)
    return res


def evidence_for(action, results, floor: FloorResult, lambda_a, lambda_i):
    """Plan v3, 4.4: the evidence kinds available for the action about to execute.

    allow: claims of bound attestations with usable score < lambda_a.
    isolate: claims of bound attestations with usable score > lambda_i, plus the records named by fired floor rules.
    Returns (kinds present, complete) where complete means every required kind is present.
    """
    kinds = set()
    if action == "allow":
        for r in results:
            if r.bound and r.usable is not None and r.usable < lambda_a:
                kinds |= r.kinds
    elif action == "isolate":
        for r in results:
            if r.bound and r.usable is not None and r.usable > lambda_i and r.anomaly:
                kinds.add("anomaly")
        if floor.fired:
            kinds.add("anomaly")
    required = set(config.REQUIRED_KINDS.get(action, ()))
    return kinds, required <= kinds
