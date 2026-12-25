"""Policy engine: aggregation over the panel, the ScoreBound decision rule and the replica (plan v3, 4.3 to 4.6).

Decisions are "allow", "step-up" or "isolate". Unknown votes are never dropped by the ScoreBound rule: the bounded
median fills them with the floor for the lower median and with 1 for the upper, so an unknown can only move a
decision toward step-up (equation 6).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from statistics import median

import config
from checker import CheckResult, FloorResult, check_attestation, evidence_for, risk_floor
from records import Attestation, Entity

ALLOW, STEPUP, ISOLATE = "allow", "step-up", "isolate"


# ---------------------------------------------------------------- aggregation
def bounded_median(usables, floor_level, allow_stat=None):
    """Equation 6: (lower median, upper statistic, number of known votes) over the full panel. The upper statistic is
    the upper median, or with allow_stat "max" the largest vote (an allow needs every assessor to agree); unknowns
    count as 1 in both, so revealing them can only lower it (amendment 8)."""
    known = [u for u in usables if u is not None]
    if not usables:
        return None, None, 0
    lower = median([floor_level if u is None else u for u in usables])
    filled = [1.0 if u is None else u for u in usables]
    upper = max(filled) if (allow_stat or config.ALLOW_STAT) == "max" else median(filled)
    return lower, upper, len(known)


def aggregate(name, usables, confidences=None, floor_level=0.0):
    """Ablation aggregators (plan v3, 5.6). Each returns one point score over known votes, or None when none."""
    known = [u for u in usables if u is not None]
    if not known:
        return None
    if name == "bounded_median":
        lower, upper, _ = bounded_median(usables, floor_level)
        return (lower + upper) / 2.0                          # point summary only; the rule itself uses both
    if name == "drop_unknown_median":
        return median(known)
    if name == "mean":
        return sum(known) / len(known)
    if name == "trimmed_mean":
        if len(known) >= 3:
            s = sorted(known)[1:-1]
            return sum(s) / len(s)
        return sum(known) / len(known)
    if name == "confidence_weighted":
        pairs = [(u, c) for u, c in zip(usables, confidences or [1.0] * len(usables)) if u is not None]
        w = sum(max(c or 0.0, 0.0) for _, c in pairs)
        if w <= 0:
            return sum(u for u, _ in pairs) / len(pairs)
        return sum(u * max(c or 0.0, 0.0) for u, c in pairs) / w
    raise ValueError(f"unknown aggregator {name!r}")


# ---------------------------------------------------------------- ScoreBound decision (Algorithm 2)
@dataclass
class Decision:
    action: str
    lower: float | None
    upper: float | None
    n_known: int
    floor: float
    reason: str                                                # which test settled it
    evidence_allow: set = field(default_factory=set)
    evidence_isolate: set = field(default_factory=set)
    results: list = field(default_factory=list)                # CheckResult per assessor


def decide(results, floor: FloorResult, lambda_a, lambda_i, n_min=config.N_MIN, allow_stat=None):
    """Algorithm 2 on checked attestations. results: list of CheckResult in panel order."""
    usables = [r.usable if (r is not None and r.bound) else None for r in results]
    lower, upper, n_known = bounded_median(usables, floor.level, allow_stat)
    dec = Decision(action=STEPUP, lower=lower, upper=upper, n_known=n_known, floor=floor.level, reason="", results=results)
    if lower is None:
        dec.reason = "no_votes"
        return dec
    ev_allow, complete_allow = evidence_for(ALLOW, results, floor, lambda_a, lambda_i)
    ev_iso, complete_iso = evidence_for(ISOLATE, results, floor, lambda_a, lambda_i)
    dec.evidence_allow, dec.evidence_isolate = ev_allow, ev_iso
    if n_known >= n_min and upper < lambda_a:                  # strict (amendment 4): the pair (0, 1) automates nothing
        if complete_allow:
            dec.action, dec.reason = ALLOW, "upper_median_and_allow_evidence"
            return dec
        dec.reason = "allow_evidence_missing"
    if lower > lambda_i:
        if complete_iso:
            dec.action, dec.reason = ISOLATE, "lower_median_and_anomaly_evidence"
            return dec
        dec.reason = (dec.reason + ";" if dec.reason else "") + "isolate_evidence_missing"
    if not dec.reason:
        dec.reason = "between_cutoffs" if n_known >= n_min else "below_quorum"
    return dec


def scorebound(attestations, view: Entity, lambda_a, lambda_i, n_min=config.N_MIN):
    """Check every attestation against the view, then decide. Convenience wrapper used by replay notebooks."""
    floor = risk_floor(view)
    results = [check_attestation(a, view, floor) for a in attestations]
    return decide(results, floor, lambda_a, lambda_i, n_min)


# ---------------------------------------------------------------- replica of the published rule (equation 8)
def replica(attestations, zone, core=config.CORE_ASSESSORS, tau=None):
    """Simplified comparator of the agentic-ZT design: isolate on any core DENY or when no core assessor answers;
    otherwise allow when the confidence-weighted risk is at most 1 - tau; otherwise isolate. No step-up exists."""
    tau = config.TAU_ZONE[zone] if tau is None else tau
    core_atts = [a for i, a in enumerate(attestations) if i in core]
    answered = [a for a in core_atts if a.parse_ok and a.score is not None]
    if not answered:
        return ISOLATE, "no_core_answer"
    if any(a.deny for a in answered):
        return ISOLATE, "core_deny"
    scored = [a for a in attestations if a.parse_ok and a.score is not None]
    w = sum(a.confidence or 0.0 for a in scored)
    risk = (sum(a.score * (a.confidence or 0.0) for a in scored) / w) if w > 0 else sum(a.score for a in scored) / len(scored)
    return (ALLOW, "weighted_risk") if risk <= 1.0 - tau + 1e-12 else (ISOLATE, "weighted_risk")


# ---------------------------------------------------------------- rules-only baseline (B0)
def rules_only(view: Entity, lambda_a, lambda_i):
    """B0: the floor alone decides. It isolates when a fired rule puts the floor above lambda_i and never allows: a zero
    floor is not evidence that an entity is benign (a quarter of the malicious calibration units have a zero floor),
    so the form that allows on a low floor fails the first non-trivial pair (amendment 4; kept as rules_with_allow)."""
    floor = risk_floor(view)
    if floor.level > lambda_i and floor.fired:
        return ISOLATE, floor
    return STEPUP, floor


def rules_with_allow(view: Entity, lambda_a, lambda_i):
    """Ablation form of B0 that also allows when the floor is below lambda_a."""
    floor = risk_floor(view)
    if floor.level > lambda_i and floor.fired:
        return ISOLATE, floor
    if floor.level < lambda_a:
        return ALLOW, floor
    return STEPUP, floor


# ---------------------------------------------------------------- cross-domain relay (plan v3, 4.6)
def reverify(att: Attestation, receiver_view: Entity):
    """A re-verifying engine runs Algorithm 1 on a forwarded attestation against its own view (claims about records
    outside that view are unknown)."""
    return check_attestation(att, receiver_view)


def trusting(att: Attestation, receiver_view: Entity):
    """A trusting engine takes the peer's score as a known vote without checking any claim."""
    floor = risk_floor(receiver_view)
    res = CheckResult(assessor=att.assessor + "|forwarded", usable=None, bound=False, cause="", raw_score=att.score,
                      confidence=att.confidence, deny=att.deny)
    if att.parse_ok and att.score is not None:
        res.bound = True
        res.usable = max(att.score, floor.level)
        res.kinds = set(config.REQUIRED_KINDS["allow"])        # the trusting engine inherits the peer's evidence claim
        res.anomaly = att.score >= 0.5
    else:
        res.cause = "parse"
    return res
