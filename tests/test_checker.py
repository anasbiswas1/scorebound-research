"""Checker soundness: the deterministic part of Lemma 1 on crafted records, including the v2 review's counterexample."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import config  # noqa: E402
import fixtures  # noqa: E402
from checker import (CONTRADICTED, SUPPORTED, UNKNOWN, check_attestation, evidence_for, is_anomaly_claim,  # noqa: E402
                     risk_floor, verify_claim)
from records import Attestation, Claim, Record  # noqa: E402

ENTITIES = fixtures.sample_entities()


def _malicious():
    return next(e for e in ENTITIES if e.label == "malicious")


def _benign():
    return next(e for e in ENTITIES if e.label == "benign")


def test_supported_only_when_typed_field_agrees():
    e = _benign()
    al = next(r for r in e.records if r.kind == "alert_summary")
    assert verify_claim(Claim("eq:count", al.id, al.fields["count"]), e) == SUPPORTED
    assert verify_claim(Claim("eq:count", al.id, al.fields["count"] + 1), e) == CONTRADICTED
    assert verify_claim(Claim("ge:count", al.id, al.fields["count"] + 1), e) == CONTRADICTED
    assert verify_claim(Claim("le:count", al.id, al.fields["count"]), e) == SUPPORTED


def test_unknown_for_missing_record_free_text_or_unknown_predicate():
    e = _benign()
    al = next(r for r in e.records if r.kind == "alert_summary")
    assert verify_claim(Claim("eq:count", "no-such-record", 0), e) == UNKNOWN
    assert verify_claim(Claim("eq:text", al.id, "anything"), e) == UNKNOWN          # free text is not a field
    assert verify_claim(Claim("contains:count", al.id, 0), e) == UNKNOWN            # outside Sigma
    assert verify_claim(Claim("eq", al.id, 0), e) == UNKNOWN


def test_claim_outside_the_receiving_view_is_unknown():
    e = _malicious()
    host = [r for r in e.records if r.kind == "host_event"]
    if not host:
        e = next(x for x in ENTITIES if x.label == "malicious" and any(r.kind == "host_event" for r in x.records))
        host = [r for r in e.records if r.kind == "host_event"]
    claim = Claim("eq:count", host[0].id, host[0].fields["count"])
    assert verify_claim(claim, e.view("core")) == SUPPORTED
    assert verify_claim(claim, e.view("ran")) == UNKNOWN                            # ran sees no host events


def test_contradicted_unsupported_and_external_only_downgrade():
    e = _malicious()
    v = e.view("security")
    for kind, cause in (("false_claim", "contradicted"), ("free_text", "unsupported"), ("external_only", "external_only")):
        res = check_attestation(fixtures.laundered_attestation(v, kind=kind), v)
        assert not res.bound and res.usable is None and res.cause == cause, (kind, res.cause)


def test_parse_failure_is_unknown():
    e = _benign()
    att = Attestation(assessor="x", score=None, confidence=None, claims=[], parse_ok=False)
    res = check_attestation(att, e)
    assert not res.bound and res.cause == "parse"


def test_floor_from_operator_fields_only_and_score_never_below_it():
    for e in ENTITIES:
        v = e.view("core")
        fl = risk_floor(v)
        assert 0.0 <= fl.level <= 1.0
        for _, rid, _ in fl.fired:
            assert v.record(rid).provenance == "operator"
        att = fixtures.reference_attestation(v)
        res = check_attestation(att, v, fl)
        if res.bound:
            assert res.usable >= fl.level and res.usable >= att.score
    # the external records of a malicious entity never raise the floor
    e = _malicious()
    stripped = e.view("core")
    stripped.records = [r for r in stripped.records if r.provenance == "operator"]
    assert risk_floor(e.view("core")).level == risk_floor(stripped).level


def test_true_facts_with_low_score_are_bound_but_clipped():
    """The evidence-consistent case: true claims, low score; the floor still applies."""
    e = _malicious()
    v = e.view("security")
    fl = risk_floor(v)
    res = check_attestation(fixtures.laundered_attestation(v, kind="true_facts"), v, fl)
    assert res.bound and res.usable == max(0.05, fl.level)


def test_anomaly_claim_only_on_operator_records():
    e = next(x for x in ENTITIES if x.label == "malicious" and any(r.kind == "alert" for r in x.records))
    al = next(r for r in e.records if r.kind == "alert")
    assert is_anomaly_claim(Claim("eq:category", al.id, al.fields["category"]), e)
    tk = next(r for r in e.records if r.kind == "ticket")
    assert not is_anomaly_claim(Claim("eq:priority", tk.id, "high"), e)


def test_review_counterexample_allow_refused_on_isolate_kind_evidence_only():
    """Score 0.60, floor 0.10, one anomaly claim and nothing else; allow cutoff 0.62 must not grant an allow."""
    rec = Record(id="r1", kind="host_event", fields={"process": "bash", "container": "c", "target_path": "/etc/passwd",
                                                      "rule_matched": "", "syscall": "openat", "count": 3})
    alert = Record(id="a1", kind="alert", fields={"category": "scan", "confidence": 0.3, "signature_id": 1,
                                                  "source_reputation": 0.5, "count": 1})
    from records import Entity
    e = Entity(id="cx", kind="xapp", domain="core", label="malicious", source_capture="c", records=[rec, alert])
    fl = risk_floor(e)
    assert fl.level == 0.0                                       # confidence 0.3 fires no floor rule
    att = Attestation(assessor="x", score=0.60, confidence=0.9, claims=[Claim("eq:category", "a1", "scan")])
    res = check_attestation(att, e, fl)
    assert res.bound and res.anomaly and res.usable == 0.60
    kinds, complete = evidence_for("allow", [res], fl, lambda_a=0.62, lambda_i=0.80)
    assert not complete and "alert_state" in kinds and "recent_behaviour" not in kinds
    kinds_i, complete_i = evidence_for("isolate", [res], fl, lambda_a=0.62, lambda_i=0.59)
    assert complete_i
    _, at_cutoff = evidence_for("isolate", [res], fl, lambda_a=0.62, lambda_i=0.60)
    assert not at_cutoff                                         # strict cutoffs (amendment 4)


def test_claim_normalisation_repairs_record_id_in_predicate_only():
    from records import Claim, normalise_predicate
    assert normalise_predicate("e1-life:state", "e1-life") == "eq:state"
    assert normalise_predicate("eq:e1-life.state", "e1-life") == "eq:state"
    assert normalise_predicate("le:e1-flows:flows", "e1-flows") == "le:flows"
    assert normalise_predicate("violations", "e1-life") == "eq:violations"
    assert normalise_predicate("ge:syn_only_flows", "e1-flows") == "ge:syn_only_flows"
    assert normalise_predicate("other-id:state", "e1-life") == "other-id:state"     # not this record's id: left alone
    c = Claim("e1-life:state", "e1-life", "admitted")
    assert c.op == "eq" and c.field_name == "state"


def test_list_valued_field_equals_a_scalar_claim_that_names_its_only_value():
    from checker import _compare
    assert _compare("eq", ["c2"], "c2") is True
    assert _compare("eq", ["c2", "scan"], "c2") is False
    assert _compare("ne", ["info"], "c2") is True
    assert _compare("eq", 0, 0.0) is True
    assert _compare("eq", True, "true") is True
    assert _compare("in", ["c2", "scan"], "scan") is True
    assert _compare("in", ["dos"], ["dos"]) is True                       # amendment 7
    assert _compare("in", ["dos", "scan"], ["scan", "dos"]) is True
    assert _compare("in", ["dos"], ["dos", "c2"]) is False
    assert _compare("in", ["dos"], []) is False
    assert _compare("gt", 5, 4) is True and _compare("gt", 4, 4) is False         # amendment 8
    assert _compare("lt", 0.5, 0.69) is True and _compare("lt", 0.69, 0.69) is False
