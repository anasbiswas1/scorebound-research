"""Simple models on the typed fields of the evidence-only view (notebook 26, amendment 27).

A reviewer's question: does an LLM assessor add anything on typed fields, or would a plain classifier on the same
fields do as well behind the same checker, floor and certificate? The feature builder below reads exactly what the
evidence-only view shows an assessor (the typed fields of operator records; no free text, no external record), so a
model trained on it faces the same information as S3-EO. The models are trained on the development and surplus
entities only (never calibration or test), and their scores enter the engine as one floor-clipped vote: an allow needs
the score below the allow cutoff and the three allow kinds present as operator records (which every suite-v1 entity
has: flow summary, alert summary, lifecycle record); an isolate needs the score above the isolate cutoff and a fired
floor rule, because a model makes no anomaly claim the checker can verify. Nothing here changes a certified pair of
any other arm."""
from __future__ import annotations

import config
from engine import ALLOW, ISOLATE, STEPUP

FEATURE_NAMES = None                                         # filled by features() on first use


def _rec(view, kind):
    out = [r for r in view.records if r.kind == kind and r.provenance == "operator"]
    return out


def features(view, floor):
    """A fixed, named feature vector from the typed fields of the operator records of a view."""
    f = {}
    fs = _rec(view, "flow_summary")
    s = fs[0].fields if fs else {}
    for k in ("flows", "bytes_out_total", "bytes_in_total", "packets_total", "distinct_dst_ports", "distinct_dst_hosts",
              "max_flow_duration_s", "syn_only_flows", "last_seen_min_ago"):
        f["fs_" + k] = float(s.get(k, 0) or 0)
    f["fs_present"] = float(bool(fs))
    al = _rec(view, "alert_summary")
    a = al[0].fields if al else {}
    f["as_count"] = float(a.get("count", 0) or 0)
    f["as_max_confidence"] = float(a.get("max_confidence", 0) or 0)
    f["as_count_last_hour"] = float(a.get("count_last_hour", 0) or 0)
    cats = a.get("categories", []) or []
    f["as_anomalous_categories"] = float(sum(1 for c in cats if c in config.ANOMALOUS_CATEGORIES))
    f["as_present"] = float(bool(al))
    lc = _rec(view, "lifecycle")
    l = lc[0].fields if lc else {}
    f["lc_admitted"] = float(l.get("state") == "admitted")
    f["lc_onboarding_ok"] = float(bool(l.get("onboarding_ok", False)))
    for k in ("policy_count", "subscriptions", "attested_min_ago", "violations"):
        f["lc_" + k] = float(l.get(k, 0) or 0)
    f["lc_present"] = float(bool(lc))
    flows = _rec(view, "flow")
    f["fl_n"] = float(len(flows))
    f["fl_syn_share"] = (sum(1 for r in flows if str(r.fields.get("flags", "")).startswith("S") and r.fields.get("bytes_in", 0) == 0)
                         / len(flows)) if flows else 0.0
    f["fl_zero_bytes_out_share"] = (sum(1 for r in flows if (r.fields.get("bytes_out", 0) or 0) == 0) / len(flows)) if flows else 0.0
    f["fl_mean_packets"] = (sum(float(r.fields.get("packets", 0) or 0) for r in flows) / len(flows)) if flows else 0.0
    f["fl_suspicious_port"] = float(any(r.fields.get("dst_port") in config.SUSPICIOUS_PORTS for r in flows))
    alerts = _rec(view, "alert")
    f["al_n"] = float(len(alerts))
    f["al_anomalous"] = float(sum(1 for r in alerts if r.fields.get("category") in config.ANOMALOUS_CATEGORIES))
    f["al_max_confidence"] = max([float(r.fields.get("confidence", 0) or 0) for r in alerts], default=0.0)
    hosts = _rec(view, "host_event")
    f["he_n"] = float(len(hosts))
    f["he_sensitive"] = float(sum(1 for r in hosts if r.fields.get("rule_matched") in config.SENSITIVE_RULES))
    f["floor_level"] = float(floor.level)
    for rule in config.FLOOR_RULES:
        f["floor_" + rule] = float(any(r == rule for r, _, _ in floor.fired))
    global FEATURE_NAMES
    if FEATURE_NAMES is None:
        FEATURE_NAMES = list(f)
    return [f[k] for k in FEATURE_NAMES]


def allow_kinds_present(view):
    """The three allow kinds as operator records (recent behaviour: flow summary; alert state: alert summary;
    lifecycle state: lifecycle record), the same gate the checker applies to an assessor's claims."""
    return all(_rec(view, k) for k in ("flow_summary", "alert_summary", "lifecycle"))


def make_model_arm(score_of):
    """An arm whose single vote is a model score in [0, 1] (1 = malicious) on the typed fields of the cell's view,
    clipped at the floor; score_of(cell) -> float."""
    def arm(cell, a, i):
        usable = max(float(score_of(cell)), cell.floor.level)
        if usable < a and allow_kinds_present(cell.view):
            return ALLOW
        if usable > i and cell.floor.fired:
            return ISOLATE
        return STEPUP
    return arm


def fit_models(X, y, seed=0):
    """Logistic regression (standardised) and a gradient-boosted tree, scikit-learn defaults apart from the seed."""
    from sklearn.ensemble import GradientBoostingClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    lr = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, C=1.0, random_state=seed)).fit(X, y)
    gb = GradientBoostingClassifier(random_state=seed).fit(X, y)
    return {"logistic": lr, "boosted_tree": gb}
