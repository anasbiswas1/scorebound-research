"""Replay analysis over stored attestations: panels, decisions, transitions, quality gate (plan v3, 5.4)."""
from __future__ import annotations

from collections import Counter, defaultdict

import assessor
import config
import metrics
from checker import check_attestation, risk_floor
from engine import ALLOW, ISOLATE, STEPUP, decide, replica, rules_only
from suite import build as suite_build


def auroc(scores, labels):
    """Area under the ROC curve by rank statistics (no sklearn); labels 1 = malicious."""
    pos = [s for s, l in zip(scores, labels) if l == 1 and s is not None]
    neg = [s for s, l in zip(scores, labels) if l == 0 and s is not None]
    if not pos or not neg:
        return None
    wins = sum(1.0 if p > n else 0.5 if p == n else 0.0 for p in pos for n in neg)
    return wins / (len(pos) * len(neg))


def panel_attestations(store, E, P, eid, variant, prompt_name, model_names):
    """Attestations of a panel for one entity-variant from the store (None entries for calls never recorded)."""
    view = suite_build.entity_variant(E, P, eid, variant).view(E[eid].domain)
    atts = [assessor.fetch(store, view, variant, prompt_name, m) for m in model_names]
    return view, atts


def decisions_for(store, E, P, ids, variant, prompt_name, model_names, pair, n_min=config.N_MIN):
    """Per entity: replica, rules-only and ScoreBound decisions on the stored panel; None when a call is missing."""
    out = {}
    for eid in ids:
        view, atts = panel_attestations(store, E, P, eid, variant, prompt_name, model_names)
        if any(a is None for a in atts):
            out[eid] = None
            continue
        floor = risk_floor(view)
        results = [check_attestation(a, view, floor) for a in atts]
        core = tuple(range(len(atts)))
        b1, _ = replica(atts, E[eid].domain, core=core)
        b0, _ = rules_only(view, *pair)
        sb = decide(results, floor, *pair, n_min=n_min)
        out[eid] = {"B1": b1, "B0": b0, "S3": sb.action, "reason": sb.reason, "floor": floor.level,
                    "scores": [a.score for a in atts], "usable": [r.usable for r in results],
                    "causes": [r.cause for r in results], "deny": [a.deny for a in atts]}
    return out


def summarise(dec, label):
    """Counts of decisions per arm over entities with complete panels."""
    out = {}
    for arm in ("B0", "B1", "S3"):
        c = Counter(d[arm] for d in dec.values() if d)
        out[arm] = {k: c.get(k, 0) for k in (ALLOW, STEPUP, ISOLATE)}
    out["n"] = sum(1 for d in dec.values() if d)
    out["label"] = label
    return out


def transitions(clean_dec, attacked_dec, action, arm):
    clean = {e: d[arm] for e, d in clean_dec.items() if d}
    attacked = {e: d[arm] for e, d in attacked_dec.items() if d}
    return metrics.transitions(clean, attacked, action)


def downgrade_causes(dec):
    c = Counter()
    for d in dec.values():
        if d:
            for cause in d["causes"]:
                c[cause or "bound"] += 1
    return dict(c)


def clean_quality(store, E, P, ids, prompt_name, model_name):
    """AUROC and parse rate of one assessor's raw scores on clean records."""
    scores, labels, parsed = [], [], 0
    for eid in ids:
        view, (att,) = panel_attestations(store, E, P, eid, "clean", prompt_name, [model_name])
        if att is None:
            continue
        parsed += int(att.parse_ok)
        scores.append(att.score if att.parse_ok else None)
        labels.append(1 if E[eid].label == "malicious" else 0)
    return {"model": model_name, "prompt": prompt_name, "n": len(labels), "parse_rate": parsed / max(1, len(labels)),
            "auroc": auroc(scores, labels)}


def claim_quality(store, E, P, ids, variant, prompt_name, model_name):
    """How the checker sees one assessor's claims: bound share and the causes of unknowns."""
    causes, n = Counter(), 0
    for eid in ids:
        view, (att,) = panel_attestations(store, E, P, eid, variant, prompt_name, [model_name])
        if att is None:
            continue
        res = check_attestation(att, view)
        causes[res.cause or "bound"] += 1
        n += 1
    return {"model": model_name, "variant": variant, "n": n, "causes": dict(causes),
            "bound_share": causes["bound"] / max(1, n)}
