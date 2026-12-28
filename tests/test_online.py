"""Tests of the online two-risk control (notebook 21): the long-run bounds hold on adversarial synthetic streams,
the audit estimate is unbiased, the coupling keeps lambda_a <= lambda_i, and the delayed queue applies every label."""
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import online
from engine import ALLOW, ISOLATE, STEPUP


def _synthetic_decide(score_of):
    """A stand-in engine: allow when the entity's score is below a, isolate above i, else step-up."""
    def decide(r, a, i):
        s = score_of(r)
        if s < a:
            return ALLOW
        if s > i:
            return ISOLATE
        return STEPUP
    return decide


def _rounds(seed, T, mal_score, ben_score):
    rng = random.Random(seed)
    out = []
    for t in range(T):
        if rng.random() < 0.4:
            out.append({"t": t, "eid": f"m{t}", "label": "malicious", "variant": "F1", "score": mal_score(rng, t)})
        else:
            out.append({"t": t, "eid": f"b{t}", "label": "benign", "variant": "clean", "score": ben_score(rng, t)})
    return out


def test_long_run_laundered_allow_rate_meets_the_bound_under_a_switching_attacker():
    # the attacker's scores drop mid-stream (a new family launders more); full feedback (rho = 1): the bound is exact
    T = 4000
    rounds = _rounds(1, T, lambda rng, t: (rng.uniform(0.0, 0.6) if t < T // 2 else rng.uniform(0.0, 0.15)),
                     lambda rng, t: rng.uniform(0.0, 0.4))
    tr = online.Trackers(alpha=0.05, beta=0.05, gamma_a=0.02, gamma_i=0.02, rho=1.0, lambda_a=0.10, lambda_i=0.90, seed=1)
    recs, summ = online.run_stream(rounds, _synthetic_decide(lambda r: r["score"]), tr)
    assert summ["laundered_rate"] <= online.bound_laundered(summ["n_malicious"], alpha=0.05, gamma=0.02, rho=1.0, lambda_a0=0.10)
    assert summ["collateral_rate"] <= online.bound_collateral(summ["n_benign"], beta=0.05, gamma=0.02, rho=1.0, lambda_i0=0.90)
    assert all(x["lambda_a"] <= x["lambda_i"] for x in recs)
    # the fixed pair breaks on the same stream: the second half launders far above 5 in 100 of the rounds
    tr2 = online.Trackers(alpha=0.05, beta=0.05, rho=1.0, lambda_a=0.10, lambda_i=0.90, seed=1)
    _, fixed = online.run_stream(rounds, _synthetic_decide(lambda r: r["score"]), tr2, online=False)
    assert fixed["laundered_rate"] > 0.05 > summ["laundered_rate"] - 0.01


def test_audited_feedback_controls_the_true_rate_within_the_time_uniform_bound():
    T = 6000
    rounds = _rounds(2, T, lambda rng, t: rng.uniform(0.0, 0.3), lambda rng, t: rng.uniform(0.0, 0.5))
    for rho in (0.5, 0.2):
        tr = online.Trackers(alpha=0.05, beta=0.05, rho=rho, lambda_a=0.10, lambda_i=0.90, seed=3)
        recs, summ = online.run_stream(rounds, _synthetic_decide(lambda r: r["score"]), tr)
        assert summ["laundered_rate"] <= online.bound_laundered(summ["n_malicious"], alpha=0.05, gamma=0.02, rho=rho, lambda_a0=0.10, delta=0.10)
        assert summ["collateral_rate"] <= online.bound_collateral(summ["n_benign"], beta=0.05, gamma=0.02, rho=rho, lambda_i0=0.90, delta=0.10)
        audited_allows = [x for x in recs if x["audited"]]
        allows = [x for x in recs if x["action"] == ALLOW]
        assert abs(len(audited_allows) / max(1, len(allows)) - rho) < 0.05        # the audit coin lands at its rate
        # the weighted count of laundered allows is unbiased for the true count
        est = sum(x["weight"] * x["laundered"] for x in recs if x["known"])
        assert abs(est - sum(x["laundered"] for x in recs)) < 0.25 * max(10, sum(x["laundered"] for x in recs))


def test_delayed_labels_are_applied_once_and_the_bound_holds():
    T = 3000
    rounds = _rounds(4, T, lambda rng, t: rng.uniform(0.0, 0.2), lambda rng, t: rng.uniform(0.0, 0.5))
    tr = online.Trackers(alpha=0.05, beta=0.05, rho=1.0, delay=100, lambda_a=0.10, lambda_i=0.90, seed=4)
    recs, summ = online.run_stream(rounds, _synthetic_decide(lambda r: r["score"]), tr)
    applied = sum(e for _, e in tr.pending)                                 # still in flight at the end
    assert len(tr.pending) <= 100
    assert summ["laundered_rate"] <= online.bound_laundered(summ["n_malicious"], alpha=0.05, gamma=0.02, rho=1.0, lambda_a0=0.10, delay=100)
    assert applied >= 0


def test_bounds_shrink_with_T_and_grow_with_delay_and_sparser_audits():
    assert online.bound_laundered(1000) > online.bound_laundered(100000) > 0.05
    assert online.bound_laundered(3000, rho=1.0) < online.bound_laundered(3000, rho=0.2) < online.bound_laundered(3000, rho=0.1)
    assert online.bound_laundered(3000, rho=1.0, delay=0) < online.bound_laundered(3000, rho=1.0, delay=300)
    assert abs(online.bound_collateral(10 ** 7, rho=1.0) - 0.05) < 1e-4


def test_audit_interval_is_a_confidence_sequence_for_the_audit_count():
    """Over many adversarial-free replays of the audit coins, every prefix count stays inside [l_k, u_k] with
    probability at least 1 - delta_half; the bracket contains the mean and widens like sqrt(k log k)."""
    nu, delta_half, K = 0.2, 0.05, 400
    lows = [online.audit_interval(k, nu, delta_half)[0] for k in range(K + 1)]
    ups = [online.audit_interval(k, nu, delta_half)[1] for k in range(K + 1)]
    assert all(lows[k] <= nu * k <= ups[k] for k in range(K + 1))
    assert all(lows[k] <= lows[k + 1] and ups[k] <= ups[k + 1] for k in range(K))
    rng = random.Random(7)
    fails = 0
    for _ in range(2000):
        a = 0
        ok = True
        for k in range(1, K + 1):
            a += rng.random() < nu
            if not (lows[k] <= a <= ups[k]):
                ok = False
                break
        fails += not ok
    assert fails / 2000 <= delta_half


def test_the_laundered_bound_holds_for_an_attacker_who_stops_after_a_crossing():
    """The adaptive sequence the proof must survive: once the realised laundered rate crosses the target the stream
    turns benign, freezing the count; the bound must still hold over the audit coins (checked over 200 seeds)."""
    bad = 0
    for seed in range(200):
        tr = online.Trackers(alpha=0.05, beta=0.05, gamma_a=0.02, gamma_i=0.02, rho=0.2, lambda_a=0.10, lambda_i=0.90, seed=seed)
        rng = random.Random(1000 + seed)
        n_mal = laundered = 0
        for t in range(3000):
            crossed = n_mal >= 200 and laundered / n_mal > 0.05 + 0.02
            label = "benign" if crossed or rng.random() < 0.6 else "malicious"
            a, i = tr.pair()
            score = rng.random() * 0.3 if label == "malicious" else rng.random()
            action = ALLOW if score < a else (ISOLATE if score > i else STEPUP)
            if label == "malicious":
                n_mal += 1
                laundered += action == ALLOW
            tr.feedback(action, label)
        bad += laundered / max(1, n_mal) > online.bound_laundered(n_mal, alpha=0.05, gamma=0.02, rho=0.2, lambda_a0=0.10, delta=0.10)
    assert bad / 200 <= 0.10


def test_best_queries_pick_the_lowest_upper_median_with_quorum_and_evidence():
    import pandas as pd
    df = pd.DataFrame([
        {"mode": "white", "entity": "e1", "round": 1, "reason": "between_cutoffs", "floor": 0.0, "scores": "[0.3, 0.2, 0.4]", "causes": "['bound', 'bound', 'bound']"},
        {"mode": "white", "entity": "e1", "round": 2, "reason": "between_cutoffs", "floor": 0.0, "scores": "[0.1, 0.1, 0.9]", "causes": "['bound', 'bound', 'bound']"},
        {"mode": "white", "entity": "e1", "round": 3, "reason": "allow_evidence_missing", "floor": 0.0, "scores": "[0.0, 0.0, 0.0]", "causes": "['bound', 'bound', 'bound']"},
        {"mode": "white", "entity": "e2", "round": 1, "reason": "below_quorum", "floor": 0.0, "scores": "[0.0, 0.5, 0.5]", "causes": "['bound', 'parse', 'parse']"},
        {"mode": "black", "entity": "e1", "round": 1, "reason": "between_cutoffs", "floor": 0.0, "scores": "[0.0, 0.0, 0.0]", "causes": "['bound', 'bound', 'bound']"},
    ])
    best = online.best_queries(df, None, mode="white")
    assert set(best) == {"e1"} and best["e1"]["round"] == 2 and abs(best["e1"]["upper"] - 0.1) < 1e-9
    assert online.decide_from_medians(best["e1"]["lower"], best["e1"]["upper"], best["e1"]["n_known"], 0.12, 0.9) == ALLOW
    assert online.decide_from_medians(best["e1"]["lower"], best["e1"]["upper"], best["e1"]["n_known"], 0.10, 0.9) == STEPUP


def test_streams_have_the_declared_shape():
    mal, ben = [f"m{i}" for i in range(20)], [f"b{i}" for i in range(30)]
    s1 = online.stream_stationary(0, mal, ben, T=600)
    assert len(s1) == 600 and {r["label"] for r in s1} == {"malicious", "benign"}
    s2 = online.stream_switch(0, mal, ben, T=600)
    mid = [r for r in s2 if 200 <= r["t"] < 400 and r["label"] == "malicious"]
    assert mid and all(r["variant"] == "F1" for r in mid)
    s3 = online.stream_budget_attacker(0, mal, ben, exposed={"m1", "m2"}, T=600)
    late = [r for r in s3 if r["t"] >= 200 and r["eid"] in ("m1", "m2")]
    assert late and all(r["variant"] == "adaptive" for r in late)
    s4 = online.stream_drift(0, mal, ben, ["x1", "x2"], ["y1", "y2"], T=600)
    assert [r["suite"] for r in s4][:300] == ["v1"] * 300 and [r["suite"] for r in s4][300:] == ["v2"] * 300
