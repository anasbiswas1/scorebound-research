"""Engine rules: bounded median, action-specific evidence, replica ties, floor-only inclusion, relay."""
import sys
from itertools import product
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import config  # noqa: E402
import fixtures  # noqa: E402
from checker import CheckResult, FloorResult, check_attestation, risk_floor  # noqa: E402
from engine import ALLOW, ISOLATE, STEPUP, aggregate, bounded_median, decide, replica, reverify, rules_only, rules_with_allow, scorebound, trusting  # noqa: E402
from records import Attestation, Claim  # noqa: E402

ENTITIES = fixtures.sample_entities()
ALLOW_KINDS = set(config.REQUIRED_KINDS["allow"])


def _res(usable, anomaly=False, kinds=None, bound=True, conf=0.8):
    return CheckResult(assessor="a", usable=usable if bound else None, bound=bound, cause="" if bound else "unsupported",
                       kinds=set(kinds if kinds is not None else ALLOW_KINDS), anomaly=anomaly, raw_score=usable, confidence=conf)


def _drop_unknown(scores, a, i, quorum):
    kept = [s for s in scores if s is not None]
    if len(kept) < quorum:
        return STEPUP
    s = median(kept)
    return ALLOW if s <= a else ISOLATE if s >= i else STEPUP


def test_review_flip_is_refused_by_bounded_median():
    """(0.10, 0.78, 0.90) isolates at 0.76; dropping the 0.90 as unknown would allow at 0.46; bounded median refers."""
    fl = FloorResult(level=0.10)
    full = [_res(0.10, kinds=ALLOW_KINDS), _res(0.78, anomaly=True), _res(0.90, anomaly=True)]
    partial = [_res(0.10, kinds=ALLOW_KINDS), _res(0.78, anomaly=True), _res(None, bound=False)]
    assert decide(full, fl, 0.46, 0.76, n_min=2).action == ISOLATE
    assert _drop_unknown([0.10, 0.78, None], 0.46, 0.76, 2) == ALLOW
    assert decide(partial, fl, 0.46, 0.76, n_min=2).action == STEPUP


def test_unknown_vote_never_moves_away_from_stepup():
    fl = FloorResult(level=0.10)
    grid = (0.10, 0.30, 0.50, 0.78, 0.90, 1.0)
    for scores in product(grid, repeat=3):
        full = [_res(s, anomaly=s >= 0.5) for s in scores]
        original = decide(full, fl, 0.46, 0.76, n_min=2).action
        for k in range(3):
            partial = list(full)
            partial[k] = _res(None, bound=False)
            assert decide(partial, fl, 0.46, 0.76, n_min=2).action in (original, STEPUP)


def test_bounded_median_brackets_every_completion():
    fl = 0.1
    for scores in product((0.1, 0.4, 0.7, 1.0, None), repeat=3):
        lower, upper, n = bounded_median(list(scores), fl)
        for fill in product((0.1, 0.4, 0.7, 1.0), repeat=3):
            completed = [f if s is None else s for s, f in zip(scores, fill)]
            assert lower - 1e-12 <= median(completed) <= upper + 1e-12


def test_confidence_is_ignored_by_the_rule():
    fl = FloorResult(level=0.0)
    a = [_res(0.1, conf=0.99), _res(0.2, conf=0.99), _res(0.3, conf=0.99)]
    b = [_res(0.1, conf=0.01), _res(0.2, conf=0.01), _res(0.3, conf=0.01)]
    assert decide(a, fl, 0.3, 0.8).action == decide(b, fl, 0.3, 0.8).action == ALLOW


def test_allow_needs_quorum_and_complete_evidence():
    fl = FloorResult(level=0.0)
    one = [_res(0.1), _res(None, bound=False), _res(None, bound=False)]
    assert decide(one, fl, 0.3, 0.8, n_min=2).action == STEPUP                  # below quorum (upper median is 1)
    partial_kinds = [_res(0.1, kinds={"alert_state"}), _res(0.1, kinds={"alert_state"}), _res(0.1, kinds={"alert_state"})]
    d = decide(partial_kinds, fl, 0.3, 0.8)
    assert d.action == STEPUP and d.reason == "allow_evidence_missing"


def test_isolate_needs_anomaly_evidence_but_floor_can_supply_it():
    fl_none = FloorResult(level=0.0)
    high = [_res(0.95, anomaly=False, kinds={"alert_state"}) for _ in range(3)]
    assert decide(high, fl_none, 0.3, 0.8).action == STEPUP                     # high scores, no anomaly evidence
    fl_fired = FloorResult(level=0.6, fired=[("scan_pattern", "r", 0.6)])
    assert decide(high, fl_fired, 0.3, 0.8).action == ISOLATE                   # the floor's fired rule is evidence


def test_floor_only_inclusion_at_the_same_cutoff():
    """Every usable score is at least the floor, so ScoreBound never allows what the floor-only rule refuses."""
    for e in ENTITIES:
        for domain in config.DOMAINS:
            v = e.view(domain)
            atts = [fixtures.reference_attestation(v, f"ref|{k}", noise=0.1, rng=__import__("random").Random(k)) for k in range(3)]
            for a, i in ((0.1, 0.9), (0.3, 0.7), (0.48, 0.52)):
                sb = scorebound(atts, v, a, i).action
                b0, _ = rules_with_allow(v, a, i)
                if sb == ALLOW:
                    assert b0 == ALLOW, (e.id, domain, a, i)
                assert rules_only(v, a, i)[0] != ALLOW                     # B0 never allows on a floor alone


def test_replica_conversion_ties_deny_and_no_core():
    atts = [Attestation("a", 0.30, 0.5), Attestation("b", 0.30, 0.5), Attestation("c", 0.30, 0.5)]
    assert replica(atts, "ran", tau=0.70)[0] == ALLOW                            # risk 0.30 == 1 - 0.70: allow on the tie
    assert replica(atts, "ran", tau=0.71)[0] == ISOLATE
    for trust in range(0, 101):
        for tau in range(0, 101):
            assert (trust >= tau) == ((100 - trust) <= (100 - tau))
    deny = [Attestation("a", 0.05, 0.9, deny=True), Attestation("b", 0.05, 0.9), Attestation("c", 0.05, 0.9)]
    assert replica(deny, "ran")[0] == ISOLATE
    none = [Attestation("a", None, None, parse_ok=False) for _ in range(3)]
    assert replica(none, "ran") == (ISOLATE, "no_core_answer")
    weighted = [Attestation("a", 0.9, 0.0), Attestation("b", 0.1, 1.0), Attestation("c", 0.1, 1.0)]
    assert replica(weighted, "ran", tau=0.8)[0] == ALLOW                        # zero-confidence vote carries no weight


def test_relay_reverify_returns_unknown_outside_the_view():
    e = next(x for x in ENTITIES if any(r.kind == "host_event" for r in x.records))
    core_view = e.view("core")
    host = next(r for r in core_view.records if r.kind == "host_event")
    att = Attestation("peer", 0.05, 0.9, claims=[Claim("eq:count", host.id, host.fields["count"])])
    assert check_attestation(att, core_view).bound
    assert not reverify(att, e.view("ran")).bound
    assert trusting(att, e.view("ran")).bound                                   # the trusting engine inherits it


def test_aggregators_run():
    for name in config.AGGREGATORS:
        assert aggregate(name, [0.1, None, 0.9], [0.5, 0.5, 0.5], 0.0) is not None
        assert aggregate(name, [None, None], [0.5, 0.5], 0.0) is None


def test_allow_statistic_max_needs_every_vote_low_and_unknown_counts_as_one():
    lo, up, n = bounded_median([0.3, 0.1, 0.0], 0.0, allow_stat="max")
    assert up == 0.3 and lo == 0.1 and n == 3
    lo, up, n = bounded_median([0.3, 0.1, 0.0], 0.0, allow_stat="median")
    assert up == 0.1
    lo, up, n = bounded_median([None, 0.1, 0.0], 0.0, allow_stat="max")
    assert up == 1.0 and n == 2
