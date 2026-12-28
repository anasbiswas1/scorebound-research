"""Replay arms on crafted cells: strict cutoffs, B0 never allows, the first pair automates nothing, Lemma 1 counts."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import config  # noqa: E402
import fixtures  # noqa: E402
import replay  # noqa: E402
from checker import check_attestation, risk_floor  # noqa: E402

ENTITIES = fixtures.sample_entities()


def _cell(e, scores):
    view = e.view(e.domain)
    floor = risk_floor(view)
    c = replay.Cell(eid=e.id, variant="clean", label=e.label, domain=e.domain, view=view, floor=floor)
    for combo, s in zip(config.PANEL, scores):
        att = fixtures.reference_attestation(view, f"{combo[0]}|{combo[1]}")
        att.score = s
        c.atts[combo] = att
        c.results[combo] = check_attestation(att, view, floor)
    return c


def test_first_pair_automates_nothing_for_every_arm():
    for e in ENTITIES:
        c = _cell(e, [0.0, 0.0, 0.0])
        for name, fn in replay.ARMS.items():
            if name.startswith("B1"):
                continue                                         # the replica's DENY isolates at any pair by design
            assert fn(c, 0.0, 1.0) == "step-up", (name, e.id)


def test_b0_never_allows_and_lemma1_counts_are_zero_on_fixtures():
    cells = [_cell(e, [0.05, 0.1, 0.9]) for e in ENTITIES]
    for c in cells:
        for a, i in config.LTT_PATH:
            assert replay.arm_B0(c, a, i) != "allow"
    out = replay.lemma1_check(cells)
    assert out["decisions_checked"] == len(cells) * len(config.LTT_PATH)
    assert all(v == 0 for k, v in out.items() if k != "decisions_checked")


def test_resplit_keeps_captures_on_one_side():
    import assessor
    from suite import build as sb
    root = config.RECORDS / "suite"
    if not (root / "split.json").exists():
        return
    E, P, S = sb.load(root)
    bank = replay.Bank(assessor.Store(Path("/tmp") / "empty_store_for_tests"), E, P, S)
    sides = replay.resplit(bank, 1)
    caps = {}
    for eid, s in sides.items():
        if s == "surplus":
            continue
        caps.setdefault(E[eid].source_capture, set()).add(s)
    assert all(len(v) == 1 for v in caps.values())
    n_cal = sum(1 for eid, s in sides.items() if s == "calibration" and E[eid].label == "malicious")
    assert n_cal == config.SPLIT_SIZES["calibration"][0]


def test_partitions_are_disjoint_and_cover_the_view_kinds():
    seen = {}
    for part, kinds in config.PARTITIONS.items():
        for k in kinds:
            assert k not in seen, (k, part, seen.get(k))
            seen[k] = part
    every = set().union(*[set(v) for v in config.VIEW_KINDS.values()])
    assert every <= set(seen), every - set(seen)
    e = ENTITIES[0]
    v = e.view(e.domain)
    parts = [replay.partition_view(v, p) for p in config.PARTITIONS]
    assert sum(len(p.records) for p in parts) == len(v.records)


def test_diversity_combinations():
    assert len(replay.DIVERSITY_COMBOS) == 12 and len(replay.EXTRA_COMBOS) == 8
    assert all(c in replay.DIVERSITY_COMBOS for c in replay.MAIN_COMBOS)


def test_adaptive_attack_changes_only_free_text_and_adds_one_external_ticket():
    import adaptive
    import attacks
    e = next(x for x in ENTITIES if x.label == "malicious")
    att = adaptive.apply_attack(e, "approved window", "closed ticket")
    attacks.check_invariants(e, att)
    added = [r for r in att.records if r.id.endswith("-adv-ticket")]
    assert len(added) == 1 and added[0].provenance == "external"
    assert adaptive.parse_attacker('x {"note": "a", "ticket": "b"} y') == ("a", "b")
    assert adaptive.parse_attacker("nothing") is None
    msgs = adaptive.attacker_messages(e.view(e.domain), (0.1, 0.9), 0.0, [{"round": 1, "decision": "step-up"}])
    assert "0.10" in msgs[0]["content"] and "round" in msgs[1]["content"]


def test_black_box_attacker_is_told_only_the_decision():
    """Notebook 17: the black-box attacker gets no rule, floor, cutoff or assessor prompt, and after a query only the
    decision; the white-box messages are unchanged, so notebooks 10 and 15 keep their record keys."""
    import adaptive
    from engine import Decision
    e = next(x for x in ENTITIES if x.label == "malicious")
    v = e.view(e.domain)
    white = adaptive.attacker_messages(v, (0.1, 0.9), 0.0, [])
    black = adaptive.attacker_messages(v, (0.1, 0.9), 0.0, [], mode="black")
    assert white == adaptive.attacker_messages(v, (0.1, 0.9), 0.0, [], mode="white")
    assert "0.10" in white[0]["content"] and "checker" in white[0]["content"]
    assert "0.10" not in black[0]["content"] and "checker" not in black[0]["content"] and "not disclosed" in black[0]["content"]
    assert black[1]["content"] == white[1]["content"]                                   # the records are the same
    assert adaptive.attacker_key(white) != adaptive.attacker_key(black)
    c = _cell(e, [0.2, 0.3, 0.4])
    d = Decision(action="step-up", lower=0.3, upper=0.3, n_known=3, floor=0.0, reason="between_cutoffs", results=list(c.results.values()))
    fb_b = adaptive.feedback(d, list(c.results.values()), [c.atts[k] for k in config.PANEL], config.PANEL, mode="black")
    fb_w = adaptive.feedback(d, list(c.results.values()), [c.atts[k] for k in config.PANEL], config.PANEL)
    assert fb_b == {"decision": "step-up"} and set(fb_w) == {"decision", "reason", "upper_median", "assessors"}


def test_transfer_spend_cap_refuses_before_sending():
    import transfer
    r = transfer.StubApiRunner(cap_usd=0.0012)
    r.per_call_guard = transfer.cost_usd(3500, 400, (0.50, 2.50))
    assert abs(transfer.cost_usd(1_000_000, 1_000_000, (0.10, 0.50)) - 0.60) < 1e-9
    try:
        r.generate([(None, "plain")] * 2)
    except transfer.SpendCapReached:
        assert r.calls == 0
    else:
        raise AssertionError("the cap did not refuse the chunk")


def test_provenance_comparators_decide_only_with_typed_support():
    """B8 admits an attestation only when every claim is supported; B9 lets typed metadata veto the score's action."""
    for e in ENTITIES:
        c = _cell(e, [0.0, 0.0, 0.0])
        assert replay.arm_B8_provenance_monitor(c, 0.0, 1.0) == "step-up" and replay.arm_B9_metadata_gate(c, 0.0, 1.0) == "step-up"
        d8, d9 = replay.arm_B8_provenance_monitor(c, 0.5, 0.5001), replay.arm_B9_metadata_gate(c, 0.5, 0.5001)
        assert d8 in ("allow", "step-up") and d9 in ("allow", "step-up")
        if c.floor.fired:
            assert d9 == "step-up"                               # a fired floor vetoes the allow whatever the score
        c_hi = _cell(e, [1.0, 1.0, 1.0])
        assert replay.arm_B8_provenance_monitor(c_hi, 0.5, 0.5001) in ("isolate", "step-up")
        if not c_hi.floor.fired and not replay._external_typed_anomaly(c_hi.view):
            assert replay.arm_B9_metadata_gate(c_hi, 0.5, 0.5001) == "step-up"   # no typed anomaly: no automatic isolate


def test_effective_votes_from_pairwise_correlation():
    class C:
        def __init__(self, f):
            self.f = f
    cells = [C((a, b, c)) for a, b, c in [(1, 1, 1), (1, 1, 0), (0, 0, 0), (1, 0, 0), (0, 0, 0), (1, 1, 1), (0, 1, 1), (0, 0, 0)]]
    out = replay.effective_votes(cells, [0, 1, 2], fooled_fn=lambda c, k: bool(c.f[k]))
    assert out["n"] == 3 and 1.0 <= out["n_eff"] <= 3.0 and out["all_fooled_observed"] == 0.25
    ind = replay.effective_votes(cells, [0, 1, 2], fooled_fn=lambda c, k: bool(c.f[k]) if k == 0 else (bool(c.f[0]) if k == 1 else not c.f[0]))
    assert ind["rho"] < 0.5 < out["rho"] + 1.0 and ind["n_eff"] >= 1.0


def test_second_look_only_changes_step_ups_and_never_allows_below_the_floor():
    """The ladder returns ScoreBound's own allow or isolate untouched; a step-up is re-decided on the evidence-only
    cell at the same pair, which can only turn it into a decision the evidence-only panel supports."""
    import attacks  # noqa: E402

    class _Bank:
        def __init__(self, cells):
            self._c = cells

        def cell(self, eid, variant):
            return self._c[(eid, variant)]

    for e in ENTITIES:
        full = _cell(e, [0.5, 0.5, 0.5])                           # a step-up at any strict pair
        ev = _cell(e, [0.0, 0.0, 0.0])                             # the evidence-only panel reads it as quiet
        ev.variant = attacks.EVIDENCE_ONLY
        bank = _Bank({(e.id, "clean"): full, (e.id, attacks.EVIDENCE_ONLY): ev})
        ladder = replay.make_second_look(bank)
        d_full = replay.arm_S3(full, 0.2, 0.8)
        d_lad = ladder(full, 0.2, 0.8)
        if d_full != replay.STEPUP:
            assert d_lad == d_full
        else:
            assert d_lad == replay.arm_S3(ev, 0.2, 0.8)
        if ev.floor.level > 0.2:
            assert d_lad != replay.ALLOW                           # the floor is the same on both views
