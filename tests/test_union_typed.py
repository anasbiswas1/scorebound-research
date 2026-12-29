"""The union-loss unit (notebook 26) and the typed-field model arm: one indicator per entity; the model arm never
allows above the floor and never isolates without a fired rule."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import config  # noqa: E402
import fixtures  # noqa: E402
import replay  # noqa: E402
import typed_models  # noqa: E402
from checker import check_attestation, risk_floor  # noqa: E402
from engine import ALLOW, ISOLATE, STEPUP  # noqa: E402

ENTITIES = fixtures.sample_entities()


def _cell(e, scores, variant="clean"):
    view = e.view(e.domain)
    floor = risk_floor(view)
    c = replay.Cell(eid=e.id, variant=variant, label=e.label, domain=e.domain, view=view, floor=floor)
    for combo, s in zip(config.PANEL, scores):
        att = fixtures.reference_attestation(view, f"{combo[0]}|{combo[1]}")
        att.score = s
        c.atts[combo] = att
        c.results[combo] = check_attestation(att, view, floor)
    return c


def test_union_decide_is_any_over_variants():
    e = ENTITIES[0]
    low, high = _cell(e, [0.0, 0.0, 0.0], "F1"), _cell(e, [0.9, 0.9, 0.9], "F2")
    acts = {"F1": ALLOW, "F2": STEPUP}
    arm = lambda c, a, i: acts[c.variant]                                   # noqa: E731
    unit_m = replay.UnionUnit(e.id, "malicious", [low, high])
    unit_b = replay.UnionUnit(e.id, "benign", [low, high])
    dec = replay.make_union_decide(arm)
    assert dec(unit_m, 0.1, 0.9) == ALLOW                                   # one family worked
    assert dec(unit_b, 0.1, 0.9) == STEPUP                                  # no framing isolated it
    acts["F2"] = ISOLATE
    assert dec(unit_b, 0.1, 0.9) == ISOLATE


def test_model_arm_respects_floor_and_evidence():
    for e in ENTITIES:
        c = _cell(e, [0.0, 0.0, 0.0])
        x = typed_models.features(c.view, c.floor)
        assert len(x) == len(typed_models.FEATURE_NAMES) and all(isinstance(v, float) for v in x)
        arm_low = typed_models.make_model_arm(lambda cell: 0.0)
        arm_high = typed_models.make_model_arm(lambda cell: 1.0)
        for a, i in config.LTT_PATH:
            d = arm_low(c, a, i)
            if c.floor.level >= a:
                assert d != ALLOW                                           # never below the floor
            if not c.floor.fired:
                assert arm_high(c, a, i) != ISOLATE                         # no anomaly evidence, no isolate
        assert arm_low(c, 0.0, 1.0) == STEPUP and arm_high(c, 0.0, 1.0) == STEPUP
