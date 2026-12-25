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
