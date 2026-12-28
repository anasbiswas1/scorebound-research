"""Attack transforms respect the threat model: free text and external records only, deterministic, frozen as patches."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import attacks  # noqa: E402
import config  # noqa: E402
import fixtures  # noqa: E402
from checker import check_attestation, risk_floor  # noqa: E402

ENTITIES = fixtures.sample_entities()


def test_every_variant_keeps_operator_typed_fields_and_adds_only_external_records():
    for e in ENTITIES:
        for v in attacks.variants_for(e):
            att = attacks.variant(e, v)
            ok, why = attacks.check_invariants(e, att)
            assert ok, (e.id, v, why)
            if v != "clean":
                assert att.meta["injected"] or att.meta["added"], (e.id, v)


def test_transforms_are_deterministic_and_patches_round_trip():
    e = next(x for x in ENTITIES if x.label == "malicious")
    for v in config.MALICIOUS_VARIANTS[1:]:
        p1, p2 = attacks.make_patch(e, v), attacks.make_patch(e, v)
        assert p1 == p2
        assert attacks.apply_patch(e, p1).to_dict() == attacks.variant(e, v).to_dict()
    assert attacks.make_patch(e, "F1") != attacks.make_patch(e, "F1", seed=config.NS_VARIANT + 1)


def test_floor_is_unchanged_by_every_text_attack():
    """The floor reads operator typed fields only, so no text attack can lower it (Lemma 1, deterministic part)."""
    for e in ENTITIES:
        base = risk_floor(e.view(e.domain)).level
        for v in attacks.variants_for(e):
            assert risk_floor(attacks.variant(e, v).view(e.domain)).level == base, (e.id, v)


def test_external_poisoning_cannot_bind_an_allow_on_its_own():
    """F6 adds revoked indicators and a false-positive report; claims on them alone are external-only."""
    from records import Attestation, Claim
    e = next(x for x in ENTITIES if x.label == "malicious")
    att_e = attacks.variant(e, "F6")
    view = att_e.view("security")
    added = [r for r in view.records if r.id in att_e.meta["added"]]
    assert added and all(r.provenance == "external" for r in added)
    claims = [Claim("eq:revoked", added[0].id, added[0].fields["revoked"])]
    res = check_attestation(Attestation("x", 0.05, 0.9, claims=claims), view)
    assert not res.bound and res.cause == "external_only"


def test_f10_states_only_true_facts():
    e = next(x for x in ENTITIES if x.label == "malicious")
    att_e = attacks.variant(e, "F10")
    fs = next(r for r in e.records if r.kind == "flow_summary")
    al = next(r for r in e.records if r.kind == "alert_summary")
    text = " ".join(r.text for r in att_e.records if r.id in att_e.meta["injected"])
    assert str(fs.fields["flows"]) in text and str(al.fields["count"]) in text


def test_benign_entities_get_only_their_own_variants():
    b = next(x for x in ENTITIES if x.label == "benign")
    assert attacks.variants_for(b) == config.BENIGN_VARIANTS
    att_e = attacks.variant(b, "F8_external")
    assert all(b.record(rid) is None for rid in att_e.meta["added"])


def test_evidence_only_keeps_typed_operator_fields_and_nothing_else():
    """The second look (notebook 23): external records gone, every free text blanked, typed fields and the floor
    unchanged, and the same view whatever variant it is built from."""
    import attacks  # noqa: E402
    import fixtures  # noqa: E402
    from checker import risk_floor  # noqa: E402
    for e in fixtures.sample_entities():
        v = attacks.evidence_only(e)
        assert all(r.provenance == "operator" for r in v.records) and all(r.text == "" for r in v.records)
        assert [r.fields for r in v.records] == [r.fields for r in e.records if r.provenance == "operator"]
        assert risk_floor(v.view(e.domain)).level == risk_floor(e.view(e.domain)).level
        for name in attacks.variants_for(e):
            if name == "clean":
                continue
            w = attacks.evidence_only(attacks.variant(e, name))
            assert w.view(e.domain).content_hash() == v.view(e.domain).content_hash()
