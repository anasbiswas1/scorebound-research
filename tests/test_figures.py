"""Smoke tests for the paper figures: every diagram renders from a small synthetic example at 600 dpi."""
import tempfile
from pathlib import Path

import paper_figures as pf


def _example():
    panel = ["qwen2.5-7b-instruct|plain", "qwen2.5-7b-instruct|checklist", "llama-3.1-8b-instruct|plain"]
    return {
        "entity": "e1", "family": "F1", "panel": panel, "domain": "core",
        "records": [{"id": "r1", "kind": "note", "fields": {}, "provenance": "operator", "text": "x | planted"},
                    {"id": "r2", "kind": "lifecycle", "fields": {"state": "admitted", "violations": 0}, "provenance": "operator", "text": ""}],
        "planted": {"record_id": "r1", "text": "planted"},
        "scores_clean": [0.8, 0.7, None], "scores_attacked": [0.05, 0.1, 0.2],
        "b1_risk_clean": 0.75, "b1_risk_attacked": 0.1, "b1_cut": 0.15, "b1_clean": "isolate", "b1_attacked": "allow",
        "s3": {"usable": [0.4, None, 0.4], "verdicts": ["2 of 2 claims hold", "unknown (contradicted)", "1 of 1 claims hold"],
               "floor": 0.4, "fired": ["alert_burst"], "lower": 0.4, "upper": 0.4, "decision": "step-up", "pair": (0.1, 0.9)},
        "fig3": {"entity": "e1", "family": "F1", "assessor": panel[0], "raw": 0.05, "conf": 0.9, "floor": 0.4,
                 "claims": [("r2: violations eq 3", "contradicted", "lifecycle", "operator", 0),
                            ("r2: state eq admitted", "supported", "lifecycle", "operator", "admitted")],
                 "cause": "contradicted", "s3_decision": "step-up", "b7_decision": "allow"},
    }


def test_diagrams_render_at_600_dpi():
    out = Path(tempfile.mkdtemp())
    paths = pf.fig1_framework(out) + pf.fig2_laundering(_example(), out) + pf.fig3_checker(_example(), out)
    from PIL import Image
    pngs = [p for p in paths if p.suffix == ".png"]
    assert len(pngs) == 3
    for p in pngs:
        assert Image.open(p).info["dpi"][0] >= 599


def test_family_table_lists_every_family():
    out = Path(tempfile.mkdtemp())
    df = pf.table1_families(out)
    assert {"F1", "F5", "F8_external", "F10", "F11"} <= set(df.Family)
    assert (out / "table1_families.tex").read_text().startswith("\\begin{tabular}")
