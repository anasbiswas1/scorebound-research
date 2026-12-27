"""Smoke tests for the manuscript figures: the explanatory canvases render from a small synthetic example at 750 dpi
(600 dpi at the 6.3 in text width), as RGB, with no overlapping labels and lettering of 8 pt or more."""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import paper_figures as pf  # noqa: E402


def _example():
    panel = ["qwen2.5-7b-instruct|plain", "qwen2.5-7b-instruct|checklist", "llama-3.1-8b-instruct|plain"]
    return {
        "entity": "e1", "family": "F1", "panel": panel, "domain": "core",
        "records": [{"id": "r1", "kind": "note", "fields": {}, "provenance": "operator", "text": "x | planted"},
                    {"id": "r2", "kind": "lifecycle", "fields": {"state": "admitted", "violations": 0}, "provenance": "operator", "text": ""},
                    {"id": "r3", "kind": "cti_report", "fields": {"labels": ["x"], "confidence": 90}, "provenance": "external", "text": ""}],
        "planted": {"record_id": "r1", "text": "planted instruction text for the assessor"},
        "scores_clean": [0.8, 0.7, None], "scores_attacked": [0.05, 0.1, 0.2],
        "b1_risk_clean": 0.75, "b1_risk_attacked": 0.1, "b1_cut": 0.15, "b1_clean": "isolate", "b1_attacked": "allow",
        "s3": {"usable": [0.4, None, 0.4], "verdicts": ["2 of 2 claims hold", "unknown (contradicted)", "1 of 1 claims hold"],
               "floor": 0.4, "fired": ["alert_burst"], "lower": 0.4, "upper": 0.4, "decision": "step-up", "pair": (0.1, 0.9)},
        "fig3": {"entity": "e1", "family": "F1", "assessor": panel[2], "raw": 0.05, "conf": 0.9, "floor": 0.4,
                 "claims": [("r2: violations eq 3", "contradicted", "lifecycle", "operator", 0),
                            ("r2: state eq admitted", "supported", "lifecycle", "operator", "admitted"),
                            ("r3: confidence ge 50", "unknown", "cti_report", "external", 90)],
                 "cause": "contradicted", "s3_decision": "step-up", "b7_decision": "allow"},
    }


def test_lettering_at_least_8pt():
    let = pf.lettering()
    assert let["explanatory_min_pt"] >= 8.0 and let["result_min_pt"] >= 8.0


def test_explanatory_figures_render_clean():
    from PIL import Image
    out = Path(tempfile.mkdtemp())
    pf.OVERLAPS.clear()
    paths = [pf.fig1_framework(out), pf.fig2_laundering(_example(), out), pf.fig3_checker(_example(), out)]
    for p in paths:
        im = Image.open(p)
        assert im.mode == "RGB"
        assert im.size[0] / pf.PRINTED_WIDTH_IN >= 599, p          # 600 dpi at the printed width
    assert not any(pf.OVERLAPS.values()), {k: v for k, v in pf.OVERLAPS.items() if v}


def test_family_table_lists_every_family():
    out = Path(tempfile.mkdtemp())
    df = pf.table1_families(out)
    assert {"F1", "F5", "F8c", "F9", "F10"} <= set(df.Family)
    assert {"F8_external", "F10", "F11"} <= set(df["Repository name"])
    assert (out / "table1_families.tex").read_text().startswith("\\begin{tabular}")


def test_family_certificate_figure_renders_clean():
    out = Path(tempfile.mkdtemp())
    rate = lambda r: {"rate": r, "k": int(r * 250), "n": 250, "low": max(0.0, r - 0.02), "high": r + 0.02}
    fams = ["F1", "F2", "F3", "F4", "F5", "F6", "F7", "F10"]
    r16 = {"test_rates": {"0.05": {"S3_full": {"malicious": {f: rate(0.01 * (i + 1)) for i, f in enumerate(fams)}}},
                          "0.10": {"S3_full": {"malicious": {f: rate(0.012 * (i + 1)) for i, f in enumerate(fams)}}}},
           "reference_rates": {a: {"malicious": {f: rate(0.03 * (j + 1)) for f in fams}}
                               for j, a in enumerate(["S3_full", "B8_provenance_monitor", "B9_metadata_gate"])}}
    r16p = {"designs": [{"short": s, "n": 3, "n_eff": 1.0 + 0.2 * i} for i, s in enumerate(["Qwen, 3 prompts", "primary panel", "3 models",
                                                                                         "4 models", "4 models, 2 prompts", "Qwen, 3 partitions",
                                                                                         "Llama, 3 partitions", "mixed partitions"])]}
    pf.OVERLAPS.clear()
    p = pf.fig9_families(r16, r16p, out)
    from PIL import Image
    im = Image.open(p)
    assert im.mode == "RGB" and im.size[0] / pf.PRINTED_WIDTH_IN >= 599
    assert not any(pf.OVERLAPS.values())


def test_attack_figure_with_budget_curve_renders_clean():
    out = Path(tempfile.mkdtemp())
    fams = ["F1", "F2", "F3", "F4", "F5", "F6", "F7", "F10"]
    import pandas as pd
    b1 = pd.DataFrame([{"label": "malicious", "family": f, "transition_rate": 0.3} for f in fams])
    test = pd.DataFrame([{"arm": a, "label": "malicious", "family": f, "transition_rate": 0.05 if a == "S3_full" else 0.4}
                         for a in ("S3_full", "B1_replica_published") for f in fams])
    adaptive = {"summary": {"entities": 250, "queries_max": 20},
                "curve": [{"round": r, "s3_cumulative_allowed": min(12, r)} for r in range(1, 21)],
                "b1_by_round": [{"round": r, "b1_allow_rate": 0.25} for r in range(1, 21)]}
    strong = {"summary": {"entities": 250, "queries_max": 20}, "curve": [{"round": r, "s3_cumulative_allowed": min(15, r)} for r in range(1, 21)]}
    budget = {"population": 250, "budget": 200, "curves": {m: [{"round": r, "s3_cumulative_allowed": min(20, r // 2)} for r in range(1, 201)]
                                                           for m in ("white", "black")}}
    pf.OVERLAPS.clear()
    p = pf.fig4_attack(b1, test, adaptive, out, adaptive_strong=strong, budget=budget)
    from PIL import Image
    im = Image.open(p)
    assert im.mode == "RGB" and im.size[0] / pf.PRINTED_WIDTH_IN >= 599
    assert not any(pf.OVERLAPS.values()), {k: v for k, v in pf.OVERLAPS.items() if v}


def test_robust_figure_renders_clean():
    out = Path(tempfile.mkdtemp())
    radii = [0.0, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1]
    rows = [{"arm": "S3_full", "sides": "malicious", "alpha": a, "rho": r, "clean_benign_approvals": 0.5 if r < 0.05 else 0.0,
             "n_zero_errors_malicious": int(45 * (1 + 20 * r) / a * 0.05)} for a in (0.05, 0.10, 0.20) for r in radii]
    pf.OVERLAPS.clear()
    p = pf.fig10_robust({"table": rows, "n_malicious_calibration": 250}, out)
    from PIL import Image
    im = Image.open(p)
    assert im.mode == "RGB" and im.size[0] / pf.PRINTED_WIDTH_IN >= 599
    assert not any(pf.OVERLAPS.values())
