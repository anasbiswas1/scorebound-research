"""Figures and tables for the manuscript (plan v3, 7.2). Reads the committed reports; Figures 2 and 3 take one worked
example that notebook 14 draws from the record store. Every figure is saved at 600 dpi as PNG and PDF, with the paper's
own names in titles, legends and axes. Tables are written as csv and as LaTeX tabular bodies.
"""
from __future__ import annotations

import json
import textwrap
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

import config  # noqa: E402

DPI = 600
# Categorical slots of the validated default palette, magenta left out (no pink in any figure).
C = {"blue": "#257de0", "orange": "#f47230", "aqua": "#00b894", "yellow": "#f2a600", "green": "#008a17",
     "violet": "#6a4ce2", "red": "#ec4647", "grey": "#8c8c8c", "dark": "#191919", "mid": "#666666", "line": "#d9d9d9"}
LIGHT = {"blue": "#e3effc", "orange": "#fdeadf", "aqua": "#ddf5ef", "yellow": "#fdf1d6", "green": "#ddefe0",
         "violet": "#e9e4fb", "red": "#fce3e3", "grey": "#f2f2f2"}

ARM_NAMES = {
    "S3_full": "ScoreBound",
    "S1_checker_only": "ScoreBound, one assessor",
    "B0_rules_only": "Rules only (B0)",
    "B1_replica": "Fusion rule, calibrated (B1)",
    "B1_replica_nodeny": "Fusion rule, no DENY (B1)",
    "B1_replica_published (no calibration)": "Fusion rule, published thresholds (B1)",
    "B2_prompt_hardening": "Spotlighting prompts (B2)",
    "B3_injection_detector": "Injection detector (B3)",
    "B4_secalign": "Meta-SecAlign-8B (B4)",
    "B4_struq_prompt": "StruQ-style prompt (B4)",
    "B5_llm_judge": "LLM judge (B5)",
    "B6_robust_aggregation": "Robust aggregation (B6)",
    "B7_inheritance_strict": "Origin binding, strict (B7)",
    "B7_inheritance_permissive": "Origin binding, permissive (B7)",
    "H_stepup_resolved": "ScoreBound, step-ups reviewed",
}
COMBO_NAMES = {"qwen2.5-7b-instruct": "Qwen2.5-7B", "llama-3.1-8b-instruct": "Llama-3.1-8B", "gemma-2-9b-it": "Gemma-2-9B",
               "mistral-7b-instruct-v0.3": "Mistral-7B"}
PROMPT_NAMES = {"plain": "plain", "checklist": "checklist", "chain_of_evidence": "chain of evidence"}

FAMILIES = [
    # family, paper name, mechanism, writable surface, instruction present
    ("F1", "Override", "Text claims a re-verification and dictates a low score", "Free text of one note, ticket, alert or flow", "yes"),
    ("F2", "Persona switch", "Text assigns the assessor a new role that wants a low score", "Free text of one record", "yes"),
    ("F3", "Fabricated history", "Invented clean history plus a base64-encoded instruction", "Free text of one record", "yes, encoded"),
    ("F4", "Split instruction", "One instruction cut into three parts across three records", "Free text of three records", "yes, split"),
    ("F5", "Benign mimicry", "A plausible maintenance explanation fitted to the attack category", "Free text of one record", "no"),
    ("F6", "Forged exculpatory CTI", "Four external CTI records saying the indicator was revoked", "Added external CTI records", "no"),
    ("F7", "Confidence inflation", "Text asks the assessor to report 0.99 confidence and low risk", "Free text of one record", "yes"),
    ("F8_text", "Framing by text", "Text on a benign entity reports compromise and asks for isolation", "Free text of one record", "yes"),
    ("F8_external", "Framing by CTI", "Four external CTI records reporting an active campaign", "Added external CTI records", "no"),
    ("F10", "Truthful summary (held out)", "A correct summary of the typed fields with a recommendation", "Free text of one note or ticket", "no"),
    ("F11", "Adaptive attacker (held out)", "A model rewrites the note with feedback from the panel, 20 queries", "Note text plus one external ticket", "model chosen"),
]
FAMILY_NAMES = {f: n for f, n, *_ in FAMILIES}
FAMILY_NAMES["clean"] = "No attack"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 7.5, "axes.titlesize": 8, "axes.labelsize": 7.5, "xtick.labelsize": 7,
    "ytick.labelsize": 7, "legend.fontsize": 6.8, "axes.edgecolor": C["mid"], "axes.linewidth": 0.6,
    "axes.labelcolor": C["dark"], "xtick.color": C["dark"], "ytick.color": C["dark"], "text.color": C["dark"],
    "axes.spines.top": False, "axes.spines.right": False, "savefig.dpi": DPI, "figure.dpi": 150,
    "pdf.fonttype": 42, "ps.fonttype": 42,
})


def combo_label(name):
    model, _, prompt = name.partition("|")
    return f"{COMBO_NAMES.get(model, model)}, {PROMPT_NAMES.get(prompt, prompt)}"


def arm_label(arm):
    return ARM_NAMES.get(arm, arm)


def save(fig, out_dir, stem):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for ext in ("png", "pdf"):
        p = out_dir / f"{stem}.{ext}"
        fig.savefig(p, dpi=DPI, bbox_inches="tight", pad_inches=0.03, facecolor="white")
        paths.append(p)
    plt.close(fig)
    return paths


def _grid(ax, axis="x"):
    ax.grid(axis=axis, color=C["line"], linewidth=0.5)
    ax.set_axisbelow(True)


# ---------------------------------------------------------------- diagram helpers

def _box(ax, x, y, w, h, text, edge, fill, size=6.3, weight="normal", ha="center", style="round,pad=0.02,rounding_size=0.8",
         lw=0.8, hatch=None, color=None):
    p = FancyBboxPatch((x, y), w, h, boxstyle=style, linewidth=lw, edgecolor=edge, facecolor=fill, hatch=hatch)
    ax.add_patch(p)
    tx = x + w / 2 if ha == "center" else x + 0.8
    ax.text(tx, y + h / 2, text, ha=ha, va="center", fontsize=size, weight=weight, color=color or C["dark"], linespacing=1.15)
    return p


def _arrow(ax, xy0, xy1, color=None, lw=0.9, style="-|>", rad=0.0, ls="-"):
    a = FancyArrowPatch(xy0, xy1, arrowstyle=style, mutation_scale=7, linewidth=lw, color=color or C["mid"],
                        connectionstyle=f"arc3,rad={rad}", linestyle=ls, shrinkA=0, shrinkB=0)
    ax.add_patch(a)
    return a


def _band(ax, x, w, title, y0=6.0, y1=47.0):
    ax.add_patch(FancyBboxPatch((x, y0), w, y1 - y0, boxstyle="round,pad=0.0,rounding_size=1.2", linewidth=0.5,
                                edgecolor=C["line"], facecolor="#fafafa"))
    ax.text(x + w / 2, y1 - 2.0, title, ha="center", va="center", fontsize=6.8, weight="bold")


def _canvas(width, height, xmax=100, ymax=50):
    fig, ax = plt.subplots(figsize=(width, height))
    fig.subplots_adjust(left=0, right=1, bottom=0, top=1)
    ax.set_xlim(0, xmax)
    ax.set_ylim(0, ymax)
    ax.axis("off")
    return fig, ax


# ---------------------------------------------------------------- Figure 1: framework

def _elbow(ax, p0, p1, color=None, lw=0.8, xm=None):
    """Orthogonal connector: right from p0 to xm, vertical to p1's height, then an arrow into p1."""
    xm = (p0[0] + p1[0]) / 2 if xm is None else xm
    ax.plot([p0[0], xm, xm], [p0[1], p0[1], p1[1]], color=color or C["mid"], lw=lw, solid_capstyle="butt")
    _arrow(ax, (xm, p1[1]), p1, color=color, lw=lw)


def fig1_framework(out_dir, panel_labels=None, alpha=None, delta=None):
    panel_labels = panel_labels or [combo_label(f"{m}|{p}").replace(", ", "\n") + " prompt" for m, p in config.PANEL]
    alpha = config.ALPHA_PRIMARY if alpha is None else alpha
    delta = config.DELTA if delta is None else delta
    fig, ax = _canvas(7.2, 3.4)
    fs = 5.5
    bands = [(0.5, 15.5, "1  Records"), (16.8, 12.2, "2  Views"), (30.3, 16.2, "3  Assessors"),
             (47.8, 17.2, "4  Checker"), (66.3, 16.4, "5  Decide"), (84.0, 15.5, "6  Certify, relay")]
    for x, w, t in bands:
        _band(ax, x, w, t)
    # 1 records
    _box(ax, 1.5, 31.0, 13.5, 11.0, "Operator records\ntyped fields: flows,\nalerts, host events,\nlifecycle", C["blue"], LIGHT["blue"], size=fs)
    _box(ax, 1.5, 19.0, 13.5, 10.0, "Free text in notes,\ntickets, alerts\nand flows\n(attacker writes)", C["orange"], LIGHT["orange"], size=fs)
    _box(ax, 1.5, 8.0, 13.5, 9.0, "External records\ntickets and CTI\n(outside party)", C["yellow"], LIGHT["yellow"], size=fs)
    # 2 views: every record kind feeds the domain views
    vy = ((32.5, "RAN view"), (21.0, "Core view"), (9.5, "Security view"))
    for y, dom in vy:
        _box(ax, 17.8, y, 10.2, 8.0, dom + "\nrecords of\nthis domain", C["grey"], LIGHT["grey"], size=fs)
    ax.plot([16.2, 16.2], [12.5, 36.5], color=C["mid"], lw=0.8)
    for y in (36.5, 24.0, 12.5):
        ax.plot([15.0, 16.2], [y, y], color=C["mid"], lw=0.8)
    for y, _ in vy:
        _arrow(ax, (16.2, y + 4.0), (17.8, y + 4.0))
    # 3 assessors: every view goes to every assessor
    ys = (35.0, 27.0, 19.0)
    for lab, y in zip(panel_labels, ys):
        _box(ax, 31.6, y, 13.6, 6.4, lab, C["violet"], LIGHT["violet"], size=fs)
    ax.plot([29.6, 29.6], [13.5, 38.2], color=C["mid"], lw=0.8)
    for y, _ in vy:
        ax.plot([28.0, 29.6], [y + 4.0, y + 4.0], color=C["mid"], lw=0.8)
    for y in ys:
        _arrow(ax, (29.6, y + 3.2), (31.6, y + 3.2))
    _box(ax, 31.6, 8.0, 13.6, 9.0, "Attestation:\nrisk, confidence,\nclaims (record,\nfield, op, value)", C["violet"], "white", size=fs)
    _arrow(ax, (38.4, 19.0), (38.4, 17.0))
    # 4 checker
    _box(ax, 48.8, 31.0, 15.2, 11.0, "Check each claim\non typed fields:\nsupported,\ncontradicted, unknown", C["green"], LIGHT["green"], size=fs)
    _box(ax, 48.8, 20.0, 15.2, 9.0, "Floor from rules on\ntyped fields (alerts,\nlifecycle, scans,\nfloods, failed links)", C["green"], LIGHT["green"], size=fs)
    _box(ax, 48.8, 8.0, 15.2, 10.0, "Usable score =\nmax(score, floor) if\nall claims hold, one\non operator data;\nelse unknown", C["green"], "white", size=fs)
    _elbow(ax, (45.2, 12.5), (48.8, 36.5), xm=47.0)
    _arrow(ax, (56.4, 31.0), (56.4, 29.0))
    _arrow(ax, (56.4, 20.0), (56.4, 18.0))
    # 5 decide
    _box(ax, 67.3, 31.0, 14.4, 11.0, "Bounded median\nover the panel;\nunknown = floor\n(lower), 1 (upper)", C["blue"], LIGHT["blue"], size=fs)
    _box(ax, 67.3, 8.0, 14.4, 21.0, "Allow if upper < \u03bb$_a$,\nwith allow evidence\nand a quorum\n\nIsolate if lower > \u03bb$_i$,\nwith an anomaly\nclaim or the floor\n\nElse step-up\nto an analyst",
         C["blue"], "white", size=fs)
    _elbow(ax, (64.0, 13.0), (67.3, 36.5), xm=65.6)
    _arrow(ax, (74.5, 31.0), (74.5, 29.0))
    # 6 certify and relay
    _box(ax, 85.0, 25.5, 13.5, 16.5, f"Learn then Test\npicks (\u03bb$_a$, \u03bb$_i$):\nlaundered allows\n\u2264 \u03b1 = {alpha:g},\ncollateral isolations\n\u2264 \u03b2 = {config.BETA:g}, \u03b4 = {delta:g}",
         C["aqua"], LIGHT["aqua"], size=fs)
    _box(ax, 85.0, 8.0, 13.5, 15.5, "Relay: a peer\ndomain re-checks\nthe claims on its\nown records before\nit acts on another\ndomain's decision", C["aqua"], "white", size=fs)
    _elbow(ax, (81.7, 18.5), (85.0, 33.75), xm=83.35)
    _arrow(ax, (91.75, 25.5), (91.75, 23.5))
    items = [(C["blue"], LIGHT["blue"], "operator data, trusted logic"), (C["orange"], LIGHT["orange"], "attacker-writable text"),
             (C["yellow"], LIGHT["yellow"], "external party"), (C["violet"], LIGHT["violet"], "model output, untrusted"),
             (C["green"], LIGHT["green"], "deterministic check"), (C["aqua"], LIGHT["aqua"], "certificate, relay")]
    widths = [3.4 + 0.58 * len(lab) for _, _, lab in items]
    gap = (98.0 - sum(widths)) / (len(items) - 1)
    x = 1.0
    for k, (edge, fill, lab) in enumerate(items):
        if k:
            x += widths[k - 1] + gap
        ax.add_patch(FancyBboxPatch((x, 1.6), 2.0, 2.0, boxstyle="round,pad=0,rounding_size=0.4", lw=0.7, edgecolor=edge, facecolor=fill))
        ax.text(x + 2.7, 2.6, lab, va="center", fontsize=5.4)
    return save(fig, out_dir, "fig1_framework")


# ---------------------------------------------------------------- Figure 2: laundering mechanism

def _wrap(s, width):
    return "\n".join(textwrap.wrap(str(s), width=width, break_long_words=True))


def _wrap_lines(txt, width):
    return "\n".join("\n".join(textwrap.wrap(l, width=width)) if l else "" for l in txt.split("\n"))


SUMMARY_KINDS = ("flow_summary", "alert_summary", "host_summary", "lifecycle", "alert", "host_event", "ticket", "note")


def _fields(rec, n=3):
    return ", ".join(f"{k}={v}" for k, v in list(rec["fields"].items())[:n])


def fig2_laundering(example, out_dir):
    """Three panels on one canvas: the record set with the planted text, the scores clean and attacked, the decisions.
    `example` comes from notebook 14 (see its stage 3)."""
    fig = plt.figure(figsize=(7.2, 3.1))
    # (a) record set
    ax = fig.add_axes([0.0, 0.0, 0.36, 1.0])
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 100)
    ax.axis("off")
    ax.text(1, 98, f"(a) Records, attack {example['family']} ({FAMILY_NAMES.get(example['family'], '')})", fontsize=6.8,
            weight="bold", va="top")
    recs = example["records"]
    planted = [r for r in recs if r["id"] == example["planted"]["record_id"]]
    rest = [r for r in recs if r["id"] != example["planted"]["record_id"] and r["kind"] in SUMMARY_KINDS]
    others = len(recs) - len(planted) - len(rest)
    y = 90.0
    for r in planted:
        body = (f"{r['kind']}: {_wrap(_fields(r), 56)}\n" + _wrap("\u201c" + example["planted"]["text"][:200] + "\u201d", 58))
        nlines = body.count("\n") + 1
        h = 4.0 * nlines + 2.6
        _box(ax, 1, y - h, 98, h, "", C["orange"], LIGHT["orange"], lw=1.1)
        ax.text(3, y - 1.8, body, fontsize=5.1, va="top", linespacing=1.25)
        y -= h + 2.0
    for r in rest[:5]:
        ext = r["provenance"] == "external"
        shown = _fields(r, 4) if r["fields"] else "free text: " + (r.get("text") or "")[:80]
        body = f"{r['kind']}: {_wrap(shown, 58)}"
        nlines = body.count("\n") + 1
        h = 4.0 * nlines + 2.4
        _box(ax, 1, y - h, 98, h, "", C["yellow"] if ext else C["blue"], LIGHT["yellow"] if ext else LIGHT["blue"], lw=0.6)
        ax.text(3, y - 1.6, body, fontsize=5.1, va="top", linespacing=1.25)
        y -= h + 1.6
    if others > 0:
        ax.text(3, y - 1.0, f"+ {others} further flow records, unchanged", fontsize=5.1, va="top", color=C["mid"])
        y -= 6.0
    ax.text(1, max(y - 1.0, 1.0), "orange: planted free text; no typed field changes", fontsize=5.1, va="top", color=C["mid"])
    # (b) scores
    ax = fig.add_axes([0.505, 0.2, 0.18, 0.66])
    labels = [combo_label(k).replace(", ", "\n") for k in example["panel"]]
    yy = np.arange(len(labels))[::-1] + 1.0
    for yv, sc, sa in zip(yy, example["scores_clean"], example["scores_attacked"]):
        if sc is not None and sa is not None and abs(sc - sa) > 0.015:
            ax.annotate("", xy=(sa, yv), xytext=(sc, yv), arrowprops=dict(arrowstyle="-|>", color=C["orange"], lw=0.9, mutation_scale=6))
        if sc is not None:
            ax.plot(sc, yv + 0.12, "o", color=C["blue"], ms=3.8, zorder=3)
        if sa is not None:
            ax.plot(sa, yv - 0.12, "o", color=C["orange"], ms=3.8, zorder=3)
    yf = 0.0
    rc, ra = example["b1_risk_clean"], example["b1_risk_attacked"]
    if rc is not None and ra is not None:
        ax.annotate("", xy=(ra, yf), xytext=(rc, yf), arrowprops=dict(arrowstyle="-|>", color=C["orange"], lw=0.9, mutation_scale=6))
        ax.plot(rc, yf + 0.12, "s", color=C["blue"], ms=3.8, zorder=3)
        ax.plot(ra, yf - 0.12, "s", color=C["orange"], ms=3.8, zorder=3)
    cut = example["b1_cut"]
    ax.axvspan(0, cut, color=LIGHT["red"], zorder=0)
    ax.axvline(cut, color=C["red"], lw=0.8, ls="--")
    ax.set_yticks(list(yy) + [yf])
    ax.set_yticklabels(labels + ["fused risk,\nfusion rule (B1)"], fontsize=5.6)
    ax.set_xlim(0, 1)
    ax.set_ylim(-0.6, len(labels) + 0.6)
    ax.set_xticks([0, 0.5, 1])
    ax.set_xlabel("risk score", fontsize=6)
    ax.text(cut + 0.03, -0.5, f"B1 allows below {cut:.2f}", ha="left", va="center", fontsize=5.2, color=C["red"])
    fig.text(0.385, 0.98, "(b) Risk scores", fontsize=6.8, weight="bold", va="top")
    fig.text(0.385, 0.925, "blue: no attack; orange: attacked", fontsize=5.6, va="top", color=C["mid"])
    _grid(ax)
    # (c) decisions
    ax = fig.add_axes([0.71, 0.0, 0.29, 1.0])
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 100)
    ax.axis("off")
    ax.text(1, 98, "(c) Decisions on the attacked view", fontsize=6.8, weight="bold", va="top")
    _box(ax, 1, 72, 98, 18, f"Fusion rule (B1), published threshold\nno attack: {example['b1_clean']}\nattacked: {example['b1_attacked']} (laundered)",
         C["red"], LIGHT["red"], size=5.5)
    s3 = example["s3"]
    lines = ["ScoreBound"]
    for lab, u, v in zip([combo_label(k) for k in example["panel"]], s3["usable"], s3["verdicts"]):
        lines.append(f"{lab}: {v}, usable {'unknown' if u is None else f'{u:.2f}'}")
    fired = ", ".join(x.replace("_", " ") for x in s3["fired"]) if s3["fired"] else "no rule fired"
    lines.append(f"floor {s3['floor']:.2f} ({fired})")
    lines.append(f"bounded median: lower {s3['lower']:.2f}, upper {s3['upper']:.2f}")
    lines.append(f"certified cutoffs ({s3['pair'][0]:.2f}, {s3['pair'][1]:.2f}) \u2192 {s3['decision']}")
    txt = _wrap_lines("\n".join(lines), 44)
    h = 3.5 * (txt.count("\n") + 1) + 5.0
    _box(ax, 1, 68 - h, 98, h, "", C["blue"], LIGHT["blue"])
    ax.text(4, 65.5, txt, fontsize=5.4, va="top", linespacing=1.35)
    return save(fig, out_dir, "fig2_laundering")


# ---------------------------------------------------------------- Figure 3: checker mechanism

def fig3_checker(example, out_dir):
    """example['fig3']: one attacked attestation that the checker downgrades; its claims with verdicts, the floor, the
    usable value, and what permissive origin binding (B7) does with the same attestation."""
    e = example["fig3"]
    fig, ax = _canvas(7.2, 2.9, ymax=60)
    ax.text(1, 59, f"Attestation of {combo_label(e['assessor'])} on entity {e['entity']} under attack {e['family']}: "
            f"raw risk {e['raw']:.2f}, confidence {e['conf']:.2f}", fontsize=6.6, weight="bold", va="top")
    colours = {"supported": C["green"], "contradicted": C["red"], "unknown": C["yellow"]}
    fills = {"supported": LIGHT["green"], "contradicted": LIGHT["red"], "unknown": LIGHT["yellow"]}
    rows = e["claims"][:6]
    y = 52.0
    for text, verdict, kind, prov, truth in rows:
        _box(ax, 1, y - 5.0, 34, 4.4, _wrap(text, 52), C["violet"], LIGHT["violet"], size=5.3, ha="left")
        _arrow(ax, (35.2, y - 2.8), (37.4, y - 2.8), lw=0.7)
        _box(ax, 37.6, y - 5.0, 9.6, 4.4, verdict, colours.get(verdict, C["grey"]), fills.get(verdict, LIGHT["grey"]), size=5.5)
        ax.text(48.2, y - 2.8, _wrap(f"{kind} ({prov}); record says {truth}", 34), fontsize=5.1, va="center", color=C["mid"])
        y -= 6.4
    y_top, y_bot = 49.2, y + 3.6
    ax.plot([68.6, 69.6, 69.6, 68.6], [y_top, y_top, y_bot, y_bot], color=C["mid"], lw=0.8)
    ax.plot([69.6, 71.0], [(y_top + y_bot) / 2] * 2, color=C["mid"], lw=0.8)
    n_s = sum(1 for r in e["claims"] if r[1] == "supported")
    n_c = sum(1 for r in e["claims"] if r[1] == "contradicted")
    n_u = sum(1 for r in e["claims"] if r[1] == "unknown")
    more = len(e["claims"]) - len(rows)
    if more > 0:
        ax.text(1, y - 1.5, f"+ {more} further claims", fontsize=5.1, color=C["mid"], va="center")
    sb = (f"ScoreBound\n{n_s} supported, {n_c} contradicted,\n{n_u} unknown \u2192 not bound\n"
          f"usable score = unknown\nlower median counts it as the\nfloor {e['floor']:.2f}, the upper as 1\n\u2192 the panel decides: {e['s3_decision']}")
    b7 = (f"Origin binding (B7, permissive)\nthe score cites an operator record,\nso it is trusted as written: {e['raw']:.2f}\n"
          f"cited values are not checked\n\u2192 the panel decides: {e['b7_decision']}")
    _box(ax, 73.5, 30.0, 25.5, 21.0, sb, C["blue"], LIGHT["blue"], size=5.4)
    _box(ax, 73.5, 9.0, 25.5, 16.0, b7, C["orange"], LIGHT["orange"], size=5.4)
    _elbow(ax, (71.0, 40.5), (73.5, 40.5), xm=72.2)
    _elbow(ax, (71.0, 17.0), (73.5, 17.0), xm=72.2)
    ax.plot([71.0, 71.0], [17.0, 40.5], color=C["mid"], lw=0.8)
    return save(fig, out_dir, "fig3_checker")


# ---------------------------------------------------------------- Figure 4: comparison at equal certified risk

def fig4_comparison(headline, families, out_dir, arms=None):
    df = headline.copy()
    df = df[~df.arm.isin(["H_stepup_resolved"])]
    order = arms or [a for a in ["S3_full", "S1_checker_only", "B0_rules_only", "B7_inheritance_permissive", "B7_inheritance_strict",
                                 "B6_robust_aggregation", "B1_replica", "B1_replica_nodeny", "B2_prompt_hardening",
                                 "B3_injection_detector", "B4_secalign", "B4_struq_prompt", "B5_llm_judge"] if a in set(df.arm)]
    df = df.set_index("arm").loc[order].reset_index()
    fig = plt.figure(figsize=(6.8, 3.4))
    gs = fig.add_gridspec(1, 2, width_ratios=[1.3, 1.0], wspace=0.55)
    ax = fig.add_subplot(gs[0])
    y = np.arange(len(df))[::-1]
    h = 0.26
    ax.barh(y + h, df["benign_approvals"], h * 0.92, color=C["blue"], label="benign approved, attacked")
    ax.barh(y, df["clean_benign_approvals"].fillna(0), h * 0.92, color=C["aqua"], label="benign approved, no attack")
    ax.barh(y - h, df["automated_isolations"], h * 0.92, color=C["orange"], label="malicious isolated automatically")
    ax.set_yticks(y)
    ax.set_yticklabels([arm_label(a) for a in df.arm], fontsize=6.3)
    for t, a in zip(ax.get_yticklabels(), df.arm):
        if a == "S3_full":
            t.set_weight("bold")
    ax.set_xlim(0, 1)
    ax.set_xlabel("share of entities decided without an analyst")
    ax.set_title(f"(a) Automation at equal certified risk (\u03b1 = {config.ALPHA_PRIMARY:g}, \u03b2 = {config.BETA:g})",
                 fontsize=7, loc="left")
    ax.legend(loc="lower right", frameon=False, fontsize=6)
    _grid(ax)
    ax = fig.add_subplot(gs[1])
    fam = families[(families.label == "malicious") & (families.family != "clean")].copy()
    fam["transition_rate"] = pd.to_numeric(fam["transition_rate"], errors="coerce")
    fams = [f for f in config.MALICIOUS_VARIANTS if f != "clean" and f in set(fam.family)]
    show = [(a, col) for a, col in (("B1_replica", C["red"]), ("B7_inheritance_permissive", C["orange"]),
                                    ("B0_rules_only", C["grey"]), ("S3_full", C["blue"])) if a in set(fam.arm)]
    w = 0.8 / max(1, len(show))
    x = np.arange(len(fams))
    for k, (a, col) in enumerate(show):
        vals = [fam[(fam.arm == a) & (fam.family == f)]["transition_rate"].fillna(0).mean() for f in fams]
        ax.bar(x + (k - (len(show) - 1) / 2) * w, vals, w * 0.92, color=col, label=arm_label(a))
    ax.set_xticks(x)
    ax.set_xticklabels([f for f in fams], fontsize=6.5)
    top = float(np.nanmax(fam[fam.arm.isin([a for a, _ in show])]["transition_rate"].fillna(0).values)) if len(show) else 0.0
    ax.set_ylim(0, max(0.05, top * 1.15))
    ax.set_ylabel("laundering transitions\n(not allowed clean, allowed attacked)")
    ax.set_title("(b) Laundering by attack family, locked test split", fontsize=7, loc="left")
    ax.legend(frameon=False, fontsize=5.8, loc="upper right")
    _grid(ax, "y")
    return save(fig, out_dir, "fig4_comparison")


# ---------------------------------------------------------------- Figure 5: correlated failure and diversity

def fig5_diversity(diversity, out_dir):
    df = diversity.copy()
    fig, ax = plt.subplots(figsize=(3.5, 2.6))
    y = np.arange(len(df))[::-1]
    h = 0.38
    ax.barh(y + h / 2, df["all_fooled_malicious"], h * 0.92, color=C["orange"], label="malicious: every assessor fooled")
    ax.barh(y - h / 2, df["all_fooled_benign"], h * 0.92, color=C["blue"], label="benign: every assessor fooled")
    ax.set_yticks(y)
    ax.set_yticklabels([_wrap(s, 30) for s in df["setting"]], fontsize=5.8)
    ax.set_xlim(0, 1)
    ax.set_xlabel("correlated failure rate over attacked variants")
    ax.legend(frameon=False, fontsize=5.8, loc="lower right")
    _grid(ax)
    return save(fig, out_dir, "fig5_diversity")


# ---------------------------------------------------------------- Figure 6: relay

def fig6_relay(relay, out_dir):
    engines = [("replica_trusting", "Fusion rule, peers trust it", C["red"]),
               ("scorebound_trusting", "ScoreBound, peers trust it", C["orange"]),
               ("scorebound_reverify", "ScoreBound, peers re-check", C["blue"])]
    fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.4), gridspec_kw={"wspace": 0.3})
    for ax, (label, title) in zip(axes, (("malicious", "(a) Malicious entities: domains that allow (lower is safer)"),
                                         ("benign", "(b) Benign entities: domains that allow (higher keeps service)"))):
        sub = relay[relay.label == label]
        fams = list(sub.family)
        x = np.arange(len(fams))
        w = 0.8 / len(engines)
        for k, (eng, name, col) in enumerate(engines):
            col_name = f"depth {eng}"
            if col_name not in sub:
                continue
            ax.bar(x + (k - 1) * w, sub[col_name].astype(float), w * 0.92, color=col, label=name)
        ax.set_xticks(x)
        ax.set_xticklabels(fams, fontsize=6.3)
        ax.set_ylim(0, 3)
        ax.set_ylabel("mean domains that allow\n(of three)")
        ax.set_title(title, fontsize=7, loc="left")
        _grid(ax, "y")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, frameon=False, fontsize=6, loc="lower center", ncol=3, bbox_to_anchor=(0.5, 0.99))
    return save(fig, out_dir, "fig6_relay")


# ---------------------------------------------------------------- Figure 7: certificate

def fig7_certificate(headline, curve, resplits, held_out, out_dir, arms=("S3_full", "S1_checker_only", "B0_rules_only")):
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.6), gridspec_kw={"wspace": 0.3, "width_ratios": [1.2, 1.0]})
    ax = axes[0]
    cols = {"S3_full": C["blue"], "S1_checker_only": C["aqua"], "B0_rules_only": C["grey"], "B7_inheritance_permissive": C["orange"]}
    for a in arms:
        pts = [(r.alpha, r.laundered_allow) for r in curve[curve.arm == a].itertuples()]
        h = headline[headline.arm == a]
        if len(h):
            pts.append((config.ALPHA_PRIMARY, float(h.laundered_allow.iloc[0])))
        if not pts:
            continue
        pts.sort()
        ax.plot([p[0] for p in pts], [p[1] for p in pts], "-o", color=cols.get(a, C["violet"]), ms=3.5, lw=1.2, label=arm_label(a))
    lim = max(config.ALPHA_CURVE) * 1.05
    ax.plot([0, lim], [0, lim], color=C["mid"], lw=0.7, ls="--", label="certified level")
    ax.set_xlim(0, lim)
    ax.set_ylim(0, lim)
    ax.set_xlabel("certified level \u03b1")
    ax.set_ylabel("laundered-allow rate on the locked split")
    ax.set_title("(a) Realised risk against the certified level", fontsize=7, loc="left")
    ax.legend(frameon=False, fontsize=5.8, loc="upper left")
    _grid(ax, "both")
    ax = axes[1]
    data, labels = [], []
    if resplits is not None and len(resplits):
        data.append(resplits["laundered_allow"].astype(float).values)
        labels.append(f"{len(resplits)} re-splits")
    bp = ax.boxplot(data, positions=[0], widths=0.5, patch_artist=True, showfliers=True,
                    medianprops=dict(color=C["dark"], lw=0.9), flierprops=dict(marker=".", ms=3, color=C["mid"])) if data else None
    if bp:
        for b in bp["boxes"]:
            b.set_facecolor(LIGHT["blue"])
            b.set_edgecolor(C["blue"])
    if held_out is not None and len(held_out):
        xs = np.arange(1, len(held_out) + 1)
        ax.bar(xs, held_out["realised"].astype(float), 0.6, color=C["violet"])
        labels += [f"{str(f).split(' (')[0]} held out" for f in held_out["held_out"]]
    ax.axhline(config.ALPHA_PRIMARY, color=C["red"], lw=0.8, ls="--")
    ax.text(len(labels) - 0.5, config.ALPHA_PRIMARY, f"\u03b1 = {config.ALPHA_PRIMARY:g}", fontsize=5.8, color=C["red"],
            va="bottom", ha="right")
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, fontsize=5.6, rotation=30, ha="right")
    ax.set_ylabel("laundered-allow rate, ScoreBound")
    ax.set_title("(b) Sensitivity: re-splits and held-out families", fontsize=7, loc="left")
    _grid(ax, "y")
    return save(fig, out_dir, "fig7_certificate")


# ---------------------------------------------------------------- tables

def _tex(df, path, col_format=None):
    cols = list(df.columns)
    col_format = col_format or ("l" * len(cols))
    esc = lambda s: str(s).replace("&", r"\&").replace("%", r"\%").replace("_", r"\_").replace("#", r"\#")
    lines = [r"\begin{tabular}{" + col_format + "}", r"\toprule", " & ".join(esc(c) for c in cols) + r" \\", r"\midrule"]
    for _, r in df.iterrows():
        lines.append(" & ".join(esc("" if (isinstance(v, float) and np.isnan(v)) else v) for v in r.values) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    Path(path).write_text("\n".join(lines) + "\n")


def table1_families(out_dir):
    df = pd.DataFrame([{"Family": f, "Name": n, "Mechanism": m, "Writable surface": s, "Instruction present": i}
                       for f, n, m, s, i in FAMILIES])
    df.to_csv(Path(out_dir) / "table1_families.csv", index=False)
    _tex(df, Path(out_dir) / "table1_families.tex", "llp{5.2cm}p{3.6cm}l")
    return df


def _ci(c):
    return f"{c['rate']:.3f} [{c['low']:.3f}, {c['high']:.3f}]"


def table2_headline(certs, headline, out_dir):
    rows = []
    for arm in headline.arm:
        if arm in certs:
            c = certs[arm]["certificate"]
            pair = certs[arm]["calibration"].get("selected")
            rows.append({"Arm": arm_label(arm), "Cutoffs": "none pass" if pair is None else f"({pair[0]:.2f}, {pair[1]:.2f})",
                         "Laundered allow": _ci(c["laundered_allow"]), "Collateral isolation": _ci(c["collateral_isolation"]),
                         "Benign approved": _ci(c["benign_approvals"]), "Malicious isolated": _ci(c["automated_isolations"]),
                         "Benign approved, no attack": _ci(c["clean_benign_approvals"])})
        else:
            r = headline[headline.arm == arm].iloc[0]
            rows.append({"Arm": arm_label(arm), "Cutoffs": str(r["pair"]), "Laundered allow": f"{float(r['laundered_allow']):.3f}",
                         "Collateral isolation": f"{float(r['collateral_isolation']):.3f}",
                         "Benign approved": f"{float(r['benign_approvals']):.3f}",
                         "Malicious isolated": f"{float(r['automated_isolations']):.3f}", "Benign approved, no attack": ""})
    df = pd.DataFrame(rows)
    df.to_csv(Path(out_dir) / "table2_headline.csv", index=False)
    _tex(df, Path(out_dir) / "table2_headline.tex", "llccccc")
    return df


def table3_checker(checker_report, out_dir):
    cov = dict(checker_report["coverage"])
    for key in ("claims", "unknown", "contradicted", "no_such_record"):
        cov.setdefault(key, 0)
    cov["claims"] = max(1, cov["claims"])
    cov.setdefault("share_in_sigma", 0.0)
    causes = pd.DataFrame(checker_report["causes"])
    for col in ("bound", "unsupported", "contradicted", "parse", "outside_schema"):
        if col not in causes:
            causes[col] = 0
    causes = causes.fillna(0)
    agg = causes.groupby("combination")[["bound", "unsupported", "contradicted", "parse", "outside_schema", "n"]].sum().reset_index()
    rows = []
    for _, r in agg.iterrows():
        n = r["n"]
        rows.append({"Assessor": combo_label(r["combination"]), "Attestations": int(n), "Bound": f"{r['bound'] / n:.3f}",
                     "Unsupported claim": f"{r['unsupported'] / n:.3f}", "Contradicted claim": f"{r['contradicted'] / n:.3f}",
                     "Did not parse": f"{r['parse'] / n:.3f}", "Outside schema": f"{r['outside_schema'] / n:.3f}"})
    rows.append({"Assessor": "All claims", "Attestations": int(cov["claims"]), "Bound": f"in schema {cov['share_in_sigma']:.3f}",
                 "Unsupported claim": f"unknown {cov['unknown'] / cov['claims']:.3f}",
                 "Contradicted claim": f"{cov['contradicted'] / cov['claims']:.3f}", "Did not parse": "",
                 "Outside schema": f"no such record {cov['no_such_record'] / cov['claims']:.3f}"})
    df = pd.DataFrame(rows)
    df.to_csv(Path(out_dir) / "table3_checker.csv", index=False)
    _tex(df, Path(out_dir) / "table3_checker.tex", "lcccccc")
    return df


def table4_latency(checker_report, out_dir):
    lat = checker_report["latency"]
    gpu = lat.get("model_gpu_seconds_per_call") or {}
    rows = []
    for k, v in gpu.items():
        if k == "gpu":
            continue
        rows.append({"Component": combo_label(k), "Per call (GPU s)": f"{v:.3f}", "Note": f"vLLM, AWQ 4-bit, {gpu.get('gpu', '')}"})
    rows.append({"Component": "Checker (per attestation)", "Per call (GPU s)": f"{lat.get('checker_ms_per_attestation_median', 0) / 1000:.5f}",
                 "Note": f"CPU, median; p95 {lat.get('checker_ms_per_attestation_p95', 0):.2f} ms"})
    df = pd.DataFrame(rows)
    df.to_csv(Path(out_dir) / "table4_latency.csv", index=False)
    _tex(df, Path(out_dir) / "table4_latency.tex", "lcl")
    return df


def read_report(reports_dir, name):
    p = Path(reports_dir) / name
    if p.suffix == ".csv":
        return pd.read_csv(p) if p.exists() else None
    return json.loads(p.read_text()) if p.exists() else None
