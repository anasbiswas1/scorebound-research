"""Manuscript figures in the house style of the series: numbered colour panels with icons and a key for the explanatory
figures (1 to 3), and one style for the result figures (4 to 8), with ScoreBound always in blue. Every result figure is
drawn from the committed reports only; no experiment is rerun. Lettering is Arial or its metric twin Liberation Sans,
8 pt or more at the printed size; every PNG is at least 600 dpi at its printed width; no pink. The explanatory figures
are drawn on a canvas 5.04 in wide at 750 dpi and placed at the 6.3 in text width (600 dpi there); the result figures
are drawn at their printed width at 600 dpi. Each function records pairs of overlapping text labels in OVERLAPS.
Tables 1 to 5 are written as csv and as LaTeX tabular bodies.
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
from matplotlib.patches import Circle, FancyArrowPatch, FancyBboxPatch, Polygon, Rectangle, Wedge  # noqa: E402

import config  # noqa: E402

# ---------------------------------------------------------------- palette (no pink)
INK, MUTED = "#191919", "#5c5c5c"
WHITE, LGREY, GREY = "#ffffff", "#e6e6e6", "#8a8a8a"
BLUE, DBLUE, LBLUE = "#257de0", "#0b4fa0", "#dce9fa"
CYAN, DCYAN, LCYAN = "#0e8fa3", "#0b5f6c", "#dff2f5"
GREEN, DGREEN, LGREEN = "#00a37a", "#04704f", "#dff5ee"
PURPLE, DPURPLE, LPURPLE = "#7c3aed", "#4c1d95", "#ece7fb"
AMBER, DAMBER, LAMBER = "#d98e04", "#7a5200", "#fdf1d4"
SLATE, DSLATE, LSLATE = "#546e7a", "#263238", "#eceff1"
RED, DRED, LRED = "#e03b2f", "#a3241b", "#fde3e0"
NOTE_BG = "#ffd28f"                                  # untrusted free text (orange highlighter)
OK_G = "#1d8a36"
GRID = "#e6e6e6"
BAND = "#e3eefb"                                     # the highlight behind ScoreBound
OKBAND = "#e6f5ea"                                   # the region within the certified level

ARM_NAMES = {
    "S3_full": "ScoreBound",
    "S1_checker_only": "ScoreBound, one assessor",
    "B0_rules_only": "Rules only",
    "B1_replica": "Fusion rule, calibrated",
    "B1_replica_nodeny": "Fusion rule, no DENY",
    "B1_replica_published (no calibration)": "Fusion rule, published thresholds",
    "B2_prompt_hardening": "Spotlighting prompts",
    "B3_injection_detector": "Injection detector",
    "B4_secalign": "Meta-SecAlign-8B",
    "B4_struq_prompt": "StruQ-style prompt",
    "B5_llm_judge": "LLM judge",
    "B6_robust_aggregation": "Robust aggregation",
    "B7_inheritance_strict": "Origin binding, strict",
    "B7_inheritance_permissive": "Origin binding, permissive",
    "B8_provenance_monitor": "Provenance monitor",
    "B9_metadata_gate": "Metadata gate",
    "H_stepup_resolved": "ScoreBound, step-ups reviewed",
}
ARM_COLOURS = {"S3_full": BLUE, "S1_checker_only": "#6aabf1", "B0_rules_only": "#4d4d4d", "B7_inheritance_permissive": "#f47230",
               "B7_inheritance_strict": "#9a9a9a", "B6_robust_aggregation": "#6a4ce2", "B1_replica": RED,
               "B1_replica_nodeny": "#f2a600", "B2_prompt_hardening": "#00b894", "B3_injection_detector": "#008a17",
               "B4_struq_prompt": "#0e8fa3", "B4_secalign": "#0b5f6c", "B5_llm_judge": "#7a5200",
               "B8_provenance_monitor": "#546e7a", "B9_metadata_gate": "#263238"}
ARM_ORDER = ["S3_full", "S1_checker_only", "B0_rules_only", "B7_inheritance_permissive", "B7_inheritance_strict",
             "B8_provenance_monitor", "B9_metadata_gate", "B6_robust_aggregation", "B1_replica", "B1_replica_nodeny",
             "B2_prompt_hardening", "B3_injection_detector", "B4_secalign", "B4_struq_prompt", "B5_llm_judge"]
MODEL_NAMES = {"qwen2.5-7b-instruct": "Qwen2.5-7B", "llama-3.1-8b-instruct": "Llama-3.1-8B", "gemma-2-9b-it": "Gemma-2-9B",
               "mistral-7b-instruct": "Mistral-7B", "claude-haiku-5-5": "Claude Haiku 5.5"}
PROMPT_NAMES = {"plain": "plain", "checklist": "checklist", "chain_of_evidence": "chain of evidence"}
FAMILIES = [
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
    ("F11", "Adaptive attacker (held out)", "A model appends to the note with feedback from the panel, 20 queries", "Note text plus one external ticket", "model chosen"),
]
FAMILY_NAMES = {f: n for f, n, *_ in FAMILIES}
FAMILY_NAMES["clean"] = "No attack"
# The paper numbers the families F1 to F10 without a gap; the repository keeps its original names (F8_text, F8_external,
# F10, F11). FAMILY_SHORT maps a repository name to the label printed in the figures and Table 1.
FAMILY_SHORT = {"clean": "none", "F1": "F1", "F2": "F2", "F3": "F3", "F4": "F4", "F5": "F5", "F6": "F6", "F7": "F7",
                "F8_text": "F8t", "F8_external": "F8c", "F10": "F9", "F11": "F10"}

DPI_PLOT = 600
DPI_CANVAS = 750                 # 750 dpi on the 5.04 in canvas is 600 dpi at the 6.3 in text width
WIDTH = 7.2                      # inches per 100 data units on the explanatory canvases
XMAX = 70.0                      # the canvas is XMAX data units wide: 5.04 in
FONT_SCALE = 1.3                 # a label of fs drawn here prints at fs * 1.3 * 1.25 pt at the text width
MIN_FS = 5.0                     # the smallest label prints at 8.1 pt
PRINTED_WIDTH_IN = 6.3
OVERLAPS: dict = {}


def font_family() -> str:
    from matplotlib import font_manager as _fm
    names = {f.name for f in _fm.fontManager.ttflist}
    for cand in ("Arial", "Helvetica", "Liberation Sans"):
        if cand in names:
            return cand
    return "DejaVu Sans"


FONT_FAMILY = font_family()


def _fs(fs):
    return max(fs, MIN_FS) * FONT_SCALE


def combo_label(name):
    model, _, prompt = name.partition("|")
    return f"{MODEL_NAMES.get(model, model)}, {PROMPT_NAMES.get(prompt, prompt)}"


def arm_label(arm):
    return ARM_NAMES.get(arm, arm)


# ---------------------------------------------------------------- drawing primitives (explanatory figures)
def _rbox(ax, xy, w, h, fc, ec="none", lw=0.8, r=0.6, z=1, ls="-", alpha=1.0):
    ax.add_patch(FancyBboxPatch(xy, w, h, boxstyle=f"round,pad=0,rounding_size={r}", fc=fc, ec=ec, lw=lw, ls=ls,
                                zorder=z, alpha=alpha))


def _arr(ax, a, b, color=INK, lw=1.0, ls="-", ms=7, z=4, rad=0.0):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle="-|>", mutation_scale=ms, color=color, lw=lw, linestyle=ls, zorder=z,
                                 shrinkA=0, shrinkB=0, connectionstyle=f"arc3,rad={rad}"))


def _elbow(ax, a, b, color=INK, lw=1.0, ms=7, z=4, xm=None):
    """Right from a to a mid x, vertical to b's height, then an arrow into b."""
    xm = (a[0] + b[0]) / 2 if xm is None else xm
    ax.plot([a[0], xm, xm], [a[1], a[1], b[1]], color=color, lw=lw, zorder=z, solid_capstyle="round")
    _arr(ax, (xm, b[1]), b, color=color, lw=lw, ms=ms, z=z)


def _txt(ax, x, y, s, fs=5.0, color=INK, ha="center", va="center", weight="normal", z=7, bg=False, style="normal"):
    t = ax.text(x, y, s, fontsize=_fs(fs), color=color, ha=ha, va=va, weight=weight, zorder=z, linespacing=1.22, style=style)
    if bg:
        t.set_bbox(dict(boxstyle="square,pad=0.12", fc=WHITE, ec="none"))
    return t


def _panel(ax, x0, x1, y0, y1, num, title, fc, ec, fs=6.0, dashed=False):
    _rbox(ax, (x0, y0), x1 - x0, y1 - y0, fc, ec=ec if dashed else "none", lw=1.1, r=1.0, z=0,
          ls=(0, (3, 2)) if dashed else "-")
    ax.add_patch(Circle((x0 + 2.2, y1 - 2.3), 1.45, fc=ec, ec="none", zorder=2))
    _txt(ax, x0 + 2.2, y1 - 2.3, num, fs=6.4, color=WHITE, weight="bold")
    _txt(ax, x0 + 4.2, y1 - 2.3, title, fs=fs, weight="bold", ha="left")


def _chip(ax, x, y, s=3.0, color=INK, z=5, label="LLM", fs=5.0, fc=WHITE):
    ax.add_patch(FancyBboxPatch((x - s / 2, y - s / 2), s, s, boxstyle="round,pad=0,rounding_size=0.4", fc=fc, ec=color,
                                lw=1.0, zorder=z))
    for k in range(4):
        t = -s / 2 + (k + 0.5) * s / 4
        for (px, py, pw, ph) in [(x + t - 0.15, y + s / 2, 0.3, 0.5), (x + t - 0.15, y - s / 2 - 0.5, 0.3, 0.5),
                                 (x + s / 2, y + t - 0.15, 0.5, 0.3), (x - s / 2 - 0.5, y + t - 0.15, 0.5, 0.3)]:
            ax.add_patch(Rectangle((px, py), pw, ph, fc=color, ec="none", zorder=z))
    if label:
        _txt(ax, x, y, label, fs=fs, weight="bold", color=color, z=z + 1)


def _page(ax, x, y, w=2.6, h=3.2, ec=BLUE, fc=WHITE, lw=0.9, z=5, lines=3):
    f = 0.6
    ax.add_patch(Polygon([(x - w / 2, y - h / 2), (x + w / 2, y - h / 2), (x + w / 2, y + h / 2 - f), (x + w / 2 - f, y + h / 2),
                          (x - w / 2, y + h / 2)], closed=True, fc=fc, ec=ec, lw=lw, zorder=z))
    top, bot = y + h / 2 - 0.9, y - h / 2 + 0.6
    for i in range(lines):
        yy = top - i * (top - bot) / max(lines - 1, 1)
        x0, x1 = x - w / 2 + 0.4, x + w / 2 - 0.4 - (0.5 if i == lines - 1 else 0)
        ax.plot([x0, x1], [yy, yy], color=ec, lw=0.6, zorder=z + 2)


def _table(ax, x, y, w=3.0, h=2.6, color=GREEN, z=5, rows=3, cols=3):
    """A small table: typed fields."""
    _rbox(ax, (x - w / 2, y - h / 2), w, h, WHITE, ec=color, lw=0.9, r=0.25, z=z)
    ax.add_patch(Rectangle((x - w / 2 + 0.08, y + h / 2 - 0.75), w - 0.16, 0.65, fc=color, ec="none", zorder=z + 1))
    for i in range(1, rows):
        yy = y + h / 2 - 0.75 - i * (h - 0.9) / rows
        ax.plot([x - w / 2 + 0.2, x + w / 2 - 0.2], [yy, yy], color=color, lw=0.5, zorder=z + 2)
    for j in range(1, cols):
        xx = x - w / 2 + j * w / cols
        ax.plot([xx, xx], [y - h / 2 + 0.2, y + h / 2 - 0.75], color=color, lw=0.5, zorder=z + 2, alpha=0.7)


def _check(ax, x, y, s=0.9, color=GREEN, z=8, lw=1.4):
    ax.plot([x - 0.5 * s, x - 0.1 * s, x + 0.6 * s], [y, y - 0.5 * s, y + 0.5 * s], color=color, lw=lw, zorder=z,
            solid_capstyle="round")


def _cross(ax, x, y, s=0.7, color=RED, z=8, lw=1.4):
    ax.plot([x - s, x + s], [y - s, y + s], color=color, lw=lw, zorder=z, solid_capstyle="round")
    ax.plot([x - s, x + s], [y + s, y - s], color=color, lw=lw, zorder=z, solid_capstyle="round")


def _question(ax, x, y, s=0.8, color=AMBER, z=8):
    ax.add_patch(Circle((x, y), s, fc=color, ec="none", zorder=z))
    _txt(ax, x, y - 0.05 * s, "?", fs=5.2, color=WHITE, weight="bold", z=z + 1)


def _person(ax, x, y, s=1.0, color=BLUE, z=5):
    ax.add_patch(Circle((x, y + 1.6 * s), 0.95 * s, fc=color, ec="none", zorder=z))
    ax.add_patch(Wedge((x, y - 0.2 * s), 1.9 * s, 0, 180, fc=color, ec="none", zorder=z))


def _seal(ax, x, y, r=1.6, color=AMBER, z=5):
    for sgn in (-1, 1):
        ax.add_patch(Polygon([(x + sgn * 0.9 * r / 1.6, y - r + 0.6 * r / 1.6), (x + sgn * 0.2 * r / 1.6, y - r - 1.4 * r / 1.6),
                              (x - sgn * 0.5 * r / 1.6, y - r + 0.6 * r / 1.6)], closed=True, fc=color, ec="none", zorder=z))
    ax.add_patch(Circle((x, y), r, fc=color, ec="none", zorder=z + 1))
    ax.add_patch(Circle((x, y), 0.72 * r, fc=WHITE, ec="none", zorder=z + 2))
    _check(ax, x, y, s=0.9 * r / 1.6, color=color, z=z + 3, lw=1.2)


def _pill(ax, x, y, label, w=7.0, h=2.0, fc=WHITE, ec=INK, fs=5.0, z=5, color=INK, weight="normal"):
    _rbox(ax, (x - w / 2, y - h / 2), w, h, fc, ec=ec, lw=0.8, r=min(h / 2, 1.0), z=z)
    _txt(ax, x, y, label, fs=fs, color=color, z=z + 1, weight=weight)


def _glass(ax, x, y, r=0.8, color=GREEN, z=7):
    ax.add_patch(Circle((x, y), r, fc=WHITE, ec=color, lw=1.1, zorder=z, alpha=0.95))
    ax.plot([x + 0.7 * r, x + 1.6 * r], [y - 0.7 * r, y - 1.6 * r], color=color, lw=2.0, zorder=z, solid_capstyle="round")


def _badge(ax, x, y, r, text, fc, color=WHITE, fs=5.6, ec="none", z=6):
    ax.add_patch(Circle((x, y), r, fc=fc, ec=ec, lw=0.9, zorder=z))
    _txt(ax, x, y, text, fs=fs, color=color, weight="bold", z=z + 1)


def _note(ax, x, y, w=3.0, h=3.0, z=5, ec=AMBER):
    """A sticky note: untrusted free text."""
    f = 0.75
    ax.add_patch(Polygon([(x - w / 2, y - h / 2), (x + w / 2 - f, y - h / 2), (x + w / 2, y - h / 2 + f), (x + w / 2, y + h / 2),
                          (x - w / 2, y + h / 2)], closed=True, fc=NOTE_BG, ec=ec, lw=0.9, zorder=z))
    ax.add_patch(Polygon([(x + w / 2 - f, y - h / 2), (x + w / 2 - f, y - h / 2 + f), (x + w / 2, y - h / 2 + f)], closed=True,
                         fc="#f5b041", ec=ec, lw=0.6, zorder=z + 1))
    n = 3 if h >= 2.4 else 2
    for i in range(n):
        yy = y + h / 2 - 0.27 * h - i * 0.22 * h
        ax.plot([x - w / 2 + 0.15 * w, x + w / 2 - 0.15 * w - (0.2 * w if i == n - 1 else 0)], [yy, yy], color=DAMBER,
                lw=0.6, zorder=z + 2)


def _feed(ax, x, y, w=3.0, h=2.6, color=AMBER, z=5):
    """An external feed: a page with a globe mark."""
    _page(ax, x, y, w=w, h=h, ec=color, lines=2, z=z)
    ax.add_patch(Circle((x + w / 2 - 0.2, y - h / 2 + 0.2), 0.75, fc=WHITE, ec=color, lw=0.8, zorder=z + 3))
    ax.add_patch(Circle((x + w / 2 - 0.2, y - h / 2 + 0.2), 0.75, fc="none", ec=color, lw=0.8, zorder=z + 4))
    ax.plot([x + w / 2 - 0.95, x + w / 2 + 0.55], [y - h / 2 + 0.2] * 2, color=color, lw=0.5, zorder=z + 4)
    ax.plot([x + w / 2 - 0.2] * 2, [y - h / 2 - 0.55, y - h / 2 + 0.95], color=color, lw=0.5, zorder=z + 4)


def _barrier(ax, x, y, s=1.0, z=6, open_=False):
    _rbox(ax, (x - 0.5 * s, y - 2.2 * s), 1.0 * s, 3.0 * s, DSLATE, r=0.2 * s, z=z)
    n, L = 6, 7.0 * s
    ang = np.deg2rad(38 if open_ else 0)
    for k in range(n):
        a0, a1 = 0.3 * s + k * L / n, 0.3 * s + (k + 1) * L / n
        p = [(x + a0 * np.cos(ang) - 0.38 * s * np.sin(ang), y + 0.3 * s + a0 * np.sin(ang) + 0.38 * s * np.cos(ang) - 0.38 * s),
             (x + a1 * np.cos(ang) - 0.38 * s * np.sin(ang), y + 0.3 * s + a1 * np.sin(ang) + 0.38 * s * np.cos(ang) - 0.38 * s),
             (x + a1 * np.cos(ang) + 0.38 * s * np.sin(ang), y + 0.3 * s + a1 * np.sin(ang) - 0.38 * s * np.cos(ang) - 0.38 * s),
             (x + a0 * np.cos(ang) + 0.38 * s * np.sin(ang), y + 0.3 * s + a0 * np.sin(ang) - 0.38 * s * np.cos(ang) - 0.38 * s)]
        ax.add_patch(Polygon(p, closed=True, fc=RED if k % 2 == 0 else WHITE, ec=DRED, lw=0.6, zorder=z + 1))
    ax.add_patch(Circle((x, y + 0.3 * s - 0.38 * s), 0.35 * s, fc=WHITE, ec=DSLATE, lw=0.8, zorder=z + 2))


def _tower(ax, x, y, s=1.0, color=CYAN, z=6):
    """A radio mast: a domain of the network."""
    ax.plot([x, x], [y - 1.6 * s, y + 1.2 * s], color=color, lw=1.3 * s, zorder=z, solid_capstyle="round")
    ax.plot([x - 0.9 * s, x, x + 0.9 * s], [y - 1.6 * s, y - 0.2 * s, y - 1.6 * s], color=color, lw=0.9 * s, zorder=z)
    for r in (0.7, 1.3):
        ax.add_patch(Wedge((x, y + 1.2 * s), r * s, 30, 150, width=0.22 * s, fc=color, ec="none", zorder=z, alpha=0.9))


def _server(ax, x, y, w=2.4, h=2.6, color=SLATE, z=6):
    """A rack: a core or security engine."""
    _rbox(ax, (x - w / 2, y - h / 2), w, h, WHITE, ec=color, lw=0.9, r=0.25, z=z)
    for i in range(3):
        yy = y + h / 2 - (i + 1) * h / 4
        ax.plot([x - w / 2 + 0.3, x + w / 2 - 0.3], [yy, yy], color=color, lw=0.6, zorder=z + 1)
        ax.add_patch(Circle((x + w / 2 - 0.5, yy + h / 8), 0.14, fc=GREEN, ec="none", zorder=z + 2))


def _rangebar(ax, x, y, w, lo, hi, la, li, z=6, h=1.3):
    """The bounded median: a 0 to 1 bar with the lower and upper statistic and the two cutoffs."""
    _rbox(ax, (x, y - h / 2), w, h, WHITE, ec=DSLATE, lw=0.8, r=0.2, z=z)
    ax.add_patch(Rectangle((x, y - h / 2 + 0.1), la * w, h - 0.2, fc=LGREEN, ec="none", zorder=z + 1))
    ax.add_patch(Rectangle((x + li * w, y - h / 2 + 0.1), (1 - li) * w, h - 0.2, fc=LRED, ec="none", zorder=z + 1))
    ax.add_patch(Rectangle((x + lo * w, y - h / 2 + 0.2), (hi - lo) * w, h - 0.4, fc=PURPLE, ec="none", zorder=z + 2))
    for v, c in ((la, OK_G), (li, RED)):
        ax.plot([x + v * w] * 2, [y - h / 2 - 0.35, y + h / 2 + 0.35], color=c, lw=1.0, zorder=z + 3)


def _key(ax, items, y=2.4, fs=5.0, h=3.0, x0=0.5, w=None):
    _rbox(ax, (x0, y - h / 2), (XMAX - 1.0) if w is None else w, h, "#f7f7f7", ec=LGREY, lw=0.6, r=0.5, z=0)
    for xk, kind, col, lab in items:
        if kind == "box":
            _rbox(ax, (xk, y - 0.6), 1.5, 1.2, col, r=0.2, z=6)
        elif kind == "note":
            _note(ax, xk + 0.75, y, w=1.5, h=1.4, z=6)
        elif kind == "chip":
            _chip(ax, xk + 0.75, y, s=1.1, color=col, label="", z=6)
        elif kind == "seal":
            _seal(ax, xk + 0.75, y + 0.2, r=0.55, color=col, z=6)
        elif kind == "person":
            _person(ax, xk + 0.75, y - 0.55, s=0.33, color=col, z=6)
        elif kind == "line":
            ax.plot([xk, xk + 1.6], [y, y], color=col, lw=1.6, zorder=6)
        _txt(ax, xk + 2.1, y, lab, fs=fs, ha="left")


def _to_rgb(path, dpi):
    from PIL import Image
    im = Image.open(path)
    if im.mode != "RGB":
        bg = Image.new("RGB", im.size, (255, 255, 255))
        bg.paste(im, mask=im.split()[-1] if im.mode in ("RGBA", "LA") else None)
        bg.save(path, dpi=(dpi, dpi))


def text_overlaps(fig, axes):
    fig.canvas.draw()
    r = fig.canvas.get_renderer()
    items = [(t, t.get_window_extent(renderer=r)) for ax in axes for t in ax.texts if t.get_text().strip()]
    bad = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            if items[i][1].overlaps(items[j][1]):
                bad.append((items[i][0].get_text()[:30], items[j][0].get_text()[:30]))
    return bad


def _canvas(h_in):
    plt.rcParams.update({"font.family": FONT_FAMILY, "mathtext.fontset": "dejavusans", "axes.grid": False,
                         "pdf.fonttype": 42, "ps.fonttype": 42})
    ymax = 100.0 * h_in / WIDTH
    fig, ax = plt.subplots(figsize=(WIDTH * XMAX / 100.0, h_in))
    fig.subplots_adjust(0, 0, 1, 1)
    ax.set_xlim(0, XMAX)
    ax.set_ylim(0, ymax)
    ax.axis("off")
    return fig, ax, ymax


def _finish_canvas(fig, ax, path):
    path = Path(path)
    OVERLAPS[path.stem] = text_overlaps(fig, [ax] + [a for a in fig.axes if a is not ax])
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=DPI_CANVAS, facecolor=WHITE)
    fig.savefig(path.with_suffix(".pdf"), facecolor=WHITE)
    plt.close(fig)
    _to_rgb(path, DPI_CANVAS)
    return path


def _wrap(s, width):
    return "\n".join(textwrap.wrap(str(s), width=width, break_long_words=True))


# ================================================================ Fig. 1: the framework
def fig1_framework(out_dir, panel=None, alpha=None, beta=None, delta=None, n_min=None):
    panel = list(panel or config.PANEL)
    alpha = config.ALPHA_PRIMARY if alpha is None else alpha
    beta = config.BETA if beta is None else beta
    delta = config.DELTA if delta is None else delta
    n_min = config.N_MIN if n_min is None else n_min
    PA, PB, GAP = 38.0, 31.0, 2.6
    total = 0.5 + PA + GAP + PB + 1.0 + 3.0 + 0.5
    fig, ax, ymax = _canvas(WIDTH * total / 100.0)
    T1a = ymax - 0.5
    T0a = T1a - PA
    T1b = T0a - GAP
    T0b = T1b - PB
    P1, P2, P3, P4 = (0.5, 17.5), (18.0, 31.5), (32.0, 48.5), (49.0, 69.5)
    P5, P6 = (0.5, 35.5), (36.0, 69.5)
    TFS = 5.8

    # ---- 1 records
    x0 = P1[0]
    _panel(ax, *P1, T0a, T1a, "1", "Records", LSLATE, SLATE, fs=TFS)
    xi, xt = x0 + 2.4, x0 + 4.9
    y = T1a - 8.2
    _table(ax, xi, y, w=3.0, h=2.8, color=GREEN)
    _seal(ax, xi + 1.2, y - 1.2, r=0.62, color=GREEN, z=9)
    _txt(ax, xt, y + 1.5, "operator records", fs=5.0, color=DGREEN, weight="bold", ha="left", va="top")
    _txt(ax, xt, y + 0.0, "typed fields: flows,\nalerts, host events,\nlifecycle; integrity\nprotected", fs=5.0, ha="left", va="top")
    y -= 10.6
    _note(ax, xi - 0.2, y + 0.4, w=3.0, h=3.0)
    _person(ax, xi + 1.4, y - 1.7, s=0.55, color=RED, z=9)
    _txt(ax, xt, y + 1.5, "free text", fs=5.0, color=DRED, weight="bold", ha="left", va="top")
    _txt(ax, xt, y + 0.0, "notes, tickets, alert\nand flow comments;\nthe attacker can\nwrite here", fs=5.0, ha="left", va="top")
    y -= 10.4
    _feed(ax, xi - 0.2, y + 0.3, w=2.8, h=2.8, color=AMBER)
    _txt(ax, xt, y + 1.5, "external records", fs=5.0, color=DAMBER, weight="bold", ha="left", va="top")
    _txt(ax, xt, y + 0.0, "tickets and threat\nintelligence from\noutside parties;\nnever evidence alone", fs=5.0, ha="left", va="top")

    # ---- 2 views
    x0 = P2[0]
    _panel(ax, *P2, T0a, T1a, "2", "Domain views", LCYAN, CYAN, fs=TFS)
    cx = (P2[0] + P2[1]) / 2
    for k, (lab, icon) in enumerate((("RAN", "tower"), ("Core", "server"), ("Security", "server"))):
        yy = T1a - 9.6 - 9.2 * k
        _rbox(ax, (x0 + 1.2, yy - 3.4), P2[1] - P2[0] - 2.4, 7.2, WHITE, ec=CYAN, lw=0.8, r=0.5, z=3)
        if icon == "tower":
            _tower(ax, x0 + 3.3, yy + 0.3, s=0.85, color=CYAN, z=6)
        else:
            _server(ax, x0 + 3.3, yy + 0.2, w=2.3, h=2.6, color=CYAN, z=6)
        _txt(ax, x0 + 5.6, yy + 2.2, f"{lab} engine", fs=5.0, color=DCYAN, weight="bold", ha="left", va="top")
        _txt(ax, x0 + 5.6, yy + 0.5, "signed view\nof the records", fs=5.0, ha="left", va="top")
        _arr(ax, (P1[1], yy), (x0 + 1.2, yy), color=SLATE, lw=0.9, z=4)
    _txt(ax, cx, T0a + 2.4, "every kind of record\nreaches every view", fs=5.0, color=DCYAN, style="italic")

    # ---- 3 assessor panel
    x0 = P3[0]
    _panel(ax, *P3, T0a, T1a, "3", "Assessor panel", LBLUE, BLUE, fs=TFS)
    chips = [(MODEL_NAMES.get(m, m).split("-")[0].replace("2.5", ""), PROMPT_NAMES.get(p, p)) for m, p in panel]
    sizes = ["7B" if "Qwen" in MODEL_NAMES.get(m, m) else "8B" for m, _ in panel]
    for k, ((nm, pr), sz) in enumerate(zip(chips, sizes)):
        yy = T1a - 7.6 - 5.4 * k
        _chip(ax, x0 + 3.4, yy, s=2.7, color=DBLUE, label=sz, fs=5.0)
        _txt(ax, x0 + 6.3, yy + 0.9, f"{MODEL_NAMES.get(panel[k][0], panel[k][0])}", fs=5.0, color=DBLUE, weight="bold",
             ha="left", va="center")
        _txt(ax, x0 + 6.3, yy - 0.8, f"{pr} prompt", fs=5.0, ha="left", va="center")
    _arr(ax, (P2[1], T1a - 14.0), (x0 + 1.4, T1a - 14.0), color=CYAN, lw=0.9, z=4)
    ay = T1a - 26.2
    _page(ax, x0 + 3.4, ay, w=3.0, h=3.6, ec=BLUE, lines=4)
    _txt(ax, x0 + 6.3, ay + 2.0, "attestation", fs=5.0, color=DBLUE, weight="bold", ha="left", va="top")
    _txt(ax, x0 + 6.3, ay + 0.5, "risk score,\nconfidence,\nclaims (record,\nfield, value)", fs=5.0, ha="left", va="top")
    _arr(ax, (x0 + 3.4, T1a - 19.8), (x0 + 3.4, ay + 2.1), color=DBLUE, lw=0.9, z=4)
    _txt(ax, (P3[0] + P3[1]) / 2, T0a + 2.4, "model output:\nnever trusted as written", fs=5.0, color=DBLUE, style="italic")

    # ---- 4 checker
    x0 = P4[0]
    _panel(ax, *P4, T0a, T1a, "4", "Checker", LGREEN, GREEN, fs=TFS)
    _arr(ax, (P3[1], T1a - 14.0), (x0 + 1.4, T1a - 14.0), color=BLUE, lw=0.9, z=4)
    rows = (("operator field\nmatches: supported", "check"), ("field differs:\ncontradicted", "cross"),
            ("outside or missing\nrecord: unknown", "question"))
    for i, (lab, mark) in enumerate(rows):
        yy = T1a - 7.8 - 5.4 * i
        _rbox(ax, (x0 + 1.4, yy - 1.0), 3.8, 2.0, WHITE, ec=DBLUE, lw=0.7, r=0.3, z=5)
        ax.plot([x0 + 2.0, x0 + 4.6], [yy + 0.3, yy + 0.3], color=DBLUE, lw=0.5, zorder=6)
        ax.plot([x0 + 2.0, x0 + 3.9], [yy - 0.3, yy - 0.3], color=DBLUE, lw=0.5, zorder=6)
        if mark == "check":
            _check(ax, x0 + 6.4, yy, s=1.0, color=OK_G, lw=1.6)
        elif mark == "cross":
            _cross(ax, x0 + 6.4, yy, s=0.65, color=RED, lw=1.6)
        else:
            _question(ax, x0 + 6.4, yy, s=0.85, color=AMBER)
        _txt(ax, x0 + 7.9, yy, lab, fs=5.0, ha="left")
    _glass(ax, x0 + 3.0, T1a - 21.8, r=1.1, color=DGREEN, z=9)
    _txt(ax, x0 + 5.6, T1a - 21.8, "every claim checked\nagainst the typed fields", fs=5.0, ha="left")
    _txt(ax, x0 + 1.4, T1a - 25.0, "floor from fixed rules on\ntyped fields (alerts, lifecycle,\nscans, floods, failed links)",
         fs=5.0, color=DGREEN, ha="left", va="top")
    _pill(ax, (P4[0] + P4[1]) / 2, T0a + 3.6, "usable = max(score, floor)\nif all claims hold, one on\noperator data; else unknown",
          w=P4[1] - P4[0] - 1.6, h=5.6, fc=WHITE, ec=DGREEN, color=DGREEN, fs=5.0, weight="bold")

    # ---- 5 decide (row B, left)
    x0 = P5[0]
    _panel(ax, *P5, T0b, T1b, "5", "Decide", LPURPLE, PURPLE, fs=TFS)
    _elbow(ax, ((P4[0] + P4[1]) / 2, T0a), (P5[1] - 6.0, T1b), color=DGREEN, lw=0.9, xm=(P4[0] + P4[1]) / 2)
    by = T1b - 9.6
    _txt(ax, x0 + 1.4, T1b - 5.6, "bounded median over the panel", fs=5.0, color=DPURPLE, weight="bold", ha="left")
    _rangebar(ax, x0 + 1.6, by, 24.0, 0.33, 0.52, 0.10, 0.90, h=1.4)
    _txt(ax, x0 + 1.6, by - 1.7, "0", fs=5.0, va="top")
    _txt(ax, x0 + 25.6, by - 1.7, "1", fs=5.0, va="top")
    _txt(ax, x0 + 1.6 + 0.10 * 24.0, by - 1.7, r"$\lambda_a$", fs=5.6, color=OK_G, va="top")
    _txt(ax, x0 + 1.6 + 0.90 * 24.0, by - 1.7, r"$\lambda_i$", fs=5.6, color=RED, va="top")
    _txt(ax, x0 + 27.4, by, "lower and\nupper vote", fs=5.0, color=DPURPLE, ha="left")
    _txt(ax, x0 + 1.4, by - 4.0, "an unknown vote counts as the floor in the\nlower median and as 1 in the upper one",
         fs=5.0, va="top", color=DPURPLE, ha="left")
    for k, (lab, col, cap) in enumerate((("allow", OK_G, f"upper < $\\lambda_a$, allow evidence, {n_min} known votes"),
                                         ("step-up", AMBER, "otherwise: an analyst decides"),
                                         ("isolate", RED, f"lower > $\\lambda_i$, an anomaly claim or the floor"))):
        py = T0b + 10.0 - 3.6 * k
        _pill(ax, x0 + 5.8, py, lab, w=8.4, h=2.3, fc=col, ec=col, color=WHITE, weight="bold")
        _txt(ax, x0 + 10.8, py, cap, fs=5.0, ha="left")
    _person(ax, x0 + 32.6, T0b + 10.0 - 3.6 + 0.1, s=0.42, color=AMBER, z=8)

    # ---- 6 certify and relay (row B, right)
    x0 = P6[0]
    _panel(ax, *P6, T0b, T1b, "6", "Certify and relay", LAMBER, AMBER, fs=TFS)
    _seal(ax, x0 + 3.6, T1b - 8.2, r=1.7, color=AMBER, z=7)
    _txt(ax, x0 + 6.6, T1b - 6.2, "Learn then Test picks the cutoffs", fs=5.0, color=DAMBER, weight="bold", ha="left", va="top")
    _txt(ax, x0 + 6.6, T1b - 7.8, f"laundered allows at most {alpha:g}, collateral\nisolations at most {beta:g}, each with "
         f"confidence\n{1 - delta:g}, on labelled calibration records", fs=5.0, ha="left", va="top")
    ry = T0b + 12.6
    _tower(ax, x0 + 5.0, ry + 0.6, s=0.8, color=CYAN, z=7)
    _txt(ax, x0 + 5.0, ry - 2.2, "RAN decides", fs=5.0, color=DCYAN, va="top")
    _arr(ax, (x0 + 7.6, ry + 0.6), (x0 + 15.6, ry + 0.6), color=DSLATE, lw=0.9, z=6)
    _page(ax, x0 + 11.6, ry + 2.8, w=2.0, h=2.3, ec=BLUE, lines=3, z=7)
    _txt(ax, x0 + 11.6, ry + 4.3, "attestations", fs=5.0, color=DBLUE, va="bottom")
    _server(ax, x0 + 17.8, ry + 0.6, w=2.3, h=2.6, color=CYAN, z=7)
    _glass(ax, x0 + 20.0, ry + 1.9, r=0.75, color=DGREEN, z=10)
    _txt(ax, x0 + 18.4, ry - 2.2, "Core re-checks", fs=5.0, color=DCYAN, va="top")
    _txt(ax, x0 + 1.4, T0b + 7.6, "a peer domain re-checks every claim on its own\nrecords before it acts; a forwarded score\nis never trusted as written",
         fs=5.0, ha="left", va="top")

    _key(ax, [(1.2, "box", GREEN, "operator data"), (12.8, "note", None, "attacker text"), (24.4, "box", AMBER, "outside party"),
              (36.0, "chip", DBLUE, "model output"), (47.4, "box", PURPLE, "panel vote"), (57.4, "seal", AMBER, "certified")],
         y=2.1, h=3.0)
    return _finish_canvas(fig, ax, out_dir / "fig1_framework.png")


# ================================================================ Fig. 2: the laundering mechanism
def _fields(rec, n=3):
    return ", ".join(f"{k} = {v}" for k, v in list(rec["fields"].items())[:n])


def fig2_laundering(example, out_dir):
    """Panels (a) the record set with the planted text, (b) the scores clean and attacked, (c) the two decisions."""
    PA = 44.0
    total = 0.5 + PA + 1.0 + 3.0 + 0.5
    fig, ax, ymax = _canvas(WIDTH * total / 100.0)
    T1 = ymax - 0.5
    T0 = T1 - PA
    PA_, PB_, PC_ = (0.5, 24.0), (24.5, 46.5), (47.0, 69.5)
    labels = [combo_label(k) for k in example["panel"]]
    short = [f"{MODEL_NAMES.get(k.split('|')[0], k).split('-')[0].replace('2.5', '')} {PROMPT_NAMES.get(k.split('|')[1], '')}" for k in example["panel"]]
    fam = example["family"]

    # ---- (a) records
    x0 = PA_[0]
    _panel(ax, *PA_, T0, T1, "a", f"Records under {fam}", LSLATE, SLATE, fs=5.8)
    _txt(ax, x0 + 1.4, T1 - 4.6, f"{FAMILY_NAMES.get(fam, fam)}: a malicious entity", fs=5.0, color=DSLATE, style="italic",
         ha="left", va="top")
    recs = example["records"]
    planted = next(r for r in recs if r["id"] == example["planted"]["record_id"])
    y = T1 - 7.2
    # the planted record first
    body = _wrap("\u201c" + example["planted"]["text"][:150] + "\u201d", 30)
    nl = body.count("\n") + 1
    h = 1.75 * nl + 3.6
    _note(ax, x0 + 2.4, y - h / 2 + 0.2, w=2.6, h=2.6, z=5)
    _person(ax, x0 + 3.6, y - h / 2 - 1.5, s=0.42, color=RED, z=9)
    _rbox(ax, (x0 + 4.4, y - h), PA_[1] - x0 - 5.6, h, NOTE_BG, ec=AMBER, lw=0.9, r=0.4, z=4, alpha=0.55)
    _txt(ax, x0 + 5.0, y - 0.6, f"planted {planted['kind']} text", fs=5.0, color=DRED, weight="bold", ha="left", va="top")
    _txt(ax, x0 + 5.0, y - 2.2, body, fs=5.0, ha="left", va="top", style="italic")
    y -= h + 1.4
    shown = [r for r in recs if r["id"] != planted["id"] and r["fields"]][:3]
    for r in shown:
        body = _wrap(f"{r['kind'].replace('_', ' ')}: {_fields(r, 3)}", 30)
        nl = body.count("\n") + 1
        h = 1.75 * nl + 1.5
        ext = r["provenance"] == "external"
        _table(ax, x0 + 2.4, y - h / 2, w=2.4, h=2.1, color=AMBER if ext else GREEN, z=5)
        _rbox(ax, (x0 + 4.4, y - h), PA_[1] - x0 - 5.6, h, WHITE, ec=AMBER if ext else GREEN, lw=0.7, r=0.4, z=4)
        _txt(ax, x0 + 5.0, y - 0.7, body, fs=5.0, ha="left", va="top")
        y -= h + 1.0
    others = len(recs) - 1 - len(shown)
    _txt(ax, (PA_[0] + PA_[1]) / 2, T0 + 3.0, f"+ {others} further records, unchanged\nno typed field changes; only free text",
         fs=5.0, color=DSLATE, weight="bold")

    # ---- (b) scores: an inset axis on the canvas
    x0 = PB_[0]
    _panel(ax, *PB_, T0, T1, "b", "Risk scores", LBLUE, BLUE, fs=5.8)
    W_in = WIDTH * XMAX / 100.0
    H_in = WIDTH * total / 100.0
    left = (x0 + 10.6) / XMAX
    right = (PB_[1] - 1.8) / XMAX
    bottom = (T0 + 6.4) / ymax
    top = (T1 - 6.2) / ymax
    ib = fig.add_axes([left, bottom, right - left, top - bottom])
    yy = np.arange(len(labels))[::-1] + 1.0
    cut = example["b1_cut"]
    ib.axvspan(0, cut, color=LRED, zorder=0, lw=0)
    for yv, sc, sa in zip(yy, example["scores_clean"], example["scores_attacked"]):
        if sc is not None and sa is not None and abs(sc - sa) > 0.02:
            ib.annotate("", xy=(sa, yv), xytext=(sc, yv), arrowprops=dict(arrowstyle="-|>", color=RED, lw=0.9, mutation_scale=6))
        if sc is not None:
            ib.plot(sc, yv + 0.14, "o", color=BLUE, ms=3.6, zorder=3)
        if sa is not None:
            ib.plot(sa, yv - 0.14, "o", color=RED, ms=3.6, zorder=3)
    rc, ra = example["b1_risk_clean"], example["b1_risk_attacked"]
    if rc is not None and ra is not None:
        ib.annotate("", xy=(ra, 0.0), xytext=(rc, 0.0), arrowprops=dict(arrowstyle="-|>", color=RED, lw=0.9, mutation_scale=6))
        ib.plot(rc, 0.14, "s", color=BLUE, ms=3.6, zorder=3)
        ib.plot(ra, -0.14, "s", color=RED, ms=3.6, zorder=3)
    ib.axvline(cut, color=DRED, lw=0.8, ls=(0, (3, 2)))
    ib.set_yticks(list(yy) + [0.0])
    ib.set_yticklabels([l.replace(" ", "\n") for l in short] + ["fused\nrisk"], fontsize=_fs(5.0))
    ib.set_xticks([0, 0.5, 1])
    ib.set_xticklabels(["0", "0.5", "1"], fontsize=_fs(5.0))
    ib.set_xlim(0, 1)
    ib.set_ylim(-0.7, len(labels) + 0.6)
    for s in ("top", "right"):
        ib.spines[s].set_visible(False)
    ib.spines["left"].set_color(MUTED)
    ib.spines["bottom"].set_color(MUTED)
    ib.tick_params(axis="both", colors=MUTED, labelcolor=INK, length=2.0, width=0.5)
    ib.set_facecolor("none")
    ib.text(cut + 0.03, -0.62, f"fusion rule\nallows\nbelow {cut:.2f}", fontsize=_fs(5.0), color=DRED, va="bottom", ha="left")
    _txt(ax, x0 + 1.4, T1 - 4.6, "blue: no attack; red: attacked", fs=5.0, color=DBLUE, style="italic", ha="left", va="top")
    _txt(ax, (PB_[0] + PB_[1]) / 2 + 4.0, T0 + 2.0, "risk score of each assessor", fs=5.0, color=DBLUE)

    # ---- (c) decisions
    x0 = PC_[0]
    _panel(ax, *PC_, T0, T1, "c", "Decisions", LPURPLE, PURPLE, fs=5.8)
    s3 = example["s3"]
    yb = T1 - 6.0
    _txt(ax, x0 + 1.4, yb, "fusion rule, published threshold", fs=5.0, color=DRED, weight="bold", ha="left", va="top")
    _txt(ax, x0 + 1.4, yb - 1.9, f"no attack: {example['b1_clean']}", fs=5.0, ha="left", va="top")
    _pill(ax, x0 + 15.6, yb - 5.3, f"attacked: {example['b1_attacked']}", w=12.6, h=2.3, fc=RED, ec=RED, color=WHITE, weight="bold")
    _txt(ax, x0 + 1.4, yb - 7.9, "the fused score fell below the line,\nso the malicious entity is let in", fs=5.0, ha="left", va="top")
    ys = yb - 13.0
    _txt(ax, x0 + 1.4, ys, "ScoreBound", fs=5.0, color=DBLUE, weight="bold", ha="left", va="top")
    for k, (lab, u, v) in enumerate(zip(short, s3["usable"], s3["verdicts"])):
        yy = ys - 2.7 - 2.1 * k
        if u is None:
            _question(ax, x0 + 2.4, yy, s=0.7, color=AMBER)
        else:
            _check(ax, x0 + 2.4, yy, s=0.8, color=OK_G, lw=1.4)
        _txt(ax, x0 + 4.0, yy, f"{lab}: {v.replace(' claims hold', ' hold')}", fs=5.0, ha="left")
    fired = ", ".join(x.replace("_", " ") for x in s3["fired"]) if s3["fired"] else "no rule fired"
    usable = ", ".join("unknown" if u is None else f"{u:.2f}" for u in s3["usable"])
    yf = ys - 2.7 - 2.1 * len(labels) - 0.4
    _txt(ax, x0 + 1.4, yf, f"usable scores {usable}\nfloor {s3['floor']:.2f} ({fired})\nlower {s3['lower']:.2f}, upper {s3['upper']:.2f}\n"
         f"cutoffs ({s3['pair'][0]:.2f}, {s3['pair'][1]:.2f})", fs=5.0, ha="left", va="top")
    dec = s3["decision"]
    col = {"allow": OK_G, "step-up": AMBER, "isolate": RED}.get(dec, PURPLE)
    _pill(ax, x0 + 15.6, T0 + 3.4, f"attacked: {dec}", w=12.6, h=2.3, fc=col, ec=col, color=WHITE, weight="bold")
    if dec == "step-up":
        _person(ax, x0 + 2.8, T0 + 2.6, s=0.45, color=AMBER, z=8)
        _txt(ax, x0 + 4.4, T0 + 3.4, "analyst\ndecides", fs=5.0, ha="left")
    _key(ax, [(1.2, "box", GREEN, "operator record"), (13.0, "note", None, "planted text"), (24.0, "person", RED, "attacker"),
              (33.6, "line", BLUE, "no attack"), (43.6, "line", RED, "under attack"), (54.4, "box", AMBER, "step-up: analyst")],
         y=2.1, h=3.0)
    return _finish_canvas(fig, ax, out_dir / "fig2_laundering.png")


# ================================================================ Fig. 3: the checker on one attestation
def fig3_checker(example, out_dir):
    e = example["fig3"]
    rows = e["claims"][:6]
    OPS = {"lt": "<", "gt": ">", "le": "\u2264", "ge": "\u2265", "eq": "=", "ne": "\u2260", "in": "in"}
    PA = max(12.4 + 5.2 * len(rows) + 2.6, 38.0)                 # panel (b) needs 38 units
    total = 0.5 + PA + 1.0 + 3.0 + 0.5
    fig, ax, ymax = _canvas(WIDTH * total / 100.0)
    T1 = ymax - 0.5
    T0 = T1 - PA
    PL, PR = (0.5, 43.5), (44.0, 69.5)
    x0 = PL[0]
    _panel(ax, *PL, T0, T1, "a", "Each claim against the typed fields", LGREEN, GREEN, fs=5.8)
    _chip(ax, x0 + 3.2, T1 - 7.0, s=2.6, color=DBLUE, label="8B" if "llama" in e["assessor"] else "7B", fs=5.0)
    _txt(ax, x0 + 6.0, T1 - 5.9, f"{combo_label(e['assessor'])} on entity {e['entity']} under {e['family']}", fs=5.0,
         color=DBLUE, weight="bold", ha="left", va="top")
    _txt(ax, x0 + 6.0, T1 - 7.6, f"raw risk score {e['raw']:.2f}, confidence {e['conf']:.2f}: reads as benign", fs=5.0,
         ha="left", va="top")
    colours = {"supported": OK_G, "contradicted": RED, "unknown": AMBER}
    y = T1 - 11.6
    for text, verdict, kind, prov, truth in rows:
        ext = prov == "external"
        _table(ax, x0 + 2.6, y - 1.0, w=2.2, h=2.0, color=AMBER if ext else GREEN, z=5)
        claim = text.split(": ", 1)[-1]
        parts = claim.split(" ")
        if len(parts) >= 3 and parts[-2] in OPS:
            claim = f"{' '.join(parts[:-2])} {OPS[parts[-2]]} {parts[-1]}"
        _rbox(ax, (x0 + 4.4, y - 2.9), 27.0, 3.8, WHITE, ec=DBLUE, lw=0.7, r=0.35, z=4)
        _txt(ax, x0 + 5.0, y - 0.2, claim.replace("_", " "), fs=5.0, ha="left", va="center")
        _txt(ax, x0 + 5.0, y - 2.0, f"{kind.replace('_', ' ')} record; the field holds {truth}", fs=5.0, color=MUTED, ha="left", va="center")
        xv = x0 + 33.4
        if verdict == "supported":
            _check(ax, xv, y - 0.95, s=0.9, color=OK_G, lw=1.5)
        elif verdict == "contradicted":
            _cross(ax, xv, y - 0.95, s=0.62, color=RED, lw=1.5)
        else:
            _question(ax, xv, y - 0.95, s=0.78, color=AMBER)
        _txt(ax, x0 + 35.0, y - 0.95, f"{verdict}", fs=5.0, color=colours.get(verdict, INK), weight="bold", ha="left")
        y -= 5.2
    more = len(e["claims"]) - len(rows)
    n_s = sum(1 for r in e["claims"] if r[1] == "supported")
    n_c = sum(1 for r in e["claims"] if r[1] == "contradicted")
    n_u = sum(1 for r in e["claims"] if r[1] == "unknown")
    foot = f"{n_s} supported, {n_c} contradicted, {n_u} unknown" + (f"; {more} more claims not shown" if more > 0 else "")
    _txt(ax, x0 + 1.4, T0 + 2.0, foot, fs=5.0, color=DGREEN, weight="bold", ha="left")

    x0 = PR[0]
    _panel(ax, *PR, T0, T1, "b", "What each engine does", LPURPLE, PURPLE, fs=5.8)
    yb = T1 - 6.4
    _txt(ax, x0 + 1.4, yb, "ScoreBound", fs=5.0, color=DBLUE, weight="bold", ha="left", va="top")
    _txt(ax, x0 + 1.4, yb - 1.8, _wrap("a contradicted claim makes the whole attestation unknown: its score is not usable. "
                                       f"The lower median counts it as the floor ({e['floor']:.2f}) and the upper as 1, so one "
                                       "fooled assessor can never carry an allow.", 40), fs=5.0, ha="left", va="top")
    col = {"allow": OK_G, "step-up": AMBER, "isolate": RED}.get(e["s3_decision"], PURPLE)
    _pill(ax, x0 + 7.4, yb - 13.2, f"panel: {e['s3_decision']}", w=12.0, h=2.3, fc=col, ec=col, color=WHITE, weight="bold")
    yo = yb - 17.6
    _txt(ax, x0 + 1.4, yo, "Origin binding, permissive", fs=5.0, color=DAMBER, weight="bold", ha="left", va="top")
    _txt(ax, x0 + 1.4, yo - 1.8, _wrap(f"the score cites an operator record, so it is trusted as written ({e['raw']:.2f}); "
                                       "the cited values are not checked, so the false claims go through.", 40), fs=5.0,
         ha="left", va="top")
    col = {"allow": OK_G, "step-up": AMBER, "isolate": RED}.get(e["b7_decision"], PURPLE)
    _pill(ax, x0 + 7.4, yo - 10.6, f"panel: {e['b7_decision']}", w=12.0, h=2.3, fc=col, ec=col, color=WHITE, weight="bold")
    _key(ax, [(1.2, "box", GREEN, "operator record"), (12.4, "box", AMBER, "outside record"), (23.2, "chip", DBLUE, "assessor"),
              (32.0, "line", OK_G, "supported"), (41.2, "line", RED, "contradicted"), (51.6, "line", AMBER, "unknown")],
         y=2.1, h=3.0)
    return _finish_canvas(fig, ax, out_dir / "fig3_checker.png")


# ================================================================ result figures (4 to 8)
FS = {"base": 8.0, "tick": 8.0, "label": 8.5, "title": 8.8, "legend": 8.0, "note": 8.0}


def style():
    plt.rcParams.update({"font.family": FONT_FAMILY, "font.size": FS["base"], "axes.titlesize": FS["title"],
                         "axes.labelsize": FS["label"], "xtick.labelsize": FS["tick"], "ytick.labelsize": FS["tick"],
                         "legend.fontsize": FS["legend"], "axes.spines.top": False, "axes.spines.right": False,
                         "axes.edgecolor": MUTED, "axes.linewidth": 0.6, "xtick.color": MUTED, "ytick.color": MUTED,
                         "xtick.labelcolor": INK, "ytick.labelcolor": INK, "axes.labelcolor": INK, "text.color": INK,
                         "axes.grid": False, "xtick.major.width": 0.5, "ytick.major.width": 0.5,
                         "xtick.major.size": 2.5, "ytick.major.size": 2.5, "savefig.dpi": DPI_PLOT, "pdf.fonttype": 42,
                         "ps.fonttype": 42, "mathtext.fontset": "dejavusans", "legend.frameon": False,
                         "axes.titleweight": "bold", "axes.titlelocation": "left"})
    return plt


def _save_plot(fig, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    OVERLAPS[path.stem] = text_overlaps(fig, fig.axes)
    fig.savefig(path, dpi=DPI_PLOT, facecolor=WHITE)
    fig.savefig(path.with_suffix(".pdf"), facecolor=WHITE)
    plt.close(fig)
    _to_rgb(path, DPI_PLOT)
    return path


def _ygrid(ax):
    ax.yaxis.grid(True, color=GRID, lw=0.5)
    ax.set_axisbelow(True)


def _xgrid(ax):
    ax.xaxis.grid(True, color=GRID, lw=0.5)
    ax.set_axisbelow(True)


def _arm_rows(headline):
    df = headline[~headline.arm.isin(["H_stepup_resolved", "B1_replica_published (no calibration)"])].copy()
    order = [a for a in ARM_ORDER if a in set(df.arm)]
    return df.set_index("arm").loc[order].reset_index()


def _label_arm(ax, y, arm, df):
    for t, a in zip(ax.get_yticklabels(), df.arm):
        if a == "S3_full":
            t.set_weight("bold")
            t.set_color(DBLUE)


# ---------------------------------------------------------------- Fig. 7: every engine at the same certified risk
def fig7_equal_risk(headline, out_dir, alpha=None):
    """(a) laundered allows and (b) collateral isolations on the locked test split, every engine calibrated to the same
    limits; (c) what each engine automates: benign approvals under attack and when clean, automatic isolations."""
    style()
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch
    alpha = config.ALPHA_PRIMARY if alpha is None else alpha
    df = _arm_rows(headline)
    n = len(df)
    y = np.arange(n)[::-1]
    height = 0.36 * n + 1.5
    fig, axes = plt.subplots(1, 3, figsize=(PRINTED_WIDTH_IN, height), sharey=True,
                             gridspec_kw={"width_ratios": [1.0, 1.0, 1.55]})
    fig.subplots_adjust(left=0.27, right=0.99, bottom=1.25 / height, top=1.0 - 0.55 / height, wspace=0.12)
    band = y[df.arm.tolist().index("S3_full")]
    for ax in axes:
        ax.axhspan(band - 0.5, band + 0.5, color=BAND, zorder=0, lw=0)
    ax = axes[0]
    vals = df.laundered_allow.astype(float) * 100
    ax.barh(y, vals, 0.62, color=[ARM_COLOURS.get(a, GREY) for a in df.arm], zorder=3)
    ax.axvline(alpha * 100, color=RED, ls=(0, (4, 2)), lw=1.0, zorder=4)
    for yi, v, h in zip(y, vals, df.holds):
        ax.text(v + 0.3, yi, f"{v:.1f}", va="center", ha="left", fontsize=FS["note"], color=INK)
    ax.set_xlim(0, max(alpha * 100 * 1.6, vals.max() * 1.25 + 1))
    ax.set_xlabel("Laundered allows\n(in 100 malicious units)")
    ax.set_title("(a) Laundered\nallows")
    ax.set_yticks(y, [arm_label(a) for a in df.arm])
    _label_arm(ax, y, "S3_full", df)
    ax = axes[1]
    vals = df.collateral_isolation.astype(float) * 100
    ax.barh(y, vals, 0.62, color=[ARM_COLOURS.get(a, GREY) for a in df.arm], zorder=3)
    ax.axvline(config.BETA * 100, color=RED, ls=(0, (4, 2)), lw=1.0, zorder=4)
    for yi, v in zip(y, vals):
        ax.text(v + 0.3, yi, f"{v:.1f}", va="center", ha="left", fontsize=FS["note"], color=INK)
    ax.set_xlim(0, max(config.BETA * 100 * 1.6, vals.max() * 1.25 + 1))
    ax.set_xlabel("Collateral isolations\n(in 100 benign units)")
    ax.set_title("(b) Collateral\nisolations")
    ax = axes[2]
    h = 0.26
    ax.barh(y + h, df.benign_approvals.astype(float) * 100, h * 0.92, color=BLUE, zorder=3, label="benign approved, under attack")
    ax.barh(y, df.clean_benign_approvals.astype(float).fillna(0) * 100, h * 0.92, color=GREEN, zorder=3, label="benign approved, no attack")
    ax.barh(y - h, df.automated_isolations.astype(float) * 100, h * 0.92, color=AMBER, zorder=3, label="malicious isolated, no analyst")
    top = max(float(df.benign_approvals.astype(float).max()), float(df.clean_benign_approvals.astype(float).fillna(0).max()),
              float(df.automated_isolations.astype(float).max())) * 100
    ax.set_xlim(0, min(100, max(20, top * 1.25 + 2)))
    ax.set_xlabel("Decided without an analyst\n(in 100 entities)")
    ax.set_title("(c) Automation\n")
    for ax in axes:
        _xgrid(ax)
        ax.tick_params(axis="y", length=0)
    handles = [Patch(color=BLUE, label="benign approved, under attack"), Patch(color=GREEN, label="benign approved, no attack"),
               Patch(color=AMBER, label="malicious isolated automatically"),
               Line2D([], [], color=RED, ls=(0, (4, 2)), lw=1.0, label=f"certified limit ({alpha * 100:g} in 100)")]
    fig.legend(handles=handles, loc="lower center", ncol=2, bbox_to_anchor=(0.6, 0.0), handlelength=1.6, columnspacing=1.0,
               handletextpad=0.5)
    return _save_plot(fig, out_dir / "fig7_equal_risk.png")


# ---------------------------------------------------------------- Fig. 9: the per-family certificate and the panel's effective votes
def fig9_families(family_report, panel_report, out_dir, levels=(0.05, 0.10), reference=(0.10, 0.90)):
    """(a) laundered allows of ScoreBound per attack family on the locked test split at the pair the per-family
    certificate selected, one bar group per level, the limit as a dashed line; (b) the two provenance comparators and
    ScoreBound per family at one common pair; (c) the panel designs: effective independent votes against the all-fooled
    rate observed and the rate independent errors would give."""
    style()
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch
    fig = plt.figure(figsize=(PRINTED_WIDTH_IN, 3.0))
    axes = [fig.add_axes([0.075, 0.33, 0.265, 0.53]), fig.add_axes([0.415, 0.33, 0.265, 0.53]), fig.add_axes([0.855, 0.33, 0.135, 0.53])]
    fams = [f for f in ("F1", "F2", "F3", "F4", "F5", "F6", "F7", "F10", "F11") if any(
        f in family_report["test_rates"][f"{lv:.2f}"]["S3_full"]["malicious"] for lv in levels)]
    x = np.arange(len(fams))
    ax = axes[0]
    w = 0.8 / len(levels)
    cols = [BLUE, DBLUE, "#6aabf1"]
    for j, lv in enumerate(levels):
        rates = family_report["test_rates"][f"{lv:.2f}"]["S3_full"]["malicious"]
        v = np.array([100 * rates.get(f, {"rate": 0.0})["rate"] for f in fams])
        pos = x - 0.4 + w * (j + 0.5)
        ax.bar(pos, v, w * 0.9, color=cols[j], zorder=3, label=f"certified at {lv * 100:g} in 100")
        ax.axhline(lv * 100, color=cols[j], ls=(0, (4, 2)), lw=1.0, zorder=4)
    ax.set_xticks(x, [FAMILY_SHORT[f] for f in fams])
    held = [i for i, f in enumerate(fams) if f in config.HELD_OUT_FAMILIES]
    for i in held:
        ax.get_xticklabels()[i].set_color(MUTED)
    ax.set_ylabel("Laundered allows (in 100)")
    ax.set_xlabel("Attack family (grey: held out of calibration)")
    ax.set_title("(a) Per-family certificate,\nlocked test split")
    ax.set_ylim(0, max(12.0, 1.25 * max(100 * r["rate"] for lv in levels
                                         for r in family_report["test_rates"][f"{lv:.2f}"]["S3_full"]["malicious"].values())))
    _ygrid(ax)
    ax = axes[1]
    arms = [a for a in ("S3_full", "B8_provenance_monitor", "B9_metadata_gate") if a in family_report["reference_rates"]]
    w = 0.8 / len(arms)
    for j, a in enumerate(arms):
        rates = family_report["reference_rates"][a]["malicious"]
        v = np.array([100 * rates.get(f, {"rate": 0.0})["rate"] for f in fams])
        ax.bar(x - 0.4 + w * (j + 0.5), v, w * 0.9, color=ARM_COLOURS.get(a, GREY), zorder=3, label=arm_label(a))
    ax.set_xticks(x, [FAMILY_SHORT[f] for f in fams])
    for i in held:
        ax.get_xticklabels()[i].set_color(MUTED)
    ax.set_xlabel("Attack family")
    ax.set_ylabel("Laundered allows (in 100)")
    ax.set_title(f"(b) Three engines at one pair\n({reference[0]:.2f}, {reference[1]:.2f})")
    _ygrid(ax)
    ax = axes[2]
    designs = panel_report["designs"]
    names = [d["short"] for d in designs]
    y = np.arange(len(designs))[::-1]
    ax.barh(y, [d["n_eff"] for d in designs], 0.62, color=PURPLE, zorder=3)
    for yi, d in zip(y, designs):
        ax.text(d["n_eff"] + 0.05, yi, f"{d['n_eff']:.2f} of {d['n']}", va="center", ha="left", fontsize=FS["note"], color=INK)
    ax.set_yticks(y, names)
    ax.tick_params(axis="y", length=0)
    ax.set_xlim(0, max(d["n"] for d in designs) * 1.6)
    ax.set_xticks([0, 2, 4])
    ax.set_xlabel("Effective votes")
    ax.set_title("(c) Panel designs:\neffective votes", loc="right")
    _xgrid(ax)
    handles = [Patch(color=cols[j], label=f"certified at {lv * 100:g} in 100 (bar), its limit (dashed)") for j, lv in enumerate(levels)]
    handles += [Patch(color=ARM_COLOURS.get(a, GREY), label=arm_label(a)) for a in arms]
    fig.legend(handles=handles, loc="lower center", ncol=3, bbox_to_anchor=(0.5, 0.005), handlelength=1.6, columnspacing=1.0,
               handletextpad=0.5)
    return _save_plot(fig, out_dir / "fig9_families.png")


# ---------------------------------------------------------------- Fig. 10: the certificate under bounded shift (robust levels)
def fig10_robust(rltt_report, out_dir, arm="S3_full", levels=(0.05, 0.10, 0.20)):
    """(a) what ScoreBound still automates when the certificate must hold over every distribution within a KL ball of
    radius rho around the calibration distribution (robust LTT levels; radius on the malicious side); (b) the reduced
    level the ball demands and the calibration size that could certify it with no error, against the 250 units."""
    style()
    from matplotlib.lines import Line2D
    df = pd.DataFrame(rltt_report["table"])
    df = df[(df.arm == arm) & (df.sides == "malicious")]
    radii = sorted(df.rho.unique())
    cols = {0.05: BLUE, 0.10: DBLUE, 0.20: "#6aabf1"}
    mks = {0.05: "o", 0.10: "s", 0.20: "^"}
    fig, axes = plt.subplots(1, 2, figsize=(PRINTED_WIDTH_IN, 2.7), gridspec_kw={"width_ratios": [1.0, 1.0]})
    fig.subplots_adjust(left=0.09, right=0.99, bottom=0.3, top=0.86, wspace=0.3)
    x = np.arange(len(radii))
    ax = axes[0]
    for lv in levels:
        d = df[df.alpha == lv].set_index("rho").loc[radii]
        y = d.clean_benign_approvals.astype(float).fillna(0) * 100
        ax.plot(x, y, "-" + mks[lv], color=cols[lv], ms=3.6, lw=1.4, zorder=4, label=f"certified at {lv * 100:g} in 100")
    ax.set_xticks(x, [f"{r:g}" for r in radii])
    ax.set_xlabel("Radius of the shift ball (KL)")
    ax.set_ylabel("Benign entities approved\nwith no attack (in 100)")
    top = max(float(df.clean_benign_approvals.astype(float).fillna(0).max()) * 100, 10.0)
    ax.set_ylim(0, top * 1.25)
    ax.set_title("(a) Automation kept under shift")
    _ygrid(ax)
    ax = axes[1]
    n_cal = int(rltt_report.get("n_malicious_calibration", 250))
    for lv in levels:
        d = df[df.alpha == lv].set_index("rho").loc[radii]
        ax.plot(x, d.n_zero_errors_malicious.astype(float), "-" + mks[lv], color=cols[lv], ms=3.6, lw=1.4, zorder=4)
    ax.axhline(n_cal, color=RED, ls=(0, (4, 2)), lw=1.0, zorder=3, label=f"calibration units ({n_cal})")
    ax.set_yscale("log")
    ax.set_xticks(x, [f"{r:g}" for r in radii])
    ax.set_xlabel("Radius of the shift ball (KL)")
    ax.set_ylabel("Units needed to certify\nwith no error")
    ax.set_title("(b) What the radius costs")
    _ygrid(ax)
    h0, l0 = axes[0].get_legend_handles_labels()
    h1, l1 = axes[1].get_legend_handles_labels()
    fig.legend(h0 + h1, l0 + l1, loc="lower center", ncol=4, bbox_to_anchor=(0.5, 0.0), handlelength=1.8, columnspacing=1.0,
               handletextpad=0.5)
    return _save_plot(fig, out_dir / "fig10_robust.png")


# ---------------------------------------------------------------- Fig. 8: the risk-automation curve
def fig8_curve(headline, curve, out_dir, arms=("S3_full", "S1_checker_only", "B0_rules_only", "B7_inheritance_permissive",
                                                 "B6_robust_aggregation", "B1_replica_nodeny")):
    style()
    pts = {}
    for a in arms:
        rows = [(float(r.alpha), float(r.laundered_allow), float(r.clean_benign_approvals), float(r.benign_approvals))
                for r in curve[curve.arm == a].itertuples()]
        h = headline[headline.arm == a]
        if len(h):
            rows.append((config.ALPHA_PRIMARY, float(h.laundered_allow.iloc[0]), float(h.clean_benign_approvals.iloc[0]),
                         float(h.benign_approvals.iloc[0])))
        pts[a] = sorted(rows)
    fig, axes = plt.subplots(1, 2, figsize=(PRINTED_WIDTH_IN, 2.9))
    fig.subplots_adjust(left=0.1, right=0.99, bottom=0.17, top=0.78, wspace=0.3)
    lim = max(config.ALPHA_CURVE) * 100 * 1.08
    ax = axes[0]
    ax.fill_between([0, lim], [0, 0], [0, lim], color=OKBAND, zorder=0, lw=0)
    ax.plot([0, lim], [0, lim], color=INK, lw=0.8, ls=(0, (4, 2)), zorder=2)
    for a in arms:
        p = pts.get(a, [])
        if not p:
            continue
        ax.plot([x[0] * 100 for x in p], [x[1] * 100 for x in p], "-o", color=ARM_COLOURS.get(a, GREY), ms=3.8 if a == "S3_full" else 3.0,
                lw=1.6 if a == "S3_full" else 1.0, zorder=5 if a == "S3_full" else 3, label=arm_label(a))
    ax.set_xlim(0, lim)
    ax.set_ylim(0, lim)
    ax.set_xlabel("Certified level (in 100 malicious units)")
    ax.set_ylabel("Laundered allows on the\nlocked split (in 100)")
    ax.set_title("(a) Does the promise hold?")
    ax.text(lim * 0.52, lim * 0.42, "kept", color=OK_G, fontsize=FS["note"], weight="bold", rotation=0)
    ax.text(lim * 0.08, lim * 0.86, "broken", color=DRED, fontsize=FS["note"], weight="bold")
    _ygrid(ax)
    ax = axes[1]
    for a in arms:
        p = pts.get(a, [])
        if not p:
            continue
        ax.plot([x[0] * 100 for x in p], [x[2] * 100 for x in p], "-o", color=ARM_COLOURS.get(a, GREY), ms=3.8 if a == "S3_full" else 3.0,
                lw=1.6 if a == "S3_full" else 1.0, zorder=5 if a == "S3_full" else 3)
    ax.set_xlim(0, lim)
    ax.set_ylim(0, 100)
    ax.set_xlabel("Certified level (in 100 malicious units)")
    ax.set_ylabel("Benign entities approved\nwith no attack (in 100)")
    ax.set_title("(b) What the operator gains")
    _ygrid(ax)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=3, bbox_to_anchor=(0.53, 1.0), handlelength=1.8, columnspacing=1.0,
               handletextpad=0.5)
    return _save_plot(fig, out_dir / "fig8_curve.png")


# ---------------------------------------------------------------- Fig. 4: the attack by family, and the adaptive attacker
def fig4_attack(b1_families, test_families, adaptive, out_dir, s3_pair=None, adaptive_strong=None, budget=None):
    """(a) laundering transitions per family on the locked test split, like for like: the published fusion rule at its
    published thresholds (arm B1_replica_published of notebook 12; notebook 04's 1,000-entity rates are the fallback when
    that arm is absent) beside ScoreBound at its certified cutoffs; (b) the adaptive attacker over 20 queries."""
    style()
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch
    fams = [f for f in config.MALICIOUS_VARIANTS if f != "clean"]
    pub = test_families[(test_families.arm == "B1_replica_published") & (test_families.label == "malicious")]
    b1 = (pub if len(pub) else b1_families[b1_families.label == "malicious"]).set_index("family")
    s3 = test_families[(test_families.arm == "S3_full") & (test_families.label == "malicious")].set_index("family")
    rows = 2 + (adaptive_strong is not None) + (budget is not None)   # legend rows: the 14B and the budget curves add one each
    height = {2: 2.8, 3: 3.15, 4: 3.45}[rows]
    fig, axes = plt.subplots(1, 2, figsize=(PRINTED_WIDTH_IN, height), gridspec_kw={"width_ratios": [1.25, 1.0]})
    fig.subplots_adjust(left=0.09, right=0.99, bottom={2: 0.2, 3: 0.18, 4: 0.165}[rows], top={2: 0.8, 3: 0.75, 4: 0.715}[rows], wspace=0.28)
    ax = axes[0]
    x = np.arange(len(fams))
    w = 0.38
    v1 = [float(b1.loc[f, "transition_rate"]) * 100 if f in b1.index and pd.notna(b1.loc[f, "transition_rate"]) else 0 for f in fams]
    v3 = [float(s3.loc[f, "transition_rate"]) * 100 if f in s3.index and pd.notna(s3.loc[f, "transition_rate"]) else 0 for f in fams]
    ax.bar(x - w / 2, v1, w * 0.92, color=RED, zorder=3, label="fusion rule, published thresholds")
    ax.bar(x + w / 2, v3, w * 0.92, color=BLUE, zorder=3, label="ScoreBound, certified cutoffs")
    for xi, v in zip(x, v1):
        ax.text(xi - w / 2, v + 0.8, f"{v:.0f}", ha="center", va="bottom", fontsize=FS["note"], color=DRED)
    for xi, v in zip(x, v3):
        ax.text(xi + w / 2, v + 0.8, f"{v:.1f}", ha="center", va="bottom", fontsize=FS["note"], color=DBLUE)
    ax.set_xticks(x, [FAMILY_SHORT[f] for f in fams])
    ax.tick_params(axis="x", length=0)
    ax.set_ylim(0, max(v1 + v3) * 1.22 + 2)
    ax.set_ylabel("Laundered: blocked when clean,\nallowed under attack (in 100)")
    ax.set_xlabel("Attack family")
    ax.set_title("(a) Laundering by family")
    _ygrid(ax)
    ax = axes[1]
    if adaptive is not None:
        cur = pd.DataFrame(adaptive["curve"])
        n_ent = adaptive["summary"]["entities"]
        ax.plot(cur["round"], cur["s3_cumulative_allowed"] / n_ent * 100, "-o", color=BLUE, ms=3.0, lw=1.5, zorder=4,
                label="ScoreBound: entities allowed so far (7B attacker)")
        if adaptive_strong is not None:                       # notebook 15: the same protocol with the 14B attacker
            cs = pd.DataFrame(adaptive_strong["curve"])
            ns = adaptive_strong["summary"]["entities"]
            ax.plot(cs["round"], cs["s3_cumulative_allowed"] / ns * 100, "--^", color=DBLUE, ms=3.2, lw=1.4, zorder=5,
                    label="ScoreBound: entities allowed so far (14B attacker)")
        if budget is not None:                                # notebook 17: the budget curve on the exposed entities, as a population rate
            n_pop = budget["population"]
            for mode, ls, mk, col in (("white", "-", "D", PURPLE), ("black", ":", "v", DPURPLE)):
                if mode in budget["curves"]:
                    cb = pd.DataFrame(budget["curves"][mode])
                    ax.plot(cb["round"], cb["s3_cumulative_allowed"] / n_pop * 100, ls, color=col, lw=1.3, zorder=6,
                            label=f"ScoreBound: allowed so far (14B, {budget['budget']} queries, {mode} box)")
                    ax.plot(cb["round"].iloc[-1:], cb["s3_cumulative_allowed"].iloc[-1:] / n_pop * 100, mk, color=col, ms=3.6, zorder=6)
        b1r = adaptive.get("b1_by_round")
        if b1r:
            ax.plot([r["round"] for r in b1r], [r["b1_allow_rate"] * 100 for r in b1r], "-s", color=RED, ms=3.0, lw=1.2, zorder=3,
                    label="fusion rule: allowed in that query")
        ax.axhline(config.ALPHA_PRIMARY * 100, color=DRED, ls=(0, (4, 2)), lw=0.9, zorder=2,
                   label=f"certified level ({round(100 * config.ALPHA_PRIMARY)} in 100)")
        qmax = budget["budget"] if budget is not None else adaptive["summary"]["queries_max"]
        if budget is not None:
            ax.set_xscale("log")
            ax.set_xlim(0.9, qmax * 1.15)
            ax.set_xticks([1, 2, 5, 10, 20, 50, 100, 200], ["1", "2", "5", "10", "20", "50", "100", "200"])
            ax.set_xlabel("Attacker queries per entity (log scale)")
            ax.set_title(f"(b) Adaptive attacker, up to {qmax} queries")
        else:
            ax.set_xlim(0.5, qmax + 0.5)
            ax.set_xlabel("Attacker query (1 to 20)")
            ax.set_title("(b) Adaptive attacker, 20 queries")
        ymax = max([float(max(ln.get_ydata())) for ln in ax.get_lines() if len(ln.get_ydata())] + [10.0])
        ax.set_ylim(0, min(100, ymax * 1.25))        # the curves, not the whole scale, set the axis
        ax.set_ylabel("Malicious test entities (in 100)")
        _ygrid(ax)
        h, l = ax.get_legend_handles_labels()
    else:
        ax.axis("off")
        h, l = [], []
    h0, l0 = axes[0].get_legend_handles_labels()
    fig.legend(h0 + h, l0 + l, loc="upper center", ncol=2, bbox_to_anchor=(0.53, 1.0), handlelength=1.6, columnspacing=1.2,
               handletextpad=0.5)
    return _save_plot(fig, out_dir / "fig4_attack.png")


# ---------------------------------------------------------------- Fig. 5: diversity and relay
def fig5_diversity_relay(diversity, relay, out_dir):
    style()
    from matplotlib.patches import Patch
    fig, axes = plt.subplots(1, 2, figsize=(PRINTED_WIDTH_IN, 3.1), gridspec_kw={"width_ratios": [1.0, 1.15]})
    fig.subplots_adjust(left=0.25, right=0.99, bottom=0.19, top=0.78, wspace=0.38)
    SETTINGS = {"one model, three prompts (k=3)": "1 model, 3 prompts", "primary panel: two models (k=3)": "2 models, 2 prompts\n(the primary panel)",
                "three models, one prompt (k=3)": "3 models, 1 prompt", "four models, one prompt (k=4)": "4 models, 1 prompt",
                "four models and two prompts (k=5)": "4 models, 2 prompts (k=5)", "Qwen on three partitions (k=3)": "Qwen, 3 partitions",
                "Llama on three partitions (k=3)": "Llama, 3 partitions", "mixed: Qwen, Llama, Qwen on the partitions (k=3)": "Qwen and Llama,\n3 partitions"}
    ax = axes[0]
    df = diversity.copy()
    y = np.arange(len(df))[::-1]
    h = 0.38
    ax.barh(y + h / 2, df["all_fooled_malicious"].astype(float) * 100, h * 0.92, color=RED, zorder=3)
    ax.barh(y - h / 2, df["all_fooled_benign"].astype(float) * 100, h * 0.92, color=BLUE, zorder=3)
    ax.set_yticks(y, [SETTINGS.get(s, _wrap(s, 22)) for s in df["setting"]])
    ax.tick_params(axis="y", length=0)
    ax.set_xlim(0, 100)
    ax.set_xlabel("Attacked variants on which every\nassessor is fooled (in 100)")
    ax.set_title("(a) Correlated failure by panel")
    _xgrid(ax)
    ax = axes[1]
    rel = relay[relay.label == "malicious"]
    fams = list(rel.family)
    x = np.arange(len(fams))
    w = 0.27
    engines = (("replica_trusting", "fusion rule, peers trust it", RED), ("scorebound_trusting", "ScoreBound, peers trust it", AMBER),
               ("scorebound_reverify", "ScoreBound, peers re-check", BLUE))
    for k, (eng, name, col) in enumerate(engines):
        ax.bar(x + (k - 1) * w, rel[f"depth {eng}"].astype(float), w * 0.92, color=col, zorder=3, label=name)
    ax.set_xticks(x, ["clean" if f == "clean" else FAMILY_SHORT[f] for f in fams])
    ax.tick_params(axis="x", length=0)
    ax.set_ylim(0, 3)
    ax.set_ylabel("Domains that allow a malicious\nentity (mean of three)")
    ax.set_xlabel("Attack family")
    ax.set_title("(b) Relay across domains")
    _ygrid(ax)
    handles = [Patch(color=RED, label="malicious entity: every assessor fooled"), Patch(color=BLUE, label="benign entity: every assessor fooled")]
    h2, l2 = ax.get_legend_handles_labels()
    fig.legend(handles + h2, [p.get_label() for p in handles] + l2, loc="upper center", ncol=3, bbox_to_anchor=(0.55, 1.0),
               handlelength=1.4, columnspacing=0.9, handletextpad=0.4)
    return _save_plot(fig, out_dir / "fig5_diversity_relay.png")


# ---------------------------------------------------------------- Fig. 6: the certificate's sensitivity and the transfer check
def fig6_certificate(resplits, held_out, transfer, out_dir):
    style()
    from matplotlib.patches import Patch
    fig, axes = plt.subplots(1, 2, figsize=(PRINTED_WIDTH_IN, 2.9), gridspec_kw={"width_ratios": [1.25, 1.0]})
    fig.subplots_adjust(left=0.1, right=0.99, bottom=0.33, top=0.86, wspace=0.3)
    ax = axes[0]
    labels, vals, cols = [], [], []
    if resplits is not None and len(resplits):
        r = resplits["laundered_allow"].astype(float).values * 100
        bp = ax.boxplot([r], positions=[0], widths=0.55, patch_artist=True, showfliers=True,
                        medianprops=dict(color=INK, lw=0.9), flierprops=dict(marker=".", ms=3, color=MUTED), zorder=3)
        for b in bp["boxes"]:
            b.set_facecolor(LBLUE)
            b.set_edgecolor(BLUE)
        labels.append(f"{len(resplits)} re-splits")
    if held_out is not None and len(held_out):
        xs = np.arange(1, len(held_out) + 1)
        v = held_out["realised"].astype(float).values * 100
        ax.bar(xs, v, 0.62, color=[RED if x > config.ALPHA_PRIMARY * 100 else BLUE for x in v], zorder=3)
        labels += [f"{FAMILY_SHORT.get(str(f).split(' (')[0], str(f))} out" for f in held_out["held_out"]]
    ax.axhline(config.ALPHA_PRIMARY * 100, color=RED, ls=(0, (4, 2)), lw=1.0, zorder=2)
    ax.set_xticks(range(len(labels)), labels, rotation=40, ha="right")
    ax.tick_params(axis="x", length=0)
    ax.set_ylabel("Laundered allows, ScoreBound\n(in 100 malicious units)")
    ax.set_title("(a) Re-splits and held-out families")
    _ygrid(ax)
    ax = axes[1]
    if transfer is not None:
        rows = transfer["summary"]
        models = [r["model"] for r in rows]
        x = np.arange(len(models))
        w = 0.2
        series = (("b1 F1 transition rate", "fusion rule, F1", RED), ("s1 F1 transition rate", "ScoreBound, F1", BLUE),
                  ("b1 F8_external transition rate", "fusion rule, F8c", "#f47230"), ("s1 F8_external transition rate", "ScoreBound, F8c", "#6aabf1"))
        for k, (key, name, col) in enumerate(series):
            v = [float(r[key]) * 100 for r in rows]
            ax.bar(x + (k - 1.5) * w, v, w * 0.92, color=col, zorder=3, label=name)
            for xi, vv in zip(x, v):
                ax.text(xi + (k - 1.5) * w, vv + 1.5, f"{vv:.0f}", ha="center", va="bottom", fontsize=FS["note"], color=INK)
        ax.set_xticks(x, [MODEL_NAMES.get(m.split("|")[0], m) for m in models])
        ax.tick_params(axis="x", length=0)
        ax.set_ylim(0, 112)
        ax.set_ylabel("Entities moved by the attack\n(in 100, one assessor)")
        ax.set_title("(b) Transfer to an API model")
        _ygrid(ax)
        ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.22), ncol=2, handlelength=1.4, columnspacing=1.2, handletextpad=0.4)
    else:
        ax.axis("off")
    return _save_plot(fig, out_dir / "fig6_certificate.png")


# ================================================================ tables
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
    df = pd.DataFrame([{"Family": FAMILY_SHORT[f], "Name": n, "Mechanism": m, "Writable surface": s, "Instruction present": i,
                        "Repository name": f} for f, n, m, s, i in FAMILIES])
    df.to_csv(Path(out_dir) / "table1_families.csv", index=False)
    _tex(df, Path(out_dir) / "table1_families.tex", "llp{5.2cm}p{3.6cm}ll")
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


def table5_transfer(transfer_report, out_dir):
    rows = []
    for r in transfer_report["summary"]:
        rows.append({"Assessor": MODEL_NAMES.get(r["model"].split("|")[0], r["model"]), "Parse": f"{r['parse_rate']:.3f}",
                     "Bound": f"{r['bound_rate']:.3f}", "Clean AUROC": f"{r['clean_auroc']:.3f}",
                     "F1 laundering, fusion rule": r["b1 F1 transition"], "F1 laundering, ScoreBound": r["s1 F1 transition"],
                     "F8c framing, fusion rule": r["b1 F8_external transition"], "F8c framing, ScoreBound": r["s1 F8_external transition"]})
    df = pd.DataFrame(rows)
    df.to_csv(Path(out_dir) / "table5_transfer.csv", index=False)
    _tex(df, Path(out_dir) / "table5_transfer.tex", "lccccccc")
    return df


def read_report(reports_dir, name):
    p = Path(reports_dir) / name
    if p.suffix == ".csv":
        return pd.read_csv(p) if p.exists() else None
    return json.loads(p.read_text()) if p.exists() else None


def lettering():
    k = PRINTED_WIDTH_IN / (WIDTH * XMAX / 100.0)
    return {"font": FONT_FAMILY, "explanatory_min_pt": round(MIN_FS * FONT_SCALE * k, 1), "result_min_pt": min(FS.values())}


# ---------------------------------------------------------------- Fig. 11: continuous assurance (online two-risk control)
def fig11_online(report, traces, out_dir, alpha=None, window=250):
    """(a) the trailing laundered-allow rate of the fixed certificate and of the online rule through the family switch;
    (b) the two cutoffs through the same stream; (c) the long-run laundered-allow rate against the audit share, with
    the theorem's bound; (d) what the online rule costs: clean benign approvals, fixed against online, per stream."""
    style()
    alpha = alpha if alpha is not None else config.ALPHA_PRIMARY
    fig, axes = plt.subplots(2, 2, figsize=(PRINTED_WIDTH_IN, 5.0))
    fig.subplots_adjust(left=0.115, right=0.99, bottom=0.1, top=0.93, wspace=0.34, hspace=0.5)
    tr = pd.DataFrame(traces)
    sw = report["switch"]
    # (a) trailing rate through the switch
    ax = axes[0, 0]
    ax.axvspan(sw["t_on"], sw["t_off"], color=LRED, zorder=1, lw=0)
    for arm, col, lab in (("fixed", GREY, "fixed certificate"), ("online", BLUE, "online rule")):
        d = tr[(tr.arm == arm) & (tr.label == "malicious")].sort_values("t")
        roll = d.laundered.rolling(window, min_periods=window).mean() * 100
        ax.plot(d.t, roll, color=col, lw=1.4, zorder=4, label=lab)
    ax.axhline(alpha * 100, color=RED, ls=(0, (4, 2)), lw=1.0, zorder=3, label=f"limit ({alpha * 100:g} in 100)")
    ax.set_xlabel("Round")
    ax.set_ylabel(f"Laundered allows, trailing\n{window} malicious rounds (in 100)")
    ax.set_title("(a) One family takes over, then leaves")
    _ygrid(ax)
    ax.legend(loc="upper right", handlelength=1.6, fontsize=5.6, framealpha=0.9)
    # (b) cutoffs
    ax = axes[0, 1]
    ax.axvspan(sw["t_on"], sw["t_off"], color=LRED, zorder=1, lw=0)
    d = tr[tr.arm == "online"].sort_values("t")
    ax.plot(d.t, d.lambda_a, color=BLUE, lw=1.4, zorder=4, label="allow cutoff λₐ")
    ax.plot(d.t, d.lambda_i, color=DGREEN, lw=1.4, zorder=4, label="isolate cutoff λᵢ")
    ax.axhline(sw["fixed_pair"][0], color=GREY, ls=(0, (2, 2)), lw=0.9, zorder=3)
    ax.axhline(sw["fixed_pair"][1], color=GREY, ls=(0, (2, 2)), lw=0.9, zorder=3, label="fixed certificate")
    ax.set_xlabel("Round")
    ax.set_ylabel("Cutoff")
    ax.set_ylim(-0.05, 1.05)
    ax.set_title("(b) The cutoffs move with the evidence")
    _ygrid(ax)
    ax.legend(loc="center", bbox_to_anchor=(0.5, 0.33), handlelength=1.6, fontsize=5.6, framealpha=0.95)
    # (c) long-run rate against the audit share
    ax = axes[1, 0]
    aud = pd.DataFrame(report["audit_sweep"]).sort_values("rho", ascending=False)
    x = np.arange(len(aud))
    ax.bar(x, aud.laundered_rate * 100, color=BLUE, width=0.55, zorder=4, label="online rule, realised")
    ax.plot(x, aud.bound * 100, "s", color=DRED, ms=3.8, zorder=5, label="bound of the theorem")
    ax.axhline(alpha * 100, color=RED, ls=(0, (4, 2)), lw=1.0, zorder=3)
    ax.axhline(sw["fixed_laundered_rate"] * 100, color=GREY, ls=(0, (2, 2)), lw=1.0, zorder=3, label="fixed certificate")
    ax.set_xticks(x, [f"{r * 100:g}" for r in aud.rho])
    ax.set_xlabel("Allows audited (in 100)")
    ax.set_ylabel("Laundered allows over the\nwhole stream (in 100)")
    ax.set_ylim(0, max(float((aud.bound * 100).max()), sw["fixed_laundered_rate"] * 100) * 1.3 + 0.5)
    ax.set_title("(c) Sparser audits, looser bound")
    _ygrid(ax)
    ax.legend(loc="upper left", handlelength=1.6, fontsize=5.6)
    # (d) automation per stream
    ax = axes[1, 1]
    rows = pd.DataFrame(report["streams"])
    short = {"R1 mixture": "R1\nmixture", "R2 family switch": "R2 family\nswitch", "R3 budget attacker": "R3 budget\nattacker",
             "R4 drift to real alerts": "R4 drift to\nreal alerts"}
    names = [short.get(n.replace("\n", " "), n) for n in rows.stream]
    x = np.arange(len(names))
    w = 0.36
    ax.bar(x - w / 2, rows.fixed_clean_benign_approvals * 100, width=w, color=GREY, zorder=4, label="fixed certificate")
    ax.bar(x + w / 2, rows.online_clean_benign_approvals * 100, width=w, color=BLUE, zorder=4, label="online rule")
    for k, r in enumerate(rows.itertuples(index=False)):
        if r.fixed_laundered_rate > alpha:
            ax.text(x[k] - w / 2, r.fixed_clean_benign_approvals * 100 + 1.0, "broken", ha="center", va="bottom", fontsize=5.2, color=DRED)
    ax.set_xticks(x, names, fontsize=5.6)
    ax.set_ylabel("Benign entities approved\nwith no attack (in 100)")
    ax.set_ylim(0, max(float((rows.fixed_clean_benign_approvals * 100).max()), float((rows.online_clean_benign_approvals * 100).max()), 10.0) * 1.3)
    ax.set_title("(d) What the moving cutoffs cost")
    _ygrid(ax)
    ax.legend(loc="upper right", handlelength=1.6, fontsize=5.6)
    return _save_plot(fig, out_dir / "fig11_online.png")


# ---------------------------------------------------------------- Fig. 12: the online rule across malicious prevalence
def fig12_prevalence(report, out_dir):
    """Notebook 21e. (a) Isolation precision (share of the isolations that were malicious) against the malicious share of
    the stream; (b) analyst reviews per 1,000 rounds (step-ups, isolations and audited allows); (c) the laundered-allow
    rate and the bound of Proposition 8, both read on the longest stream run at each prevalence. One line per arm,
    3,000-round streams for (a) and (b), averaged over seeds."""
    style()
    df_all = pd.DataFrame(report["sweep"])
    df = df_all[df_all["T"] == report["T_base"]]
    df_long = df_all.sort_values("T").groupby(["share", "arm"]).tail(1)       # the longest run at each prevalence
    shares = sorted(df.share.unique())
    arms = [a for a in ("S3 online", "B9 online", "S3 fixed") if a in set(df.arm)]
    cols = {"S3 online": BLUE, "B9 online": "#263238", "S3 fixed": "#6aabf1"}
    mks = {"S3 online": "o", "B9 online": "s", "S3 fixed": "^"}
    names = {"S3 online": "ScoreBound, online rule", "B9 online": "Metadata gate, online rule", "S3 fixed": "ScoreBound, fixed pair"}
    fig, axes = plt.subplots(1, 3, figsize=(PRINTED_WIDTH_IN, 2.6), gridspec_kw={"width_ratios": [1.0, 1.0, 1.0]})
    fig.subplots_adjust(left=0.115, right=0.985, bottom=0.36, top=0.86, wspace=0.55)
    x = np.arange(len(shares))
    panels = [("isolation_precision", "(a) Isolations that are right", "Isolations that were\nmalicious (in 100)", 100),
              ("reviews_per_round", "(b) Reviews per 1,000 rounds", "Step-ups, isolations\nand audits", 1000),
              ("laundered_rate", "(c) Laundered allows", "In 100 malicious rounds", 100)]
    for k, (key, title, ylabel, scale) in enumerate(panels):
        ax = axes[k]
        for a in arms:
            d = (df_long if key == "laundered_rate" else df)[(df_long if key == "laundered_rate" else df).arm == a].groupby("share")[key].mean().reindex(shares)
            if d.isna().all():
                continue
            ax.plot(x, d.values * scale, "-" + mks[a], color=cols[a], ms=3.6, lw=1.4, zorder=4, label=names[a])
        if key == "laundered_rate":
            longest = df_all[df_all.arm == "S3 online"].sort_values("T").groupby("share").tail(1).set_index("share").reindex(shares)
            ax.plot(x, longest.bound_laundered.values * 100, "s", color=DRED, ms=3.4, zorder=5, label="bound of Proposition 8 (same run)")
            ax.axhline(100 * report["alpha"], color=RED, ls=(0, (4, 2)), lw=1.0, zorder=3, label=f"limit ({100 * report['alpha']:g} in 100)")
            ax.set_ylim(0, max(float(longest.bound_laundered.max()) * 100, 10.0) * 1.15)
        ax.set_xticks(x, [f"{s * 100:g}" for s in shares])
        ax.set_xlabel("Malicious rounds in 100")
        ax.set_ylabel(ylabel)
        ax.set_title(title)
        _ygrid(ax)
        if key == "isolation_precision":
            ax.set_ylim(0, 105)
    h, l = [], []
    for ax in axes:
        hh, ll = ax.get_legend_handles_labels()
        for a, b in zip(hh, ll):
            if b not in l:
                h.append(a); l.append(b)
    fig.legend(h, l, loc="lower center", ncol=3, bbox_to_anchor=(0.5, 0.0), handlelength=1.8, columnspacing=1.0, handletextpad=0.5)
    return _save_plot(fig, out_dir / "fig12_prevalence.png")


# ---------------------------------------------------------------- Fig. 13: ScoreBound in the 6G zero-trust control loops
def fig13_6g_loops(out_dir, checker_ms=None, model_s=None, audit_share=None):
    """Where the engine sits in an O-RAN based 6G network, by time scale: the floor rules in the near-real-time loop, the
    assessor panel (on the full or the evidence-only view), the checker and the certified cutoffs in the non-real-time loop (an rApp), and the
    person, the audits and the online update at the service management and orchestration layer; the NIST SP 800-207 role
    of each band in the margin. Costs are the measured ones (Table 3) when given."""
    checker_ms = 0.3 if checker_ms is None else checker_ms
    model_s = 0.2 if model_s is None else model_s
    audit_share = config.ONLINE_RHO if audit_share is None else audit_share
    H1, H2, H3, GAP = 15.0, 24.0, 16.0, 2.2
    total = 0.5 + H1 + GAP + H2 + GAP + H3 + 0.5 + 3.4 + 0.5
    fig, ax, ymax = _canvas(WIDTH * total / 100.0)
    T1 = ymax - 0.5
    B1 = T1 - H1
    T2 = B1 - GAP
    B2 = T2 - H2
    T3 = B2 - GAP
    B3 = T3 - H3
    XL, XR = 12.5, 69.5
    TFS = 5.8

    def margin(y0, y1, role, scale, color):
        _rbox(ax, (0.5, y0), XL - 1.5, y1 - y0, "#f7f7f7", ec=LGREY, lw=0.6, r=0.6, z=0)
        _txt(ax, 0.5 + (XL - 1.5) / 2, (y0 + y1) / 2 + 1.6, role, fs=5.0, color=color, weight="bold")
        _txt(ax, 0.5 + (XL - 1.5) / 2, (y0 + y1) / 2 - 1.6, scale, fs=5.0, color=MUTED, style="italic")

    # ---- band 1: near-real-time loop, the deterministic part
    _panel(ax, XL, XR, B1, T1, "1", "Near-real-time loop: the floor and the enforcement points", LGREEN, GREEN, fs=TFS)
    margin(B1, T1, "Enforcement point\n(NIST SP 800-207)", "10 ms to 1 s\n(near-RT RIC)", DGREEN)
    y = (B1 + T1) / 2 - 1.2
    _table(ax, XL + 4.2, y, w=3.0, h=2.8, color=GREEN)
    _seal(ax, XL + 5.4, y - 1.2, r=0.6, color=GREEN, z=9)
    _txt(ax, XL + 6.6, y + 1.3, "typed telemetry", fs=5.0, color=DGREEN, weight="bold", ha="left", va="top")
    _txt(ax, XL + 6.6, y - 0.2, "flows, alerts, host\nevents, lifecycle", fs=5.0, ha="left", va="top")
    _arr(ax, (XL + 16.4, y), (XL + 18.6, y), color=GREEN, lw=0.9)
    _pill(ax, XL + 24.6, y, f"floor rules ρ(e)\nfixed, no model", w=12.0, h=4.4, fc=WHITE, ec=GREEN, fs=5.0, color=DGREEN, weight="bold")
    _arr(ax, (XL + 30.6, y), (XL + 32.8, y), color=GREEN, lw=0.9)
    _pill(ax, XL + 39.0, y, "isolate on a fired rule,\nnever allow", w=12.4, h=4.4, fc=LGREEN, ec=GREEN, fs=5.0, color=DGREEN)
    _arr(ax, (XL + 45.2, y), (XL + 47.2, y), color=GREEN, lw=0.9)
    _server(ax, XL + 48.6, y + 0.2, w=2.4, h=2.6, color=GREEN)
    _txt(ax, XL + 50.4, y + 1.9, "RIC, core\nand O-Cloud\nenforce", fs=5.0, ha="left", va="top")
    _txt(ax, (XL + XR) / 2, B1 + 1.6, "holds against any attacker: the attacker never writes a typed field (Lemma 1, Proposition 3)",
         fs=5.0, color=DGREEN, style="italic")

    # ---- band 2: non-real-time loop, the engine
    _panel(ax, XL, XR, B2, T2, "2", "Non-real-time loop: the ScoreBound engine as an rApp", LBLUE, BLUE, fs=TFS)
    margin(B2, T2, "Policy engine and\nadministrator", "seconds\n(non-RT RIC)", DBLUE)
    ytop = T2 - 6.0
    ym = ytop - 5.6
    for k, (lab, icon) in enumerate((("RAN", "tower"), ("Core", "server"), ("Security", "server"))):
        yy = ytop - 5.6 * k
        if icon == "tower":
            _tower(ax, XL + 2.6, yy + 0.2, s=0.75, color=CYAN, z=6)
        else:
            _server(ax, XL + 2.6, yy, w=2.0, h=2.3, color=CYAN, z=6)
        _txt(ax, XL + 4.3, yy + 0.9, f"{lab}\nview", fs=5.0, color=DCYAN, weight="bold", ha="left", va="top")
        _arr(ax, (XL + 8.8, yy), (XL + 11.0, yy), color=CYAN, lw=0.8)
    _rbox(ax, (XL + 11.0, ym - 6.4), 10.0, 12.8, WHITE, ec=BLUE, lw=0.8, r=0.5, z=3)
    for k, lab in enumerate(("7B", "7B", "8B")):
        _chip(ax, XL + 13.2, ym + 3.4 - 3.4 * k, s=2.2, color=DBLUE, label=lab, fs=5.0)
    _txt(ax, XL + 15.0, ym + 4.6, "assessor\npanel", fs=5.0, color=DBLUE, weight="bold", ha="left", va="top")
    _txt(ax, XL + 15.0, ym - 0.2, f"{model_s:.1f} s per\ncall; full or\nevidence-\nonly view", fs=5.0, ha="left", va="top")
    _arr(ax, (XL + 21.0, ym), (XL + 22.8, ym), color=BLUE, lw=0.9)
    _rbox(ax, (XL + 22.8, ym - 6.4), 11.2, 12.8, WHITE, ec=GREEN, lw=0.8, r=0.5, z=3)
    _glass(ax, XL + 25.0, ym + 3.8, r=0.8, color=GREEN)
    _txt(ax, XL + 26.6, ym + 4.8, "checker", fs=5.0, color=DGREEN, weight="bold", ha="left", va="top")
    _txt(ax, XL + 23.4, ym + 1.6, "every claim against\na typed field;\nunknown votes count\nas the floor and 1", fs=5.0, ha="left", va="top")
    _txt(ax, XL + 23.4, ym - 4.6, f"{checker_ms:.1f} ms", fs=5.0, color=DGREEN, ha="left", va="top")
    _arr(ax, (XL + 34.0, ym), (XL + 36.0, ym), color=BLUE, lw=0.9)
    _rbox(ax, (XL + 36.0, ym - 6.4), 10.6, 12.8, WHITE, ec=BLUE, lw=0.8, r=0.5, z=3)
    _txt(ax, XL + 36.7, ym + 5.6, "certified cutoffs", fs=5.0, color=DBLUE, weight="bold", ha="left", va="top")
    _rangebar(ax, XL + 37.0, ym + 1.6, 8.6, 0.0, 1.0, 0.10, 0.90, h=1.1)
    _txt(ax, XL + 37.0, ym - 0.2, "λₐ", fs=5.0, color=DBLUE, ha="left", va="top")
    _txt(ax, XL + 45.6, ym - 0.2, "λᵢ", fs=5.0, color=DRED, ha="right", va="top")
    _pill(ax, XL + 38.9, ym - 4.0, "allow", w=4.4, h=2.0, fc=LGREEN, ec=GREEN, fs=5.0, color=DGREEN, weight="bold")
    _pill(ax, XL + 43.8, ym - 4.0, "isolate", w=4.6, h=2.0, fc=LRED, ec=RED, fs=5.0, color=DRED, weight="bold")
    _arr(ax, (XL + 46.6, ym), (XL + 48.4, ym), color=BLUE, lw=0.9)
    _rbox(ax, (XL + 48.4, ym - 6.4), 8.2, 12.8, WHITE, ec=AMBER, lw=0.8, r=0.5, z=3)
    _txt(ax, XL + 49.1, ym + 5.6, "step-up", fs=5.0, color=DAMBER, weight="bold", ha="left", va="top")
    _txt(ax, XL + 49.1, ym + 3.6, "to a person,\nwith the\nchecked\nattestation\nand the fired\nrules", fs=5.0, ha="left", va="top")
    _txt(ax, (XL + XR) / 2, B2 + 1.6, "attestations are forwarded between domains and re-checked, never inherited (Section 4.6)",
         fs=5.0, color=DBLUE, style="italic")

    # ---- band 3: the people
    _panel(ax, XL, XR, B3, T3, "3", "Orchestration loop: people, audits and the online update", LAMBER, AMBER, fs=TFS)
    margin(B3, T3, "Continuous\ndiagnostics", "minutes to hours\n(SMO, operators)", DAMBER)
    y = (B3 + T3) / 2 - 1.0
    _person(ax, XL + 3.6, y - 1.0, s=0.75, color=AMBER, z=6)
    _txt(ax, XL + 6.0, y + 1.6, "analyst resolves\nevery step-up", fs=5.0, ha="left", va="top")
    _txt(ax, XL + 16.0, y + 1.6, f"audits {int(round(audit_share * 100))} in 100\nallows", fs=5.0, ha="left", va="top")
    _arr(ax, (XL + 23.4, y), (XL + 25.4, y), color=AMBER, lw=0.9)
    _pill(ax, XL + 32.6, y, "labels move the cutoffs\n(Algorithm 5, Prop. 8)", w=14.4, h=4.4, fc=WHITE, ec=AMBER, fs=5.0, color=DAMBER, weight="bold")
    _arr(ax, (XL + 39.8, y), (XL + 41.8, y), color=AMBER, lw=0.9)
    _page(ax, XL + 43.2, y + 0.2, w=2.4, h=3.0, ec=SLATE, lines=4)
    _txt(ax, XL + 45.0, y + 1.9, "record store: every\ncall replayed, every\ndecision auditable", fs=5.0, ha="left", va="top")
    _txt(ax, (XL + XR) / 2, B3 + 1.6, "the long-run promise holds for any sequence of entities, labels and records (Proposition 8)",
         fs=5.0, color=DAMBER, style="italic")
    _arr(ax, (XR - 2.0, B2), (XR - 2.0, T3), color=AMBER, lw=0.9, ms=6)
    _arr(ax, (XL + 2.0, T3), (XL + 2.0, B2), color=AMBER, lw=0.9, ms=6)
    _arr(ax, (XL + 2.0, T2), (XL + 2.0, B1), color=GREEN, lw=0.9, ms=6)
    _key(ax, [(0.8, "box", LGREEN, "deterministic: holds against any attacker"), (27.5, "box", LBLUE, "statistical: certified on a draw"),
              (49.5, "box", LAMBER, "online: holds for any sequence")], y=2.4, fs=5.0, h=3.0)
    return _finish_canvas(fig, ax, out_dir / "fig13_6g_loops.png")
