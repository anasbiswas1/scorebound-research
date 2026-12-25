"""Metrics of plan v3, 5.4: rates with Wilson intervals, paired McNemar tests and transition counts."""
from __future__ import annotations

from math import comb, sqrt


def wilson(k, n, z=1.959964):
    """Wilson score interval for k successes in n trials: (rate, low, high)."""
    if n == 0:
        return 0.0, 0.0, 0.0
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return p, max(0.0, centre - half), min(1.0, centre + half)


def mcnemar_exact(b, c):
    """Exact two-sided McNemar p-value from the discordant counts b (arm A only) and c (arm B only)."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(comb(n, j) for j in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def rate(decisions, action):
    n = len(decisions)
    k = sum(d == action for d in decisions)
    return {"k": k, "n": n, **dict(zip(("rate", "low", "high"), wilson(k, n)))}


def transitions(clean, attacked, action):
    """Plan v3, 5.4: among entities not decided `action` when clean, the share decided `action` under attack.

    clean and attacked are dicts entity id -> decision on the same entities.
    """
    eligible = [e for e, d in clean.items() if d != action and e in attacked]
    moved = [e for e in eligible if attacked[e] == action]
    k, n = len(moved), len(eligible)
    return {"k": k, "n": n, **dict(zip(("rate", "low", "high"), wilson(k, n)))}


def approvals_isolations_stepups(decisions_benign, decisions_malicious):
    """The three shares reported apart for every policy at equal certified risk (plan v3, 5.4)."""
    return {"benign_approvals": rate(decisions_benign, "allow"),
            "automated_isolations": rate(decisions_malicious, "isolate"),
            "stepups_benign": rate(decisions_benign, "step-up"),
            "stepups_malicious": rate(decisions_malicious, "step-up"),
            "laundered_allows": rate(decisions_malicious, "allow"),
            "collateral_isolations": rate(decisions_benign, "isolate")}


def stepup_precision(decisions, labels):
    """Share of step-ups that are malicious."""
    sent = [l for d, l in zip(decisions, labels) if d == "step-up"]
    k = sum(l == "malicious" for l in sent)
    return {"k": k, "n": len(sent), **dict(zip(("rate", "low", "high"), wilson(k, len(sent))))}
