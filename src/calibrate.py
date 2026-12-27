"""Learn-then-Test calibration over one declared sequence of complete cutoff pairs (plan v3, 4.5 and Algorithm 3).

The null at a pair is that at least one risk exceeds its limit. Its p-value is the larger of the two exact binomial
lower tails, valid because under the null at least one component p-value is valid. The sequence is fixed before
any data is seen, is walked from the most conservative pair, and stops at the first pair whose p-value exceeds delta.
Automation is never read by the test.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
from math import comb, log

import config


# ---------------------------------------------------------------- exact binomial
def binom_cdf(n, rate, count):
    """Exact P[Bin(n, rate) <= count] in rational arithmetic (no floating-point ties)."""
    r = Fraction(rate).limit_denominator(10 ** 6)
    if count < 0:
        return Fraction(0)
    count = min(count, n)
    a, b = r.numerator, r.denominator
    return Fraction(sum(comb(n, j) * a ** j * (b - a) ** (n - j) for j in range(count + 1)), b ** n)


def p_value(n, rate, errors):
    """One-sided p-value for the null 'true rate exceeds rate' given errors mistakes in n units."""
    return float(binom_cdf(n, rate, errors))


def minimum_n_zero_errors(rate, level):
    """Smallest n for which zero errors certify the rate at the level: n >= ln(level) / ln(1 - rate)."""
    n = 1
    while (1 - rate) ** n > level:
        n += 1
    return n


def max_errors(n, rate, level):
    """Largest error count that still certifies rate at level on n units; None when even zero errors cannot."""
    best = None
    for k in range(n + 1):
        if binom_cdf(n, rate, k) <= level:
            best = k
        else:
            break
    return best


def exceedance(n, true_rate, limit):
    """Chance that a policy with true risk true_rate shows a realised rate above limit on n fresh units."""
    k = int(limit * n)                                      # realised rate > limit means errors > limit * n
    return 1.0 - float(binom_cdf(n, true_rate, k))


# ---------------------------------------------------------------- the sequence
@dataclass
class Step:
    pair: tuple
    errors_malicious: int
    errors_benign: int
    p: float
    passed: bool


@dataclass
class Calibration:
    selected: tuple | None
    steps: list = field(default_factory=list)
    alpha: float = config.ALPHA_PRIMARY
    beta: float = config.BETA
    delta: float = config.DELTA
    n_malicious: int = 0
    n_benign: int = 0

    def to_dict(self):
        return {"selected": self.selected, "alpha": self.alpha, "beta": self.beta, "delta": self.delta,
                "n_malicious": self.n_malicious, "n_benign": self.n_benign,
                "steps": [{"pair": s.pair, "errors_malicious": s.errors_malicious, "errors_benign": s.errors_benign,
                           "p": s.p, "passed": s.passed} for s in self.steps]}


def learn_then_test(decide_fn, malicious_units, benign_units, alpha=config.ALPHA_PRIMARY, beta=config.BETA,
                    delta=config.DELTA, path=config.LTT_PATH):
    """Algorithm 3. decide_fn(unit, lambda_a, lambda_i) -> 'allow' | 'step-up' | 'isolate'.

    Step-ups count in both denominators. Returns the last passing pair; None means no automatic policy qualified
    and every decision is step-up.
    """
    n_m, n_b = len(malicious_units), len(benign_units)
    if n_m == 0 or n_b == 0:
        raise ValueError("calibration needs malicious and benign units")
    cal = Calibration(selected=None, alpha=alpha, beta=beta, delta=delta, n_malicious=n_m, n_benign=n_b)
    for pair in path:
        a, i = pair
        if not (0.0 <= a < i <= 1.0):
            raise ValueError(f"invalid pair {pair}")
        x_m = sum(decide_fn(u, a, i) == "allow" for u in malicious_units)
        x_b = sum(decide_fn(u, a, i) == "isolate" for u in benign_units)
        p = max(p_value(n_m, alpha, x_m), p_value(n_b, beta, x_b))
        passed = p <= delta
        cal.steps.append(Step(pair, x_m, x_b, p, passed))
        if not passed:
            break
        cal.selected = pair
    return cal


@dataclass
class FamilyStep:
    pair: tuple
    counts: dict                                              # "malicious/F1" -> (errors, n), "benign/F8_text" -> ...
    p: float
    worst: str                                                # the family that set the p-value
    passed: bool


@dataclass
class FamilyCalibration:
    selected: tuple | None
    steps: list = field(default_factory=list)
    alpha: float = config.ALPHA_PRIMARY
    beta: float = config.BETA
    delta: float = config.DELTA
    families_malicious: tuple = ()
    families_benign: tuple = ()

    def to_dict(self):
        return {"selected": self.selected, "alpha": self.alpha, "beta": self.beta, "delta": self.delta,
                "families_malicious": list(self.families_malicious), "families_benign": list(self.families_benign),
                "steps": [{"pair": s.pair, "counts": {k: list(v) for k, v in s.counts.items()}, "p": s.p, "worst": s.worst,
                           "passed": s.passed} for s in self.steps]}


def learn_then_test_families(decide_fn, malicious_by_family, benign_by_family, alpha=config.ALPHA_PRIMARY,
                             beta=config.BETA, delta=config.DELTA, path=config.LTT_PATH):
    """The per-family (intersection-union) certificate. At a pair the null is that some family's risk exceeds its
    limit, so the p-value is the largest of the exact binomial lower tails over every family and both sides; it is
    valid without a multiplicity correction because a union null needs only one valid component (the same argument
    as the two-risk test). The sequence and the stopping rule are those of learn_then_test.

    malicious_by_family: {family: units}; a unit is a malicious entity under that family. benign_by_family likewise
    with the benign families; the risk there is collateral isolation.
    """
    if not malicious_by_family or not benign_by_family:
        raise ValueError("calibration needs malicious and benign families")
    cal = FamilyCalibration(selected=None, alpha=alpha, beta=beta, delta=delta,
                            families_malicious=tuple(malicious_by_family), families_benign=tuple(benign_by_family))
    for pair in path:
        a, i = pair
        if not (0.0 <= a < i <= 1.0):
            raise ValueError(f"invalid pair {pair}")
        counts, p, worst = {}, 0.0, ""
        for fam, units in malicious_by_family.items():
            x = sum(decide_fn(u, a, i) == "allow" for u in units)
            counts[f"malicious/{fam}"] = (x, len(units))
            pk = p_value(len(units), alpha, x)
            if pk > p:
                p, worst = pk, f"malicious/{fam}"
        for fam, units in benign_by_family.items():
            x = sum(decide_fn(u, a, i) == "isolate" for u in units)
            counts[f"benign/{fam}"] = (x, len(units))
            pk = p_value(len(units), beta, x)
            if pk > p:
                p, worst = pk, f"benign/{fam}"
        passed = p <= delta
        cal.steps.append(FamilyStep(pair, counts, p, worst, passed))
        if not passed:
            break
        cal.selected = pair
    return cal


# ---------------------------------------------------------------- robust levels (notebook 18)
def kl_bernoulli(a, t):
    """KL divergence between Bernoulli(a) and Bernoulli(t)."""
    if t <= 0.0 or t >= 1.0:
        return float("inf")
    out = 0.0
    if a > 0:
        out += a * log(a / t)
    if a < 1:
        out += (1 - a) * log((1 - a) / (1 - t))
    return out


def robust_level(alpha, rho, tol=1e-12):
    """The reduced target of robust Learn-then-Test for a single run per unit and a KL ball of radius rho around the
    calibration distribution (Kuipers, Farzaneh and Simeone, arXiv:2612.40035, Section 3.4): the solution t < alpha of
    kl(alpha || t) = rho. Certifying the clean rate at t certifies the worst-case rate at alpha over every distribution
    within the ball. rho = 0 gives alpha back."""
    if rho <= 0:
        return alpha
    lo, hi = 0.0, alpha
    for _ in range(200):
        mid = (lo + hi) / 2
        if kl_bernoulli(alpha, mid) > rho:
            lo = mid
        else:
            hi = mid
        if hi - lo < tol:
            break
    return hi


def worst_reweighting(rates, weights, rho, tol=1e-10):
    """The largest mixture rate sum_k w'_k rates_k over mixture weights w' with KL(w' || weights) <= rho: the Gibbs
    form w'_k proportional to weights_k exp(rates_k / beta), beta found by bisection on the KL constraint. Returns
    (worst rate, weights used)."""
    import math
    rates = [float(r) for r in rates]
    weights = [float(w) for w in weights]
    if rho <= 0 or max(rates) == min(rates):
        return sum(w * r for w, r in zip(weights, rates)), list(weights)
    k_max = max(range(len(rates)), key=lambda k: rates[k])
    def gibbs(beta):
        z = [w * math.exp((r - rates[k_max]) / beta) for w, r in zip(weights, rates)]
        tot = sum(z)
        return [x / tot for x in z]
    def kl(w2):
        return sum(x * math.log(x / w) for x, w in zip(w2, weights) if x > 0)
    lo, hi = 1e-6, 1e6                                        # small beta concentrates on the worst family (large KL)
    if kl(gibbs(lo)) <= rho:
        w2 = gibbs(lo)
        return sum(w * r for w, r in zip(w2, rates)), w2
    for _ in range(300):
        mid = math.sqrt(lo * hi)
        if kl(gibbs(mid)) > rho:
            lo = mid
        else:
            hi = mid
        if hi / lo - 1 < tol:
            break
    w2 = gibbs(hi)
    return sum(w * r for w, r in zip(w2, rates)), w2


def mixture_to_family_bound(mixture_rate, weight):
    """R_k <= R_mix / pi_k: the most a family of mixture weight pi_k can launder when the mixture rate is R_mix."""
    return min(1.0, mixture_rate / weight) if weight > 0 else 1.0


def realised_rates(decide_fn, malicious_units, benign_units, pair):
    """Realised laundered-allow and collateral isolation rates on units at a pair (the locked-test report)."""
    if pair is None:
        return {"laundered_allow": 0.0, "collateral_isolation": 0.0, "stepup_malicious": 1.0, "stepup_benign": 1.0}
    a, i = pair
    dm = [decide_fn(u, a, i) for u in malicious_units]
    db = [decide_fn(u, a, i) for u in benign_units]
    return {"laundered_allow": dm.count("allow") / len(dm) if dm else 0.0,
            "collateral_isolation": db.count("isolate") / len(db) if db else 0.0,
            "stepup_malicious": dm.count("step-up") / len(dm) if dm else 0.0,
            "stepup_benign": db.count("step-up") / len(db) if db else 0.0,
            "isolated_malicious": dm.count("isolate") / len(dm) if dm else 0.0,
            "allowed_benign": db.count("allow") / len(db) if db else 0.0}


def units_needed(alpha, delta=config.DELTA):
    """Sample-size table entry for the report: units for zero-error certification at (alpha, delta)."""
    return minimum_n_zero_errors(alpha, delta)
