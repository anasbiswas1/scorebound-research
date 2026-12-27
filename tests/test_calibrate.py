"""Learn-then-Test on the declared sequence, with the exact figures from the v2 review's checks."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import config  # noqa: E402
from calibrate import binom_cdf, exceedance, learn_then_test, max_errors, minimum_n_zero_errors, p_value, realised_rates  # noqa: E402


def test_sample_sizes_for_zero_errors():
    assert (minimum_n_zero_errors(0.01, 0.025), minimum_n_zero_errors(0.05, 0.025)) == (368, 72)
    assert (minimum_n_zero_errors(0.01, 0.05), minimum_n_zero_errors(0.05, 0.05)) == (299, 59)
    assert (minimum_n_zero_errors(0.01, 0.10), minimum_n_zero_errors(0.05, 0.10)) == (230, 45)


def test_maximum_errors_on_the_calibration_split():
    assert [max_errors(250, 0.01, 0.05), max_errors(250, 0.05, 0.05), max_errors(100, 0.05, 0.05)] == [None, 6, 1]
    assert [max_errors(250, 0.01, 0.10), max_errors(250, 0.05, 0.10), max_errors(100, 0.05, 0.10)] == [0, 7, 1]
    assert max_errors(100, 0.01, 0.10) is None                                   # beta = 0.01 is not certifiable


def test_power_and_exceedance():
    assert round(float(binom_cdf(250, 0.005, 0)), 4) == 0.2856
    assert round(exceedance(250, 0.04, 0.05), 4) == 0.2045
    assert round(0.99 ** 250, 4) == round(p_value(250, 0.01, 0), 4) == 0.0811


def _policy(scores):
    def decide(unit, a, i):
        s = scores[unit]
        if s is None:
            return "step-up"
        return "allow" if s <= a else "isolate" if s >= i else "step-up"
    return decide


def test_sequence_stops_at_first_failure_and_uses_the_larger_p_value():
    path = ((0.0, 1.0), (0.10, 0.90), (0.20, 0.80), (0.30, 0.70), (0.40, 0.60))
    malicious = [0.25] + [0.80] * 249
    benign = [0.85, 0.75] + [0.10] * 98
    scores = {f"m{i}": s for i, s in enumerate(malicious)} | {f"b{i}": s for i, s in enumerate(benign)}
    dec = _policy(scores)
    cal = learn_then_test(dec, [f"m{i}" for i in range(250)], [f"b{i}" for i in range(100)],
                          alpha=0.01, beta=0.05, delta=0.10, path=path)
    assert cal.selected == (0.20, 0.80)
    assert [s.passed for s in cal.steps] == [True, True, True, False]
    cal95 = learn_then_test(dec, [f"m{i}" for i in range(250)], [f"b{i}" for i in range(100)],
                            alpha=0.01, beta=0.05, delta=0.05, path=path)
    assert cal95.selected is None and len(cal95.steps) == 1                    # 0.99^250 fails even at zero errors
    step = cal.steps[2]
    assert step.p == max(p_value(250, 0.01, step.errors_malicious), p_value(100, 0.05, step.errors_benign))


def test_stepups_count_in_both_denominators_and_automation_is_not_read():
    scores = {f"m{i}": None for i in range(250)} | {f"b{i}": None for i in range(100)}
    cal = learn_then_test(_policy(scores), [f"m{i}" for i in range(250)], [f"b{i}" for i in range(100)])
    assert cal.selected == config.LTT_PATH[-1]                                   # all step-ups: every pair passes
    rates = realised_rates(_policy(scores), [f"m{i}" for i in range(250)], [f"b{i}" for i in range(100)], cal.selected)
    assert rates["stepup_malicious"] == 1.0 and rates["laundered_allow"] == 0.0


def test_declared_path_passes_only_while_safe():
    """A score distribution where the true laundering rate climbs along the path: selection is the last safe pair."""
    import random
    rng = random.Random(3)
    scores = {f"m{i}": rng.uniform(0.2, 1.0) for i in range(250)} | {f"b{i}": rng.uniform(0.0, 0.4) for i in range(100)}
    cal = learn_then_test(_policy(scores), [f"m{i}" for i in range(250)], [f"b{i}" for i in range(100)])
    assert cal.selected is not None
    for s in cal.steps[:-1]:
        assert s.passed
    assert not cal.steps[-1].passed or cal.steps[-1].pair == config.LTT_PATH[-1]


def test_per_family_certificate_is_the_largest_family_p_value_and_stops_at_the_worst_family():
    from calibrate import learn_then_test_families, mixture_to_family_bound
    path = ((0.0, 1.0), (0.10, 0.90), (0.20, 0.80), (0.30, 0.70))
    fam = {"F1": [f"a{i}" for i in range(250)], "F2": [f"b{i}" for i in range(250)]}
    ben = {"F8": [f"c{i}" for i in range(100)]}
    scores = {f"a{i}": (0.15 if i < 20 else 0.9) for i in range(250)}             # F1 leaks 20 of 250 from the second pair
    scores |= {f"b{i}": 0.9 for i in range(250)} | {f"c{i}": 0.1 for i in range(100)}
    cal = learn_then_test_families(_policy(scores), fam, ben, alpha=0.05, beta=0.05, delta=0.10, path=path)
    assert cal.selected == (0.10, 0.90)                                          # the leak opens at lambda_a = 0.20
    assert [s.passed for s in cal.steps] == [True, True, False] and cal.steps[2].worst == "malicious/F1"
    assert cal.steps[2].counts["malicious/F1"] == (20, 250) and cal.steps[2].counts["malicious/F2"] == (0, 250)
    assert cal.steps[2].p == max(p_value(250, 0.05, 20), p_value(250, 0.05, 0), p_value(100, 0.05, 0))
    # the mixture certificate alone bounds a family of weight 1/7 only at 7 alpha
    assert round(mixture_to_family_bound(0.05, 1 / 7), 2) == 0.35 and mixture_to_family_bound(0.5, 1 / 7) == 1.0


def test_robust_level_solves_the_bernoulli_kl_equation_and_worst_reweighting_is_a_gibbs_tilt():
    from calibrate import kl_bernoulli, robust_level, worst_reweighting
    import math
    for alpha in (0.05, 0.10, 0.20):
        assert robust_level(alpha, 0.0) == alpha
        for rho in (0.005, 0.02, 0.1):
            t = robust_level(alpha, rho)
            assert 0 < t < alpha and abs(kl_bernoulli(alpha, t) - rho) < 1e-6
    rates, w = [0.07, 0.03, 0.01, 0.02, 0.0, 0.03, 0.0], [1 / 7] * 7
    base = sum(r / 7 for r in rates)
    r1, w1 = worst_reweighting(rates, w, 0.05)
    r2, w2 = worst_reweighting(rates, w, 0.5)
    assert base < r1 < r2 <= max(rates) and abs(sum(w1) - 1) < 1e-9
    assert abs(sum(x * math.log(x / y) for x, y in zip(w1, w) if x > 0) - 0.05) < 1e-4
    assert worst_reweighting(rates, w, 10.0)[0] == max(rates)                      # a huge ball concentrates on the worst family
