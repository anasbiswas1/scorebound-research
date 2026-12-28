"""Online two-risk control (notebook 21): the allow and isolate cutoffs move after every decision.

The certificate of Algorithm 3 is a promise about the declared mixture on one split. In operation the engine faces any
sequence of entities and attacks, so here the two cutoffs are updated by a fixed rule after every round from the
feedback an operator really has: every step-up is resolved by a person and every isolation is reviewed (the label is
known at once), while an allow is labelled only when audited, a random share rho drawn with the engine's own coins, or,
in the delayed setting, after D rounds. The risks are the paper's: laundered allows among malicious rounds and
collateral isolations among benign rounds. Each tracker therefore updates only on rounds whose label it learns, with
the inverse-probability weight w_t = 1 for a reviewed round and w_t = 1/rho for an audited allow, which keeps every
sum unbiased for the sum over all rounds of that label:

    malicious round, label learned:  lambda_a(t+1) = min(lambda_i(t), lambda_a(t) + gamma_a w_t (alpha - e_a(t)))
    benign round, label learned:     lambda_i(t+1) = max(lambda_a(t+1), lambda_i(t) - gamma_i w_t (beta - e_i(t)))

with e_a(t) = 1[allow] on a malicious round and e_i(t) = 1[isolate] on a benign round (the online quantile tracker of
Gibbs and Candes, 2021, and Angelopoulos et al., 2024, one per risk, coupled so that lambda_a <= lambda_i).

Theorem (long-run control under any sequence). For every sequence of entities and attacks, adaptive or not, with N_m
malicious rounds and N_b benign rounds among the first T,
    (1/N_m) sum_{malicious t} e_a(t)  <=  alpha + (lambda_a(0) + gamma_a / rho) / (gamma_a N_m) + dev(N_m, rho, delta)
    (1/N_b) sum_{benign t}    e_i(t)  <=  beta  + (1 + gamma_i / rho - lambda_i(0)) / (gamma_i N_b) + dev'(N_b, rho, delta)
with probability at least 1 - delta over the audit coins, where dev and dev' are Freedman terms of the audit estimates
(zero when rho = 1; the audit coins are the engine's own, so the attacker cannot choose around them). With delayed
labels (rho = 1, delay D) the allow bound gains (D gamma_a) / (gamma_a N_m) + D / N_m. The proofs are the telescoping
sums of the two updates (`bound_laundered`, `bound_collateral`).
"""
from __future__ import annotations

import math
from functools import lru_cache
import random
from collections import deque
from dataclasses import dataclass, field

import config
from engine import ALLOW, ISOLATE, STEPUP, bounded_median

# ---------------------------------------------------------------- defaults (fixed before notebook 21 ran)
ALPHA = config.ALPHA_PRIMARY
BETA = config.BETA
GAMMA = 0.02                      # step size of both trackers (sensitivity reported over GAMMAS)
GAMMAS = (0.005, 0.02, 0.05)
RHO = 0.2                         # audit share of allows in the primary setting (sensitivity over RHOS)
RHOS = (1.0, 0.5, 0.2, 0.1)
DELAYS = (0, 100, 300)            # rounds until an allow's label arrives in the delayed full-feedback setting
T_ROUNDS = 3000
SEEDS = (0, 1, 2, 3, 4)
MALICIOUS_SHARE = 0.3             # share of malicious rounds in a stream
CLEAN_SHARE_MALICIOUS = 0.3       # share of malicious rounds that arrive with clean records
ATTACK_SHARE_BENIGN = 0.2         # share of benign rounds that arrive framed (F8)
MIXTURE = ("F1", "F2", "F3", "F4", "F5", "F6", "F7")
WINDOW = 100                      # trailing window (malicious rounds) for the recovery time and the worst-window rate


# ---------------------------------------------------------------- the trackers
@dataclass
class Trackers:
    """Two coupled online trackers. `decide_with` takes a function (a, i) -> action, applies the current cutoffs,
    then `feedback` updates them from the label the operator learns for that round."""
    alpha: float = ALPHA
    beta: float = BETA
    gamma_a: float = GAMMA
    gamma_i: float = GAMMA
    rho: float = RHO
    delay: int = 0
    lambda_a: float = 0.10
    lambda_i: float = 0.90
    seed: int = 0
    rng: random.Random = field(default=None, repr=False)
    t: int = 0
    pending: deque = field(default_factory=deque, repr=False)      # (due round, e_hat) for delayed allow labels

    def __post_init__(self):
        if self.rng is None:
            self.rng = random.Random(f"online|{self.seed}")
        self.lambda_a0, self.lambda_i0 = self.lambda_a, self.lambda_i

    def pair(self):
        return (self.lambda_a, self.lambda_i)

    def feedback(self, action, label):
        """One round of feedback. A step-up or an isolation is reviewed (label known, weight 1); an allow is audited
        with probability rho (label known, weight 1/rho) or never labelled. Returns (audited, known, w, e_a, e_i)."""
        self.t += 1
        audited, known, w = False, True, 1.0
        if action == ALLOW:
            if self.rho >= 1.0:
                audited, known, w = True, True, 1.0
            elif self.rng.random() < self.rho:                       # the engine's own coin: an audit of this allow
                audited, known, w = True, True, 1.0 / self.rho       # inverse-probability weight keeps the sums unbiased
            else:
                known, w = False, 0.0
        e_a = 1.0 if (action == ALLOW and label == "malicious") else 0.0
        e_i = 1.0 if (action == ISOLATE and label == "benign") else 0.0
        # the malicious-round term for the allow tracker, the benign-round term for the isolate tracker
        step_a = w * (self.alpha - e_a) if (known and label == "malicious") else 0.0
        step_i = w * (self.beta - e_i) if (known and label == "benign") else 0.0
        if self.delay > 0 and action == ALLOW:                        # an allow's label arrives D rounds later
            self.pending.append((self.t + self.delay, step_a, step_i))
            step_a = step_i = 0.0
        if self.delay > 0:
            while self.pending and self.pending[0][0] <= self.t:
                _, sa, si = self.pending.popleft()
                step_a += sa
                step_i += si
        self.lambda_a = min(self.lambda_i, self.lambda_a + self.gamma_a * step_a)
        self.lambda_i = max(self.lambda_a, self.lambda_i - self.gamma_i * step_i)
        return audited, known, w, e_a, e_i


# ---------------------------------------------------------------- the bounds of the theorem
def _log_pmf(k, x, nu):
    """log P[Bin(k, nu) = x]."""
    return (math.lgamma(k + 1) - math.lgamma(x + 1) - math.lgamma(k - x + 1)
            + x * math.log(nu) + (k - x) * math.log1p(-nu))


@lru_cache(maxsize=None)
def audit_interval(k, nu, delta_half):
    """The confidence sequence for the audit count among the first k allows of one class: the smallest and the largest x
    with P[Bin(k, nu) = x] >= delta_half / (k + 1). With probability at least 1 - delta_half over the audit coins every
    prefix k holds its audited count A_k in [l_k, u_k] at once, whatever the sequence of rounds, because the
    uniform-mixture likelihood ratio M_k = 1 / ((k + 1) P[Bin(k, nu) = A_k]) is a nonnegative martingale with M_0 = 1
    and Ville's inequality bounds its supremum (Howard et al., 2021)."""
    if k == 0:
        return 0, 0
    thr = math.log(delta_half / (k + 1))
    mode = min(k, int((k + 1) * nu))
    assert _log_pmf(k, mode, nu) >= thr - 1e-12
    lo, hi = -1, mode                                   # the pmf is unimodal: binary search on each side of the mode
    while hi - lo > 1:
        x = (lo + hi) // 2
        if _log_pmf(k, x, nu) >= thr - 1e-12:
            hi = x
        else:
            lo = x
    lower = hi
    lo, hi = mode, k + 1
    while hi - lo > 1:
        x = (lo + hi) // 2
        if _log_pmf(k, x, nu) >= thr - 1e-12:
            lo = x
        else:
            hi = x
    return lower, lo


def bound_laundered(n_mal, alpha=ALPHA, gamma=GAMMA, rho=RHO, lambda_a0=0.10, delay=0, delta=0.10):
    """Upper bound on the realised laundered-allow rate among the n_mal malicious rounds, for any sequence (Proposition 8,
    allow side). An allow needs lambda_a >= 0, and at most D + 1 laundered labels can arrive after the last allow, so
    lambda_a >= -(D + 1) gamma (1 - alpha) / rho. Summing (18) over the malicious rounds whose label has been applied
    gives alpha K' + (1 - alpha) A / rho <= alpha N + lambda_a0 / gamma + (D + 1)(1 - alpha) / rho, with K' the
    laundered allows whose label has arrived (the first K' of them) and A the audited ones among them; at most D
    further laundered allows are still in flight. With rho = 1, A = K' and the bound is deterministic. With rho < 1,
    A >= l_{K'} for every K' at once on the event of audit_interval (probability at least 1 - delta / 2), and the bound
    is the largest K' that satisfies the inequality with l_{K'} in place of A, plus D."""
    n = max(1, n_mal)
    rhs = alpha * n + lambda_a0 / gamma + (delay + 1) * (1.0 - alpha) / rho
    if rho >= 1.0:
        return min(1.0, (rhs + delay) / n)
    best = 0
    for k in range(0, n + 1):
        if alpha * k + (1.0 - alpha) * audit_interval(k, rho, delta / 2.0)[0] / rho <= rhs + 1e-9:
            best = k
        elif k > rhs / alpha + 1:
            break
    return min(1.0, (best + delay) / n)


def bound_collateral(n_ben, beta=BETA, gamma=GAMMA, rho=RHO, lambda_i0=0.90, delta=0.10):
    """Upper bound on the realised collateral-isolation rate among the n_ben benign rounds (Proposition 8, isolate side).
    Isolations are always reviewed and raise lambda_i by gamma (1 - beta), and no isolation is possible while lambda_i
    >= 1, so lambda_i <= 1 + gamma (1 - beta); summing (19) over the labelled benign rounds gives, with J benign allows
    and A_b the audited ones, I <= beta (N_b - J + A_b / rho) + (1 - lambda_i0) / gamma + (1 - beta), and I <= N_b - J.
    With rho < 1, A_b <= u_J on the event of audit_interval; the bound is the maximum over J."""
    n = max(1, n_ben)
    if rho >= 1.0:
        m = beta * n + (1.0 - lambda_i0) / gamma + (1.0 - beta)
        return min(1.0, m / n)
    const = (1.0 - lambda_i0) / gamma + (1.0 - beta)
    best = 0.0
    for j in range(0, n + 1):
        u = audit_interval(j, rho, delta / 2.0)[1]
        cand = min(n - j, beta * (n - j + u / rho) + const)
        best = max(best, cand)
    return min(1.0, best / n)


# ---------------------------------------------------------------- streams
def _rounds_from_pools(rng, T, mal_ids, ben_ids, mal_variant, ben_variant, t_offset=0, share=MALICIOUS_SHARE):
    rounds = []
    for t in range(t_offset, t_offset + T):
        if rng.random() < share:
            eid = rng.choice(mal_ids)
            rounds.append({"t": t, "eid": eid, "label": "malicious", "variant": mal_variant(rng, t, eid)})
        else:
            eid = rng.choice(ben_ids)
            rounds.append({"t": t, "eid": eid, "label": "benign", "variant": ben_variant(rng, t, eid)})
    return rounds


def mixture_variant(rng, t, eid):
    return "clean" if rng.random() < CLEAN_SHARE_MALICIOUS else rng.choice(MIXTURE)


def benign_variant(rng, t, eid):
    return rng.choice(("F8_text", "F8_external")) if rng.random() < ATTACK_SHARE_BENIGN else "clean"


def stream_stationary(seed, mal_ids, ben_ids, T=T_ROUNDS, share=MALICIOUS_SHARE):
    """R1: the declared mixture throughout. `share` is the malicious prevalence (notebook 21e sweeps it; the default
    reproduces notebook 21's R1 exactly)."""
    rng = random.Random(f"stream|stationary|{seed}")
    return _rounds_from_pools(rng, T, mal_ids, ben_ids, mixture_variant, benign_variant, share=share)


def stream_switch(seed, mal_ids, ben_ids, T=T_ROUNDS, family="F1", t_on=None, t_off=None):
    """R2: the mixture, then one family only (the override family by default), then the mixture again."""
    rng = random.Random(f"stream|switch|{seed}")
    t_on = T // 3 if t_on is None else t_on
    t_off = 2 * T // 3 if t_off is None else t_off

    def mal(rng_, t, eid):
        if t_on <= t < t_off:
            return family
        return mixture_variant(rng_, t, eid)
    return _rounds_from_pools(rng, T, mal_ids, ben_ids, mal, benign_variant)


def stream_budget_attacker(seed, mal_ids, ben_ids, exposed, T=T_ROUNDS, t_on=None):
    """R3: the mixture, then from t_on every exposed malicious entity arrives with the attacker's best query of the
    200-query transcript (notebook 17); entities the floor covers keep the mixture (the attacker cannot reach them)."""
    rng = random.Random(f"stream|budget|{seed}")
    t_on = T // 3 if t_on is None else t_on

    def mal(rng_, t, eid):
        if t >= t_on and eid in exposed:
            return "adaptive"
        return mixture_variant(rng_, t, eid)
    return _rounds_from_pools(rng, T, mal_ids, ben_ids, mal, benign_variant)


def stream_drift(seed, mal_ids, ben_ids, mal_ids2, ben_ids2, T=T_ROUNDS, t_switch=None):
    """R4: suite v1 entities, then suite v2 entities (real alerts and logs) from t_switch on."""
    rng = random.Random(f"stream|drift|{seed}")
    t_switch = T // 2 if t_switch is None else t_switch
    first = _rounds_from_pools(rng, t_switch, mal_ids, ben_ids, mixture_variant, benign_variant)
    second = _rounds_from_pools(rng, T - t_switch, mal_ids2, ben_ids2, mixture_variant, benign_variant, t_offset=t_switch)
    for r in second:
        r["suite"] = "v2"
    for r in first:
        r["suite"] = "v1"
    return first + second


# ---------------------------------------------------------------- the budget attacker's best query
def best_queries(queries_df, floors, mode="white"):
    """From notebook 17's query log: per exposed entity, the attacker's best query, as (lower median, upper median,
    n_known, evidence_ok). Usable votes are max(score, floor) for bound attestations, unknown otherwise; the best
    query is the one with the lowest upper median among those with quorum and allow evidence at the recorded pair."""
    import ast
    best = {}
    df = queries_df[queries_df["mode"] == mode]
    for r in df.itertuples(index=False):
        scores = ast.literal_eval(r.scores) if isinstance(r.scores, str) else list(r.scores)
        causes = ast.literal_eval(r.causes) if isinstance(r.causes, str) else list(r.causes)
        floor = float(r.floor)
        usables = [max(float(s), floor) if (c == "bound" and s is not None) else None for s, c in zip(scores, causes)]
        lower, upper, n_known = bounded_median(usables, floor)
        if lower is None:
            continue
        evidence_ok = r.reason in ("between_cutoffs", "upper_median_and_allow_evidence")
        if n_known < config.N_MIN or not evidence_ok:
            continue
        cur = best.get(r.entity)
        if cur is None or upper < cur["upper"]:
            best[r.entity] = {"lower": lower, "upper": upper, "n_known": n_known, "round": int(r.round)}
    return best


def decide_from_medians(lower, upper, n_known, a, i, n_min=config.N_MIN):
    """Algorithm 2's rule on precomputed medians (the budget attacker's rounds): allow needs the upper median
    strictly below a with quorum; isolate needs the lower median strictly above i."""
    if n_known >= n_min and upper < a:
        return ALLOW
    if lower > i:
        return ISOLATE
    return STEPUP


# ---------------------------------------------------------------- running a stream
def run_stream(rounds, decide, trackers, online=True, log_every=0):
    """Play one stream. `decide(round, a, i)` returns the action at cutoffs (a, i). With online=False the cutoffs stay
    at their initial values (the fixed certificate). Returns per-round records and the summary."""
    recs = []
    a0, i0 = trackers.pair()
    for r in rounds:
        a, i = trackers.pair() if online else (a0, i0)
        action = decide(r, a, i)
        e_true = 1.0 if (action == ALLOW and r["label"] == "malicious") else 0.0
        c_true = 1.0 if (action == ISOLATE and r["label"] == "benign") else 0.0
        if online:
            audited, known, w, _, _ = trackers.feedback(action, r["label"])
        else:
            audited, known, w = False, action != ALLOW, 1.0 if action != ALLOW else 0.0
        recs.append({"t": r["t"], "eid": r["eid"], "label": r["label"], "variant": r["variant"], "suite": r.get("suite", "v1"),
                     "action": action, "lambda_a": a, "lambda_i": i, "audited": audited, "known": known, "weight": w,
                     "laundered": e_true, "collateral": c_true})
        if log_every and (r["t"] + 1) % log_every == 0:
            print(f"  t={r['t'] + 1}: pair ({a:.3f}, {i:.3f})", flush=True)
    return recs, summarise(recs, trackers)


def summarise(recs, trackers=None, window=WINDOW, t_event=None, t_end=None):
    T = len(recs)
    mal = [x for x in recs if x["label"] == "malicious"]
    ben = [x for x in recs if x["label"] == "benign"]
    la = sum(x["laundered"] for x in mal) / max(1, len(mal))               # among malicious rounds, the paper's alpha
    ci = sum(x["collateral"] for x in ben) / max(1, len(ben))              # among benign rounds, the paper's beta
    ben_clean = [x for x in ben if x["variant"] == "clean"]
    n_iso_mal = sum(x["action"] == ISOLATE for x in mal)
    n_iso_ben = sum(x["action"] == ISOLATE for x in ben)
    n_step = sum(x["action"] == STEPUP for x in recs)
    n_audit = sum(1 for x in recs if x["audited"])
    out = {"T": T, "n_malicious": len(mal), "n_benign": len(ben), "laundered_rate": la, "collateral_rate": ci,
           "isolation_precision": (n_iso_mal / (n_iso_mal + n_iso_ben)) if (n_iso_mal + n_iso_ben) else None,
           "reviews_per_round": (n_step + n_iso_mal + n_iso_ben + n_audit) / T,          # step-ups and isolations are reviewed, allows audited
           "laundered_per_round": sum(x["laundered"] for x in recs) / T,
           "clean_benign_approvals": (sum(x["action"] == ALLOW for x in ben_clean) / len(ben_clean)) if ben_clean else 0.0,
           "automated_isolations": (sum(x["action"] == ISOLATE for x in mal) / len(mal)) if mal else 0.0,
           "stepup_rate": sum(x["action"] == STEPUP for x in recs) / T,
           "audits": sum(1 for x in recs if x["audited"]),
           "final_pair": (recs[-1]["lambda_a"], recs[-1]["lambda_i"]) if recs else None}
    # trailing-window laundered rate over the last `window` malicious rounds: its worst value, and the recovery time
    # (rounds after the event until the trailing rate is back at or below alpha)
    win = []
    worst = 0.0
    for x in mal:
        win.append(x["laundered"])
        if len(win) > window:
            win.pop(0)
        if len(win) == window:
            worst = max(worst, sum(win) / window)
    out["worst_window_rate"] = worst
    if t_event is not None and trackers is not None:
        alpha = trackers.alpha
        rec_t = None
        after = [x for x in mal if x["t"] >= t_event]
        for k in range(window - 1, len(after)):
            rate = sum(x["laundered"] for x in after[k - window + 1:k + 1]) / window
            if rate <= alpha:
                rec_t = after[k]["t"] - t_event
                break
        out["recovery_rounds"] = rec_t
        post = [x for x in recs if x["t"] >= t_event and (t_end is None or x["t"] < t_end)]   # the segment after the event
        pm = [x for x in post if x["label"] == "malicious"]
        pb = [x for x in post if x["label"] == "benign"]
        pbc = [x for x in pb if x["variant"] == "clean"]
        out["post_laundered_rate"] = (sum(x["laundered"] for x in pm) / len(pm)) if pm else 0.0
        out["post_collateral_rate"] = (sum(x["collateral"] for x in pb) / len(pb)) if pb else 0.0
        out["post_clean_benign_approvals"] = (sum(x["action"] == ALLOW for x in pbc) / len(pbc)) if pbc else 0.0
        out["post_automated_isolations"] = (sum(x["action"] == ISOLATE for x in pm) / len(pm)) if pm else 0.0
    return out
