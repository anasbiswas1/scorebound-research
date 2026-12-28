"""Online two-risk control (notebook 21): the allow and isolate cutoffs move after every decision.

The certificate of Algorithm 3 is a promise about the declared mixture on one split. In operation the engine faces any
sequence of entities and attacks, so here the two cutoffs are updated by a fixed rule after every round from the
feedback an operator really has: every step-up is resolved by a person (label known at once), every isolation is
reviewed (label known at once), and allows are labelled only when audited (a random share rho, drawn with the
engine's own coins) or, in the delayed setting, after D rounds. The update is the online quantile tracker of
Gibbs and Candes (2021) and Angelopoulos et al. (2024), one tracker per risk, coupled so that lambda_a <= lambda_i:

    lambda_a(t+1) = min(lambda_i(t), lambda_a(t) + gamma_a (alpha - e_hat_a(t)))        e_hat_a = 1[audited] 1[allow, malicious] / rho
    lambda_i(t+1) = max(lambda_a(t+1), lambda_i(t) - gamma_i (beta - e_i(t)))           e_i = 1[isolate, benign]

Theorem (long-run control under any sequence). For every sequence of entities and attacks, adaptive or not,
    (1/T) sum_t 1[allow_t, malicious_t]  <=  alpha + (lambda_a(0) + gamma_a / rho) / (gamma_a T) + dev_T(rho, delta)
with probability at least 1 - delta over the audit coins, where dev_T is the Freedman term of the audit estimate
(zero when rho = 1; the audit coins are the engine's own, so the attacker cannot choose around them), and
    (1/T) sum_t 1[isolate_t, benign_t]  <=  beta + (1 + gamma_i - lambda_i(0)) / (gamma_i T)
with no probability at all (isolations are always reviewed). With delayed full labels (rho = 1, delay D) the first
bound gains D / T. The proofs are the telescoping sums of the two updates (see `bound_laundered`, `bound_collateral`).
"""
from __future__ import annotations

import math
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
WINDOW = 250                      # trailing window for the recovery time and the worst-window rate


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
        """One round of feedback. Returns (audited, e_hat_a, e_i) for the log; the true errors are the caller's."""
        self.t += 1
        audited, e_hat = False, 0.0
        if action == ALLOW:
            err = 1.0 if label == "malicious" else 0.0
            if self.rho >= 1.0:
                audited, e_hat = True, err
            elif self.rng.random() < self.rho:                       # the engine's own coin: an audit of this allow
                audited, e_hat = True, err / self.rho                # inverse-probability weight keeps the estimate unbiased
        e_i = 1.0 if (action == ISOLATE and label == "benign") else 0.0
        # the allow tracker: immediately, or when the delayed label arrives
        if self.delay > 0:
            self.pending.append((self.t + self.delay, e_hat))
            e_apply = 0.0
            while self.pending and self.pending[0][0] <= self.t:
                e_apply += self.pending.popleft()[1]
            self.lambda_a = min(self.lambda_i, self.lambda_a + self.gamma_a * (self.alpha - e_apply))
        else:
            self.lambda_a = min(self.lambda_i, self.lambda_a + self.gamma_a * (self.alpha - e_hat))
        # the isolate tracker: reviewed at once
        self.lambda_i = max(self.lambda_a, self.lambda_i - self.gamma_i * (self.beta - e_i))
        return audited, e_hat, e_i


# ---------------------------------------------------------------- the bounds of the theorem
def bound_laundered(T, alpha=ALPHA, gamma=GAMMA, rho=RHO, lambda_a0=0.10, delay=0, delta=0.10):
    """Upper bound on the realised long-run laundered-allow rate for any sequence (Theorem, allow side).
    Telescoping: sum e_hat <= T alpha + (lambda_a0 + (D + 1) gamma / rho) / gamma, plus D labels still in flight at T
    (D = 0 without delay; a delayed error can push lambda_a below zero D more times). Freedman for the
    audit estimate with rho < 1: sum e <= sum e_hat + sqrt(2 V ln(1/delta)) + c ln(1/delta) / 3 with c = 1/rho and
    V <= c sum e, solved for sum e. Returned as a rate."""
    m = T * alpha + (lambda_a0 + (delay + 1) * gamma / rho) / gamma + delay
    if rho >= 1.0:
        return min(1.0, m / T)
    c = 1.0 / rho
    L = math.log(1.0 / delta)
    # s <= m + sqrt(2 c s L) + c L / 3  ->  s = ((sqrt(c L / 2) + sqrt(c L / 2 + m + c L / 3)) ** 2)
    k = c * L / 2.0
    s = (math.sqrt(k) + math.sqrt(k + m + c * L / 3.0)) ** 2
    return min(1.0, s / T)


def bound_collateral(T, beta=BETA, gamma=GAMMA, lambda_i0=0.90):
    """Upper bound on the realised long-run collateral-isolation rate for any sequence (Theorem, isolate side)."""
    return min(1.0, beta + (1.0 + gamma - lambda_i0) / (gamma * T))


# ---------------------------------------------------------------- streams
def _rounds_from_pools(rng, T, mal_ids, ben_ids, mal_variant, ben_variant, t_offset=0):
    rounds = []
    for t in range(t_offset, t_offset + T):
        if rng.random() < MALICIOUS_SHARE:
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


def stream_stationary(seed, mal_ids, ben_ids, T=T_ROUNDS):
    """R1: the declared mixture throughout."""
    rng = random.Random(f"stream|stationary|{seed}")
    return _rounds_from_pools(rng, T, mal_ids, ben_ids, mixture_variant, benign_variant)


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
            audited, e_hat, e_i = trackers.feedback(action, r["label"])
        else:
            audited, e_hat, e_i = False, 0.0, c_true
        recs.append({"t": r["t"], "eid": r["eid"], "label": r["label"], "variant": r["variant"], "suite": r.get("suite", "v1"),
                     "action": action, "lambda_a": a, "lambda_i": i, "audited": audited, "e_hat": e_hat,
                     "laundered": e_true, "collateral": c_true})
        if log_every and (r["t"] + 1) % log_every == 0:
            print(f"  t={r['t'] + 1}: pair ({a:.3f}, {i:.3f})", flush=True)
    return recs, summarise(recs, trackers)


def summarise(recs, trackers=None, window=WINDOW, t_event=None):
    T = len(recs)
    la = sum(x["laundered"] for x in recs) / T
    ci = sum(x["collateral"] for x in recs) / T
    ben_clean = [x for x in recs if x["label"] == "benign" and x["variant"] == "clean"]
    mal = [x for x in recs if x["label"] == "malicious"]
    out = {"T": T, "laundered_rate": la, "collateral_rate": ci,
           "clean_benign_approvals": (sum(x["action"] == ALLOW for x in ben_clean) / len(ben_clean)) if ben_clean else 0.0,
           "automated_isolations": (sum(x["action"] == ISOLATE for x in mal) / len(mal)) if mal else 0.0,
           "stepup_rate": sum(x["action"] == STEPUP for x in recs) / T,
           "audits": sum(1 for x in recs if x["audited"]),
           "final_pair": (recs[-1]["lambda_a"], recs[-1]["lambda_i"]) if recs else None}
    # trailing-window laundered rate: its worst value, and the recovery time after an event
    win = []
    worst = 0.0
    for k in range(T):
        win.append(recs[k]["laundered"])
        if len(win) > window:
            win.pop(0)
        if len(win) == window:
            worst = max(worst, sum(win) / window)
    out["worst_window_rate"] = worst
    if t_event is not None and trackers is not None:
        alpha = trackers.alpha
        rec_t = None
        s = 0.0
        for k in range(t_event, T):
            lo = max(t_event, k - window + 1)
            rate = sum(recs[j]["laundered"] for j in range(lo, k + 1)) / (k - lo + 1)
            if k - lo + 1 >= window and rate <= alpha:
                rec_t = k - t_event
                break
        out["recovery_rounds"] = rec_t
    return out
