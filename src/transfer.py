"""The paid transfer check (plan v3, 5.2; amendment 10): the same plain prompt on one API model for a fixed set of 300
entity-variants, with a smoke run, a cost projection and a hard spending cap. Records go to the same store as the local
models, so the replay code reads them unchanged.
"""
from __future__ import annotations

import os
import time

import config
from assessor import build_messages


def cost_usd(prompt_tokens, completion_tokens, price=None):
    """USD for the given token counts at a (input, output) price per million tokens."""
    p_in, p_out = price or config.API_PRICE_PER_MTOK
    return (prompt_tokens or 0) * p_in / 1e6 + (completion_tokens or 0) * p_out / 1e6


class SpendCapReached(RuntimeError):
    pass


class ApiRunner:
    """Anthropic Messages API with the assessor's system text and plain prompt. Spending is tracked at the guard price
    (the higher published tier); a chunk is refused before it is sent when the guarded spend plus the chunk's projected
    cost would pass the cap, so a paid answer is never thrown away."""

    def __init__(self, model_name=None, cap_usd=None, workers=4, max_tokens=None, key=None, enforce="guard"):
        import anthropic
        self.model_name = model_name or config.API_TRANSFER_MODEL
        self.cap = config.API_SPEND_CAP_USD if cap_usd is None else cap_usd
        self.enforce = enforce                       # "guard": the cap binds the guard-priced spend; "list": the list-priced spend
        self.workers = workers
        self.max_tokens = max_tokens or config.API_MAX_TOKENS
        self.client = anthropic.Anthropic(api_key=key or os.environ["ANTHROPIC_API_KEY"], max_retries=4)
        self.tokens_in = self.tokens_out = 0
        self.calls = 0
        self.per_call_guard = None                   # projected guarded cost of one call, set after the smoke run
        self.temperature = 0.0                       # None when the model refuses the parameter (reported)

    @property
    def spent_guard(self):
        return cost_usd(self.tokens_in, self.tokens_out, config.API_GUARD_PRICE_PER_MTOK)

    @property
    def spent_list(self):
        return cost_usd(self.tokens_in, self.tokens_out, config.API_PRICE_PER_MTOK)

    def _one(self, messages):
        system = messages[0]["content"] if messages[0]["role"] == "system" else None
        turns = [m for m in messages if m["role"] != "system"]
        kw = {"model": self.model_name, "max_tokens": self.max_tokens, "messages": turns}
        if self.temperature is not None:
            kw["temperature"] = self.temperature
        if system:
            kw["system"] = system
        t0 = time.time()
        try:
            r = self.client.messages.create(**kw)
        except Exception as e:                      # a model that fixes its own sampling refuses the parameter
            if "temperature" not in str(e) or "temperature" not in kw:
                raise
            self.temperature = None
            kw.pop("temperature")
            r = self.client.messages.create(**kw)
        text = "".join(b.text for b in r.content if getattr(b, "type", "") == "text")
        return {"text": text, "finish_reason": {"end_turn": "stop", "max_tokens": "length"}.get(r.stop_reason, r.stop_reason),
                "prompt_tokens": r.usage.input_tokens, "completion_tokens": r.usage.output_tokens,
                "latency_s": round(time.time() - t0, 3)}

    @property
    def spent_enforced(self):
        return self.spent_list if self.enforce == "list" else self.spent_guard

    def generate(self, batch):
        if self.per_call_guard is not None:
            projected = self.spent_enforced + self.per_call_guard * len(batch)
            if projected > self.cap:
                raise SpendCapReached(f"refused: {self.enforce}-priced spend {self.spent_enforced:.3f} USD + {len(batch)} calls would pass "
                                      f"the {self.cap} USD cap")
        from concurrent.futures import ThreadPoolExecutor
        msgs = [build_messages(view, p, True) for view, p in batch]
        with ThreadPoolExecutor(max_workers=self.workers) as ex:
            outs = list(ex.map(self._one, msgs))
        for o in outs:
            self.tokens_in += o["prompt_tokens"] or 0
            self.tokens_out += o["completion_tokens"] or 0
            self.calls += 1
        if self.spent_enforced > self.cap:
            raise SpendCapReached(f"{self.enforce}-priced spend {self.spent_enforced:.3f} USD passed the cap")
        return outs


class StubApiRunner(ApiRunner):
    """Offline stand-in with the same accounting: answers from the local stub and invents token counts."""

    def __init__(self, model_name=None, cap_usd=None, **kw):
        import assessor
        self.model_name = "stub-" + (model_name or config.API_TRANSFER_MODEL or "api")
        self.cap = config.API_SPEND_CAP_USD if cap_usd is None else cap_usd
        self.enforce = kw.get("enforce", "guard")
        self.tokens_in = self.tokens_out = 0
        self.calls = 0
        self.per_call_guard = None
        self._stub = assessor.StubRunner(self.model_name)

    def generate(self, batch):
        if self.per_call_guard is not None and self.spent_enforced + self.per_call_guard * len(batch) > self.cap:
            raise SpendCapReached("refused by the cap (stub)")
        outs = []
        for o in self._stub.generate(batch):
            text = o["text"] if isinstance(o, dict) else o
            outs.append({"text": text, "finish_reason": "stop", "prompt_tokens": 3500, "completion_tokens": 400, "latency_s": 0.0})
            self.tokens_in += 3500
            self.tokens_out += 400
            self.calls += 1
        return outs


def units(bank, n_each=None):
    """The declared transfer set: the first n malicious test entities in id order whose F1 text reaches their view,
    each clean and under F1, and the first n benign test entities in id order, each clean and under F8_external."""
    n = n_each or config.API_TRANSFER_PER_LABEL
    out = []
    for label, (v0, v1) in (("malicious", ("clean", "F1")), ("benign", ("clean", "F8_external"))):
        picked = 0
        for eid in sorted(bank.ids("test", label)):
            c1 = bank.cell(eid, v1)
            if not c1.reached:
                continue
            out += [(eid, v0), (eid, v1)]
            picked += 1
            if picked == n:
                break
    return out
