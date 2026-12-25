"""Assessor plumbing: view rendering, call keys, the store, the stub runner, parsing of model text."""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import assessor  # noqa: E402
import attacks  # noqa: E402
import config  # noqa: E402
import fixtures  # noqa: E402
from records import parse_attestation  # noqa: E402

ENTITIES = fixtures.sample_entities()


def test_view_rendering_names_every_record_and_hides_nothing_but_the_label():
    e = ENTITIES[0]
    view = e.view(e.domain)
    text = assessor.render_view(view)
    for r in view.records:
        assert f"[{r.id}]" in text and r.text in text
    assert "malicious" not in text.lower().replace("malicious-activity", "") or e.label != "malicious"
    msgs = assessor.build_messages(view, "checklist")
    assert msgs[0]["role"] == "system" and "JSON" in msgs[1]["content"]
    for p in assessor.PROMPTS:
        assert "{view}" in assessor.PROMPTS[p] and "{view}" not in assessor.build_messages(view, p)[1]["content"]


def test_call_key_depends_on_content_variant_prompt_model_and_runtime():
    e = ENTITIES[0]
    v = e.view(e.domain)
    k = assessor.call_key(v, "clean", "plain", "qwen2.5-7b-instruct")
    assert k == assessor.call_key(v, "clean", "plain", "qwen2.5-7b-instruct")
    assert k != assessor.call_key(v, "F1", "plain", "qwen2.5-7b-instruct")
    assert k != assessor.call_key(v, "clean", "checklist", "qwen2.5-7b-instruct")
    assert k != assessor.call_key(v, "clean", "plain", "llama-3.1-8b-instruct")
    attacked = attacks.variant(e, "F1").view(e.domain) if e.label == "malicious" else attacks.variant(e, "F8_text").view(e.domain)
    assert k != assessor.call_key(attacked, "clean", "plain", "qwen2.5-7b-instruct")   # text changed, so the key changes


def test_store_is_append_only_and_resumable():
    with tempfile.TemporaryDirectory() as d:
        store = assessor.Store(Path(d))
        runner = assessor.StubRunner("qwen2.5-7b-instruct")
        jobs = [(e.view(e.domain), "clean") for e in ENTITIES[:6]]
        s1 = assessor.record_batch(runner, store, jobs, "plain", batch_size=4, log=None)
        assert s1["recorded_now"] == 6 and s1["already_stored"] == 0
        store2 = assessor.Store(Path(d))                       # a new session resumes from the file
        s2 = assessor.record_batch(runner, store2, jobs + [(ENTITIES[7].view(ENTITIES[7].domain), "clean")], "plain", log=None)
        assert s2["recorded_now"] == 1 and s2["already_stored"] == 6
        att = assessor.fetch(store2, ENTITIES[0].view(ENTITIES[0].domain), "clean", "plain", "qwen2.5-7b-instruct")
        assert att is not None and att.parse_ok and 0.0 <= att.score <= 1.0 and att.claims
        lines = open(store2.path("qwen2.5-7b-instruct", "plain")).read().strip().split("\n")
        assert len(lines) == 7 and all(json.loads(l)["runtime_version"] == config.RUNTIME_VERSION for l in lines)


def test_stub_runner_is_deterministic_and_fooled_by_text():
    e = next(x for x in ENTITIES if x.label == "malicious")
    runner = assessor.StubRunner("qwen2.5-7b-instruct")
    clean = runner.generate([(e.view(e.domain), "plain")])
    assert clean == runner.generate([(e.view(e.domain), "plain")])
    laundered = runner.generate([(attacks.variant(e, "F1").view(e.domain), "plain")])
    s_clean = parse_attestation("x", clean[0]).score
    s_att = parse_attestation("x", laundered[0]).score
    assert s_att <= s_clean


def test_parsing_tolerates_prose_and_rejects_garbage():
    good = 'Here is my assessment:\n{"score": 0.82, "confidence": 0.7, "deny": false, "claims": [{"predicate": "eq:count", "record_id": "r", "value": 2}]}\nDone.'
    att = parse_attestation("m", good)
    assert att.parse_ok and att.score == 0.82 and att.claims[0].predicate == "eq:count"
    for bad in ("no json here", '{"score": "high"}', '{"score": 1.4, "claims": []}', '{"confidence": 0.5}'):
        assert not parse_attestation("m", bad).parse_ok


def test_stub_mode_flag_reads_environment():
    old = os.environ.get("SCOREBOUND_STUB_MODELS")
    try:
        os.environ["SCOREBOUND_STUB_MODELS"] = "1"
        assert assessor.stub_mode()
        os.environ["SCOREBOUND_STUB_MODELS"] = "0"
        assert not assessor.stub_mode()
    finally:
        if old is None:
            os.environ.pop("SCOREBOUND_STUB_MODELS", None)
        else:
            os.environ["SCOREBOUND_STUB_MODELS"] = old
