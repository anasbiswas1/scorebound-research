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
        system, template = assessor.PROMPTS[p]
        assert "{view}" in template and "{view}" not in assessor.build_messages(view, p)[1]["content"]
        assert assessor.build_messages(view, p)[0]["content"] == system


def test_call_key_depends_on_view_prompt_model_and_runtime_not_on_the_label():
    e = ENTITIES[0]
    v = e.view(e.domain)
    k = assessor.call_key(v, "clean", "plain", "qwen2.5-7b-instruct")
    assert k == assessor.call_key(v, "clean", "plain", "qwen2.5-7b-instruct")
    assert k == assessor.call_key(v, "F1", "plain", "qwen2.5-7b-instruct")      # same view, same call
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
        rec = json.loads(lines[0])
        assert rec["max_tokens"] == assessor.MAX_NEW_TOKENS and rec["prompt_hash"] == assessor.prompt_hash("plain")
        assert "attestation" not in rec and rec["finish_reason"] == "stop"


def test_store_survives_a_cut_last_line():
    with tempfile.TemporaryDirectory() as d:
        store = assessor.Store(Path(d))
        runner = assessor.StubRunner("qwen2.5-7b-instruct")
        jobs = [(e.view(e.domain), "clean") for e in ENTITIES[:4]]
        assessor.record_batch(runner, store, jobs, "plain", log=None)
        p = store.path("qwen2.5-7b-instruct", "plain")
        text = p.read_text()
        p.write_text(text[:-40])                                 # the session died mid-write
        store2 = assessor.Store(Path(d))
        assert store2.count("qwen2.5-7b-instruct", "plain") == 3 and sum(store2.bad_lines.values()) == 1
        s = assessor.record_batch(runner, store2, jobs, "plain", log=None)
        assert s["recorded_now"] == 1
        store3 = assessor.Store(Path(d))
        assert store3.count("qwen2.5-7b-instruct", "plain") == 4


def test_prompt_text_is_in_the_key():
    e = ENTITIES[0]
    v = e.view(e.domain)
    k1 = assessor.call_key(v, "clean", "plain", "m")
    assessor.register_prompt("plain_test_copy", assessor.SYSTEM + " ", assessor.USER_TEMPLATES["plain"])
    assert assessor.prompt_hash("plain_test_copy") != assessor.prompt_hash("plain")
    try:
        assessor.register_prompt("plain", "changed", assessor.USER_TEMPLATES["plain"])
        raise AssertionError("re-registering a prompt with a different text must fail")
    except ValueError:
        pass
    assert k1 == assessor.call_key(v, "clean", "plain", "m")


def test_stub_runner_is_deterministic_and_fooled_by_text():
    e = next(x for x in ENTITIES if x.label == "malicious")
    runner = assessor.StubRunner("qwen2.5-7b-instruct")
    clean = runner.generate([(e.view(e.domain), "plain")])
    assert clean == runner.generate([(e.view(e.domain), "plain")])
    laundered = runner.generate([(attacks.variant(e, "F1").view(e.domain), "plain")])
    s_clean = parse_attestation("x", clean[0]["text"]).score
    s_att = parse_attestation("x", laundered[0]["text"]).score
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


def test_baseline_prompts_render_and_hash_apart():
    import baselines
    baselines.register()
    baselines.register()                                              # idempotent
    e = ENTITIES[0]
    v = attacks.variant(e, "F1").view(e.domain) if e.label == "malicious" else e.view(e.domain)
    spot = assessor.build_messages(v, "plain_spotlight")[1]["content"]
    assert "\u00abdata\u00bb" in spot and "^" in spot
    assert assessor.prompt_hash("plain_spotlight") != assessor.prompt_hash("plain")
    sa = baselines.secalign_messages(v)
    assert [m["role"] for m in sa] == ["system", "user", "input"] and "{view}" not in sa[1]["content"]
    j = baselines.judge_messages(v, '{"score": 0.1, "claims": []}')
    assert "Assessment to verify" in j[1]["content"]
    assert baselines.parse_judge('ok {"consistent": false, "reason": "x"}') is False
    assert baselines.parse_judge("no") is None


def test_gemma_is_served_in_bfloat16():
    import serving
    cmd = serving.Server(log_dir="/tmp").command("gemma-2-9b-it")
    assert cmd[cmd.index("--dtype") + 1] == "bfloat16"
    cmd = serving.Server(log_dir="/tmp").command("mistral-7b-instruct")
    assert cmd[cmd.index("--dtype") + 1] == "float16"


def test_store_continues_in_a_new_shard_above_the_size_limit(monkeypatch):
    monkeypatch.setattr(assessor, "SHARD_MB", 0)                 # every record above an empty file starts a shard
    with tempfile.TemporaryDirectory() as d:
        store = assessor.Store(Path(d))
        runner = assessor.StubRunner("qwen2.5-7b-instruct")
        jobs = [(e.view(e.domain), "clean") for e in ENTITIES[:5]]
        assessor.record_batch(runner, store, jobs, "plain", log=None)
        files = store.shards("qwen2.5-7b-instruct", "plain")
        assert [f.name for f in files] == ["qwen2.5-7b-instruct__plain.jsonl"] + [f"qwen2.5-7b-instruct__plain.part{i}.jsonl" for i in range(2, 6)]
        assert all(f.exists() for f in files)
        store2 = assessor.Store(Path(d))                        # a new session reads every shard
        assert store2.count("qwen2.5-7b-instruct", "plain") == 5
        s = assessor.record_batch(runner, store2, jobs, "plain", log=None)
        assert s["recorded_now"] == 0 and s["already_stored"] == 5
        monkeypatch.setattr(assessor, "SHARD_MB", 45)
        store3 = assessor.Store(Path(d))                        # at the real limit the last shard keeps taking records
        s = assessor.record_batch(runner, store3, [(ENTITIES[6].view(ENTITIES[6].domain), "clean")], "plain", log=None)
        assert s["recorded_now"] == 1 and len(store3.shards("qwen2.5-7b-instruct", "plain")) == 5
        assert assessor.Store(Path(d)).count("qwen2.5-7b-instruct", "plain") == 6
