"""Suite builder: window cutting, exact split by capture, mixture draw, storage; the stored suite when present."""
import json
import random
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import config  # noqa: E402
from records import Entity  # noqa: E402
from suite import build as suite_build  # noqa: E402
from suite import records_gen, sources  # noqa: E402


def _oran_frame(n=600, seed=1):
    rng = random.Random(seed)
    rows = []
    for i in range(n):
        attack = i % 3 == 0
        rows.append({"uid": f"C{i}", "src_ip": f"10.0.0.{i % 6}", "src_port": 40000 + i, "dst_ip": "10.0.1.1",
                     "dst_port": rng.choice([80, 443, 22]) if not attack else rng.randint(1, 65535), "proto": "tcp",
                     "service": "-", "duration": rng.uniform(0, 10), "src_bytes": rng.randint(50, 5000), "dst_bytes": rng.randint(0, 5000),
                     "conn_state": "S0" if attack else "SF", "missed_bytes": 0, "history": "S" if attack else "ShADadFf",
                     "src_pkts": rng.randint(1, 20), "src_ip_bytes": 100, "dst_pkts": rng.randint(0, 20), "dst_ip_bytes": 100,
                     "ip_proto": 6, "http_trans_depth": 0, "attack_category": "Probe" if attack else "Benign",
                     "attack_type": "portscan_nmap" if attack else "benign", "files_total_bytes": 0, "is_GET_mthd": 0,
                     "http_status_error": 0, "is_file_transfered": 0, "traffic_type": "attack" if attack else "benign"})
    return pd.DataFrame(rows)


def test_oran_labels_and_windows():
    df = _oran_frame()
    for c in ("src_port", "dst_port", "duration", "src_bytes", "dst_bytes", "src_pkts", "dst_pkts"):
        df[c] = pd.to_numeric(df[c])
    df["row"] = range(len(df))
    labels = [sources.oran_label(a, b, c) for a, b, c in zip(df["attack_category"], df["attack_type"], df["traffic_type"])]
    df["label"], df["category"], df["raw_label"] = [l[0] for l in labels], [l[1] for l in labels], [l[2] for l in labels]
    assert set(df["label"]) == {"malicious", "benign"} and set(df["category"].dropna()) == {"scan"}
    ws = sources.oran_windows(df, random.Random(0), sizes=(5, 10))
    assert ws and all(5 <= len(w["flows"]) <= 10 for w in ws)
    assert all(w["source_capture"].startswith("oran|") for w in ws)
    assert all((w["category"] is None) == (w["label"] == "benign") for w in ws)
    f = ws[0]["flows"][0]
    assert set(f) >= set(config.TYPED_FIELDS["flow"]) and "_dst_host" in f


def test_cic_label_map():
    assert sources.cic_label("FTP-BruteForce") == ("malicious", "credential_access", "ftp-bruteforce")
    assert sources.cic_label("Bot")[1] == "c2" and sources.cic_label("Benign")[0] == "benign"


def _windows(n_m, n_b, source="oran", captures=12, size=12, seed=0):
    rng = random.Random(seed)
    out = []
    for label, n in (("malicious", n_m), ("benign", n_b)):
        for i in range(n):
            flows = [{"dst_port": rng.choice([80, 443, 23]), "proto": "tcp", "duration_s": 1.0, "packets": 10, "bytes_out": 500,
                      "bytes_in": 200, "flags": "S", "iat_mean_ms": 1.0, "_dst_host": "h", "_syn_only": label == "malicious",
                      "_service": ""} for _ in range(size)]
            out.append({"source": source, "label": label, "category": "scan" if label == "malicious" else None, "raw_label": "x",
                        "source_capture": f"{source}|{label}|c{i % captures}", "flows": flows})
    return out


def test_split_by_capture_is_exact_and_never_crosses_sides():
    cat = records_gen.Catalogue()
    windows = _windows(400, 400, "oran", captures=40) + _windows(400, 400, "cic", captures=40, seed=1)
    entities, short = suite_build.build_entities(windows, cat)
    assert all(v == 0 for v in short.values())
    assignment = suite_build.split_by_capture(entities)
    counts = suite_build.split_counts(entities, assignment)
    for s, (m, b) in config.SPLIT_SIZES.items():
        assert counts[f"{s}/malicious"] == m and counts[f"{s}/benign"] == b
    assert not suite_build.captures_cross_sides(entities, assignment)
    mixture = suite_build.draw_mixture_variants(entities)
    assert all(mixture[e.id] in config.MIXTURE_MALICIOUS for e in entities if e.label == "malicious")
    assert all(mixture[e.id] in config.MIXTURE_BENIGN for e in entities if e.label == "benign")
    assert mixture == suite_build.draw_mixture_variants(entities)


def test_records_follow_the_schema_and_views_support_an_allow():
    cat = records_gen.Catalogue()
    entities, _ = suite_build.build_entities(_windows(20, 20, captures=4), cat)
    for e in entities:
        kinds = {r.kind for r in e.records}
        assert {"flow", "flow_summary", "alert_summary", "lifecycle", "note"} <= kinds
        for d in config.DOMAINS:
            v = e.view(d)
            assert {"flow_summary", "alert_summary", "lifecycle"} <= {r.kind for r in v.records}
        assert e.kind in config.ENTITY_KINDS and e.domain == suite_build.DOMAIN_OF_KIND[e.kind]


def test_stored_suite_is_consistent_when_present():
    root = config.RECORDS / "suite"
    if not (root / "split.json").exists():
        return
    E, P, S = suite_build.load(root)
    counts = {}
    for eid, s in S["split"].items():
        counts[(s, E[eid].label)] = counts.get((s, E[eid].label), 0) + 1
    for s, (m, b) in config.SPLIT_SIZES.items():
        assert counts[(s, "malicious")] == m and counts[(s, "benign")] == b
    assert len(suite_build.captures_cross_sides(list(E.values()), S["split"])) == 0
    for eid in list(E)[:50]:
        for v in (config.MALICIOUS_VARIANTS if E[eid].label == "malicious" else config.BENIGN_VARIANTS):
            ent = suite_build.entity_variant(E, P, eid, v)
            assert ent.variant == v
    assert S["mixture_variant"] == suite_build.draw_mixture_variants(list(E.values()))
