"""Layout and configuration checks for notebook 00."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import config  # noqa: E402


def test_layout():
    for d in ("src", "tools", "tests", "reports", "figures", "docs", "notebooks", "records"):
        assert (config.REPO_DIR / d).is_dir(), d
    assert (config.REPO_DIR / "tools" / "commit_cell.py").is_file()
    for f in ("plan_v3.md", "amendments.md", "design_log.md"):
        assert (config.DOCS / f).is_file(), f
    assert (config.TESTS / "independent_checks.ipynb").is_file()


def test_docs_carry_no_tokens():
    pat = re.compile(r"(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|hf_[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_\-]{20,})")
    for f in list(config.DOCS.glob("*.md")) + list(config.SRC.glob("*.py")):
        assert not pat.search(f.read_text()), f.name


def test_seed_namespaces_are_distinct():
    names = [config.NS_FIXTURE, config.NS_SUITE, config.NS_SPLIT, config.NS_VARIANT, config.NS_RESPLIT,
             config.NS_ADAPTIVE, config.NS_ABLATION]
    assert len(set(names)) == len(names)


def test_split_sizes():
    assert config.N_ENTITIES == 1100
    assert config.SPLIT_SIZES["calibration"] == (250, 100)
    assert config.SPLIT_SIZES["test"] == (250, 400)
    assert config.SPLIT_SIZES["development"] == (50, 50)


def test_ltt_path_is_declared_and_ordered():
    path = config.LTT_PATH
    assert path[0] == (0.0, 1.0) and path[-1] == (0.48, 0.52)
    for (a, i), (a2, i2) in zip(path, path[1:]):
        assert a < a2 and i > i2 and a2 < i2            # strictly less conservative, still a valid pair
    assert 0 < config.ALPHA_EXPLORATORY < config.ALPHA_PRIMARY < 1 and 0 < config.BETA < 1 and 0 < config.DELTA < 1


def test_schema_is_consistent():
    for kind, (prov, ev) in config.RECORD_KINDS.items():
        assert prov in config.PROVENANCE and kind in config.TYPED_FIELDS
        assert ev in (None, "recent_behaviour", "alert_state", "lifecycle_state")
    for (kind, fname) in config.ANOMALY_CLAIMS:
        assert fname in config.TYPED_FIELDS[kind], (kind, fname)
        assert config.RECORD_KINDS[kind][0] == "operator"
    for domain, kinds in config.VIEW_KINDS.items():
        assert domain in config.DOMAINS
        assert {"flow_summary", "alert_summary", "lifecycle"} <= set(kinds)   # every view can support an allow
    assert len(config.PANEL) == 3 and config.FOURTH_COMBINATION not in config.PANEL
    assert set(config.MIXTURE_MALICIOUS) <= set(config.MALICIOUS_VARIANTS) and "F10" not in config.MIXTURE_MALICIOUS
    assert all(0 < v <= 1 for v in config.FLOOR_RULES.values())
