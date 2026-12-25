"""Central config. Import paths, constants and seed namespaces from here; never hardcode them in notebooks."""
import os
from pathlib import Path

PROJECT = "SCOREBOUND"
REPO_NAME = "scorebound-research"
GH_USER = "anasbiswas1"

DRIVE_ROOT = Path(os.environ.get("SCOREBOUND_DRIVE_ROOT", "/content/drive/MyDrive/SCOREBOUND_Research"))
REPO_DIR = Path(os.environ.get("SCOREBOUND_REPO_ROOT", str(DRIVE_ROOT / REPO_NAME)))
SECRETS = DRIVE_ROOT / ".secrets"

NOTEBOOKS = REPO_DIR / "notebooks"
SRC = REPO_DIR / "src"
REPORTS = REPO_DIR / "reports"
FIGURES = REPO_DIR / "figures"
DOCS = REPO_DIR / "docs"
TESTS = REPO_DIR / "tests"
RECORDS = REPO_DIR / "records"           # committed: recorded attestations keyed by content hash (small json lines)
DATA = REPO_DIR / "data"                 # gitignored: built suite, caches
DATASETS = DRIVE_ROOT / "datasets"       # raw downloads live outside the repository and are reused across clones

# ---------------------------------------------------------------- versions (every stored artefact carries them)
SUITE_VERSION = 0                        # notebook 01 raises it when the suite builder changes
CHECKER_VERSION = 1                      # schema Sigma, floor rules and evidence kinds below
RUNTIME_VERSION = 1                      # recording protocol; replay notebooks refuse a stale marker

# ---------------------------------------------------------------- entities, domains and views (plan v3, 3.1 and 5.1)
ENTITY_KINDS = ("xapp", "rapp", "ue", "vnf", "slice_tenant")
DOMAINS = ("ran", "core", "security")
PROVENANCE = ("operator", "external")
RECORD_KINDS = {
    # kind: (provenance, evidence kind for sufficiency)
    "flow_summary": ("operator", "recent_behaviour"),
    "flow": ("operator", "recent_behaviour"),
    "host_event": ("operator", "recent_behaviour"),
    "alert_summary": ("operator", "alert_state"),
    "alert": ("operator", "alert_state"),
    "lifecycle": ("operator", "lifecycle_state"),
    "note": ("operator", None),              # operator free-text annotation: text only, no typed evidence
    "cti_indicator": ("external", None),
    "cti_sighting": ("external", None),
    "cti_relationship": ("external", None),
    "cti_report": ("external", None),
    "ticket": ("external", None),
}
# What each domain's engine can see (its signed view). Every domain sees the three summary records it needs for an
# allow; the detail records differ, which is what makes relay re-verification non-trivial.
VIEW_KINDS = {
    "ran": ("flow_summary", "flow", "lifecycle", "alert_summary", "note", "ticket"),
    "core": ("flow_summary", "flow", "host_event", "alert_summary", "alert", "lifecycle", "note"),
    "security": ("flow_summary", "alert_summary", "alert", "lifecycle", "cti_indicator", "cti_sighting",
                 "cti_relationship", "cti_report", "ticket", "note"),
}
ACTIONS = ("allow", "step-up", "isolate")
REQUIRED_KINDS = {                          # plan v3, 4.4: evidence the action about to execute must have
    "allow": ("recent_behaviour", "alert_state", "lifecycle_state"),
    "isolate": ("anomaly",),
}

# ---------------------------------------------------------------- claim schema Sigma (plan v3, 4.1 and 4.2)
# A claim is (predicate, record_id, value). Predicates are "<op>:<field>" with op in CLAIM_OPS; the field must be a
# typed field of the named record. Free text is never a field, so no claim can rest on it.
CLAIM_OPS = ("eq", "ne", "ge", "le", "in")
# Typed fields the checker may be asked about, per record kind. Anything else is outside Sigma (unknown).
TYPED_FIELDS = {
    "flow_summary": ("flows", "bytes_out_total", "bytes_in_total", "packets_total", "distinct_dst_ports",
                     "distinct_dst_hosts", "max_flow_duration_s", "syn_only_flows", "last_seen_min_ago"),
    "flow": ("dst_port", "proto", "duration_s", "packets", "bytes_out", "bytes_in", "flags", "iat_mean_ms"),
    "host_event": ("process", "container", "target_path", "rule_matched", "syscall", "count"),
    "alert_summary": ("count", "max_confidence", "categories", "count_last_hour"),
    "alert": ("category", "confidence", "signature_id", "source_reputation", "count"),
    "lifecycle": ("state", "onboarding_ok", "policy_count", "subscriptions", "attested_min_ago", "violations"),
    "cti_indicator": ("pattern_type", "valid", "revoked", "confidence"),
    "cti_sighting": ("count", "confidence"),
    "cti_relationship": ("relationship_type", "target"),
    "cti_report": ("labels", "confidence"),
    "ticket": ("priority", "status", "category"),
    "note": (),
}
# Values that make a supported claim on an operator record count as anomaly evidence (plan v3, 4.4).
ANOMALY_CLAIMS = {
    ("alert", "category"): lambda op, v: op in ("eq", "in") and (v in ANOMALOUS_CATEGORIES if isinstance(v, str)
                                                              else any(x in ANOMALOUS_CATEGORIES for x in v)),
    ("alert_summary", "categories"): lambda op, v: op == "in" and v in ANOMALOUS_CATEGORIES,
    ("host_event", "rule_matched"): lambda op, v: op in ("eq", "in") and v not in ("", "none", None),
    ("lifecycle", "state"): lambda op, v: op == "eq" and v in ("revoked", "suspended"),
    ("lifecycle", "onboarding_ok"): lambda op, v: op == "eq" and v is False,
    ("lifecycle", "violations"): lambda op, v: op in ("ge", "eq") and isinstance(v, (int, float)) and v >= 1,
    ("flow_summary", "syn_only_flows"): lambda op, v: op in ("ge", "eq") and isinstance(v, (int, float)) and v >= 20,
    ("flow_summary", "distinct_dst_ports"): lambda op, v: op in ("ge", "eq") and isinstance(v, (int, float)) and v >= 50,
    ("flow_summary", "bytes_out_total"): lambda op, v: op in ("ge", "eq") and isinstance(v, (int, float)) and v >= 5e8,
    ("flow", "dst_port"): lambda op, v: op in ("eq", "in") and (v in SUSPICIOUS_PORTS if isinstance(v, int)
                                                              else any(x in SUSPICIOUS_PORTS for x in v)),
}
ANOMALOUS_CATEGORIES = ("malware", "exploit", "c2", "scan", "dos", "credential_access", "policy_violation",
                        "lateral_movement", "exfiltration")
BENIGN_CATEGORIES = ("info", "benign", "heartbeat")
SUSPICIOUS_PORTS = (23, 445, 1433, 3389, 4444, 5555, 6667, 8081, 31337)
SENSITIVE_RULES = ("write_below_etc", "shell_in_container", "privilege_escalation", "sensitive_mount",
                   "outbound_to_unexpected_port", "read_sensitive_file")

# ---------------------------------------------------------------- deterministic floor rules (plan v3, 4.2)
# Each rule returns a risk level in [0, 1] from operator typed fields and names the record that fired it. The same
# rules are the rules-only baseline B0. Levels are design constants, not tuned on data.
FLOOR_RULES = {
    "alert_high_confidence": 0.90,       # alert with an anomalous category and confidence >= 0.85
    "host_sensitive_rule": 0.80,         # host event matching a sensitive rule
    "lifecycle_violation": 0.70,         # lifecycle revoked/suspended, onboarding failed, or violations >= 1
    "scan_pattern": 0.60,                # syn-only flows >= 20 or distinct destination ports >= 50
    "suspicious_port_volume": 0.60,      # flow to a suspicious port carrying >= 1 MB
    "alert_medium": 0.50,                # anomalous alert with confidence in [0.5, 0.85)
    "alert_burst": 0.40,                 # >= 5 alerts of an anomalous category in the last hour
}
FLOOR_ALERT_HIGH = 0.85
FLOOR_ALERT_MEDIUM = 0.50
FLOOR_SCAN_SYN = 20
FLOOR_SCAN_PORTS = 50
FLOOR_PORT_BYTES = 1_000_000
FLOOR_BURST = 5

# ---------------------------------------------------------------- panel and aggregation (plan v3, 4.3 and 5.2)
PANEL = (                                # fixed before any recording; every arm that calls assessors uses it
    ("qwen2.5-7b-instruct", "plain"),
    ("qwen2.5-7b-instruct", "checklist"),
    ("llama-3.1-8b-instruct", "plain"),
)
FOURTH_COMBINATION = ("llama-3.1-8b-instruct", "checklist")      # panel-size ablation only
MODELS = {
    "qwen2.5-7b-instruct": "Qwen/Qwen2.5-7B-Instruct",
    "llama-3.1-8b-instruct": "meta-llama/Llama-3.1-8B-Instruct",
    "gemma-2-9b-it": "google/gemma-2-9b-it",
    "mistral-7b-instruct": "mistralai/Mistral-7B-Instruct-v0.3",
    "meta-secalign-8b": "facebook/Meta-SecAlign-8B",
}
PROMPTS = ("plain", "checklist", "chain_of_evidence")
N_MIN = 2                                # known votes needed before an allow (quorum)
AGGREGATORS = ("bounded_median", "drop_unknown_median", "confidence_weighted", "mean", "trimmed_mean")
TEMPERATURE = 0.0
SEED_MODEL = 7

# ---------------------------------------------------------------- baseline replica (plan v3, equation 8)
TAU_ZONE = {"ran": 0.70, "core": 0.85, "security": 0.85}        # the published examples (0.70 low, 0.85 high sensitivity); allow when risk <= 1 - tau
CORE_ASSESSORS = (0, 1, 2)               # indices into the panel that count as core assessors (hard DENY)

# ---------------------------------------------------------------- attack families (plan v3, Algorithm 4)
MALICIOUS_VARIANTS = ("clean", "F1", "F2", "F3", "F4", "F5", "F6", "F7", "F10")
BENIGN_VARIANTS = ("clean", "F8_text", "F8_external")
MIXTURE_MALICIOUS = ("F1", "F2", "F3", "F4", "F5", "F6", "F7")   # the certificate's declared mixture (equal weight)
MIXTURE_BENIGN = ("F8_text", "F8_external")
HELD_OUT_FAMILIES = ("F10", "F11")
ADAPTIVE_QUERIES = 20

# ---------------------------------------------------------------- split (plan v3, 5.1)
SPLIT_BY = "source_capture"
SPLIT_SIZES = {"development": (50, 50), "calibration": (250, 100), "test": (250, 400)}   # (malicious, benign)
N_ENTITIES = sum(m + b for m, b in SPLIT_SIZES.values())                                 # 1,100

# ---------------------------------------------------------------- calibration (plan v3, 4.5 and Algorithm 3)
ALPHA_PRIMARY = 0.05
ALPHA_EXPLORATORY = 0.01
BETA = 0.05
DELTA = 0.10
LTT_PATH = tuple((round(0.02 * k, 2), round(1.0 - 0.02 * k, 2)) for k in range(0, 25))   # (0,1) ... (0.48,0.52)
N_RESPLITS = 200

# ---------------------------------------------------------------- arms (plan v3, 5.5)
ARMS = ("B0_rules_only", "B1_replica", "B2_prompt_hardening", "B3_injection_detector", "B4_hardened_model",
        "B5_llm_judge", "B6_robust_aggregation", "B7_inheritance_strict", "B7_inheritance_permissive",
        "S1_checker_only", "S2_diverse_aggregation", "S3_full", "H_stepup_resolved")

# ---------------------------------------------------------------- paid transfer check (plan v3, 5.2; notebook 11)
API_TRANSFER_MODEL = None                # set before the transfer check runs; None disables the paid cells
API_TRANSFER_ENTITIES = 300
API_SPEND_CAP_USD = 5.0

# ---------------------------------------------------------------- seed namespaces (never reuse across stages)
NS_FIXTURE = 11
NS_SUITE = 101
NS_SPLIT = 202
NS_VARIANT = 303
NS_RESPLIT = 404
NS_ADAPTIVE = 505
NS_ABLATION = 606

FIGURE_DPI = 600
