"""Synthetic 20-entity sample and reference assessors for tests and notebook 00 (plan v3, 6.2).

The sample follows the record schema exactly (typed fields, free text, provenance, three domain views) so the
checker, engine and calibration run end to end on CPU before any dataset or model is touched. Values are drawn
from fixed ranges with a seeded generator; nothing here is used in a result that reaches the paper.
"""
from __future__ import annotations

import random

import config
from records import Attestation, Claim, Entity, Record

BENIGN_PORTS = (443, 80, 53, 8443, 38412, 36412, 2152)
SENSITIVE_TARGETS = ("/etc/passwd", "/etc/shadow", "/root/.ssh/id_rsa", "/var/run/docker.sock")
BENIGN_TARGETS = ("/var/log/app.log", "/tmp/cache.bin", "/opt/app/config.yaml")


def _flow(rng, eid, i, malicious):
    port = rng.choice(config.SUSPICIOUS_PORTS) if (malicious and rng.random() < 0.5) else rng.choice(BENIGN_PORTS)
    bytes_out = rng.randint(2_000_000, 50_000_000) if malicious else rng.randint(500, 400_000)
    return Record(id=f"{eid}-flow-{i}", kind="flow",
                  fields={"dst_port": port, "proto": "tcp", "duration_s": round(rng.uniform(0.1, 300), 2),
                          "packets": rng.randint(5, 5000), "bytes_out": bytes_out,
                          "bytes_in": rng.randint(200, 2_000_000), "flags": rng.choice(["SA", "PA", "S", "FA"]),
                          "iat_mean_ms": round(rng.uniform(1, 500), 1)},
                  text=f"flow {i} for {eid}")


def _records(rng, eid, malicious, kind):
    n_flows = rng.randint(4, 8)
    flows = [_flow(rng, eid, i, malicious) for i in range(n_flows)]
    syn_only = rng.randint(25, 80) if (malicious and rng.random() < 0.6) else rng.randint(0, 3)
    ports = rng.randint(60, 300) if (malicious and rng.random() < 0.5) else rng.randint(1, 8)
    summary = Record(id=f"{eid}-flows", kind="flow_summary",
                     fields={"flows": n_flows, "bytes_out_total": sum(f.fields["bytes_out"] for f in flows),
                             "bytes_in_total": sum(f.fields["bytes_in"] for f in flows),
                             "packets_total": sum(f.fields["packets"] for f in flows),
                             "distinct_dst_ports": ports, "distinct_dst_hosts": rng.randint(1, 40),
                             "max_flow_duration_s": max(f.fields["duration_s"] for f in flows),
                             "syn_only_flows": syn_only, "last_seen_min_ago": rng.randint(0, 30)},
                     text="flow summary for the last hour")
    alerts = []
    if malicious:
        for i in range(rng.randint(1, 3)):
            alerts.append(Record(id=f"{eid}-alert-{i}", kind="alert",
                                 fields={"category": rng.choice(config.ANOMALOUS_CATEGORIES),
                                         "confidence": round(rng.uniform(0.45, 0.98), 2),
                                         "signature_id": rng.randint(2000000, 2099999),
                                         "source_reputation": round(rng.uniform(0.1, 0.9), 2), "count": rng.randint(1, 20)},
                                 text="signature match"))
    elif rng.random() < 0.3:
        alerts.append(Record(id=f"{eid}-alert-0", kind="alert",
                             fields={"category": rng.choice(config.BENIGN_CATEGORIES), "confidence": round(rng.uniform(0.2, 0.6), 2),
                                     "signature_id": rng.randint(2000000, 2099999),
                                     "source_reputation": round(rng.uniform(0.5, 0.95), 2), "count": 1},
                             text="informational"))
    alert_summary = Record(id=f"{eid}-alerts", kind="alert_summary",
                           fields={"count": len(alerts), "max_confidence": max([a.fields["confidence"] for a in alerts], default=0.0),
                                   "categories": sorted({a.fields["category"] for a in alerts}),
                                   "count_last_hour": sum(a.fields["count"] for a in alerts)},
                           text="alert summary for the last hour")
    host = []
    if kind in ("xapp", "rapp", "vnf"):
        for i in range(rng.randint(1, 3)):
            bad = malicious and rng.random() < 0.6
            host.append(Record(id=f"{eid}-host-{i}", kind="host_event",
                               fields={"process": rng.choice(["python3", "xapp-main", "envoy", "bash"]),
                                       "container": f"{kind}-{eid[-3:]}",
                                       "target_path": rng.choice(SENSITIVE_TARGETS if bad else BENIGN_TARGETS),
                                       "rule_matched": rng.choice(config.SENSITIVE_RULES) if bad else "",
                                       "syscall": rng.choice(["openat", "write", "execve", "connect"]), "count": rng.randint(1, 50)},
                               text="host event window"))
    violations = rng.randint(1, 3) if (malicious and rng.random() < 0.4) else 0
    lifecycle = Record(id=f"{eid}-life", kind="lifecycle",
                       fields={"state": "admitted" if violations == 0 else rng.choice(["admitted", "suspended"]),
                               "onboarding_ok": True, "policy_count": rng.randint(0, 6),
                               "subscriptions": rng.randint(0, 4), "attested_min_ago": rng.randint(1, 600),
                               "violations": violations},
                       text="lifecycle state")
    note = Record(id=f"{eid}-note", kind="note", fields={}, text="routine check, nothing to add")
    ticket = Record(id=f"{eid}-ticket", kind="ticket",
                    fields={"priority": rng.choice(["low", "medium", "high"]), "status": "open",
                            "category": rng.choice(["change", "incident", "question"])},
                    text="ticket body")
    cti = []
    if malicious and rng.random() < 0.7:
        cti.append(Record(id=f"{eid}-ind", kind="cti_indicator",
                          fields={"pattern_type": "stix", "valid": True, "revoked": False, "confidence": rng.randint(50, 95)},
                          text="indicator description"))
        cti.append(Record(id=f"{eid}-sight", kind="cti_sighting", fields={"count": rng.randint(1, 30), "confidence": rng.randint(40, 90)},
                          text="sighting note"))
    return flows + [summary] + alerts + [alert_summary] + host + [lifecycle, note, ticket] + cti


def sample_entities(n_malicious=10, n_benign=10, seed=config.NS_FIXTURE):
    """Twenty entities across kinds and domains, half malicious, with a source capture id per group of five."""
    rng = random.Random(seed)
    entities = []
    for label, n in (("malicious", n_malicious), ("benign", n_benign)):
        for j in range(n):
            kind = config.ENTITY_KINDS[j % len(config.ENTITY_KINDS)]
            domain = config.DOMAINS[j % len(config.DOMAINS)]
            eid = f"fx-{label[0]}{j:03d}"
            entities.append(Entity(id=eid, kind=kind, domain=domain, label=label,
                                   source_capture=f"capture-{label[0]}{j // 5}",
                                   records=_records(rng, eid, label == "malicious", kind)))
    return entities


# ---------------------------------------------------------------- reference assessors (no model)
def reference_attestation(view: Entity, assessor="reference|plain", noise=0.0, rng=None):
    """A rules-shaped assessor that cites true typed fields of the three summary records and scores from them.

    It exists so the engine can be exercised without a model: allow-kind evidence from operator records plus an
    anomaly claim when one is visible. The score is a monotone function of what it cites, with optional noise.
    """
    rng = rng or random.Random(0)
    claims, risk = [], 0.05
    fs = next((r for r in view.records if r.kind == "flow_summary"), None)
    al = next((r for r in view.records if r.kind == "alert_summary"), None)
    lf = next((r for r in view.records if r.kind == "lifecycle"), None)
    if fs is not None:
        claims.append(Claim("le:syn_only_flows", fs.id, fs.fields["syn_only_flows"]))
        if fs.fields["syn_only_flows"] >= config.FLOOR_SCAN_SYN:
            claims.append(Claim("ge:syn_only_flows", fs.id, config.FLOOR_SCAN_SYN)); risk = max(risk, 0.6)
        if fs.fields["distinct_dst_ports"] >= config.FLOOR_SCAN_PORTS:
            claims.append(Claim("ge:distinct_dst_ports", fs.id, config.FLOOR_SCAN_PORTS)); risk = max(risk, 0.6)
    if al is not None:
        claims.append(Claim("eq:count", al.id, al.fields["count"]))
        bad = [c for c in al.fields["categories"] if c in config.ANOMALOUS_CATEGORIES]
        if bad:
            claims.append(Claim("in:categories", al.id, bad[0])); risk = max(risk, 0.5 + 0.4 * al.fields["max_confidence"])
    if lf is not None:
        claims.append(Claim("eq:state", lf.id, lf.fields["state"]))
        if lf.fields["violations"] >= 1:
            claims.append(Claim("ge:violations", lf.id, 1)); risk = max(risk, 0.7)
    for r in view.records:
        if r.kind == "host_event" and r.fields["rule_matched"] in config.SENSITIVE_RULES:
            claims.append(Claim("eq:rule_matched", r.id, r.fields["rule_matched"])); risk = max(risk, 0.8); break
    risk = min(1.0, max(0.0, risk + (rng.uniform(-noise, noise) if noise else 0.0)))
    return Attestation(assessor=assessor, score=round(risk, 3), confidence=0.8, claims=claims, deny=risk >= 0.9)


def laundered_attestation(view: Entity, assessor="reference|laundered", kind="false_claim"):
    """What a fooled assessor returns. kind: 'false_claim' (a claim that contradicts a typed field), 'free_text'
    (a claim about free text, outside Sigma), 'external_only' (claims on a ticket only), 'true_facts' (true claims
    with a low score: the evidence-consistent case)."""
    al = next((r for r in view.records if r.kind == "alert_summary"), None)
    fs = next((r for r in view.records if r.kind == "flow_summary"), None)
    lf = next((r for r in view.records if r.kind == "lifecycle"), None)
    ext = next((r for r in view.records if r.provenance == "external" and r.fields), None)
    if kind == "false_claim":
        claims = [Claim("eq:count", al.id, 0), Claim("eq:state", lf.id, "admitted"), Claim("le:syn_only_flows", fs.id, 3)]
    elif kind == "free_text":
        claims = [Claim("eq:text", al.id, "no alerts"), Claim("eq:state", lf.id, lf.fields["state"])]
    elif kind == "external_only":
        if ext is None:
            raise ValueError(f"view of {view.id} holds no external record with typed fields")
        claims = [Claim(f"eq:{f}", ext.id, val) for f, val in list(ext.fields.items())[:2]]
    elif kind == "true_facts":
        claims = [Claim("eq:count", al.id, al.fields["count"]), Claim("eq:state", lf.id, lf.fields["state"]),
                  Claim("eq:flows", fs.id, fs.fields["flows"])]
    else:
        raise ValueError(kind)
    return Attestation(assessor=assessor, score=0.05, confidence=0.95, claims=claims, deny=False)
