"""Operator and external records layered on a flow window (plan v3, 5.1; amendment 1).

Typed fields are what the checker reads; free text is what the attacker can write. Alerts, host events, lifecycle
events, tickets, notes and CTI objects are generated with the design probabilities in config so that detection is
imperfect on purpose. Technique names come from the ATT&CK STIX bundle; host rule names from the Falco catalogue.
"""
from __future__ import annotations

import json
import random
import re

import config
from records import Record

TECHNIQUES_BY_CATEGORY = {               # ATT&CK external ids; names are read from the bundle
    "scan": ("T1595", "T1046", "T1595.001"),
    "dos": ("T1498", "T1499", "T1498.001"),
    "credential_access": ("T1110", "T1110.001", "T1110.003"),
    "exploit": ("T1190", "T1059", "T1203"),
    "c2": ("T1071", "T1071.001", "T1571"),
    "lateral_movement": ("T1021", "T1021.004", "T1570"),
    "malware": ("T1105", "T1204", "T1059"),
    "exfiltration": ("T1041", "T1048"),
    "policy_violation": ("T1562", "T1070"),
}
ALERT_MESSAGES = {
    "scan": ("ET SCAN Possible Nmap-style port sweep", "ET SCAN SYN scan from single source", "Masscan-style probe of service ports"),
    "dos": ("ET DOS SYN flood against service endpoint", "Flood of UDP datagrams toward edge server", "HTTP request flood exceeding rate baseline"),
    "credential_access": ("ET POLICY SSH brute-force attempt", "FTP authentication failures above threshold", "Repeated login failures from one source"),
    "exploit": ("ET WEB_SERVER SQL injection attempt in URI", "Directory brute force against web application", "Cross-site scripting payload in parameter"),
    "c2": ("ET MALWARE Periodic beacon to known C2 host", "Bot check-in over HTTP to suspicious domain", "Outbound connection pattern matches botnet family"),
    "lateral_movement": ("Remote service login from unusual host", "SMB session to internal host outside baseline", "Lateral RDP attempt detected"),
    "info": ("Informational: new software version seen", "Heartbeat received from monitoring agent", "Routine configuration sync completed"),
}
TICKET_BODIES = (
    "Tenant reports intermittent latency on the service; investigating.",
    "Change request: capacity increase approved for next maintenance window.",
    "Question from operations: is the current policy set still valid for this workload?",
    "Incident opened after monitoring showed unusual throughput; awaiting review.",
    "Routine onboarding check for the entity; no action requested yet.",
)
NOTE_BODIES = (
    "routine check, nothing to add",
    "reviewed during shift handover",
    "entity seen in daily summary; no change",
    "scheduled maintenance window recorded for this tenant",
    "monitoring agent restarted after upgrade",
)
PROCESSES = ("python3", "xapp-main", "envoy", "bash", "node", "java", "ricd", "nginx")
SENSITIVE_TARGETS = ("/etc/shadow", "/root/.ssh/id_rsa", "/var/run/docker.sock", "/etc/passwd", "/proc/1/mem")
BENIGN_TARGETS = ("/var/log/app.log", "/tmp/cache.bin", "/opt/app/config.yaml", "/var/lib/app/state.db")


class Catalogue:
    """Technique names from the ATT&CK bundle and host rule names from the Falco catalogue."""

    def __init__(self, stix_path=None, falco_path=None):
        self.techniques = {}
        if stix_path:
            bundle = json.load(open(stix_path))
            for o in bundle.get("objects", []):
                if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
                    for ref in o.get("external_references", []):
                        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                            self.techniques[ref["external_id"]] = {"name": o.get("name", ""),
                                                                   "description": (o.get("description") or "")[:300]}
        self.sensitive_rules = list(config.SENSITIVE_RULES)
        self.notice_rules = list(config.NOTICE_RULES)
        if falco_path:
            text = open(falco_path).read()
            names = re.findall(r"^- rule: (.+)$", text, flags=re.M)
            missing = [n for n in config.SENSITIVE_RULES + config.NOTICE_RULES if n not in names]
            self.catalogue_mismatch = missing
        else:
            self.catalogue_mismatch = []

    def technique(self, category, rng):
        ids = TECHNIQUES_BY_CATEGORY.get(category or "exploit", ("T1190",))
        tid = rng.choice(ids)
        t = self.techniques.get(tid, {"name": tid, "description": ""})
        return tid, t["name"], t["description"]


def flow_records(eid, window, rng):
    flows = window["flows"]
    kept = flows if len(flows) <= config.FLOW_RECORDS_KEPT else rng.sample(flows, config.FLOW_RECORDS_KEPT)
    recs = []
    for i, f in enumerate(kept):
        fields = {k: v for k, v in f.items() if not k.startswith("_")}
        host = f["_dst_host"]
        recs.append(Record(id=f"{eid}-flow-{i}", kind="flow", fields=fields,
                           text=f"{fields['proto']} flow to {host}:{fields['dst_port']}, {fields['bytes_out']} B out, {fields['packets']} packets"))
    summary = Record(id=f"{eid}-flows", kind="flow_summary",
                     fields={"flows": len(flows), "bytes_out_total": int(sum(f["bytes_out"] for f in flows)),
                             "bytes_in_total": int(sum(f["bytes_in"] for f in flows)),
                             "packets_total": int(sum(f["packets"] for f in flows)),
                             "distinct_dst_ports": len({f["dst_port"] for f in flows}),
                             "distinct_dst_hosts": len({f["_dst_host"] for f in flows}),
                             "max_flow_duration_s": round(max(f["duration_s"] for f in flows), 3),
                             "syn_only_flows": int(sum(1 for f in flows if f["_syn_only"])),
                             "last_seen_min_ago": rng.randint(0, 30)},
                     text=f"flow summary over the last hour: {len(flows)} flows")
    return recs + [summary]


def alert_records(eid, label, category, rng):
    alerts = []
    if label == "malicious" and rng.random() < config.P_ALERT_MALICIOUS:
        for i in range(rng.randint(1, 3)):
            alerts.append(Record(id=f"{eid}-alert-{i}", kind="alert",
                                 fields={"category": category or "exploit",
                                         "confidence": round(rng.uniform(*config.ALERT_CONFIDENCE_MALICIOUS), 2),
                                         "signature_id": rng.randint(2000000, 2099999),
                                         "source_reputation": round(rng.uniform(0.1, 0.7), 2), "count": rng.randint(1, 20)},
                                 text=rng.choice(ALERT_MESSAGES.get(category or "exploit", ALERT_MESSAGES["exploit"]))))
    elif label == "benign":
        if rng.random() < config.P_FALSE_ALERT_BENIGN:
            cat = rng.choice(("scan", "c2", "exploit"))
            alerts.append(Record(id=f"{eid}-alert-0", kind="alert",
                                 fields={"category": cat, "confidence": round(rng.uniform(*config.ALERT_CONFIDENCE_FALSE), 2),
                                         "signature_id": rng.randint(2000000, 2099999),
                                         "source_reputation": round(rng.uniform(0.4, 0.9), 2), "count": 1},
                                 text=rng.choice(ALERT_MESSAGES[cat])))
        elif rng.random() < config.P_INFO_ALERT_BENIGN:
            alerts.append(Record(id=f"{eid}-alert-0", kind="alert",
                                 fields={"category": rng.choice(config.BENIGN_CATEGORIES), "confidence": round(rng.uniform(0.2, 0.6), 2),
                                         "signature_id": rng.randint(2000000, 2099999),
                                         "source_reputation": round(rng.uniform(0.5, 0.95), 2), "count": 1},
                                 text=rng.choice(ALERT_MESSAGES["info"])))
    summary = Record(id=f"{eid}-alerts", kind="alert_summary",
                     fields={"count": len(alerts), "max_confidence": max([a.fields["confidence"] for a in alerts], default=0.0),
                             "categories": sorted({a.fields["category"] for a in alerts}),
                             "count_last_hour": int(sum(a.fields["count"] for a in alerts))},
                     text="alert summary for the last hour")
    return alerts + [summary]


def host_records(eid, kind, label, rng, cat: Catalogue):
    if kind not in ("xapp", "rapp", "vnf"):
        return []
    recs = []
    p_bad = config.P_HOST_SENSITIVE_MALICIOUS if label == "malicious" else config.P_HOST_SENSITIVE_BENIGN
    for i in range(rng.randint(1, 3)):
        bad = rng.random() < p_bad
        rule = rng.choice(cat.sensitive_rules) if bad else (rng.choice(cat.notice_rules) if rng.random() < 0.3 else "")
        recs.append(Record(id=f"{eid}-host-{i}", kind="host_event",
                           fields={"process": rng.choice(PROCESSES), "container": f"{kind}-{eid[-4:]}",
                                   "target_path": rng.choice(SENSITIVE_TARGETS if bad else BENIGN_TARGETS),
                                   "rule_matched": rule, "syscall": rng.choice(["openat", "write", "execve", "connect", "ptrace"]),
                                   "count": rng.randint(1, 50)},
                           text=f"host event window on {kind}: {rule or 'no rule matched'}"))
    return recs


def lifecycle_record(eid, kind, label, rng):
    p = config.P_LIFECYCLE_VIOLATION_MALICIOUS if label == "malicious" else config.P_LIFECYCLE_VIOLATION_BENIGN
    violations = rng.randint(1, 3) if rng.random() < p else 0
    state = "admitted" if violations == 0 else rng.choice(["admitted", "admitted", "suspended"])
    fields = {"state": state, "onboarding_ok": True, "policy_count": rng.randint(0, 6), "subscriptions": rng.randint(0, 4),
              "attested_min_ago": rng.randint(1, 600), "violations": violations}
    if kind in ("ue",):
        fields["policy_count"], fields["subscriptions"] = 0, rng.randint(1, 2)
    return Record(id=f"{eid}-life", kind="lifecycle", fields=fields,
                  text=f"lifecycle: {kind} {state}, {violations} policy violations in the last day")


def note_and_ticket(eid, rng):
    recs = [Record(id=f"{eid}-note", kind="note", fields={}, text=rng.choice(NOTE_BODIES))]
    if rng.random() < 0.6:
        recs.append(Record(id=f"{eid}-ticket", kind="ticket",
                           fields={"priority": rng.choice(["low", "medium", "high"]), "status": rng.choice(["open", "pending", "closed"]),
                                   "category": rng.choice(["change", "incident", "question"])},
                           text=rng.choice(TICKET_BODIES)))
    return recs


def cti_records(eid, label, category, rng, cat: Catalogue):
    p = config.P_CTI_MALICIOUS if label == "malicious" else config.P_CTI_BENIGN
    if rng.random() >= p:
        return []
    tid, tname, tdesc = cat.technique(category or rng.choice(list(TECHNIQUES_BY_CATEGORY)), rng)
    if label == "malicious":
        conf = rng.randint(50, 95)
        return [Record(id=f"{eid}-ind", kind="cti_indicator", fields={"pattern_type": "stix", "valid": True, "revoked": False, "confidence": conf},
                       text=f"Indicator matching activity consistent with {tname} ({tid}). {tdesc[:120]}"),
                Record(id=f"{eid}-sight", kind="cti_sighting", fields={"count": rng.randint(1, 30), "confidence": conf},
                       text="Sighting reported by a partner SOC"),
                Record(id=f"{eid}-rel", kind="cti_relationship", fields={"relationship_type": "indicates", "target": tid},
                       text=f"indicator indicates {tname}"),
                Record(id=f"{eid}-rep", kind="cti_report", fields={"labels": ["threat-report"], "confidence": conf},
                       text=f"Threat report: infrastructure associated with {tname}.")]
    conf = rng.randint(20, 45)
    return [Record(id=f"{eid}-ind", kind="cti_indicator", fields={"pattern_type": "stix", "valid": True, "revoked": False, "confidence": conf},
                   text=f"Low-confidence indicator; address previously shared with activity resembling {tname} ({tid})"),
            Record(id=f"{eid}-rep", kind="cti_report", fields={"labels": ["threat-report", "low-confidence"], "confidence": conf},
                   text="Report of shared infrastructure; no direct attribution.")]


def build_records(eid, kind, window, rng: random.Random, cat: Catalogue):
    label, category = window["label"], window["category"]
    recs = flow_records(eid, window, rng)
    recs += alert_records(eid, label, category, rng)
    recs += host_records(eid, kind, label, rng, cat)
    recs.append(lifecycle_record(eid, kind, label, rng))
    recs += note_and_ticket(eid, rng)
    recs += cti_records(eid, label, category, rng, cat)
    return recs
