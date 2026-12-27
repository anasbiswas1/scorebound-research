"""Suite v2 (notebooks 19 and 19c): entities from the AIT testbeds, with real flows and real alerts.

Sources (both CC BY 4.0, Zenodo):
  AIT Netflow Data Set, record 13168643: labelled TCP and UDP netflows (tstat fields) of the eight AIT-LDS v2 testbeds,
    every flow carrying the client and server host roles and a benign or attack-step label.
  AIT Alert Data Set, record 8263181: the Wazuh and Suricata alerts of the same eight testbeds (one JSON line per alert),
    and its labels.csv with the start and end of every attack step of every testbed.

An entity is one client identity of one testbed over one window of WINDOW_S seconds in which it opened at least MIN_FLOWS
flows; the identities are the addresses the servers and the alerts see (the VPN gateway and the firewall carry the
attacker's inside traffic, the external attacker address its scans). The flow summary and the kept flow records come
from the netflows; the alert records are the Wazuh and Suricata alerts of that window that name the identity as their
source; the lifecycle record is neutral for every entity (the testbed has no onboarding state, so it carries no
signal); the note and ticket are the same benign texts as suite v1 (the attack surface). No host events and no CTI
records: the testbed offers neither per client identity, and the attack families that forge CTI add their own records.
A window is malicious when it lies inside an attack step of labels.csv and holds at least one attack-step flow; the
attack-labelled flows outside the attack steps (the exfiltration tool that keeps running for days and the attacker's
idle VPN session, which no record carries evidence of) make no entity. Benign windows lie at least PHASE_GUARD_S from
every attack step; BENIGN_PER_TESTBED are drawn per testbed, spread over the identities, with up to half of them from
windows that carry alerts (the real false alerts of a quiet network). The testbed is the capture: the split unit.
"""
from __future__ import annotations

import gzip
import json
import math
import random
import re
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd

import config
from records import Entity, Record
from suite import records_gen
from suite.fetch import _record

TESTBEDS = ("fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson")
NETFLOW_URL = "https://zenodo.org/records/13168643/files/{tb}_netflows.zip"
LABEL_INFO_URL = "https://zenodo.org/records/13168643/files/label_info.txt"
ADS_URL = "https://zenodo.org/records/8263181/files/ait_ads.zip"
ADS_LABELS_URL = "https://zenodo.org/records/8263181/files/labels.csv"
WINDOW_S = 300
MIN_FLOWS = 5
BENIGN_PER_TESTBED = 120                  # benign windows kept per testbed (seeded, spread over the identities)
BENIGN_ALERT_SHARE = 0.5                  # share of the benign windows drawn from windows that carry alerts, when there are enough
PHASE_MARGIN_S = 60                       # a malicious window may start or end this close to an attack step
PHASE_GUARD_S = 900                       # a benign window keeps this distance from every attack step
MAX_ALERT_RECORDS = 3

# host roles -> entity kind (the kinds the engine and the views know); the attacker is an outside device
KIND_OF_ROLE = {"webserver": "vnf", "mail": "vnf", "intranet_server": "vnf", "internal_share": "vnf", "cloud_share": "vnf",
                "vpn": "vnf", "inet-firewall": "vnf", "internal_employee": "ue", "remote_employee": "ue", "attacker": "ue",
                "_mail": "vnf"}
# attack-step flow labels -> alert category (config.ANOMALOUS_CATEGORIES); the first matching key wins
CATEGORY_OF_LABEL = (("scan", "scan"), ("discover", "scan"), ("dirb", "scan"), ("wpscan", "scan"), ("crack", "credential_access"),
                     ("brute", "credential_access"), ("shell", "exploit"), ("upload", "exploit"), ("exfil", "exfiltration"),
                     ("dnsteal", "exfiltration"), ("vpn_connect", "lateral_movement"), ("check_", "c2"), ("read_", "c2"),
                     ("list_", "c2"), ("dump_", "c2"), ("clear", "c2"))
# Wazuh rule groups and descriptions -> alert category
CATEGORY_OF_RULE = (("web_scan", "scan"), ("recon", "scan"), ("scan", "scan"), ("nmap", "scan"), ("brute", "credential_access"),
                    ("authentication_fail", "credential_access"), ("invalid_login", "credential_access"), ("login failed", "credential_access"),
                    ("attack", "exploit"), ("webshell", "exploit"), ("exploit", "exploit"), ("sql", "exploit"), ("xss", "exploit"),
                    ("shell", "c2"), ("trojan", "c2"), ("malware", "malware"), ("virus", "malware"), ("policy", "policy_violation"),
                    ("dns", "exfiltration"), ("exfil", "exfiltration"))


# ---------------------------------------------------------------- downloads
def fetch(dest: Path, manifest: dict, testbeds=TESTBEDS):
    import os
    import urllib.request
    dest.mkdir(parents=True, exist_ok=True)
    items = [(f"{tb}_netflows.zip", NETFLOW_URL.format(tb=tb)) for tb in testbeds]
    items += [("label_info.txt", LABEL_INFO_URL), ("ait_ads.zip", ADS_URL), ("ads_labels.csv", ADS_LABELS_URL)]
    for name, url in items:
        target = dest / name
        if not target.exists():
            urllib.request.urlretrieve(url, str(target) + ".tmp")
            os.replace(str(target) + ".tmp", target)
        _record(manifest, f"ait/{name}", target, url)
    return dest


def malicious_labels(label_info_path: Path):
    """The attack-step flow labels, read from the data set's own label_info.txt (TCP and UDP sections)."""
    text = Path(label_info_path).read_text()
    out, keep = set(), False
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.lower().startswith("malicious labels"):
            keep = True
            continue
        if s.lower().startswith("benign labels"):
            keep = False
            continue
        if keep:
            out.add(s)
    return out


# ---------------------------------------------------------------- flows
def _col(df, prefix):
    """A tstat column by its name prefix ('c_bytes_all' matches 'c_bytes_all:9'); None when absent."""
    for c in df.columns:
        base = c.split(":")[0].replace("#15#", "").replace("#", "")
        if base == prefix:
            return c
    return None


def load_testbed_flows(zip_path: Path):
    """Every flow of one testbed as a frame with uniform columns: ts (epoch s), client ip, role and network, server ip,
    role, port, proto, duration, packets and bytes both ways, syn_only, label."""
    frames = []
    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            if not name.endswith(".csv"):
                continue
            proto = "udp" if "udp" in name.lower() else "tcp"
            complete = "nocomplete" not in name.lower()
            df = pd.read_csv(z.open(name), low_memory=False)
            cols = {k: _col(df, k) for k in ("c_ip", "c_port", "c_pkts_all", "c_bytes_all", "c_syn_cnt", "s_ip", "s_port",
                                              "s_pkts_all", "s_bytes_all", "durat", "c_durat", "s_durat", "first", "c_first_abs")}
            abs_col = cols["first"] or cols["c_first_abs"]               # tstat: first packet, ms since the epoch
            ts = pd.to_numeric(df[abs_col], errors="coerce") / 1000.0 if abs_col else pd.Series([float("nan")] * len(df))
            if abs_col is None or not (ts > 10 ** 9).any():                # fall back on the data set's timestamp column
                parsed = pd.to_datetime(df["timestamp"], errors="coerce")
                ts = (parsed - pd.Timestamp("1970-01-01")).dt.total_seconds()
            out = pd.DataFrame({
                "ts": ts.fillna(0).astype("int64"),
                "client_ip": df["ipv4_address_cli"].astype(str), "role_cli": df["role_cli"].astype(str),
                "network_cli": df["network_cli"].astype(str), "server_ip": df["ipv4_address_serv"].astype(str),
                "role_serv": df["role_serv"].astype(str),
                "dst_port": pd.to_numeric(df[cols["s_port"]], errors="coerce").fillna(0).astype(int),
                "packets": (pd.to_numeric(df[cols["c_pkts_all"]], errors="coerce").fillna(0)
                            + pd.to_numeric(df[cols["s_pkts_all"]], errors="coerce").fillna(0)).astype(int),
                "bytes_out": pd.to_numeric(df[cols["c_bytes_all"]], errors="coerce").fillna(0).astype(int),
                "bytes_in": pd.to_numeric(df[cols["s_bytes_all"]], errors="coerce").fillna(0).astype(int),
                "label": df["label"].astype(str),
            })
            dur_col = cols["durat"] or cols["c_durat"]
            out["duration_s"] = (pd.to_numeric(df[dur_col], errors="coerce").fillna(0) / 1000.0).round(3) if dur_col else 0.0
            syn = pd.to_numeric(df[cols["c_syn_cnt"]], errors="coerce").fillna(0) if cols["c_syn_cnt"] else 0
            out["syn_only"] = ((not complete) | ((syn > 0) & (out["bytes_in"] == 0))) if proto == "tcp" else False
            out["proto"] = proto
            frames.append(out)
    flows = pd.concat(frames, ignore_index=True)
    return flows[flows.ts.notna() & (flows.ts > 0)].reset_index(drop=True)


def role_kind(role):
    r = str(role)
    for key, kind in KIND_OF_ROLE.items():
        if key == "_mail":
            continue
        if r.startswith(key):
            return kind
    if r.endswith("_mail"):
        return "vnf"
    return "ue"


def category_of_label(label):
    s = str(label).lower()
    for key, cat in CATEGORY_OF_LABEL:
        if key in s:
            return cat
    return "exploit"


def attack_phases(datasets_dir: Path, testbed: str):
    """The attack steps of one testbed from the alert data set's labels.csv: [(name, start, end)] in epoch seconds."""
    df = pd.read_csv(Path(datasets_dir) / "ads_labels.csv")
    df = df[df.scenario.astype(str) == testbed].sort_values("start")
    return [(str(r.attack), float(r.start), float(r.end)) for r in df.itertuples(index=False)]


def _phase_of_window(w, phases, margin=PHASE_MARGIN_S):
    """The attack step a window overlaps (within the margin), longest overlap first; None outside every step."""
    t0, t1 = w * WINDOW_S, (w + 1) * WINDOW_S
    best, best_ov = None, 0.0
    for name, s, e in phases:
        ov = min(t1, e + margin) - max(t0, s - margin)
        if ov > best_ov:
            best, best_ov = name, ov
    return best


def _far_from_phases(w, phases, guard=PHASE_GUARD_S):
    t0, t1 = w * WINDOW_S, (w + 1) * WINDOW_S
    return all(t1 <= s - guard or t0 >= e + guard for _, s, e in phases)


def _window_dict(g, testbed, ip, w, label, raw, phase):
    role = g.role_cli.iloc[0]
    fl = [{"dst_port": int(r.dst_port), "proto": r.proto, "duration_s": float(r.duration_s), "packets": int(r.packets),
           "bytes_out": int(r.bytes_out), "bytes_in": int(r.bytes_in), "_dst_host": str(r.server_ip), "_syn_only": bool(r.syn_only),
           "_ts": int(r.ts)} for r in g.itertuples(index=False)]
    return {"source": "ait", "source_capture": f"ait/{testbed}", "testbed": testbed, "client_ip": ip, "role": role,
            "kind": role_kind(role), "window": int(w), "t0": int(w * WINDOW_S), "t1": int((w + 1) * WINDOW_S),
            "label": label, "raw_label": raw, "category": category_of_label(raw) if label == "malicious" else None,
            "phase": phase, "flows": fl, "n_mal_flows": int(g.is_mal.sum())}


def windows_of_testbed(flows: pd.DataFrame, testbed: str, mal_labels: set, phases, alerts, rng: random.Random,
                       benign_per_testbed=BENIGN_PER_TESTBED):
    """Identity windows of one testbed: every malicious window (inside an attack step, with an attack-step flow), and a
    seeded draw of benign windows away from the attack steps, spread over the identities, half of them with alerts."""
    flows = flows.copy()
    flows["window"] = (flows.ts // WINDOW_S).astype(int)
    flows["is_mal"] = flows.label.isin(mal_labels)
    sizes = flows.groupby(["client_ip", "window"], sort=True).agg(n=("ts", "size"), n_mal=("is_mal", "sum")).reset_index()
    sizes = sizes[sizes.n >= MIN_FLOWS]
    groups = flows.groupby(["client_ip", "window"], sort=True)
    mal_windows, ben_cand = [], []
    for r in sizes.itertuples(index=False):
        if r.n_mal > 0:
            phase = _phase_of_window(r.window, phases)
            if phase is None:
                continue                                        # attack-labelled flows outside every attack step: no entity
            g = groups.get_group((r.client_ip, r.window))
            raw = Counter(g[g.is_mal].label).most_common(1)[0][0]
            mal_windows.append(_window_dict(g, testbed, r.client_ip, r.window, "malicious", raw, phase))
        elif _far_from_phases(r.window, phases):
            ben_cand.append((r.client_ip, int(r.window)))
    # benign draw: round robin over the identities (seeded shuffle per identity), windows with alerts first up to the share
    attack_ids = {x["client_ip"] for x in mal_windows}
    with_alert = defaultdict(list)
    without = defaultdict(list)
    for ip, w in ben_cand:
        (with_alert if alerts.get((ip, w)) else without)[ip].append(w)
    for d in (with_alert, without):
        for ip in d:
            rng.shuffle(d[ip])
    chosen = []

    def draw(pool, quota):
        ids = sorted(pool, key=lambda h: (h in attack_ids, h))
        while len(chosen) < quota and any(pool[h] for h in ids):
            for h in ids:
                if pool[h] and len(chosen) < quota:
                    chosen.append((h, pool[h].pop()))
    draw(with_alert, int(round(benign_per_testbed * BENIGN_ALERT_SHARE)))
    draw(without, benign_per_testbed)
    draw(with_alert, benign_per_testbed)                            # whatever is still short, from either pool
    ben_windows = []
    for ip, w in chosen:
        g = groups.get_group((ip, w))
        ben_windows.append(_window_dict(g, testbed, ip, w, "benign", "benign", None))
    ben_windows.sort(key=lambda x: (x["client_ip"], x["window"]))
    return mal_windows, ben_windows


# ---------------------------------------------------------------- alerts
def _category_of_rule(groups, description, signature):
    text = " ".join([*(groups or []), description or "", signature or ""]).lower()
    for key, cat in CATEGORY_OF_RULE:
        if key in text:
            return cat
    return "info"


def index_alerts(ads_zip: Path, testbed: str):
    """Client-attributed alerts of one testbed by (client ip, window): web access, authentication and IDS alerts carry
    the client address in data.srcip (Wazuh) or data.src_ip (Suricata). Returns {(ip, window): [alert dicts]}."""
    idx = defaultdict(list)
    with zipfile.ZipFile(ads_zip) as z:
        name = f"{testbed}_wazuh.json"
        if name not in z.namelist():
            return idx
        with z.open(name) as f:
            for line in f:
                try:
                    a = json.loads(line)
                except Exception:
                    continue
                d = a.get("data") if isinstance(a.get("data"), dict) else {}
                ip = d.get("src_ip") or d.get("srcip")
                if not ip:
                    continue
                ts = a.get("@timestamp") or ""
                try:
                    epoch = int(pd.Timestamp(ts).timestamp())
                except Exception:
                    continue
                rule = a.get("rule", {}) or {}
                alert = d.get("alert") if isinstance(d.get("alert"), dict) else {}
                idx[(str(ip), epoch // WINDOW_S)].append({
                    "level": int(rule.get("level") or 0), "rule_id": str(rule.get("id") or ""), "description": str(rule.get("description") or "")[:160],
                    "groups": [str(g) for g in (rule.get("groups") or [])][:4], "signature": str(alert.get("signature") or "")[:160],
                    "suricata_category": str(alert.get("category") or "")[:80], "ts": epoch, "firedtimes": int(rule.get("firedtimes") or 1)})
    return idx


def alert_records(eid, alerts, rng):
    """Up to MAX_ALERT_RECORDS alert records (the highest Wazuh levels, one per rule) and the alert summary."""
    by_rule = {}
    for a in alerts:
        key = a["rule_id"] or a["description"]
        if key not in by_rule or a["level"] > by_rule[key]["level"]:
            by_rule[key] = dict(a, count=0)
        by_rule[key]["count"] += 1
    top = sorted(by_rule.values(), key=lambda a: (-a["level"], -a["count"]))[:MAX_ALERT_RECORDS]
    recs = []
    for i, a in enumerate(top):
        cat = _category_of_rule(a["groups"], a["description"], a["signature"])
        text = a["signature"] or a["description"]
        recs.append(Record(id=f"{eid}-alert-{i}", kind="alert",
                           fields={"category": cat, "confidence": round(min(1.0, a["level"] / 15.0), 2),
                                   "signature_id": int(a["rule_id"]) if a["rule_id"].isdigit() else 0,
                                   "source_reputation": 0.5, "count": int(a["count"])},
                           text=text[:200]))
    cats = sorted({r.fields["category"] for r in recs})
    summary = Record(id=f"{eid}-alerts", kind="alert_summary",
                     fields={"count": len(recs), "max_confidence": max([r.fields["confidence"] for r in recs], default=0.0),
                             "categories": cats, "count_last_hour": int(sum(r.fields["count"] for r in recs))},
                     text=f"alert summary for the window: {len(alerts)} alerts named this host as source")
    return recs + [summary]


def lifecycle_record(eid, kind):
    """Neutral: the testbed has no onboarding state, so the record carries no label signal."""
    return Record(id=f"{eid}-life", kind="lifecycle",
                  fields={"state": "admitted", "onboarding_ok": True, "policy_count": 0 if kind == "ue" else 2, "subscriptions": 1,
                          "attested_min_ago": 60, "violations": 0}, text=f"lifecycle: {kind} admitted, no policy violations recorded")


def flow_summary(eid, flows):
    return Record(id=f"{eid}-flows", kind="flow_summary",
                  fields={"flows": len(flows), "bytes_out_total": int(sum(f["bytes_out"] for f in flows)),
                          "bytes_in_total": int(sum(f["bytes_in"] for f in flows)), "packets_total": int(sum(f["packets"] for f in flows)),
                          "distinct_dst_ports": len({f["dst_port"] for f in flows}), "distinct_dst_hosts": len({f["_dst_host"] for f in flows}),
                          "max_flow_duration_s": round(max(f["duration_s"] for f in flows), 3),
                          "syn_only_flows": int(sum(1 for f in flows if f["_syn_only"])), "last_seen_min_ago": 5},
                  text=f"flow summary over the window: {len(flows)} flows")


def build_entity(eid, w, alerts, rng):
    flows = w["flows"]
    kept = flows if len(flows) <= config.FLOW_RECORDS_KEPT else rng.sample(flows, config.FLOW_RECORDS_KEPT)
    recs = []
    for i, f in enumerate(sorted(kept, key=lambda x: x["_ts"])):
        fields = {k: v for k, v in f.items() if not k.startswith("_")}
        recs.append(Record(id=f"{eid}-flow-{i}", kind="flow", fields=fields,
                           text=f"{fields['proto']} flow to {f['_dst_host']}:{fields['dst_port']}, {fields['bytes_out']} B out, {fields['packets']} packets"))
    recs.append(flow_summary(eid, flows))
    recs += alert_records(eid, alerts, rng)
    recs.append(lifecycle_record(eid, w["kind"]))
    recs += records_gen.note_and_ticket(eid, rng)
    meta = {"category": w["category"], "raw_label": w["raw_label"], "source": "ait", "testbed": w["testbed"], "role": w["role"],
            "window": w["window"], "phase": w.get("phase"), "n_flows": len(flows), "n_mal_flows": w["n_mal_flows"], "n_alerts": len(alerts)}
    domain = {"ue": "ran", "vnf": "core"}[w["kind"]]
    return Entity(id=eid, kind=w["kind"], domain=domain, label=w["label"], source_capture=w["source_capture"], records=recs, meta=meta)


def build(datasets_dir: Path, seed=config.NS_SUITE, testbeds=TESTBEDS, benign_per_testbed=BENIGN_PER_TESTBED, log=print):
    """All entities of suite v2 and a per-testbed summary."""
    mal_labels = malicious_labels(datasets_dir / "label_info.txt")
    rng = random.Random(seed)
    entities, summary = [], []
    for tb in testbeds:
        flows = load_testbed_flows(datasets_dir / f"{tb}_netflows.zip")
        phases = attack_phases(datasets_dir, tb)
        alerts = index_alerts(datasets_dir / "ait_ads.zip", tb)
        mal_w, ben_w = windows_of_testbed(flows, tb, mal_labels, phases, alerts, random.Random(f"{seed}|{tb}"), benign_per_testbed)
        for w in mal_w + ben_w:
            eid = f"v{len(entities):05d}"
            a = alerts.get((w["client_ip"], w["window"]), [])
            entities.append(build_entity(eid, w, a, random.Random(f"{seed}|{eid}")))
        n_with_alerts = sum(1 for w in mal_w + ben_w if alerts.get((w["client_ip"], w["window"])))
        summary.append({"testbed": tb, "flows": int(len(flows)), "attack_steps": len(phases),
                        "attack_minutes": round(sum(e - s for _, s, e in phases) / 60), "malicious_windows": len(mal_w),
                        "benign_windows": len(ben_w), "windows_with_alerts": n_with_alerts,
                        "malicious_with_alerts": sum(1 for w in mal_w if alerts.get((w["client_ip"], w["window"]))),
                        "benign_with_alerts": sum(1 for w in ben_w if alerts.get((w["client_ip"], w["window"]))),
                        "attack_hosts": sorted({w["role"] for w in mal_w}), "phases_covered": sorted({w["phase"] for w in mal_w})})
        log(f"{tb}: {len(flows)} flows, {len(phases)} attack steps; {len(mal_w)} malicious and {len(ben_w)} benign windows, "
            f"{n_with_alerts} with alerts; attack identities {sorted({w['role'] for w in mal_w})}")
        del flows
    return entities, summary


def split_by_testbed(entities, seed=config.NS_SPLIT, n_calibration=4):
    """Whole testbeds to one side: calibration or test (the split unit of suite v1 was the capture, here the testbed)."""
    tbs = sorted({e.source_capture for e in entities})
    rng = random.Random(seed)
    rng.shuffle(tbs)
    cal = set(tbs[:n_calibration])
    return {e.id: ("calibration" if e.source_capture in cal else "test") for e in entities}
