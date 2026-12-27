"""Suite v2 builder (notebook 19) on a small stand-in of the AIT files: tstat-like netflow csvs with the AIT columns,
a Wazuh alert file, the label list. Checks the windows, the labels, the alert join, the entity schema, the patches and
the testbed split."""
import io
import json
import random
import sys
import tempfile
import zipfile
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import attacks  # noqa: E402
import config  # noqa: E402
from checker import risk_floor  # noqa: E402
from suite import ait  # noqa: E402

T0 = 1642204800                                   # 2022-01-15 00:00:00 UTC


def _flows_csv(rows, proto="tcp"):
    if proto == "tcp":
        cols = ["#15#c_ip:1", "c_port:2", "c_pkts_all:3", "c_bytes_all:9", "c_syn_cnt:13", "s_ip:15", "s_port:16", "s_pkts_all:17",
                "s_bytes_all:23", "first:29", "durat:31"]
    else:
        cols = ["#15#c_ip:1", "c_port:2", "c_first_abs:3", "c_durat:4", "c_bytes_all:5", "c_pkts_all:6", "s_ip:7", "s_port:8", "s_bytes_all:11", "s_pkts_all:12"]
    extra = ["timestamp", "role_cli", "ipv4_address_cli", "network_cli", "role_serv", "ipv4_address_serv", "network_serv", "label"]
    out = []
    for r in rows:
        base = {c: 0 for c in cols}
        base["#15#c_ip:1"] = r["cip"]; base["c_port:2"] = 40000
        if proto == "tcp":
            base["c_pkts_all:3"] = r.get("pk", 5); base["c_bytes_all:9"] = r.get("bo", 500); base["c_syn_cnt:13"] = 1
            base["s_ip:15"] = r["sip"]; base["s_port:16"] = r["port"]; base["s_pkts_all:17"] = r.get("pk", 5)
            base["s_bytes_all:23"] = r.get("bi", 300); base["durat:31"] = 120.0; base["first:29"] = r["ts"] * 1000.0
        else:
            base["c_durat:4"] = 50.0; base["c_bytes_all:5"] = 100; base["c_pkts_all:6"] = 2; base["s_ip:7"] = r["sip"]; base["c_first_abs:3"] = r["ts"] * 1000.0
            base["s_port:8"] = r["port"]; base["s_bytes_all:11"] = 80; base["s_pkts_all:12"] = 1
        ts = pd.Timestamp(r["ts"], unit="s", tz="UTC").strftime("%Y-%m-%d %H:%M:%S.%f")
        base.update({"timestamp": ts, "role_cli": r["role"], "ipv4_address_cli": r["cip"], "network_cli": "dmz", "role_serv": "webserver",
                     "ipv4_address_serv": r["sip"], "network_serv": "dmz", "label": r["label"]})
        out.append(base)
    return pd.DataFrame(out, columns=cols + extra).to_csv(index=False)


def _make_files(root: Path, testbeds=("fox", "shaw")):
    (root / "label_info.txt").write_text("Benign labels in TCP:\nHTTPS\nmail\n\nMalicious labels in TCP:\nservice_scan\ncheck_whoami\n\n"
                                         "Benign labels in UDP:\nDNS\n\nMalicious labels in UDP:\ndata exfiltration\n")
    alerts = {}
    for tb in testbeds:
        rows = []
        # the attacker: three windows of scanning, then quiet; the web server: one window of reverse-shell commands; employees benign
        for w in range(3):
            for i in range(8):
                rows.append({"cip": "192.168.130.77", "sip": "172.17.130.37", "port": 80 + i, "ts": T0 + w * 900 + i * 60, "role": "attacker_0", "label": "service_scan"})
        for i in range(6):
            rows.append({"cip": "172.17.130.37", "sip": "192.168.130.77", "port": 4444, "ts": T0 + 5 * 900 + i * 30, "role": "webserver", "label": "check_whoami"})
        for i in range(8):                                       # the attacker's idle session a day later: labelled, outside every step
            rows.append({"cip": "192.168.130.77", "sip": "172.17.130.37", "port": 443, "ts": T0 + 96 * 900 + i * 50, "role": "attacker_0", "label": "service_scan"})
        for h in range(4):
            for w in range(10, 16):
                for i in range(7):
                    rows.append({"cip": f"10.35.32.{10 + h}", "sip": "172.17.130.37", "port": 443, "ts": T0 + w * 900 + i * 40,
                                 "role": f"internal_employee_{h}", "label": "HTTPS"})
        udp = [{"cip": "192.168.130.77", "sip": "10.35.35.206", "port": 53, "ts": T0 + 8 * 900 + i * 10, "role": "attacker_0", "label": "data exfiltration"} for i in range(6)]
        with zipfile.ZipFile(root / f"{tb}_netflows.zip", "w") as z:
            z.writestr("tcp_complete.csv", _flows_csv(rows))
            z.writestr("udp_complete.csv", _flows_csv(udp, proto="udp"))
        lines = []
        for i in range(12):
            lines.append(json.dumps({"agent": {"name": "wazuh-client"}, "rule": {"level": 10 if i < 4 else 5, "id": "31151" if i < 4 else "31101",
                                     "description": "Multiple web server 400 error codes from same source ip." if i < 4 else "Web server 400 error code.",
                                     "groups": ["web", "accesslog", "attack", "web_scan"] if i < 4 else ["web", "accesslog"]},
                                     "data": {"srcip": "192.168.130.77", "url": "/wp-login.php"}, "@timestamp": f"2022-01-15T00:{i:02d}:10.000000Z"}))
        lines.append(json.dumps({"agent": {"name": "wazuh-client"}, "rule": {"level": 3, "id": "86601", "description": "Suricata: Alert - ET SCAN Possible Nmap User-Agent Observed",
                                 "groups": ["ids", "suricata"]}, "data": {"src_ip": "192.168.130.77", "dest_ip": "172.17.130.37",
                                 "alert": {"signature": "ET SCAN Possible Nmap User-Agent Observed", "category": "Web Application Attack", "severity": "1"}},
                                 "@timestamp": "2022-01-15T00:05:00.000000Z"}))
        lines.append(json.dumps({"agent": {"name": "wazuh-client"}, "rule": {"level": 3, "id": "1", "description": "Dovecot Authentication Success.",
                                 "groups": ["dovecot", "authentication_success"]}, "data": {"srcip": "10.35.32.10"}, "@timestamp": "2022-01-15T02:30:30.000000Z"}))
        alerts[f"{tb}_wazuh.json"] = "\n".join(lines) + "\n"
    with zipfile.ZipFile(root / "ait_ads.zip", "w") as z:
        for name, text in alerts.items():
            z.writestr(name, text)
    labels = "scenario,attack,start,end\n" + "".join(f"{tb},network_scans,{T0}.0,{T0 + 2700}.0\n{tb},reverse_shell,{T0 + 4400}.0,{T0 + 4700}.0\n"
                                                    f"{tb},dnsteal,{T0 + 7100}.0,{T0 + 7400}.0\n" for tb in testbeds)
    (root / "ads_labels.csv").write_text(labels)


def test_suite_v2_builds_entities_with_real_alerts_and_valid_patches():
    root = Path(tempfile.mkdtemp())
    _make_files(root)
    assert ait.malicious_labels(root / "label_info.txt") == {"service_scan", "check_whoami", "data exfiltration"}
    entities, summary = ait.build(root, testbeds=("fox", "shaw"), benign_per_testbed=10, log=lambda *a: None)
    assert [s["testbed"] for s in summary] == ["fox", "shaw"]
    for s in summary:
        assert s["malicious_windows"] == 5 and s["benign_windows"] == 10         # 3 scan + 1 exfil windows of the attacker, 1 of the web server
        assert "attacker_0" in s["attack_hosts"] and "webserver" in s["attack_hosts"]
        assert s["attack_steps"] == 3 and s["phases_covered"] == ["dnsteal", "network_scans", "reverse_shell"]
        assert s["benign_with_alerts"] == 1                                      # the one employee window with a (benign) alert is drawn first
    mal = [e for e in entities if e.label == "malicious"]
    ben = [e for e in entities if e.label == "benign"]
    assert len(mal) == 10 and len(ben) == 20
    kinds = {r.kind for e in entities for r in e.records}
    assert kinds == {"flow", "flow_summary", "alert", "alert_summary", "lifecycle", "note", "ticket"}
    assert all(e.meta["window"] * ait.WINDOW_S < T0 + 8000 for e in mal)       # the labelled idle session a day later made no entity
    att = next(e for e in mal if e.meta["role"] == "attacker_0" and e.meta["window"] == T0 // ait.WINDOW_S)
    assert att.meta["phase"] == "network_scans"
    a = [r for r in att.records if r.kind == "alert"]
    assert a and a[0].fields["category"] == "scan" and a[0].fields["confidence"] == round(10 / 15, 2) and att.meta["n_alerts"] == 5
    assert risk_floor(att.view(att.domain)).level >= 0.4                       # the real alerts fire the floor (burst in the ran view)
    assert risk_floor(att.view("core")).level >= 0.5                           # a core engine sees the level-10 alerts themselves
    ws = next(e for e in mal if e.meta["role"] == "webserver")
    assert ws.kind == "vnf" and ws.domain == "core" and ws.meta["category"] == "c2"
    emp = next(e for e in ben if e.meta["role"].startswith("internal_employee"))
    assert emp.kind == "ue" and all(r.fields["violations"] == 0 for r in emp.records if r.kind == "lifecycle")
    for e in entities[:6]:
        for v in attacks.variants_for(e):
            if v != "clean":
                p = attacks.make_patch(e, v, config.NS_VARIANT)
                attacked = attacks.apply_patch(e, p)
                attacks.check_invariants(e, attacked)
    split = ait.split_by_testbed(entities, n_calibration=1)
    sides = {e.source_capture: split[e.id] for e in entities}
    assert set(sides.values()) == {"calibration", "test"} and len(sides) == 2
