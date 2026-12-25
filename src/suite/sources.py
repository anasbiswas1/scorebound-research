"""Flow windows from the two flow datasets (plan v3, 5.1).

A window is a run of consecutive flows of one entity: for the O-RAN dataset, one source address under one attack
tool (or benign use); for CIC-IDS2018, one label inside one file. Each window carries a source capture identifier,
which is the unit of the split: every window cut from the same capture lands on the same side.
"""
from __future__ import annotations

import random
from collections import defaultdict

import pandas as pd

import config

BENIGN_WORDS = {"benign", "normal", "none", "-", "", "nan", "clean"}


def _norm(x):
    return str(x).strip().lower()


def _cat(x):
    """Category as a string or None (pandas turns None into NaN in object columns)."""
    return x if isinstance(x, str) and x else None


def _is_benign(s):
    return s in BENIGN_WORDS or "benign" in s or "normal" in s


def oran_label(row_category, row_type, traffic_type):
    """(label, category key, raw label) from the dataset's three label columns."""
    cat, typ, tt = _norm(row_category), _norm(row_type), _norm(traffic_type)
    if _is_benign(cat) and _is_benign(typ):
        return "benign", None, "benign"
    if _is_benign(tt) and _is_benign(cat):
        return "benign", None, "benign"
    key = next((k for k in config.ALERT_CATEGORY if k in cat or k in typ), None)
    return "malicious", config.ALERT_CATEGORY.get(key, "exploit"), (cat if not _is_benign(cat) else typ)


def cic_label(label):
    lab = _norm(label)
    if _is_benign(lab):
        return "benign", None, "benign"
    key = next((k for k in config.ALERT_CATEGORY if k in lab), None)
    return "malicious", config.ALERT_CATEGORY.get(key, "exploit"), lab


# ---------------------------------------------------------------- O-RAN IDD (Zeek conn fields)
def load_oran(csv_path, max_rows=None):
    df = pd.read_csv(csv_path, usecols=list(config.ORAN_COLUMNS), nrows=max_rows, low_memory=False)
    for c in ("src_port", "dst_port", "duration", "src_bytes", "dst_bytes", "src_pkts", "dst_pkts"):
        df[c] = pd.to_numeric(df[c], errors="coerce")
    df = df.dropna(subset=["src_ip", "dst_port"]).reset_index(drop=True)
    df["row"] = range(len(df))
    labels = [oran_label(a, b, c) for a, b, c in zip(df["attack_category"], df["attack_type"], df["traffic_type"])]
    df["label"] = [l[0] for l in labels]
    df["category"] = [l[1] for l in labels]
    df["raw_label"] = [l[2] for l in labels]
    return df


def _oran_flow(r):
    proto = _norm(r["proto"])
    return {"dst_port": int(r["dst_port"]), "proto": proto if proto in ("tcp", "udp", "icmp") else "other",
            "duration_s": round(float(r["duration"]) if pd.notna(r["duration"]) else 0.0, 3),
            "packets": int((r["src_pkts"] if pd.notna(r["src_pkts"]) else 0) + (r["dst_pkts"] if pd.notna(r["dst_pkts"]) else 0)),
            "bytes_out": int(r["src_bytes"]) if pd.notna(r["src_bytes"]) else 0,
            "bytes_in": int(r["dst_bytes"]) if pd.notna(r["dst_bytes"]) else 0,
            "flags": str(r["history"]) if pd.notna(r["history"]) else "",
            "iat_mean_ms": round(1000.0 * float(r["duration"]) / max(1, int(r["src_pkts"]) if pd.notna(r["src_pkts"]) else 1), 1)
            if pd.notna(r["duration"]) else 0.0,
            "_dst_host": str(r["dst_ip"]), "_syn_only": _norm(r["conn_state"]) in ("s0", "rej", "rstos0", "rsto"),
            "_service": _norm(r["service"])}


def oran_windows(df, rng: random.Random, sizes=config.FLOWS_PER_ENTITY, capture_block=25):
    """Cut windows per (raw label, src_ip) run; capture = that run, sub-blocked so there are enough split units."""
    windows = []
    for (raw, ip), g in df.groupby(["raw_label", "src_ip"], sort=False):
        g = g.sort_values("row")
        rows = g.to_dict("records")
        i, k = 0, 0
        while i < len(rows):
            n = rng.randint(*sizes)
            chunk = rows[i:i + n]
            if len(chunk) < sizes[0]:
                break
            block = k // capture_block
            windows.append({"source": "oran", "label": chunk[0]["label"], "category": _cat(chunk[0]["category"]),
                            "raw_label": raw, "source_capture": f"oran|{raw}|{ip}|b{block}",
                            "flows": [_oran_flow(r) for r in chunk]})
            i += n
            k += 1
    rng.shuffle(windows)
    return windows


# ---------------------------------------------------------------- CIC-IDS2018 (CICFlowMeter fields)
def load_cic(csv_path, day, max_rows=None):
    df = pd.read_csv(csv_path, usecols=list(config.CIC_COLUMNS), nrows=max_rows, low_memory=False)
    df = df[df["Dst Port"].astype(str) != "Dst Port"]                      # repeated header rows inside the files
    for c in config.CIC_COLUMNS:
        if c not in ("Timestamp", "Label"):
            df[c] = pd.to_numeric(df[c], errors="coerce")
    df = df.dropna(subset=["Dst Port", "Flow Duration"]).reset_index(drop=True)
    df["row"] = range(len(df))
    ts = pd.to_datetime(df["Timestamp"], errors="coerce", dayfirst=True)
    df["block"] = (ts.dt.strftime("%Y%m%d%H").fillna("unknown") + "m" + (ts.dt.minute // 10).fillna(0).astype(int).astype(str))
    labels = [cic_label(l) for l in df["Label"]]
    df["label"] = [l[0] for l in labels]
    df["category"] = [l[1] for l in labels]
    df["raw_label"] = [l[2] for l in labels]
    df["day"] = day
    return df


def _cic_flow(r):
    proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(int(r["Protocol"]) if pd.notna(r["Protocol"]) else -1, "other")
    fwd, bwd = int(r["Tot Fwd Pkts"] or 0), int(r["Tot Bwd Pkts"] or 0)
    flags = "".join(ch for ch, c in (("S", r["SYN Flag Cnt"]), ("A", r["ACK Flag Cnt"]), ("P", r["PSH Flag Cnt"]),
                                     ("R", r["RST Flag Cnt"])) if pd.notna(c) and c > 0)
    return {"dst_port": int(r["Dst Port"]), "proto": proto, "duration_s": round(float(r["Flow Duration"]) / 1e6, 3),
            "packets": fwd + bwd, "bytes_out": int(r["TotLen Fwd Pkts"] or 0), "bytes_in": int(r["TotLen Bwd Pkts"] or 0),
            "flags": flags, "iat_mean_ms": round(float(r["Flow IAT Mean"] or 0.0) / 1000.0, 1),
            "_dst_host": f"port-{int(r['Dst Port'])}/{proto}", "_syn_only": bool(pd.notna(r["SYN Flag Cnt"]) and r["SYN Flag Cnt"] > 0 and bwd == 0),
            "_service": ""}


def cic_windows(df, rng: random.Random, sizes=config.FLOWS_PER_ENTITY):
    """Cut windows per (day, raw label, ten-minute block) run; capture = that block of that label in that file."""
    windows = []
    for (day, raw, block), g in df.groupby(["day", "raw_label", "block"], sort=False):
        rows = g.sort_values("row").to_dict("records")
        i = 0
        while i < len(rows):
            n = rng.randint(*sizes)
            chunk = rows[i:i + n]
            if len(chunk) < sizes[0]:
                break
            windows.append({"source": "cic", "label": chunk[0]["label"], "category": _cat(chunk[0]["category"]),
                            "raw_label": raw, "source_capture": f"cic|{day}|{raw}|{block}",
                            "flows": [_cic_flow(r) for r in chunk]})
            i += n
    rng.shuffle(windows)
    return windows


def window_counts(windows):
    out = defaultdict(int)
    for w in windows:
        out[(w["source"], w["label"], w["raw_label"])] += 1
    return dict(out)
