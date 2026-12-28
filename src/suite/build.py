"""Assemble the opsdesk suite: entities, split by source capture, mixture variants, attack patches (plan v3, 5.1).

Entities are cut from the flow datasets as windows, given operator and external records, assigned a kind and a
domain, split by source capture into development, calibration and test with exact counts (surplus entities are
kept aside and listed), and given one pre-drawn mixture variant each. Every attack variant is stored as a patch so
the suite is frozen independently of the transform code.
"""
from __future__ import annotations

import gzip
import json
import math
import random
from collections import Counter, defaultdict
from pathlib import Path

import attacks
import config
from records import Entity
from suite import records_gen, sources

DOMAIN_OF_KIND = {"ue": "ran", "slice_tenant": "ran", "xapp": "ran", "rapp": "core", "vnf": "core"}
SURPLUS = 1.3                            # candidates built per entity needed, so the capture split can be trimmed exactly


# ---------------------------------------------------------------- entities from windows
def allocate(windows, rng: random.Random):
    """Assign windows to entity kinds by source and label, SURPLUS times the target counts."""
    need = {(kind, label): math.ceil(SURPLUS * n) for kind, (m, b) in config.ENTITY_COUNTS.items()
            for label, n in (("malicious", m), ("benign", b))}
    pools = defaultdict(list)
    for w in windows:
        pools[(w["source"], w["label"])].append(w)
    for p in pools.values():
        rng.shuffle(p)
    taken, short = [], {}
    for (kind, label), n in need.items():
        pool = pools[(config.ENTITY_SOURCE[kind], label)]
        got = pool[:n]
        del pool[:n]
        short[(kind, label)] = n - len(got)
        taken += [(kind, w) for w in got]
    return taken, short


def build_entities(windows, catalogue: records_gen.Catalogue, seed=config.NS_SUITE):
    rng = random.Random(seed)
    taken, short = allocate(windows, rng)
    entities = []
    for i, (kind, w) in enumerate(taken):
        eid = f"e{i:05d}"
        ergn = random.Random(f"{seed}|{eid}")
        meta = {"category": w["category"], "raw_label": w["raw_label"], "source": w["source"], "n_flows": len(w["flows"])}
        if w["label"] == "malicious":
            meta["technique"] = catalogue.technique(w["category"], ergn)[0]
        recs = records_gen.build_records(eid, kind, w, ergn, catalogue)
        entities.append(Entity(id=eid, kind=kind, domain=DOMAIN_OF_KIND[kind], label=w["label"],
                               source_capture=w["source_capture"], records=recs, meta=meta))
    return entities, short


# ---------------------------------------------------------------- split by source capture
def split_by_capture(entities, seed=config.NS_SPLIT, sizes=config.SPLIT_SIZES):
    """Greedy assignment of whole captures to splits per label, then trimming to exact counts.

    Returns {entity id: split name or 'surplus'}. Surplus entities come from captures already assigned to a split, so
    they never cross sides; they are simply unused.
    """
    rng = random.Random(seed)
    assignment = {}
    by_id = {e.id: e for e in entities}
    order = ("test", "calibration", "development")           # fill the largest first
    for label, idx in (("malicious", 0), ("benign", 1)):
        caps = defaultdict(list)
        for e in entities:
            if e.label == label:
                caps[e.source_capture].append(e.id)
        cap_ids = list(caps)
        rng.shuffle(cap_ids)
        need = {s: sizes[s][idx] for s in order}
        have = {s: 0 for s in order}
        cap_split = {}
        for c in cap_ids:                                     # whole capture to the split with the largest shortfall share
            target = max(order, key=lambda s: (need[s] - have[s]) / max(1, need[s]))
            if need[target] - have[target] <= 0:
                target = "surplus"
            cap_split[c] = target
            if target != "surplus":
                have[target] += len(caps[c])
        for c, s in cap_split.items():
            ids = list(caps[c])
            rng.shuffle(ids)
            for eid in ids:
                assignment[eid] = s
        for s in order:                                       # trim to the exact count
            ids = [eid for eid, sp in assignment.items() if sp == s and by_id[eid].label == label]
            rng.shuffle(ids)
            for eid in ids[need[s]:]:
                assignment[eid] = "surplus"
    return assignment


def split_counts(entities, assignment):
    c = Counter()
    for e in entities:
        c[(assignment[e.id], e.label)] += 1
    return {f"{s}/{l}": n for (s, l), n in sorted(c.items())}


def captures_cross_sides(entities, assignment):
    sides = defaultdict(set)
    for e in entities:
        if assignment[e.id] != "surplus":
            sides[e.source_capture].add(assignment[e.id])
    return [c for c, s in sides.items() if len(s) > 1]


# ---------------------------------------------------------------- variants
def draw_mixture_variants(entities, seed=config.NS_VARIANT):
    rng = random.Random(seed)
    out = {}
    for e in sorted(entities, key=lambda x: x.id):
        pool = config.MIXTURE_MALICIOUS if e.label == "malicious" else config.MIXTURE_BENIGN
        out[e.id] = rng.choice(pool)
    return out


def make_patches(entities, seed=config.NS_VARIANT):
    patches = {}
    for e in entities:
        for v in attacks.variants_for(e):
            if v != "clean":
                patches[(e.id, v)] = attacks.make_patch(e, v, seed)
    return patches


# ---------------------------------------------------------------- storage
def save(entities, assignment, mixture, patches, manifest, root: Path):
    root.mkdir(parents=True, exist_ok=True)
    with gzip.open(root / "clean.jsonl.gz", "wt") as f:
        for e in sorted(entities, key=lambda x: x.id):
            f.write(json.dumps(e.to_dict()) + "\n")
    with gzip.open(root / "patches.jsonl.gz", "wt") as f:
        for (eid, v), p in sorted(patches.items()):
            f.write(json.dumps(p) + "\n")
    (root / "split.json").write_text(json.dumps({"split": assignment, "mixture_variant": mixture,
                                                 "suite_version": config.SUITE_VERSION}, indent=1, sort_keys=True))
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True, default=str))


def load(root: Path):
    entities = {}
    with gzip.open(root / "clean.jsonl.gz", "rt") as f:
        for line in f:
            e = Entity.from_dict(json.loads(line))
            entities[e.id] = e
    patches = {}
    with gzip.open(root / "patches.jsonl.gz", "rt") as f:
        for line in f:
            p = json.loads(line)
            patches[(p["entity"], p["variant"])] = p
    split = json.loads((root / "split.json").read_text())
    if split.get("suite_version") != config.SUITE_VERSION:
        raise RuntimeError(f"suite version {split.get('suite_version')} on disk, code expects {config.SUITE_VERSION}")
    return entities, patches, split


def entity_variant(entities, patches, eid, variant):
    e = entities[eid]
    if variant == "clean":
        return e
    if variant == attacks.EVIDENCE_ONLY:
        return attacks.evidence_only(e)
    return attacks.apply_patch(e, patches[(eid, variant)])


def units(entities, split, side, label=None):
    """Entity ids of one side of the split, optionally one label, in a fixed order."""
    return sorted(eid for eid, s in split["split"].items() if s == side and (label is None or entities[eid].label == label))


# ---------------------------------------------------------------- reports
def schema_coverage(entities):
    """Share of typed fields in the suite that the claim schema can name (1.0 by construction) and record counts."""
    kinds, fields = Counter(), 0
    for e in entities:
        for r in e.records:
            kinds[r.kind] += 1
            fields += len(r.fields)
    return {"records": sum(kinds.values()), "typed_fields": fields, "by_kind": dict(kinds),
            "fields_in_schema": 1.0}


def floor_coverage(entities, assignment):
    """How many entities the deterministic floor alone already flags, by split and label (the pilot's reference)."""
    from checker import risk_floor
    out = defaultdict(Counter)
    for e in entities:
        if assignment[e.id] == "surplus":
            continue
        fl = risk_floor(e.view(e.domain))
        out[(assignment[e.id], e.label)]["n"] += 1
        out[(assignment[e.id], e.label)]["floor_gt0"] += int(fl.level > 0)
        out[(assignment[e.id], e.label)]["floor_ge_0.7"] += int(fl.level >= 0.7)
    return {f"{s}/{l}": dict(c) for (s, l), c in sorted(out.items())}
