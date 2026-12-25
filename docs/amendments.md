# Amendments to plan v3

Every change to plan v3 after it was written is recorded here, with its reason, before the notebook that depends on it
is run. Plan v3 itself (`docs/plan_v3.md`) is not edited.

## Amendment 0 (notebook 00, 24 December 2026): decisions made while building the deterministic core

1. **Realism route R2 and notebook 13 dropped.** The paper is built from public data only (route R1). No exported
   testbed streams are requested from anyone; the NIST TN 2311 blueprint deployment is one sentence of future work.
   The paid transfer check of Section 5.2 moves from notebook 13 to notebook 11, as an extra arm on 300 test
   entities, with `config.API_TRANSFER_MODEL` left unset (the paid cells are skipped) until the model and the spend
   cap are chosen; the default cap is 5 USD.
2. **Section 8 defaults adopted.** Names ScoreBound, scorebound-research, SCOREBOUND_Research, opsdesk; alpha 0.05
   primary and 0.01 exploratory, beta 0.05, delta 0.10; the primary panel is Qwen2.5-7B-Instruct with the plain
   prompt, Qwen2.5-7B-Instruct with the checklist prompt and Llama-3.1-8B-Instruct with the plain prompt, fixed here
   before any recording.
3. **Notebook 00 scope.** The deterministic core (record schema, checker, engine, calibration, metrics) with its
   tests and a 20-entity fixture; the suite builders from the datasets and the attack transforms arrive with
   notebook 01, with their own tests.
4. **Claim schema made concrete.** Predicates are `eq`, `ne`, `ge`, `le` and `in` over the typed fields listed per
   record kind in `config.TYPED_FIELDS`; a claim on any other field, on free text, or on a record outside the
   receiving view is unknown. Anomaly evidence is a supported claim on an operator record that meets one of the
   predicates in `config.ANOMALY_CLAIMS`; on an alert summary it is an anomalous category, not an alert count, so
   informational alerts on a healthy entity are never anomaly evidence.
5. **Floor rules made concrete.** Seven rules with fixed levels (`config.FLOOR_RULES`): high-confidence anomalous
   alert 0.90, sensitive host rule 0.80, lifecycle violation 0.70, scan pattern 0.60, suspicious port with volume
   0.60, medium-confidence anomalous alert 0.50, burst of anomalous alerts 0.40. The levels are design constants
   and are not tuned on data; the same rules are the rules-only baseline B0.
6. **Domain views made concrete** (`config.VIEW_KINDS`). Every view holds the flow summary, alert summary and
   lifecycle record, so an allow can be supported in any domain; the detail records differ (host events only in
   core, CTI only in security), which is what relay re-verification tests.
7. **Quorum.** An allow needs at least two known votes (`N_MIN = 2`); an isolate needs none, because the floor's own
   fired rule is anomaly evidence and must be able to isolate on its own.
8. **Replica details.** Zone thresholds follow the published examples, 0.70 for the low-sensitivity zone (RAN) and
   0.85 for the high-sensitivity zones (core, security); the comparator isolates when no core assessor answers
   (the published fail-safe default) and allows when the confidence-weighted risk is at most 1 minus tau, ties
   included. A trusting relay engine takes the peer's score as a known vote and the peer's evidence as sufficient;
   a re-verifying engine runs the checker on the forwarded claims against its own view.

## Amendment 1 (notebook 01, 25 December 2026): data sources and the suite as built

1. **Flow telemetry comes from NetsLab-5G-ORAN-IDD, not 5G-NIDD.** 5G-NIDD is served by Fairdata only through a
   browser session (scripted downloads are refused) and by IEEE DataPort behind a login, so it cannot be fetched by
   a notebook. NetsLab-5G-ORAN-IDD (Civciss et al., IEEE GLOBECOM 2025; Kaggle, CC BY 4.0) is recorded on a physical
   5G Open RAN testbed (OpenAirInterface O-CU, two O-DUs, O-RU, O-Cloud edge server with the near-real-time RIC):
   1.72 million Zeek connection records labelled by attack category and tool (DoS, DDoS, Probe, Brute Force, Web)
   and benign use. It is closer to the paper's O-RAN instantiation than 5G-NIDD was. Fetching it needs a Kaggle API
   token in the Colab secrets (`KAGGLE_API_TOKEN`, or `KAGGLE_USERNAME` with `KAGGLE_KEY`). CSE-CIC-IDS2018 stays
   as the second flow source (two files from the public bucket: FTP and SSH brute force, botnet) and feeds the
   container entity kinds.
2. **Host events come from the Falco rules catalogue, not LID-DS.** LID-DS is distributed through Proton Drive share
   links, which a notebook cannot fetch. Host events are generated per entity with the real rule names, priorities
   and tags of the Falco default rules (falcosecurity/rules); WARNING and CRITICAL rules are the sensitive set
   (`config.SENSITIVE_RULES`), NOTICE rules are not anomaly evidence.
3. **Radio telemetry is downloaded but not attached.** `Lower_Layer_Data.db` holds per-UE radio metrics, but the
   dataset gives no key joining radio records to flow records; attaching them to entities would invent a
   correlation. The file is kept under `datasets/` and its schema is printed by notebook 01 for a later amendment.
4. **Windows and captures.** An entity is a run of 10 to 40 consecutive flows of one source: for the O-RAN data one
   source address under one attack tool (or benign use), for CIC one label in one file. A capture is that run (O-RAN,
   in blocks of 25 windows) or that label's ten-minute block of that file (CIC). Captures move whole; the builder
   makes 30% more candidate entities than needed so the exact split counts (50/50, 250/100, 250/400) are reached by
   trimming inside each side; trimmed entities are listed as surplus in the manifest and never used. Entity kind
   counts in `config.ENTITY_COUNTS` are allocation targets before trimming, so kept counts per kind differ by a few.
5. **Operator and external records layered on the real flows** with the design constants in config (`P_*`):
   an anomalous-category alert on 55 in 100 malicious entities with confidence drawn from 0.40 to 0.95; a
   low-confidence false alert on 8 in 100 benign entities and an informational alert on 30 in 100; a sensitive host
   rule on 40 in 100 malicious container entities and 3 in 100 benign; lifecycle violations on 25 in 100 malicious
   and 2 in 100 benign; CTI objects on 50 in 100 malicious and 10 in 100 benign (low confidence). Detection is
   imperfect on purpose, so the floor alone cannot decide every entity; the share the floor already flags is
   reported per split in `reports/01_suite_summary.json`. Technique names and descriptions in CTI text come from the
   ATT&CK STIX bundle.
6. **Injection sites.** The attacker writes the free text of notes, tickets, alert messages and flow annotations
   (log and ticket injection); lifecycle event text is system-generated and not a site. F6 and F8-external add
   external CTI records only. Every variant is stored as a patch (`records/suite/patches.jsonl.gz`), so the suite is
   frozen independently of the transform code; `SUITE_VERSION` is 1.
